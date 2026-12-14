// Package evidence is the tamper-evident evidence vault.
//
// Each record points at a stored payload (gzip on local disk in this
// version; S3 object-lock in production), carries the payload's SHA-256,
// links to the previous record's hash and is signed with Ed25519. Auditors
// can re-check any finding long after Dynatrace has aged out the data.
package evidence

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Record is one entry in the hash chain.
type Record struct {
	ID            string    `json:"evidence_id"`
	Seq           int64     `json:"seq"`
	Kind          string    `json:"kind"` // source | evaluation | incident
	ControlID     string    `json:"control_id,omitempty"`
	RunID         string    `json:"run_id,omitempty"`
	CollectedAt   time.Time `json:"collected_at"`
	Source        string    `json:"source"`
	RequestHash   string    `json:"request_hash"`
	PayloadRef    string    `json:"payload_ref"`
	PayloadSHA256 string    `json:"payload_sha256"`
	PayloadSize   int       `json:"payload_size"`
	PrevHash      string    `json:"prev_hash"`
	RecordHash    string    `json:"record_hash"`
	Signature     string    `json:"signature"`
	SignedBy      string    `json:"signed_by"`
}

// canonical is the byte string that RecordHash covers.
func (r *Record) canonical() []byte {
	var b strings.Builder
	for _, f := range []string{
		r.ID, strconv.FormatInt(r.Seq, 10), r.Kind, r.ControlID, r.RunID,
		r.CollectedAt.UTC().Format(time.RFC3339Nano), r.Source, r.RequestHash,
		r.PayloadRef, r.PayloadSHA256, strconv.Itoa(r.PayloadSize), r.PrevHash, r.SignedBy,
	} {
		b.WriteString(f)
		b.WriteByte('\n')
	}
	return []byte(b.String())
}

// Meta describes a payload to store.
type Meta struct {
	Kind      string
	ControlID string
	RunID     string
	Source    string // e.g. dynatrace:dc1/prod:/api/v2/problems?...
	Request   string // exact request issued (hashed)
	At        time.Time
}

// Vault is an append-only evidence store.
type Vault struct {
	mu      sync.Mutex
	dir     string
	node    string
	priv    ed25519.PrivateKey
	pub     ed25519.PublicKey
	records []Record
	index   map[string]int
}

// GenesisHash is the prev_hash of the first record.
const GenesisHash = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

// Open opens (or initialises) a vault in dir, loading or creating the
// Ed25519 signing key at keyFile.
func Open(dir, keyFile, node string) (*Vault, error) {
	if err := os.MkdirAll(filepath.Join(dir, "objects"), 0o750); err != nil {
		return nil, err
	}
	priv, err := loadOrCreateKey(keyFile)
	if err != nil {
		return nil, err
	}
	v := &Vault{dir: dir, node: node, priv: priv, pub: priv.Public().(ed25519.PublicKey), index: map[string]int{}}
	pubPEM := "ed25519:" + base64.StdEncoding.EncodeToString(v.pub) + "\n"
	if err := os.WriteFile(filepath.Join(dir, "signing.pub"), []byte(pubPEM), 0o644); err != nil {
		return nil, err
	}
	f, err := os.Open(filepath.Join(dir, "chain.jsonl"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if f != nil {
		defer f.Close()
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			if len(bytes.TrimSpace(sc.Bytes())) == 0 {
				continue
			}
			var r Record
			if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
				return nil, fmt.Errorf("evidence chain corrupt at line %d: %w", len(v.records)+1, err)
			}
			v.index[r.ID] = len(v.records)
			v.records = append(v.records, r)
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	return v, nil
}

func loadOrCreateKey(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err == nil {
		seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
		if err != nil || len(seed) != ed25519.SeedSize {
			return nil, fmt.Errorf("invalid signing key in %s", path)
		}
		return ed25519.NewKeyFromSeed(seed), nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	enc := base64.StdEncoding.EncodeToString(priv.Seed())
	if err := os.WriteFile(path, []byte(enc+"\n"), 0o600); err != nil {
		return nil, err
	}
	return priv, nil
}

var idEnc = base32.NewEncoding("0123456789ABCDEFGHJKMNPQRSTVWXYZ").WithPadding(base32.NoPadding)

// NewID returns a time-sortable ID with the given prefix, e.g. "ev_".
func NewID(prefix string) string {
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], uint64(time.Now().UnixNano()))
	_, _ = rand.Read(b[8:])
	return prefix + idEnc.EncodeToString(b[:])
}

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

// Put stores a payload and appends a signed record to the chain.
func (v *Vault) Put(m Meta, payload []byte) (Record, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	at := m.At
	if at.IsZero() {
		at = time.Now()
	}
	at = at.UTC()
	id := NewID("ev_")
	rel := filepath.Join("objects", at.Format("2006"), at.Format("01"), at.Format("02"), id+".json.gz")
	abs := filepath.Join(v.dir, rel)
	if err := os.MkdirAll(filepath.Dir(abs), 0o750); err != nil {
		return Record{}, err
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	if _, err := zw.Write(payload); err != nil {
		return Record{}, err
	}
	if err := zw.Close(); err != nil {
		return Record{}, err
	}
	// Payload objects are written once and made read-only (local stand-in for object lock).
	if err := os.WriteFile(abs, gz.Bytes(), 0o440); err != nil {
		return Record{}, err
	}
	prev := GenesisHash
	if n := len(v.records); n > 0 {
		prev = v.records[n-1].RecordHash
	}
	r := Record{
		ID: id, Seq: int64(len(v.records) + 1), Kind: m.Kind, ControlID: m.ControlID, RunID: m.RunID,
		CollectedAt: at, Source: m.Source, RequestHash: sha([]byte(m.Request)),
		PayloadRef: filepath.ToSlash(rel), PayloadSHA256: sha(payload), PayloadSize: len(payload),
		PrevHash: prev, SignedBy: v.node + " (Ed25519)",
	}
	r.RecordHash = sha(r.canonical())
	r.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(v.priv, []byte(r.RecordHash)))
	line, err := json.Marshal(r)
	if err != nil {
		return Record{}, err
	}
	f, err := os.OpenFile(filepath.Join(v.dir, "chain.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return Record{}, err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		f.Close()
		return Record{}, err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return Record{}, err
	}
	if err := f.Close(); err != nil {
		return Record{}, err
	}
	v.index[id] = len(v.records)
	v.records = append(v.records, r)
	return r, nil
}

// Get returns the record for id.
func (v *Vault) Get(id string) (Record, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	i, ok := v.index[id]
	if !ok {
		return Record{}, false
	}
	return v.records[i], true
}

// Count returns the number of records.
func (v *Vault) Count() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.records)
}

// PublicKey returns the vault's verification key.
func (v *Vault) PublicKey() ed25519.PublicKey { return v.pub }

// Payload returns the decompressed payload for id.
func (v *Vault) Payload(id string) ([]byte, error) {
	r, ok := v.Get(id)
	if !ok {
		return nil, os.ErrNotExist
	}
	return v.readPayload(r)
}

func (v *Vault) readPayload(r Record) ([]byte, error) {
	f, err := os.Open(filepath.Join(v.dir, filepath.FromSlash(r.PayloadRef)))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(zr)
}

// Verification is the result of checking one record.
type Verification struct {
	EvidenceID   string   `json:"evidenceId"`
	Valid        bool     `json:"valid"`
	PayloadHash  bool     `json:"payloadHashMatches"`
	RecordHash   bool     `json:"recordHashMatches"`
	Signature    bool     `json:"signatureValid"`
	ChainLinked  bool     `json:"chainLinked"`
	ChainChecked int      `json:"chainRecordsChecked"`
	Problems     []string `json:"problems,omitempty"`
}

func (v *Vault) checkRecord(r Record, prev string) (payloadOK, recOK, sigOK, linkOK bool, problems []string) {
	if b, err := v.readPayload(r); err != nil {
		problems = append(problems, "payload unreadable: "+err.Error())
	} else if sha(b) != r.PayloadSHA256 {
		problems = append(problems, "payload hash mismatch")
	} else {
		payloadOK = true
	}
	if sha(r.canonical()) != r.RecordHash {
		problems = append(problems, "record hash mismatch (record fields altered)")
	} else {
		recOK = true
	}
	if sig, err := base64.StdEncoding.DecodeString(r.Signature); err != nil || !ed25519.Verify(v.pub, []byte(r.RecordHash), sig) {
		problems = append(problems, "signature invalid")
	} else {
		sigOK = true
	}
	if r.PrevHash != prev {
		problems = append(problems, fmt.Sprintf("chain broken before seq %d", r.Seq))
	} else {
		linkOK = true
	}
	return
}

// Verify checks one record: its payload, its own hash, its signature and
// every chain link from genesis up to it.
func (v *Vault) Verify(id string) (Verification, error) {
	v.mu.Lock()
	i, ok := v.index[id]
	recs := append([]Record(nil), v.records[:i+1]...)
	v.mu.Unlock()
	if !ok {
		return Verification{}, os.ErrNotExist
	}
	res := Verification{EvidenceID: id, ChainLinked: true}
	prev := GenesisHash
	for k, r := range recs {
		if r.PrevHash != prev || sha(r.canonical()) != r.RecordHash {
			res.ChainLinked = false
			res.Problems = append(res.Problems, fmt.Sprintf("chain integrity fails at seq %d", r.Seq))
		}
		if k == len(recs)-1 {
			p, rh, s, _, probs := v.checkRecord(r, prev)
			res.PayloadHash, res.RecordHash, res.Signature = p, rh, s
			res.Problems = append(res.Problems, probs...)
		}
		prev = r.RecordHash
		res.ChainChecked++
	}
	res.Valid = res.PayloadHash && res.RecordHash && res.Signature && res.ChainLinked
	return res, nil
}

// VerifyAll checks every record and returns the problems found.
func (v *Vault) VerifyAll() (checked int, problems []string) {
	v.mu.Lock()
	recs := append([]Record(nil), v.records...)
	v.mu.Unlock()
	prev := GenesisHash
	for _, r := range recs {
		_, _, _, _, probs := v.checkRecord(r, prev)
		for _, p := range probs {
			problems = append(problems, fmt.Sprintf("%s (seq %d): %s", r.ID, r.Seq, p))
		}
		prev = r.RecordHash
		checked++
	}
	return checked, problems
}
