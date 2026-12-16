package evidence

import (
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVaultChainAndTamperDetection(t *testing.T) {
	dir := t.TempDir()
	v, err := Open(dir, filepath.Join(dir, "key"), "test-node")
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for i, p := range []string{`{"a":1}`, `{"b":2}`, `{"c":3}`} {
		r, err := v.Put(Meta{Kind: "source", Source: "test", Request: "GET /x"}, []byte(p))
		if err != nil {
			t.Fatal(err)
		}
		if r.Seq != int64(i+1) {
			t.Fatalf("seq = %d", r.Seq)
		}
		ids = append(ids, r.ID)
	}
	if _, probs := v.VerifyAll(); len(probs) > 0 {
		t.Fatal(probs)
	}

	// Reopen: chain and key survive a restart.
	v2, err := Open(dir, filepath.Join(dir, "key"), "test-node")
	if err != nil {
		t.Fatal(err)
	}
	res, err := v2.Verify(ids[2])
	if err != nil || !res.Valid || res.ChainChecked != 3 {
		t.Fatalf("verify after reopen: %+v %v", res, err)
	}
	if b, _ := v2.Payload(ids[1]); string(b) != `{"b":2}` {
		t.Fatalf("payload = %s", b)
	}

	// Tamper 1: replace a payload object.
	rec, _ := v2.Get(ids[0])
	obj := filepath.Join(dir, rec.PayloadRef)
	_ = os.Chmod(obj, 0o600)
	f, _ := os.Create(obj)
	zw := gzip.NewWriter(f)
	_, _ = zw.Write([]byte(`{"a":999}`))
	zw.Close()
	f.Close()
	res, _ = v2.Verify(ids[0])
	if res.Valid || res.PayloadHash {
		t.Fatalf("payload tamper not detected: %+v", res)
	}

	// Tamper 2: edit a record field in chain.jsonl (e.g. backdate it).
	chain := filepath.Join(dir, "chain.jsonl")
	b, _ := os.ReadFile(chain)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	var r Record
	_ = json.Unmarshal([]byte(lines[1]), &r)
	r.Source = "forged"
	nb, _ := json.Marshal(r)
	lines[1] = string(nb)
	_ = os.WriteFile(chain, []byte(strings.Join(lines, "\n")+"\n"), 0o640)
	v3, err := Open(dir, filepath.Join(dir, "key"), "test-node")
	if err != nil {
		t.Fatal(err)
	}
	res, _ = v3.Verify(ids[2])
	if res.Valid || res.ChainLinked {
		t.Fatalf("record tamper not detected downstream: %+v", res)
	}
	_, probs := v3.VerifyAll()
	if len(probs) < 2 {
		t.Fatalf("expected payload + record problems, got %v", probs)
	}
}
