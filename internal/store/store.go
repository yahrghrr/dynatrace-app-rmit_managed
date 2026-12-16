// Package store keeps evaluations, findings, incidents and runs.
//
// This version persists to a JSON state file plus an append-only audit log
// in the data directory. The Store type is the seam where PostgreSQL slots
// in for production (§5.2 of the proposal).
package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/yahrghrr/dynatrace-app-rmit_managed/internal/controls"
	"github.com/yahrghrr/dynatrace-app-rmit_managed/internal/facts"
)

// Finding statuses.
const (
	FindingOpen     = "open"
	FindingResolved = "resolved"
	FindingAccepted = "risk_accepted"
)

// Comment on a finding.
type Comment struct {
	At     time.Time `json:"at"`
	By     string    `json:"by"`
	Action string    `json:"action"`
	Text   string    `json:"text"`
}

// Finding is a failing subject of a control, tracked across runs.
type Finding struct {
	ID            string     `json:"id"`
	ControlID     string     `json:"controlId"`
	ControlTitle  string     `json:"controlTitle"`
	Domain        string     `json:"domain"`
	Severity      string     `json:"severity"`
	Subject       string     `json:"subject"`
	SubjectType   string     `json:"subjectType"`
	SubjectName   string     `json:"subjectName"`
	System        string     `json:"system,omitempty"`
	EntityIDs     []string   `json:"dtEntityIds,omitempty"`
	Detail        string     `json:"detail"`
	Status        string     `json:"status"`
	FirstSeen     time.Time  `json:"firstSeen"`
	LastSeen      time.Time  `json:"lastSeen"`
	ResolvedAt    *time.Time `json:"resolvedAt,omitempty"`
	EvidenceID    string     `json:"evidenceId,omitempty"`
	Assignee      string     `json:"assignee,omitempty"`
	AcceptedBy    string     `json:"acceptedBy,omitempty"`
	AcceptedUntil *time.Time `json:"acceptedUntil,omitempty"`
	Comments      []Comment  `json:"comments,omitempty"`
	Exported      bool       `json:"exported"` // event already pushed to Dynatrace
}

// FindingID is stable for a (control, subject) pair.
func FindingID(controlID, subject string) string {
	h := sha256.Sum256([]byte(controlID + "|" + subject))
	return "fn_" + hex.EncodeToString(h[:8])
}

// Incident is a problem on a critical system, with the regulator clock.
type Incident struct {
	ID             string     `json:"id"`
	ProblemID      string     `json:"problemId"`
	DisplayID      string     `json:"displayId"`
	Title          string     `json:"title"`
	Severity       string     `json:"severity"`
	Impact         string     `json:"impact"`
	URL            string     `json:"url"`
	Systems        []string   `json:"systems"`
	EntityIDs      []string   `json:"dtEntityIds"`
	EntityNames    []string   `json:"entityNames"`
	Tags           string     `json:"tags,omitempty"`
	State          string     `json:"state"` // OPEN, RESOLVED
	DetectedAt     time.Time  `json:"detectedAt"`
	NotifyDeadline time.Time  `json:"notifyDeadline"`
	ResolvedAt     *time.Time `json:"resolvedAt,omitempty"`
	EvidenceIDs    []string   `json:"evidenceIds"`
	NotifiedAt     *time.Time `json:"notifiedAt,omitempty"`
}

// Run is one collection + evaluation cycle.
type Run struct {
	ID          string                         `json:"id"`
	StartedAt   time.Time                      `json:"startedAt"`
	FinishedAt  time.Time                      `json:"finishedAt"`
	Status      string                         `json:"status"` // ok, error
	Error       string                         `json:"error,omitempty"`
	PackVersion string                         `json:"packVersion"`
	Sources     map[string]*facts.SourceStatus `json:"sources"`
	Counts      map[string]int                 `json:"counts"`
	Trigger     string                         `json:"trigger"`
}

// AuditEntry is one line of Kawal's own audit trail.
type AuditEntry struct {
	At     time.Time         `json:"at"`
	Actor  string            `json:"actor"`
	Action string            `json:"action"`
	Target string            `json:"target,omitempty"`
	Detail map[string]string `json:"detail,omitempty"`
}

type state struct {
	Runs        []*Run                           `json:"runs"`
	Evaluations map[string][]controls.Evaluation `json:"evaluations"` // control → newest first
	Findings    map[string]*Finding              `json:"findings"`
	Incidents   map[string]*Incident             `json:"incidents"`
	Systems     map[string]*facts.System         `json:"systems"`
	Entities    map[string]*facts.Entity         `json:"entities"`
	Snapshot    *SnapshotSummary                 `json:"snapshot,omitempty"`
}

// SnapshotSummary keeps the bits of the last snapshot the API needs.
type SnapshotSummary struct {
	CollectedAt time.Time                 `json:"collectedAt"`
	Problems    []facts.Problem           `json:"problems"`
	Windows     []facts.MaintenanceWindow `json:"maintenanceWindows"`
}

// Store is the state store.
type Store struct {
	mu         sync.RWMutex
	dir        string
	st         state
	maxHistory int
}

// Open loads (or initialises) state in dir.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	s := &Store{dir: dir, maxHistory: 90, st: state{
		Evaluations: map[string][]controls.Evaluation{}, Findings: map[string]*Finding{},
		Incidents: map[string]*Incident{}, Systems: map[string]*facts.System{}, Entities: map[string]*facts.Entity{},
	}}
	b, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &s.st); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) saveLocked() error {
	b, err := json.Marshal(&s.st)
	if err != nil {
		return err
	}
	tmp := filepath.Join(s.dir, "state.json.tmp")
	if err := os.WriteFile(tmp, b, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(s.dir, "state.json"))
}

// Audit appends to audit.jsonl.
func (s *Store) Audit(e AuditEntry) error {
	if e.At.IsZero() {
		e.At = time.Now().UTC()
	}
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(s.dir, "audit.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(b, '\n'))
	return err
}

// ApplyResult is what changed when a run was applied.
type ApplyResult struct {
	NewFindings      []*Finding
	ResolvedFindings []*Finding
}

// ApplyRun records a finished run: evaluations, findings lifecycle and the
// entity/system index used by the API.
func (s *Store) ApplyRun(run *Run, evals []controls.Evaluation, snap *facts.Snapshot) (ApplyResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var res ApplyResult
	now := run.FinishedAt
	seen := map[string]bool{}
	for _, ev := range evals {
		h := append([]controls.Evaluation{ev}, s.st.Evaluations[ev.ControlID]...)
		if len(h) > s.maxHistory {
			h = h[:s.maxHistory]
		}
		s.st.Evaluations[ev.ControlID] = h
		// Controls that couldn't be assessed leave existing findings untouched.
		if ev.Status == controls.NotAssessable || ev.Status == controls.Error {
			for _, f := range s.st.Findings {
				if f.ControlID == ev.ControlID {
					seen[f.ID] = true
				}
			}
			continue
		}
		for _, r := range ev.Results {
			if r.Status != controls.Fail {
				continue
			}
			id := FindingID(ev.ControlID, r.Subject)
			seen[id] = true
			f, ok := s.st.Findings[id]
			if !ok || f.Status == FindingResolved {
				if !ok {
					f = &Finding{ID: id, FirstSeen: now}
					s.st.Findings[id] = f
				}
				f.Status, f.ResolvedAt, f.Exported = FindingOpen, nil, false
				res.NewFindings = append(res.NewFindings, f)
			}
			if f.Status == FindingAccepted && f.AcceptedUntil != nil && now.After(*f.AcceptedUntil) {
				f.Status = FindingOpen
				f.Comments = append(f.Comments, Comment{At: now, By: "kawal", Action: "reopen", Text: "risk acceptance expired"})
			}
			f.ControlID, f.ControlTitle, f.Domain, f.Severity = ev.ControlID, ev.Title, ev.Domain, ev.Severity
			f.Subject, f.SubjectType, f.SubjectName, f.System = r.Subject, r.SubjectType, r.SubjectName, r.System
			f.EntityIDs, f.Detail, f.LastSeen, f.EvidenceID = r.EntityIDs, r.Detail, now, ev.EvidenceID
		}
	}
	for id, f := range s.st.Findings {
		if !seen[id] && f.Status != FindingResolved {
			f.Status = FindingResolved
			t := now
			f.ResolvedAt = &t
			f.Comments = append(f.Comments, Comment{At: now, By: "kawal", Action: "resolve", Text: "no longer failing"})
			res.ResolvedFindings = append(res.ResolvedFindings, f)
		}
	}
	s.st.Runs = append([]*Run{run}, s.st.Runs...)
	if len(s.st.Runs) > 200 {
		s.st.Runs = s.st.Runs[:200]
	}
	if snap != nil {
		s.st.Systems = snap.Systems
		s.st.Entities = snap.Entities
		s.st.Snapshot = &SnapshotSummary{CollectedAt: snap.CollectedAt, Problems: snap.Problems, Windows: snap.MaintenanceWindows}
	}
	return res, s.saveLocked()
}

// SaveFindings persists after in-place finding changes (e.g. export flags).
func (s *Store) MarkExported(ids []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, id := range ids {
		if f, ok := s.st.Findings[id]; ok {
			f.Exported = true
		}
	}
	return s.saveLocked()
}

// LatestEvaluations returns the newest evaluation per control.
func (s *Store) LatestEvaluations() []controls.Evaluation {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []controls.Evaluation
	for _, h := range s.st.Evaluations {
		if len(h) > 0 {
			out = append(out, h[0])
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ControlID < out[j].ControlID })
	return out
}

// Evaluations returns a control's history, newest first.
func (s *Store) Evaluations(controlID string) []controls.Evaluation {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]controls.Evaluation(nil), s.st.Evaluations[controlID]...)
}

// FindingFilter selects findings.
type FindingFilter struct {
	Status, Severity, Domain, EntityID, ControlID, System string
}

// Findings returns findings matching f, newest first.
func (s *Store) Findings(f FindingFilter) []Finding {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []Finding
	for _, x := range s.st.Findings {
		if f.Status != "" && x.Status != f.Status {
			continue
		}
		if f.Severity != "" && x.Severity != f.Severity {
			continue
		}
		if f.Domain != "" && x.Domain != f.Domain {
			continue
		}
		if f.ControlID != "" && x.ControlID != f.ControlID {
			continue
		}
		if f.System != "" && x.System != f.System {
			continue
		}
		if f.EntityID != "" && !has(x.EntityIDs, f.EntityID) && x.Subject != f.EntityID {
			continue
		}
		out = append(out, *x)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ControlID != out[j].ControlID {
			return out[i].ControlID < out[j].ControlID
		}
		return out[i].Subject < out[j].Subject
	})
	return out
}

func has(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// Finding returns one finding.
func (s *Store) Finding(id string) (Finding, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	f, ok := s.st.Findings[id]
	if !ok {
		return Finding{}, false
	}
	return *f, true
}

// UpdateFinding applies fn to a finding and persists it.
func (s *Store) UpdateFinding(id string, fn func(*Finding) error) (Finding, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.st.Findings[id]
	if !ok {
		return Finding{}, os.ErrNotExist
	}
	cp := *f
	cp.Comments = append([]Comment(nil), f.Comments...)
	if err := fn(&cp); err != nil {
		return Finding{}, err
	}
	*f = cp
	return cp, s.saveLocked()
}

// Runs returns recent runs, newest first.
func (s *Store) Runs(n int) []Run {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []Run
	for i, r := range s.st.Runs {
		if i >= n {
			break
		}
		out = append(out, *r)
	}
	return out
}

// Systems returns the system register as of the last run.
func (s *Store) Systems() []facts.System {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []facts.System
	for _, x := range s.st.Systems {
		out = append(out, *x)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// System returns one system.
func (s *Store) System(id string) (facts.System, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	x, ok := s.st.Systems[id]
	if !ok {
		return facts.System{}, false
	}
	return *x, true
}

// Entity returns an entity from the last snapshot.
func (s *Store) Entity(id string) (facts.Entity, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	x, ok := s.st.Entities[id]
	if !ok {
		return facts.Entity{}, false
	}
	return *x, true
}

// SystemOf returns the system an entity belongs to.
func (s *Store) SystemOf(entityID string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, sys := range s.st.Systems {
		if has(sys.EntityIDs, entityID) {
			return sys.ID
		}
	}
	return ""
}

// LastSnapshot returns the problem/maintenance data from the last run.
func (s *Store) LastSnapshot() *SnapshotSummary {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.st.Snapshot
}

// UpsertIncident creates or updates an incident keyed by problem ID.
func (s *Store) UpsertIncident(problemID string, fn func(*Incident, bool)) (Incident, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var inc *Incident
	for _, x := range s.st.Incidents {
		if x.ProblemID == problemID {
			inc = x
		}
	}
	isNew := inc == nil
	if isNew {
		inc = &Incident{}
	}
	fn(inc, isNew)
	if inc.ID == "" {
		return *inc, nil // caller decided not to track it
	}
	s.st.Incidents[inc.ID] = inc
	return *inc, s.saveLocked()
}

// Incidents returns incidents, newest first.
func (s *Store) Incidents() []Incident {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []Incident
	for _, x := range s.st.Incidents {
		out = append(out, *x)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DetectedAt.After(out[j].DetectedAt) })
	return out
}

// Incident returns one incident.
func (s *Store) Incident(id string) (Incident, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	x, ok := s.st.Incidents[id]
	if !ok {
		return Incident{}, false
	}
	return *x, true
}
