// Package api is Kawal's REST API (/api/v1), webhook receiver, health and
// Prometheus endpoints, and the embedded UI.
package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/yahrghrr/dynatrace-app-rmit_managed/internal/app"
	"github.com/yahrghrr/dynatrace-app-rmit_managed/internal/controls"
	"github.com/yahrghrr/dynatrace-app-rmit_managed/internal/export"
	"github.com/yahrghrr/dynatrace-app-rmit_managed/internal/incident"
	"github.com/yahrghrr/dynatrace-app-rmit_managed/internal/store"
)

//go:embed web
var webFS embed.FS

// Version is set at build time.
var Version = "0.1.0-dev"

type token struct {
	name   string
	hash   [32]byte
	scopes map[string]bool
}

// Server serves the HTTP API.
type Server struct {
	App      *app.App
	Incident *incident.Handler
	Log      *slog.Logger
	tokens   []token
	hookHash *[32]byte
	started  time.Time
	mux      *http.ServeMux
}

// New builds the API server.
func New(a *app.App, log *slog.Logger) (*Server, error) {
	s := &Server{App: a, Log: log, started: time.Now(), mux: http.NewServeMux()}
	for _, t := range a.Cfg.API.Tokens {
		v, err := t.Token.Resolve()
		if err != nil {
			return nil, err
		}
		tk := token{name: t.Name, hash: sha256.Sum256([]byte(v)), scopes: map[string]bool{}}
		for _, sc := range t.Scopes {
			tk.scopes[sc] = true
		}
		s.tokens = append(s.tokens, tk)
	}
	if a.Cfg.Hooks.Token != "" {
		v, err := a.Cfg.Hooks.Token.Resolve()
		if err != nil {
			return nil, err
		}
		h := sha256.Sum256([]byte(v))
		s.hookHash = &h
	}
	s.Incident = &incident.Handler{Store: a.Store, Vault: a.Vault,
		NotifyWithin: time.Duration(a.Cfg.Incidents.NotifyWithinMinutes) * time.Minute,
		CriticalTag:  a.Cfg.Dynatrace.CriticalTag, SystemTagKey: a.Cfg.Dynatrace.SystemTagKey}
	s.routes()
	return s, nil
}

func (s *Server) routes() {
	m := s.mux
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, map[string]string{"status": "ok"}) })
	m.HandleFunc("GET /readyz", s.ready)
	m.HandleFunc("GET /api/v1/health", s.health)
	m.HandleFunc("GET /metrics", s.metrics)

	m.HandleFunc("GET /api/v1/posture/summary", s.auth("findings.read", s.postureSummary))
	m.HandleFunc("GET /api/v1/controls", s.auth("findings.read", s.listControls))
	m.HandleFunc("GET /api/v1/controls/{id}", s.auth("findings.read", s.getControl))
	m.HandleFunc("GET /api/v1/controls/{id}/evaluations", s.auth("findings.read", s.controlEvaluations))
	m.HandleFunc("GET /api/v1/findings", s.auth("findings.read", s.listFindings))
	m.HandleFunc("GET /api/v1/findings/{id}", s.auth("findings.read", s.getFinding))
	m.HandleFunc("PATCH /api/v1/findings/{id}", s.auth("findings.write", s.patchFinding))
	m.HandleFunc("GET /api/v1/entities/{id}/compliance", s.auth("findings.read", s.entityCompliance))
	m.HandleFunc("GET /api/v1/systems", s.auth("findings.read", s.listSystems))
	m.HandleFunc("GET /api/v1/systems/{id}/availability", s.auth("findings.read", s.systemAvailability))
	m.HandleFunc("GET /api/v1/incidents", s.auth("findings.read", s.listIncidents))
	m.HandleFunc("GET /api/v1/incidents/{id}", s.auth("findings.read", s.getIncident))
	m.HandleFunc("GET /api/v1/incidents/{id}/report", s.auth("findings.read", s.incidentReport))
	m.HandleFunc("GET /api/v1/evidence/verify", s.auth("evidence.read", s.verifyAll))
	m.HandleFunc("GET /api/v1/evidence/{id}", s.auth("evidence.read", s.getEvidence))
	m.HandleFunc("GET /api/v1/evidence/{id}/payload", s.auth("evidence.read", s.evidencePayload))
	m.HandleFunc("GET /api/v1/evidence/{id}/verify", s.auth("evidence.read", s.verifyEvidence))
	m.HandleFunc("GET /api/v1/runs", s.auth("findings.read", s.listRuns))
	m.HandleFunc("POST /api/v1/runs", s.auth("runs.trigger", s.triggerRun))
	m.HandleFunc("POST /hooks/dynatrace/problems", s.hook)

	sub, _ := fs.Sub(webFS, "web")
	m.Handle("GET /", http.FileServerFS(sub))
}

// ServeHTTP implements http.Handler with access logging and panic recovery.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	rw := &statusWriter{ResponseWriter: w, code: 200}
	defer func() {
		if p := recover(); p != nil {
			s.Log.Error("panic", "err", p, "path", r.URL.Path)
			http.Error(rw, "internal error", 500)
		}
		if !strings.HasPrefix(r.URL.Path, "/healthz") {
			s.Log.Debug("http", "method", r.Method, "path", r.URL.Path, "status", rw.code, "took", time.Since(start).Round(time.Microsecond),
				"client", r.Header.Get("X-Client-Cert-Subject"))
		}
	}()
	w.Header().Set("X-Content-Type-Options", "nosniff")
	s.mux.ServeHTTP(rw, r)
}

type statusWriter struct {
	http.ResponseWriter
	code int
}

func (w *statusWriter) WriteHeader(c int) { w.code = c; w.ResponseWriter.WriteHeader(c) }

type ctxKey struct{}

func actor(r *http.Request) string {
	if v, ok := r.Context().Value(ctxKey{}).(string); ok {
		return v
	}
	return "anonymous"
}

func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	for _, p := range []string{"Bearer ", "Api-Token "} {
		if v, ok := strings.CutPrefix(h, p); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func (s *Server) auth(scope string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		v := bearer(r)
		if v == "" {
			writeErr(w, 401, "missing bearer token")
			return
		}
		sum := sha256.Sum256([]byte(v))
		for _, t := range s.tokens {
			if subtle.ConstantTimeCompare(sum[:], t.hash[:]) == 1 {
				if !t.scopes[scope] {
					writeErr(w, 403, "token lacks scope "+scope)
					return
				}
				who := "token:" + t.name
				if cs := r.Header.Get("X-Client-Cert-Subject"); cs != "" {
					who += " mtls:" + cs
				}
				h(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, who)))
				return
			}
		}
		writeErr(w, 401, "invalid token")
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"error": map[string]any{"code": code, "message": msg}})
}

// ---------- health & metrics ----------

func (s *Server) ready(w http.ResponseWriter, _ *http.Request) {
	runs := s.App.Store.Runs(1)
	if len(runs) == 0 {
		writeJSON(w, 503, map[string]string{"status": "no completed run yet"})
		return
	}
	writeJSON(w, 200, map[string]any{"status": "ready", "lastRun": runs[0].FinishedAt})
}

func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	out := map[string]any{"status": "ok", "version": Version, "uptimeSeconds": int(time.Since(s.started).Seconds()),
		"packVersion": s.App.Pack.Version, "evidenceRecords": s.App.Vault.Count(), "runInProgress": s.App.Running()}
	if runs := s.App.Store.Runs(1); len(runs) > 0 {
		out["lastRun"] = map[string]any{"id": runs[0].ID, "status": runs[0].Status, "finishedAt": runs[0].FinishedAt}
		if runs[0].Status != "ok" {
			out["status"] = "degraded"
		}
	}
	writeJSON(w, 200, out)
}

func (s *Server) metrics(w http.ResponseWriter, r *http.Request) {
	if !s.App.Cfg.API.MetricsPublic {
		ok := false
		s.auth("metrics.read", func(http.ResponseWriter, *http.Request) { ok = true })(w, r)
		if !ok {
			return
		}
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	evals := s.App.Store.LatestEvaluations()
	pts := export.Points(evals, s.App.Store.Findings(store.FindingFilter{}))
	export.WritePrometheus(w, pts)
	self := []export.Point{{Key: "kawal.evidence.records", Value: float64(s.App.Vault.Count())}}
	if runs := s.App.Store.Runs(1); len(runs) > 0 {
		self = append(self, export.Point{Key: "kawal.last_run.timestamp_seconds", Value: float64(runs[0].FinishedAt.Unix())})
		for name, st := range runs[0].Sources {
			v := 0.0
			if st.OK {
				v = 1
			}
			self = append(self, export.Point{Key: "kawal.source.ok", Dims: map[string]string{"source": name}, Value: v})
		}
	}
	for _, inc := range s.App.Store.Incidents() {
		if inc.State == "OPEN" {
			c := incident.ClockAt(inc, time.Now())
			self = append(self, export.Point{Key: "rmit.incident.notify_remaining_minutes", Dims: map[string]string{"incident": inc.ID, "problem": inc.DisplayID}, Value: c.RemainingMinutes})
		}
	}
	export.WritePrometheus(w, self)
}

// ---------- posture, controls, findings ----------

func (s *Server) postureSummary(w http.ResponseWriter, _ *http.Request) {
	evals := s.App.Store.LatestEvaluations()
	p := controls.ComputePosture(evals)
	open := map[string]int{}
	for _, f := range s.App.Store.Findings(store.FindingFilter{Status: store.FindingOpen}) {
		open[f.Severity]++
	}
	out := map[string]any{"score": p.Overall, "domains": p.Domains, "openFindingsBySeverity": open, "controls": len(evals),
		"packVersion": s.App.Pack.Version}
	if runs := s.App.Store.Runs(1); len(runs) > 0 {
		out["evaluatedAt"] = runs[0].FinishedAt
		out["runId"] = runs[0].ID
	}
	var incOpen int
	for _, i := range s.App.Store.Incidents() {
		if i.State == "OPEN" {
			incOpen++
		}
	}
	out["openIncidents"] = incOpen
	writeJSON(w, 200, out)
}

type controlView struct {
	*controls.Control
	Status      string     `json:"status,omitempty"`
	Summary     string     `json:"summary,omitempty"`
	EvaluatedAt *time.Time `json:"evaluatedAt,omitempty"`
	EvidenceID  string     `json:"evidenceId,omitempty"`
}

func (s *Server) view(c *controls.Control, latest map[string]controls.Evaluation) controlView {
	v := controlView{Control: c}
	if e, ok := latest[c.ID]; ok {
		t := e.EvaluatedAt
		v.Status, v.Summary, v.EvaluatedAt, v.EvidenceID = e.Status, e.Summary, &t, e.EvidenceID
	}
	return v
}

func (s *Server) latestMap() map[string]controls.Evaluation {
	m := map[string]controls.Evaluation{}
	for _, e := range s.App.Store.LatestEvaluations() {
		m[e.ControlID] = e
	}
	return m
}

func (s *Server) listControls(w http.ResponseWriter, _ *http.Request) {
	latest := s.latestMap()
	var out []controlView
	for _, c := range s.App.Pack.Controls {
		out = append(out, s.view(c, latest))
	}
	writeJSON(w, 200, map[string]any{"packVersion": s.App.Pack.Version, "controls": out})
}

func (s *Server) getControl(w http.ResponseWriter, r *http.Request) {
	c := s.App.Pack.Get(r.PathValue("id"))
	if c == nil {
		writeErr(w, 404, "control not found")
		return
	}
	latest := s.latestMap()
	out := map[string]any{"control": s.view(c, latest)}
	if e, ok := latest[c.ID]; ok {
		out["latest"] = e
	}
	writeJSON(w, 200, out)
}

func (s *Server) controlEvaluations(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if s.App.Pack.Get(id) == nil {
		writeErr(w, 404, "control not found")
		return
	}
	writeJSON(w, 200, map[string]any{"controlId": id, "evaluations": s.App.Store.Evaluations(id)})
}

func (s *Server) listFindings(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.FindingFilter{Status: q.Get("status"), Severity: q.Get("severity"), Domain: q.Get("domain"),
		EntityID: q.Get("dtEntityId"), ControlID: q.Get("control"), System: q.Get("system")}
	items := s.App.Store.Findings(f)
	if items == nil {
		items = []store.Finding{}
	}
	writeJSON(w, 200, map[string]any{"totalCount": len(items), "findings": items})
}

func (s *Server) getFinding(w http.ResponseWriter, r *http.Request) {
	f, ok := s.App.Store.Finding(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "finding not found")
		return
	}
	writeJSON(w, 200, f)
}

// PatchFinding is the body of PATCH /api/v1/findings/{id}.
type PatchFinding struct {
	Action   string `json:"action"` // accept_risk | reopen | assign | comment
	Comment  string `json:"comment"`
	Assignee string `json:"assignee"`
	Until    string `json:"until"` // RFC 3339 or YYYY-MM-DD, required for accept_risk
}

func (s *Server) patchFinding(w http.ResponseWriter, r *http.Request) {
	var p PatchFinding
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&p); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	who := actor(r)
	now := time.Now().UTC()
	id := r.PathValue("id")
	f, err := s.App.Store.UpdateFinding(id, func(f *store.Finding) error {
		switch p.Action {
		case "accept_risk":
			if strings.TrimSpace(p.Comment) == "" {
				return errors.New("comment (justification) is required to accept risk")
			}
			until, err := parseDate(p.Until)
			if err != nil {
				return errors.New("until must be a future date (YYYY-MM-DD or RFC 3339)")
			}
			if !until.After(now) {
				return errors.New("until must be in the future")
			}
			if f.Status == store.FindingResolved {
				return errors.New("finding is resolved")
			}
			f.Status, f.AcceptedBy, f.AcceptedUntil = store.FindingAccepted, who, &until
		case "reopen":
			if f.Status != store.FindingAccepted {
				return errors.New("only risk-accepted findings can be reopened")
			}
			f.Status, f.AcceptedBy, f.AcceptedUntil = store.FindingOpen, "", nil
		case "assign":
			if p.Assignee == "" {
				return errors.New("assignee is required")
			}
			f.Assignee = p.Assignee
		case "comment":
			if strings.TrimSpace(p.Comment) == "" {
				return errors.New("comment is required")
			}
		default:
			return errors.New("action must be accept_risk, reopen, assign or comment")
		}
		f.Comments = append(f.Comments, store.Comment{At: now, By: who, Action: p.Action, Text: p.Comment})
		return nil
	})
	if errors.Is(err, os.ErrNotExist) {
		writeErr(w, 404, "finding not found")
		return
	}
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	_ = s.App.Store.Audit(store.AuditEntry{Actor: who, Action: "finding." + p.Action, Target: id,
		Detail: map[string]string{"comment": p.Comment, "assignee": p.Assignee, "until": p.Until}})
	writeJSON(w, 200, f)
}

func parseDate(v string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, v); err == nil {
		return t.UTC(), nil
	}
	return time.Parse("2006-01-02", v)
}

func (s *Server) entityCompliance(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ent, known := s.App.Store.Entity(id)
	sysID := s.App.Store.SystemOf(id)
	if !known && sysID == "" {
		writeErr(w, 404, "entity not seen in the last collection")
		return
	}
	type ctl struct {
		ID       string `json:"id"`
		Status   string `json:"status"`
		Detail   string `json:"detail,omitempty"`
		Finding  string `json:"finding,omitempty"`
		Evidence string `json:"evidence,omitempty"`
		Subject  string `json:"subject,omitempty"`
	}
	var out []ctl
	var pass, warn, fail int
	var evaluatedAt time.Time
	for _, e := range s.App.Store.LatestEvaluations() {
		evaluatedAt = e.EvaluatedAt
		var best *ctl
		for _, res := range e.Results {
			relevant := res.Subject == id || contains(res.EntityIDs, id) ||
				(sysID != "" && res.SubjectType == "system" && res.Subject == sysID)
			if !relevant {
				continue
			}
			c := ctl{ID: e.ControlID, Status: res.Status, Detail: res.Detail, Subject: res.SubjectName}
			if res.Status == controls.Fail {
				c.Finding, c.Evidence = store.FindingID(e.ControlID, res.Subject), e.EvidenceID
			}
			if best == nil || controls.Worse(best.Status, c.Status) != best.Status {
				cc := c
				best = &cc
			}
		}
		if best != nil {
			out = append(out, *best)
			switch best.Status {
			case controls.Pass:
				pass++
			case controls.Warn:
				warn++
			case controls.Fail:
				fail++
			}
		}
	}
	score := -1.0
	if n := pass + warn + fail; n > 0 {
		score = float64(int((float64(pass)+0.5*float64(warn))/float64(n)*1000)) / 10
	}
	resp := map[string]any{"dtEntityId": id, "score": score, "controls": out, "evaluatedAt": evaluatedAt}
	if known {
		resp["entity"] = map[string]any{"name": ent.Name, "type": ent.Type}
	}
	if sys, ok := s.App.Store.System(sysID); ok {
		resp["system"] = map[string]any{"id": sys.ID, "name": sys.Name, "critical": sys.Critical}
	}
	writeJSON(w, 200, resp)
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// ---------- systems & availability ----------

func (s *Server) listSystems(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, map[string]any{"systems": s.App.Store.Systems()})
}

func (s *Server) systemAvailability(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sys, ok := s.App.Store.System(id)
	if !ok {
		writeErr(w, 404, "system not found")
		return
	}
	snap := s.App.Store.LastSnapshot()
	if snap == nil {
		writeErr(w, 503, "no completed run yet")
		return
	}
	now := snap.CollectedAt
	to, from := now, now.AddDate(-1, 0, 0)
	if v := r.URL.Query().Get("from"); v != "" {
		t, err := parseDate(v)
		if err != nil {
			writeErr(w, 400, "invalid from")
			return
		}
		from = t
	}
	if v := r.URL.Query().Get("to"); v != "" {
		t, err := parseDate(v)
		if err != nil {
			writeErr(w, 400, "invalid to")
			return
		}
		to = t
	}
	type prob struct {
		DisplayID string     `json:"displayId"`
		Title     string     `json:"title"`
		Start     time.Time  `json:"start"`
		End       *time.Time `json:"end,omitempty"`
		Minutes   float64    `json:"minutes"`
		Planned   bool       `json:"inPlannedMaintenance"`
	}
	var ps []prob
	var unplanned float64
	for _, p := range snap.Problems {
		if p.Severity != "AVAILABILITY" || !intersects(p.EntityIDs, sys.EntityIDs) {
			continue
		}
		end := p.EndOr(now)
		if end.Before(from) || p.Start.After(to) {
			continue
		}
		mins := end.Sub(p.Start).Minutes()
		planned := false
		for _, mw := range snap.Windows {
			if mw.Type == "PLANNED" && !mw.Start.After(p.Start) && !mw.End.Before(end) {
				for _, eid := range p.EntityIDs {
					if e, ok := s.App.Store.Entity(eid); ok && contains(sys.EntityIDs, eid) && mw.Applies(&e) {
						planned = true
					}
				}
			}
		}
		if !planned {
			unplanned += mins
		}
		ps = append(ps, prob{p.DisplayID, p.Title, p.Start, p.End, float64(int(mins*10)) / 10, planned})
	}
	out := map[string]any{"system": sys, "from": from, "to": to, "unplannedDowntimeMinutes": float64(int(unplanned*10)) / 10, "problems": ps}
	for _, e := range s.App.Store.LatestEvaluations() {
		for _, res := range e.Results {
			if res.SubjectType == "system" && res.Subject == id && res.Values["budget_minutes"] > 0 {
				out["budget"] = map[string]any{"control": e.ControlID, "status": res.Status, "detail": res.Detail, "values": res.Values}
			}
		}
	}
	writeJSON(w, 200, out)
}

func intersects(a, b []string) bool {
	for _, x := range a {
		if contains(b, x) {
			return true
		}
	}
	return false
}

// ---------- incidents ----------

type incidentView struct {
	store.Incident
	Clock incident.Clock `json:"clock"`
}

func (s *Server) listIncidents(w http.ResponseWriter, _ *http.Request) {
	now := time.Now()
	out := []incidentView{}
	for _, i := range s.App.Store.Incidents() {
		out = append(out, incidentView{i, incident.ClockAt(i, now)})
	}
	writeJSON(w, 200, map[string]any{"incidents": out})
}

func (s *Server) getIncident(w http.ResponseWriter, r *http.Request) {
	i, ok := s.App.Store.Incident(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "incident not found")
		return
	}
	writeJSON(w, 200, incidentView{i, incident.ClockAt(i, time.Now())})
}

func (s *Server) incidentReport(w http.ResponseWriter, r *http.Request) {
	i, ok := s.App.Store.Incident(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "incident not found")
		return
	}
	names := map[string]string{}
	for _, sys := range s.App.Store.Systems() {
		names[sys.ID] = sys.Name
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	_, _ = io.WriteString(w, incident.Report(i, names, s.App.Cfg.Incidents.Institution, time.Now()))
}

func (s *Server) hook(w http.ResponseWriter, r *http.Request) {
	if s.hookHash == nil {
		writeErr(w, 503, "webhook token not configured")
		return
	}
	sum := sha256.Sum256([]byte(bearer(r)))
	if subtle.ConstantTimeCompare(sum[:], s.hookHash[:]) != 1 {
		writeErr(w, 401, "invalid webhook token")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	res, err := s.Incident.Handle(body)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	_ = s.App.Store.Audit(store.AuditEntry{Actor: "dynatrace-webhook", Action: "problem.notification", Target: res.IncidentID,
		Detail: map[string]string{"evidence": res.EvidenceID, "tracked": boolStr(res.Tracked)}})
	writeJSON(w, 202, res)
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// ---------- evidence ----------

func (s *Server) getEvidence(w http.ResponseWriter, r *http.Request) {
	rec, ok := s.App.Vault.Get(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "evidence not found")
		return
	}
	writeJSON(w, 200, rec)
}

func (s *Server) evidencePayload(w http.ResponseWriter, r *http.Request) {
	b, err := s.App.Vault.Payload(r.PathValue("id"))
	if errors.Is(err, os.ErrNotExist) {
		writeErr(w, 404, "evidence not found")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	_ = s.App.Store.Audit(store.AuditEntry{Actor: actor(r), Action: "evidence.read", Target: r.PathValue("id")})
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(b)
}

func (s *Server) verifyEvidence(w http.ResponseWriter, r *http.Request) {
	v, err := s.App.Vault.Verify(r.PathValue("id"))
	if errors.Is(err, os.ErrNotExist) {
		writeErr(w, 404, "evidence not found")
		return
	}
	writeJSON(w, 200, v)
}

func (s *Server) verifyAll(w http.ResponseWriter, r *http.Request) {
	n, probs := s.App.Vault.VerifyAll()
	_ = s.App.Store.Audit(store.AuditEntry{Actor: actor(r), Action: "evidence.verify_all"})
	writeJSON(w, 200, map[string]any{"recordsChecked": n, "valid": len(probs) == 0, "problems": probs})
}

// ---------- runs ----------

func (s *Server) listRuns(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, map[string]any{"runs": s.App.Store.Runs(50)})
}

func (s *Server) triggerRun(w http.ResponseWriter, r *http.Request) {
	if s.App.Running() {
		writeErr(w, 409, app.ErrRunInProgress.Error())
		return
	}
	_ = s.App.Store.Audit(store.AuditEntry{Actor: actor(r), Action: "run.trigger"})
	if r.URL.Query().Get("wait") == "true" {
		run, err := s.App.Run(r.Context(), "api:"+actor(r))
		if errors.Is(err, app.ErrRunInProgress) {
			writeErr(w, 409, err.Error())
			return
		}
		if err != nil {
			writeJSON(w, 500, map[string]any{"run": run, "error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"run": run})
		return
	}
	go func() {
		if _, err := s.App.Run(context.Background(), "api:"+actor(r)); err != nil {
			s.Log.Error("run failed", "err", err)
		}
	}()
	writeJSON(w, 202, map[string]string{"status": "started"})
}
