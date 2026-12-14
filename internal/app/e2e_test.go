package app_test

// End-to-end tests: the full Kawal pipeline against the in-process
// Dynatrace Managed simulator. No real cluster is needed.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yahrghrr/dynatrace-app-rmit_managed/internal/api"
	"github.com/yahrghrr/dynatrace-app-rmit_managed/internal/app"
	"github.com/yahrghrr/dynatrace-app-rmit_managed/internal/config"
	"github.com/yahrghrr/dynatrace-app-rmit_managed/internal/controls"
	"github.com/yahrghrr/dynatrace-app-rmit_managed/internal/sim"
	"github.com/yahrghrr/dynatrace-app-rmit_managed/internal/store"
)

type env struct {
	t   *testing.T
	sim *sim.Server
	dt  *httptest.Server
	app *app.App
	cfg *config.Config
}

func newEnv(t *testing.T, opts sim.Options) *env {
	t.Helper()
	s := sim.New(sim.NewEstate(time.Now()), opts)
	dt := httptest.NewServer(s)
	t.Cleanup(dt.Close)

	cfg, err := config.Load(filepath.Join("..", "..", "examples", "kawal.sim.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cfg.DataDir = dir
	cfg.Evidence.Dir = filepath.Join(dir, "evidence")
	cfg.Evidence.SigningKeyFile = filepath.Join(dir, "signing.key")
	cfg.Dynatrace.Clusters[0].URL = dt.URL
	cfg.Dynatrace.Export.URL = dt.URL
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if testing.Verbose() {
		log = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	}
	a, err := app.New(cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	a.Collector.PageSize = 3 // force several pages per endpoint
	return &env{t: t, sim: s, dt: dt, app: a, cfg: cfg}
}

func (e *env) run() *store.Run {
	e.t.Helper()
	r, err := e.app.Run(context.Background(), "test")
	if err != nil {
		e.t.Fatalf("run: %v", err)
	}
	return r
}

func (e *env) eval(id string) controls.Evaluation {
	e.t.Helper()
	for _, ev := range e.app.Store.LatestEvaluations() {
		if ev.ControlID == id {
			return ev
		}
	}
	e.t.Fatalf("no evaluation for %s", id)
	return controls.Evaluation{}
}

func (e *env) subject(id, subjectName string) controls.SubjectResult {
	e.t.Helper()
	for _, r := range e.eval(id).Results {
		if r.SubjectName == subjectName || r.Subject == subjectName {
			return r
		}
	}
	e.t.Fatalf("%s: no result for subject %s", id, subjectName)
	return controls.SubjectResult{}
}

// TestControlsAgainstSimulatedEstate pins the expected outcome of every
// control on the simulator's estate (see docs/SIMULATOR.md).
func TestControlsAgainstSimulatedEstate(t *testing.T) {
	e := newEnv(t, sim.Options{})
	run := e.run()

	for name, st := range run.Sources {
		if !st.OK {
			t.Errorf("source %s not OK: %s", name, st.Error)
		}
	}

	cases := []struct{ control, subject, status, detail string }{
		{"RMIT-AVAIL-01", "Internet Banking", controls.Warn, "190 min of 240 min budget"},
		{"RMIT-AVAIL-01", "Internet Banking", controls.Warn, "120 min excluded as planned maintenance"},
		{"RMIT-AVAIL-01", "Core Banking", controls.Fail, "345 min of 240"},
		{"RMIT-AVAIL-01", "Payments Gateway", controls.Pass, "25 min"},
		{"RMIT-AVAIL-01", "Mobile Banking", controls.Pass, "0 min"},
		{"RMIT-DR-01", "Core Banking", controls.Fail, "300 min"},
		{"RMIT-DR-01", "Internet Banking", controls.Pass, "110 min"},
		{"RMIT-DR-02", "Core Banking", controls.Fail, "1 data centre"},
		{"RMIT-DR-02", "Internet Banking", controls.Pass, "2 data centres"},
		{"RMIT-DR-02", "Card Management", controls.Warn, "No monitored hosts"},
		{"RMIT-CAP-01", "mb-02", controls.Fail, "93.1%"},
		{"RMIT-CAP-01", "ib-app-01", controls.Warn, "82.4%"},
		{"RMIT-CAP-01", "core-app-01", controls.NotAssessable, "No cpu data"},
		{"RMIT-CAP-02", "core-db-01", controls.Warn, "86.0%"},
		{"RMIT-CAP-03", "core-db-01", controls.Fail, "91.5%"},
		{"RMIT-CHG-01", "Core Banking", controls.Fail, "2 of 2 deployments"},
		{"RMIT-CHG-01", "Internet Banking", controls.Pass, "All 2 deployments"},
		{"RMIT-CHG-02", "Payments Gateway", controls.Fail, "50%"},
		{"RMIT-CHG-02", "Internet Banking", controls.Pass, "0%"},
		{"RMIT-PATCH-EOL-01", "Core Banking", controls.Fail, "JAVA 1.8.0_202"},
		{"RMIT-PATCH-EOL-01", "Core Banking", controls.Fail, "Red Hat Enterprise Linux 7.9"},
		{"RMIT-PATCH-EOL-01", "Payments Gateway", controls.Fail, "NODE_JS 16"},
		{"RMIT-PATCH-EOL-01", "Mobile Banking", controls.Pass, "none past EOL"},
		{"RMIT-PATCH-02", "core-db-02", controls.Fail, "1.271.103"},
		{"RMIT-VULN-01", "Core Banking", controls.Fail, "CVE-2021-44228"},
		{"RMIT-VULN-01", "Internet Banking", controls.Warn, "CVE-2024-38816"},
		{"RMIT-VULN-01", "Payments Gateway", controls.Pass, "0 open"}, // resolved + muted are ignored
		{"RMIT-MON-01", "core-app-01", controls.Fail, "LOST"},
		{"RMIT-MON-01", "pay-02", controls.Fail, "INFRA_ONLY"},
		{"RMIT-MON-01", "ib-web-01", controls.Pass, "FULL_STACK"},
		{"RMIT-ACC-01", "former.staff@bank.example", controls.Fail, "Leaver"},
		{"RMIT-ACC-02", "Cluster Admins", controls.Fail, "4 members"},
		{"RMIT-GOV-01", "Card Management", controls.Fail, "no Dynatrace entities"},
		{"RMIT-GOV-01", "treasury", controls.Warn, "missing from the critical-system register"},
		{"RMIT-GOV-01", "Core Banking", controls.Pass, "agree"},
	}
	for _, c := range cases {
		r := e.subject(c.control, c.subject)
		if r.Status != c.status || !strings.Contains(r.Detail, c.detail) {
			t.Errorf("%s / %s: got %s %q, want %s containing %q", c.control, c.subject, r.Status, r.Detail, c.status, c.detail)
		}
	}

	// The non-critical HR portal (EOL Java, 600-min outage, critical CVE) is out of scope.
	for _, ev := range e.app.Store.LatestEvaluations() {
		for _, r := range ev.Results {
			if r.System == "hrportal" || r.Subject == "hrportal" || r.SubjectName == "hr-01" {
				t.Errorf("%s evaluated non-critical system: %+v", ev.ControlID, r)
			}
		}
	}

	// Every evaluation is backed by evidence, and the chain verifies.
	for _, ev := range e.app.Store.LatestEvaluations() {
		if ev.EvidenceID == "" || len(ev.SourceEvidence) == 0 {
			t.Errorf("%s: missing evidence (eval %q, %d sources)", ev.ControlID, ev.EvidenceID, len(ev.SourceEvidence))
		}
	}
	if n, probs := e.app.Vault.VerifyAll(); len(probs) > 0 || n == 0 {
		t.Fatalf("vault verify: %d records, problems %v", n, probs)
	}
	if e.sim.Requests() < 20 {
		t.Errorf("expected paginated collection, only %d requests", e.sim.Requests())
	}
}

func TestExportAndFindingLifecycle(t *testing.T) {
	e := newEnv(t, sim.Options{})
	e.run()

	ing := e.sim.Ingested()
	var lines []string
	var events []map[string]any
	for _, r := range ing {
		lines = append(lines, r.Lines...)
		if r.Kind == "event" {
			var ev map[string]any
			_ = json.Unmarshal(r.Event, &ev)
			events = append(events, ev)
		}
	}
	joined := strings.Join(lines, "\n")
	for _, want := range []string{
		"rmit.posture.score,domain=overall gauge,",
		"rmit.availability.unplanned_downtime_minutes,control=RMIT-AVAIL-01,system=core gauge,345",
		"rmit.control.status,control=RMIT-AVAIL-01,domain=availability gauge,2",
		"rmit.findings.open,domain=",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("metric line %q not ingested", want)
		}
	}
	open := e.app.Store.Findings(store.FindingFilter{Status: store.FindingOpen})
	if len(open) == 0 || len(events) == 0 {
		t.Fatalf("expected findings and events, got %d / %d", len(open), len(events))
	}
	var sawError bool
	for _, ev := range events {
		if ev["eventType"] == "ERROR_EVENT" && strings.Contains(ev["title"].(string), "RMIT-AVAIL-01") {
			sawError = true
			if !strings.HasPrefix(ev["entitySelector"].(string), "entityId(") {
				t.Errorf("event not attached to entities: %v", ev["entitySelector"])
			}
		}
	}
	if !sawError {
		t.Error("RMIT-AVAIL-01 has raise_problem: true and should push an ERROR_EVENT")
	}

	// Second run: no duplicate events for findings already exported.
	nEvents := len(events)
	e.run()
	var after int
	for _, r := range e.sim.Ingested() {
		if r.Kind == "event" {
			after++
		}
	}
	if after != nEvents {
		t.Errorf("events re-sent on second run: %d → %d", nEvents, after)
	}

	// Fix mb-02's CPU in the estate: the finding resolves on the next run.
	mb02 := e.sim.Estate().Entity("mb-02").ID
	id := store.FindingID("RMIT-CAP-01", mb02)
	if f, ok := e.app.Store.Finding(id); !ok || f.Status != store.FindingOpen {
		t.Fatalf("expected open CPU finding for mb-02, got %+v", f)
	}
	e.sim.Estate().Metrics["builtin:host.cpu.usage"][mb02] = 40
	e.run()
	if f, _ := e.app.Store.Finding(id); f.Status != store.FindingResolved || f.ResolvedAt == nil {
		t.Errorf("finding should be resolved, got %s", f.Status)
	}
}

func TestNoAppSecIsNotAssessable(t *testing.T) {
	e := newEnv(t, sim.Options{NoAppSec: true})
	run := e.run()
	if st := run.Sources["security_problems"]; st.OK || !st.Unavailable {
		t.Errorf("security_problems source should be unavailable: %+v", st)
	}
	ev := e.eval("RMIT-VULN-01")
	if ev.Status != controls.NotAssessable || !strings.Contains(ev.Summary, "licence") {
		t.Errorf("RMIT-VULN-01 = %s (%s), want not_assessable", ev.Status, ev.Summary)
	}
	if e.eval("RMIT-AVAIL-01").Status != controls.Fail {
		t.Error("other controls should still evaluate")
	}
}

func TestRateLimitedClusterIsRetried(t *testing.T) {
	e := newEnv(t, sim.Options{RateLimitEvery: 4, RetryAfterSeconds: 0})
	run := e.run()
	for name, st := range run.Sources {
		if !st.OK {
			t.Errorf("source %s failed despite retries: %s", name, st.Error)
		}
	}
	if e.eval("RMIT-AVAIL-01").Status != controls.Fail {
		t.Error("evaluation differs under rate limiting")
	}
}

func TestAPIWebhookAndIncidentClock(t *testing.T) {
	e := newEnv(t, sim.Options{})
	e.run()
	srv, err := api.New(e.app, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	k := httptest.NewServer(srv)
	defer k.Close()
	e.sim.SetWebhook(k.URL+"/hooks/dynatrace/problems", "sim-webhook-token")

	get := func(path, token string, out any) int {
		req, _ := http.NewRequest(http.MethodGet, k.URL+path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if out != nil {
			_ = json.NewDecoder(resp.Body).Decode(out)
		}
		return resp.StatusCode
	}
	post := func(url string, body string) map[string]any {
		resp, err := http.Post(url, "application/json", bytes.NewBufferString(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var m map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&m)
		return m
	}

	// Auth and scopes.
	if c := get("/api/v1/findings", "", nil); c != 401 {
		t.Errorf("no token: %d", c)
	}
	if c := get("/api/v1/posture/summary", "kawal-auditor-token", nil); c != 200 {
		t.Errorf("auditor read: %d", c)
	}
	req, _ := http.NewRequest(http.MethodPost, k.URL+"/api/v1/runs", nil)
	req.Header.Set("Authorization", "Bearer kawal-auditor-token")
	if resp, _ := http.DefaultClient.Do(req); resp.StatusCode != 403 {
		t.Errorf("auditor must not trigger runs: %d", resp.StatusCode)
	}

	// Problem on a critical system → incident with notification clock.
	r := post(e.dt.URL+"/_sim/problems", `{"title":"Login failures","entities":["ib-app-01"]}`)
	if r["webhookStatus"].(float64) != 202 {
		t.Fatalf("webhook delivery: %v", r)
	}
	post(e.dt.URL+"/_sim/problems", `{"title":"HR slow","entities":["hr-01"]}`) // not critical
	var incs struct {
		Incidents []struct {
			ID      string   `json:"id"`
			State   string   `json:"state"`
			Systems []string `json:"systems"`
			Clock   struct{ RemainingMinutes float64 }
		}
	}
	get("/api/v1/incidents", "kawal-demo-token", &incs)
	if len(incs.Incidents) != 1 || incs.Incidents[0].Systems[0] != "ibanking" || incs.Incidents[0].Clock.RemainingMinutes < 119 {
		t.Fatalf("incidents: %+v", incs)
	}
	post(e.dt.URL+"/_sim/problems/"+r["displayId"].(string)+"/close", "")
	get("/api/v1/incidents", "kawal-demo-token", &incs)
	if incs.Incidents[0].State != "RESOLVED" {
		t.Errorf("incident should be resolved: %+v", incs.Incidents[0])
	}
	reqR, _ := http.NewRequest(http.MethodGet, k.URL+"/api/v1/incidents/"+incs.Incidents[0].ID+"/report", nil)
	reqR.Header.Set("Authorization", "Bearer kawal-demo-token")
	resp, _ := http.DefaultClient.Do(reqR)
	rep, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(rep), "Internet Banking") || !strings.Contains(string(rep), "DRAFT") {
		t.Errorf("report:\n%s", rep)
	}

	// Entity compliance for a Dynatrace entity ID.
	core := e.sim.Estate().Entity("core-app-01").ID
	var comp struct {
		System   struct{ ID string }
		Controls []struct{ ID, Status, Finding string }
	}
	if c := get("/api/v1/entities/"+core+"/compliance", "kawal-demo-token", &comp); c != 200 || comp.System.ID != "core" {
		t.Fatalf("compliance: %d %+v", c, comp)
	}
	var sawMon bool
	for _, c := range comp.Controls {
		if c.ID == "RMIT-MON-01" && c.Status == "fail" && c.Finding != "" {
			sawMon = true
		}
	}
	if !sawMon {
		t.Errorf("RMIT-MON-01 failure missing for core-app-01: %+v", comp.Controls)
	}

	// Evidence verification through the API.
	var ver struct {
		Valid          bool
		RecordsChecked int
	}
	get("/api/v1/evidence/verify", "kawal-auditor-token", &ver)
	if !ver.Valid || ver.RecordsChecked == 0 {
		t.Errorf("verify: %+v", ver)
	}
}
