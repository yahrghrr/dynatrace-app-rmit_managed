package sim

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Options tune the simulator.
type Options struct {
	// MaxPageSize caps pageSize so clients must follow nextPageKey.
	MaxPageSize int
	// RateLimitEvery returns HTTP 429 on every Nth API request (0 = never).
	RateLimitEvery int
	// RetryAfterSeconds is sent with 429 responses.
	RetryAfterSeconds int
	// NoAppSec makes /api/v2/securityProblems return 403 (no licence).
	NoAppSec bool
	// WebhookURL receives problem notifications (Custom Integration format).
	WebhookURL   string
	WebhookToken string
	Logger       *slog.Logger
}

// IngestRecord is something Kawal pushed into the simulated Dynatrace.
type IngestRecord struct {
	At    time.Time       `json:"at"`
	Kind  string          `json:"kind"` // metrics | event
	Lines []string        `json:"lines,omitempty"`
	Event json.RawMessage `json:"event,omitempty"`
}

// Server is the simulated Managed cluster.
type Server struct {
	mu       sync.Mutex
	estate   *Estate
	opts     Options
	tokens   map[string][]string // token → scopes
	ingested []IngestRecord
	requests atomic.Int64
	mux      *http.ServeMux
}

// New returns a simulator serving estate.
func New(estate *Estate, opts Options) *Server {
	if opts.MaxPageSize == 0 {
		opts.MaxPageSize = 5
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	s := &Server{estate: estate, opts: opts, mux: http.NewServeMux(), tokens: map[string][]string{
		ReadToken: {"entities.read", "metrics.read", "problems.read", "events.read", "securityProblems.read",
			"settings.read", "DataExport", "ReadConfig"},
		IngestToken:  {"metrics.ingest", "events.ingest", "logs.ingest"},
		ClusterToken: {"ClusterTokenManagement", "ServiceProviderAPI"},
	}}
	env := "/e/{env}"
	s.handle("GET "+env+"/api/v2/entities", "entities.read", s.entities)
	s.handle("GET "+env+"/api/v2/problems", "problems.read", s.problems)
	s.handle("GET "+env+"/api/v2/events", "events.read", s.events)
	s.handle("GET "+env+"/api/v2/metrics/query", "metrics.read", s.metrics)
	s.handle("GET "+env+"/api/v2/securityProblems", "securityProblems.read", s.securityProblems)
	s.handle("GET "+env+"/api/v2/settings/objects", "settings.read", s.settings)
	s.handle("GET "+env+"/api/v1/oneagents", "DataExport", s.oneagents)
	s.handle("GET "+env+"/api/v1/config/clusterversion", "", s.clusterVersion)
	s.handle("POST "+env+"/api/v2/metrics/ingest", "metrics.ingest", s.ingestMetrics)
	s.handle("POST "+env+"/api/v2/events/ingest", "events.ingest", s.ingestEvent)
	s.handle("GET /api/v1.0/onpremise/users", "ServiceProviderAPI", s.users)
	s.handle("GET /api/v1.0/onpremise/groups", "ServiceProviderAPI", s.groups)
	// Simulator control endpoints (not part of Dynatrace).
	s.mux.HandleFunc("GET /_sim/ingested", s.listIngested)
	s.mux.HandleFunc("POST /_sim/problems", s.openProblem)
	s.mux.HandleFunc("POST /_sim/problems/{id}/close", s.closeProblem)
	s.mux.HandleFunc("GET /_sim/estate", s.summary)
	s.mux.HandleFunc("GET /{$}", s.summary)
	return s
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.mux.ServeHTTP(w, r) }

// SetWebhook sets where problem notifications are sent.
func (s *Server) SetWebhook(url, token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.opts.WebhookURL, s.opts.WebhookToken = url, token
}

// Estate returns the underlying estate (for tests).
func (s *Server) Estate() *Estate { return s.estate }

// Ingested returns what has been pushed so far.
func (s *Server) Ingested() []IngestRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]IngestRecord(nil), s.ingested...)
}

// Requests returns the number of API requests served.
func (s *Server) Requests() int64 { return s.requests.Load() }

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func dtError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"error": map[string]any{"code": code, "message": msg}})
}

func (s *Server) handle(pattern, scope string, h http.HandlerFunc) {
	s.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		n := s.requests.Add(1)
		s.opts.Logger.Debug("sim request", "method", r.Method, "url", r.URL.String())
		if env := r.PathValue("env"); env != "" && env != EnvID {
			dtError(w, http.StatusNotFound, "environment not found")
			return
		}
		tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Api-Token ")
		scopes, known := s.tokens[tok]
		if !ok || !known {
			dtError(w, http.StatusUnauthorized, "Missing or invalid authorization token")
			return
		}
		if scope != "" && !hasScope(scopes, scope) {
			dtError(w, http.StatusForbidden, "Token is missing required scope "+scope)
			return
		}
		if s.opts.RateLimitEvery > 0 && n%int64(s.opts.RateLimitEvery) == 0 {
			w.Header().Set("Retry-After", strconv.Itoa(s.opts.RetryAfterSeconds))
			dtError(w, http.StatusTooManyRequests, "Rate limit exceeded")
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		h(w, r)
	})
}

func hasScope(scopes []string, s string) bool {
	for _, x := range scopes {
		if x == s {
			return true
		}
	}
	return false
}

// ---------- pagination ----------

type pageKey struct {
	Endpoint string `json:"e"`
	Query    string `json:"q"`
	Offset   int    `json:"o"`
}

// query returns the effective query and offset. Like Dynatrace v2,
// nextPageKey must be the only parameter on follow-up requests.
func (s *Server) query(r *http.Request) (url.Values, int, error) {
	q := r.URL.Query()
	k := q.Get("nextPageKey")
	if k == "" {
		return q, 0, nil
	}
	if len(q) > 1 {
		return nil, 0, fmt.Errorf("nextPageKey must be the only query parameter")
	}
	raw, err := base64.RawURLEncoding.DecodeString(k)
	if err != nil {
		return nil, 0, fmt.Errorf("invalid nextPageKey")
	}
	var pk pageKey
	if err := json.Unmarshal(raw, &pk); err != nil || pk.Endpoint != r.URL.Path {
		return nil, 0, fmt.Errorf("invalid nextPageKey")
	}
	orig, err := url.ParseQuery(pk.Query)
	if err != nil {
		return nil, 0, err
	}
	return orig, pk.Offset, nil
}

func page[T any](s *Server, r *http.Request, q url.Values, offset int, all []T) ([]T, string) {
	size := s.opts.MaxPageSize
	if ps, err := strconv.Atoi(q.Get("pageSize")); err == nil && ps > 0 && ps < size {
		size = ps
	}
	if offset > len(all) {
		offset = len(all)
	}
	end := min(offset+size, len(all))
	next := ""
	if end < len(all) {
		b, _ := json.Marshal(pageKey{Endpoint: r.URL.Path, Query: q.Encode(), Offset: end})
		next = base64.RawURLEncoding.EncodeToString(b)
	}
	return all[offset:end], next
}

// ---------- selectors ----------

type pred struct {
	name string
	args []string
}

func splitTop(s string, sep rune) []string {
	var out []string
	depth, inQ, start := 0, false, 0
	for i, c := range s {
		switch {
		case c == '"':
			inQ = !inQ
		case inQ:
		case c == '(':
			depth++
		case c == ')':
			depth--
		case c == sep && depth == 0:
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

func parseSelector(sel string) []pred {
	var out []pred
	for _, part := range splitTop(sel, ',') {
		part = strings.TrimSpace(part)
		i := strings.IndexByte(part, '(')
		if i < 0 || !strings.HasSuffix(part, ")") {
			continue
		}
		p := pred{name: part[:i]}
		for _, a := range splitTop(part[i+1:len(part)-1], ',') {
			a = strings.Trim(strings.TrimSpace(a), `"`)
			if a != "" {
				p.args = append(p.args, a)
			}
		}
		out = append(out, p)
	}
	return out
}

func entityMatches(en *Entity, preds []pred) bool {
	for _, p := range preds {
		switch p.name {
		case "type":
			if len(p.args) == 0 || !strings.EqualFold(p.args[0], en.Type) {
				return false
			}
		case "tag":
			ok := false
			for _, want := range p.args {
				for _, t := range en.Tags {
					if t == want || (!strings.Contains(want, ":") && strings.SplitN(t, ":", 2)[0] == want) {
						ok = true
					}
				}
			}
			if !ok {
				return false
			}
		case "entityId":
			if !hasScope(p.args, en.ID) {
				return false
			}
		}
	}
	return true
}

// parseTime accepts now-Nd/h/m, epoch milliseconds or RFC 3339.
func parseTime(v string, now time.Time, def time.Time) time.Time {
	if v == "" {
		return def
	}
	if rest, ok := strings.CutPrefix(v, "now-"); ok && len(rest) > 1 {
		n, err := strconv.Atoi(rest[:len(rest)-1])
		if err == nil {
			switch rest[len(rest)-1] {
			case 'd':
				return now.Add(-time.Duration(n) * 24 * time.Hour)
			case 'h':
				return now.Add(-time.Duration(n) * time.Hour)
			case 'm':
				return now.Add(-time.Duration(n) * time.Minute)
			}
		}
	}
	if ms, err := strconv.ParseInt(v, 10, 64); err == nil {
		return time.UnixMilli(ms)
	}
	if t, err := time.Parse(time.RFC3339, v); err == nil {
		return t
	}
	return def
}

// ---------- handlers ----------

func (s *Server) entities(w http.ResponseWriter, r *http.Request) {
	q, off, err := s.query(r)
	if err != nil {
		dtError(w, 400, err.Error())
		return
	}
	sel := q.Get("entitySelector")
	preds := parseSelector(sel)
	hasType := false
	for _, p := range preds {
		hasType = hasType || p.name == "type" || p.name == "entityId"
	}
	if !hasType {
		dtError(w, 400, "entitySelector must contain type(...) or entityId(...)")
		return
	}
	fields := q.Get("fields")
	var all []map[string]any
	for _, en := range s.estate.Entities {
		if entityMatches(en, preds) {
			all = append(all, s.estate.entityJSON(en, strings.Contains(fields, "properties"), strings.Contains(fields, "tags")))
		}
	}
	items, next := page(s, r, q, off, all)
	writeJSON(w, 200, map[string]any{"totalCount": len(all), "pageSize": len(items), "nextPageKey": nullable(next), "entities": items})
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func (s *Server) problems(w http.ResponseWriter, r *http.Request) {
	q, off, err := s.query(r)
	if err != nil {
		dtError(w, 400, err.Error())
		return
	}
	now := s.estate.Now
	from := parseTime(q.Get("from"), now, now.Add(-2*time.Hour))
	preds := parseSelector(q.Get("problemSelector"))
	var all []map[string]any
	ps := append([]*Problem(nil), s.estate.Problems...)
	sort.Slice(ps, func(i, j int) bool { return ps[i].Start.After(ps[j].Start) })
	for _, p := range ps {
		if p.End != nil && p.End.Before(from) {
			continue
		}
		ok := true
		for _, pr := range preds {
			switch pr.name {
			case "status":
				open := p.End == nil
				ok = ok && len(pr.args) > 0 && (strings.EqualFold(pr.args[0], "open") == open)
			case "severityLevel":
				ok = ok && hasScope(upper(pr.args), p.Severity)
			}
		}
		if ok {
			all = append(all, s.estate.problemJSON(p))
		}
	}
	items, next := page(s, r, q, off, all)
	writeJSON(w, 200, map[string]any{"totalCount": len(all), "pageSize": len(items), "nextPageKey": nullable(next), "problems": items})
}

func upper(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = strings.ToUpper(s)
	}
	return out
}

func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	q, off, err := s.query(r)
	if err != nil {
		dtError(w, 400, err.Error())
		return
	}
	now := s.estate.Now
	from := parseTime(q.Get("from"), now, now.Add(-2*time.Hour))
	var types []string
	for _, p := range parseSelector(q.Get("eventSelector")) {
		if p.name == "eventType" {
			types = append(types, p.args...)
		}
	}
	var all []map[string]any
	for _, e := range s.estate.Events {
		if e.Start.Before(from) || (len(types) > 0 && !hasScope(types, e.Type)) {
			continue
		}
		var props []map[string]string
		keys := make([]string, 0, len(e.Properties))
		for k := range e.Properties {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			props = append(props, map[string]string{"key": k, "value": e.Properties[k]})
		}
		all = append(all, map[string]any{"eventId": e.ID, "startTime": e.Start.UnixMilli(), "endTime": e.Start.Add(time.Minute).UnixMilli(),
			"eventType": e.Type, "title": e.Title, "entityId": s.estate.stub(e.EntityID), "properties": props, "status": "CLOSED"})
	}
	items, next := page(s, r, q, off, all)
	writeJSON(w, 200, map[string]any{"totalCount": len(all), "pageSize": len(items), "nextPageKey": nullable(next), "events": items})
}

func (s *Server) metrics(w http.ResponseWriter, r *http.Request) {
	q, off, err := s.query(r)
	if err != nil {
		dtError(w, 400, err.Error())
		return
	}
	sel := q.Get("metricSelector")
	key := sel
	if rest, ok := strings.CutPrefix(sel, "builtin:"); ok {
		key = "builtin:" + strings.SplitN(rest, ":", 2)[0]
	} else {
		key = strings.SplitN(sel, ":", 2)[0]
	}
	vals, ok := s.estate.Metrics[key]
	if !ok {
		dtError(w, 404, "Metric "+key+" not found")
		return
	}
	preds := parseSelector(q.Get("entitySelector"))
	var series []map[string]any
	for _, en := range s.estate.Entities {
		v, ok := vals[en.ID]
		if !ok || (len(preds) > 0 && !entityMatches(en, preds)) {
			continue
		}
		series = append(series, map[string]any{"dimensions": []string{en.ID}, "dimensionMap": map[string]string{"dt.entity.host": en.ID},
			"timestamps": []int64{s.estate.Now.UnixMilli()}, "values": []float64{v}})
	}
	items, next := page(s, r, q, off, series)
	if items == nil {
		items = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"totalCount": len(series), "nextPageKey": nullable(next), "resolution": "Inf",
		"result": []map[string]any{{"metricId": sel, "data": items}}})
}

func (s *Server) securityProblems(w http.ResponseWriter, r *http.Request) {
	if s.opts.NoAppSec {
		dtError(w, 403, "Application Security is not enabled for this environment")
		return
	}
	q, off, err := s.query(r)
	if err != nil {
		dtError(w, 400, err.Error())
		return
	}
	var all []map[string]any
	for _, v := range s.estate.SecurityProblems {
		all = append(all, map[string]any{
			"securityProblemId": v.ID, "displayId": v.DisplayID, "status": v.Status, "muted": v.Muted,
			"vulnerabilityType": "THIRD_PARTY", "technology": v.Technology, "externalVulnerabilityId": firstCVE(v.CVEs),
			"title": v.Title, "packageName": v.Package, "firstSeenTimestamp": v.FirstSeen.UnixMilli(),
			"lastUpdatedTimestamp": s.estate.Now.UnixMilli(), "cveIds": v.CVEs, "affectedEntities": v.Entities,
			"riskAssessment": map[string]any{"riskLevel": v.Risk, "riskScore": v.Score, "baseRiskScore": v.Score, "exposure": v.Exposure},
		})
	}
	items, next := page(s, r, q, off, all)
	writeJSON(w, 200, map[string]any{"totalCount": len(all), "pageSize": len(items), "nextPageKey": nullable(next), "securityProblems": items})
}

func firstCVE(c []string) string {
	if len(c) > 0 {
		return c[0]
	}
	return ""
}

func (s *Server) settings(w http.ResponseWriter, r *http.Request) {
	q, off, err := s.query(r)
	if err != nil {
		dtError(w, 400, err.Error())
		return
	}
	var all []map[string]any
	if strings.Contains(q.Get("schemaIds"), "builtin:alerting.maintenance-window") {
		for _, mw := range s.estate.MaintenanceWindows {
			all = append(all, map[string]any{"objectId": "vu9U3hXa3q0AAAABACFidWlsdGluOmFsZXJ0aW5n" + mw.ID,
				"schemaId": "builtin:alerting.maintenance-window", "scope": "environment", "value": s.estate.maintenanceJSON(mw)})
		}
	}
	items, next := page(s, r, q, off, all)
	if items == nil {
		items = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"items": items, "totalCount": len(all), "pageSize": len(items), "nextPageKey": nullable(next)})
}

func (s *Server) oneagents(w http.ResponseWriter, r *http.Request) {
	q, off, err := s.query(r)
	if err != nil {
		dtError(w, 400, err.Error())
		return
	}
	var all []map[string]any
	for _, a := range s.estate.Agents {
		var name string
		for _, en := range s.estate.Entities {
			if en.ID == a.HostID {
				name = en.Name
			}
		}
		parts := strings.SplitN(a.Version, ".", 4)
		maj, _ := strconv.Atoi(parts[0])
		minr, _ := strconv.Atoi(parts[1])
		rev, _ := strconv.Atoi(parts[2])
		all = append(all, map[string]any{
			"hostInfo":       map[string]any{"entityId": a.HostID, "displayName": name},
			"monitoringType": a.Mode, "availabilityState": a.State, "monitoringEnabled": true,
			"agentVersion": map[string]any{"major": maj, "minor": minr, "revision": rev, "timestamp": parts[3]},
		})
	}
	items, next := page(s, r, q, off, all)
	writeJSON(w, 200, map[string]any{"hosts": items, "nextPageKey": nullable(next)})
}

func (s *Server) clusterVersion(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, map[string]string{"version": "1.304.95.20241105-163000"})
}

func (s *Server) users(w http.ResponseWriter, _ *http.Request) {
	var out []map[string]any
	for _, u := range s.estate.Users {
		out = append(out, map[string]any{"id": u.ID, "email": u.Email, "firstName": u.First, "lastName": u.Last, "groups": u.Groups})
	}
	writeJSON(w, 200, out)
}

func (s *Server) groups(w http.ResponseWriter, _ *http.Request) {
	var out []map[string]any
	for _, g := range s.estate.Groups {
		out = append(out, map[string]any{"id": g.ID, "name": g.Name, "isClusterAdminGroup": g.Admin, "hasAccessAccountRole": false})
	}
	writeJSON(w, 200, out)
}

func (s *Server) ingestMetrics(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	var lines []string
	invalid := 0
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		if !strings.Contains(l, " ") {
			invalid++
			continue
		}
		lines = append(lines, l)
	}
	s.ingested = append(s.ingested, IngestRecord{At: time.Now().UTC(), Kind: "metrics", Lines: lines})
	writeJSON(w, 202, map[string]any{"linesOk": len(lines), "linesInvalid": invalid, "error": nil})
}

func (s *Server) ingestEvent(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	var ev map[string]any
	if err := json.Unmarshal(b, &ev); err != nil || ev["eventType"] == nil || ev["title"] == nil {
		dtError(w, 400, "eventType and title are required")
		return
	}
	s.ingested = append(s.ingested, IngestRecord{At: time.Now().UTC(), Kind: "event", Event: b})
	writeJSON(w, 201, map[string]any{"reportCount": 1, "eventIngestResults": []map[string]string{{"correlationId": fmt.Sprintf("%016x", len(s.ingested)), "status": "OK"}}})
}

// ---------- simulator control ----------

func (s *Server) listIngested(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, s.Ingested())
}

func (s *Server) summary(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	writeJSON(w, 200, map[string]any{
		"simulator": "Dynatrace Managed simulator (Kawal)", "environment": EnvID, "now": s.estate.Now,
		"entities": len(s.estate.Entities), "problems": len(s.estate.Problems), "events": len(s.estate.Events),
		"securityProblems": len(s.estate.SecurityProblems), "requestsServed": s.requests.Load(),
		"tokens": map[string]string{"read": ReadToken, "ingest": IngestToken, "cluster": ClusterToken},
	})
}

// OpenProblemRequest is the body of POST /_sim/problems.
type OpenProblemRequest struct {
	Title    string   `json:"title"`
	Severity string   `json:"severity"`
	Entities []string `json:"entities"` // display names, e.g. "ib-app-01"
}

func (s *Server) openProblem(w http.ResponseWriter, r *http.Request) {
	var req OpenProblemRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	if req.Title == "" {
		req.Title = "Service unavailable"
	}
	if req.Severity == "" {
		req.Severity = "AVAILABILITY"
	}
	s.mu.Lock()
	for _, n := range req.Entities {
		if s.estate.Entity(n) == nil {
			s.mu.Unlock()
			http.Error(w, "unknown entity "+n, 400)
			return
		}
	}
	s.estate.Now = time.Now().UTC()
	p := s.estate.problem(req.Title, req.Severity, 0, 0, req.Entities...)
	payload := s.notification(p)
	hookURL, hookTok := s.opts.WebhookURL, s.opts.WebhookToken
	s.mu.Unlock()
	code, err := sendWebhook(hookURL, hookTok, payload)
	writeJSON(w, 201, map[string]any{"problemId": p.ID, "displayId": p.DisplayID, "webhookStatus": code, "webhookError": errString(err)})
}

func (s *Server) closeProblem(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.mu.Lock()
	var p *Problem
	for _, x := range s.estate.Problems {
		if x.ID == id || x.DisplayID == id {
			p = x
		}
	}
	if p == nil {
		s.mu.Unlock()
		http.Error(w, "unknown problem", 404)
		return
	}
	now := time.Now().UTC()
	p.End = &now
	payload := s.notification(p)
	hookURL, hookTok := s.opts.WebhookURL, s.opts.WebhookToken
	s.mu.Unlock()
	code, err := sendWebhook(hookURL, hookTok, payload)
	writeJSON(w, 200, map[string]any{"problemId": p.ID, "displayId": p.DisplayID, "webhookStatus": code, "webhookError": errString(err)})
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// notification renders the Custom Integration payload from docs/PROPOSAL.md §6.3.
func (s *Server) notification(p *Problem) []byte {
	state := "OPEN"
	if p.End != nil {
		state = "RESOLVED"
	}
	var impacted []map[string]string
	tagSet := map[string]bool{}
	for _, id := range p.Entities {
		for _, en := range s.estate.Entities {
			if en.ID == id {
				impacted = append(impacted, map[string]string{"type": en.Type, "name": en.Name, "entity": en.ID})
				for _, t := range en.Tags {
					tagSet[t] = true
				}
			}
		}
	}
	var tags []string
	for t := range tagSet {
		tags = append(tags, t)
	}
	sort.Strings(tags)
	b, _ := json.Marshal(map[string]any{
		"problemId": p.ID, "displayId": p.DisplayID, "state": state, "severity": p.Severity, "impact": p.Impact,
		"title": p.Title, "url": "https://dynatrace.sim.local/e/" + EnvID + "/#problems/problemdetails;pid=" + p.ID,
		"tags": strings.Join(tags, ", "), "impactedEntities": impacted,
	})
	return b
}

func sendWebhook(hookURL, token string, payload []byte) (int, error) {
	if hookURL == "" {
		return 0, fmt.Errorf("no webhook URL configured")
	}
	req, err := http.NewRequest(http.MethodPost, hookURL, bytes.NewReader(payload))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return 0, err
	}
	resp.Body.Close()
	return resp.StatusCode, nil
}
