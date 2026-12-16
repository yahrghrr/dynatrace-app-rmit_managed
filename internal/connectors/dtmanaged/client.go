// Package dtmanaged is the read-only connector for Dynatrace Managed
// (Environment API v1/v2, Settings 2.0 and the Cluster API) plus the
// ingest calls used by the exporter.
package dtmanaged

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Fetch describes one HTTP response, handed to the Recorder so the
// collector can keep it as evidence.
type Fetch struct {
	Method string
	URL    string // without host credentials; the token is never included
	Status int
	Body   []byte
	At     time.Time
}

// Client talks to one Dynatrace Managed environment, or to the cluster API
// when EnvID is empty.
type Client struct {
	BaseURL    string // https://cluster  (no trailing slash)
	EnvID      string // empty for the Cluster API
	Token      string
	HTTP       *http.Client
	Limiter    *Limiter
	Recorder   func(Fetch)
	MaxRetries int
	PageSize   int
	UserAgent  string
}

// APIError is a non-2xx response.
type APIError struct {
	Status int
	URL    string
	Body   string
}

func (e *APIError) Error() string {
	b := e.Body
	if len(b) > 300 {
		b = b[:300] + "…"
	}
	return fmt.Sprintf("dynatrace %s: HTTP %d: %s", e.URL, e.Status, b)
}

// IsUnavailable reports whether err means the API is not usable with this
// token/licence/cluster version (401, 403, 404), so dependent controls are
// "not assessable" rather than failed.
func IsUnavailable(err error) bool {
	var ae *APIError
	if errors.As(err, &ae) {
		return ae.Status == http.StatusUnauthorized || ae.Status == http.StatusForbidden || ae.Status == http.StatusNotFound
	}
	return false
}

// NewHTTPClient builds an HTTP client that trusts the given CA bundle in
// addition to the system pool.
func NewHTTPClient(caFile string, timeout time.Duration) (*http.Client, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("no certificates in %s", caFile)
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &http.Client{Transport: tr, Timeout: timeout}, nil
}

func (c *Client) prefix() string {
	base := strings.TrimRight(c.BaseURL, "/")
	if c.EnvID != "" {
		return base + "/e/" + c.EnvID
	}
	return base
}

func (c *Client) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return http.DefaultClient
}

func (c *Client) pageSize(def int) string {
	if c.PageSize > 0 {
		return strconv.Itoa(c.PageSize)
	}
	return strconv.Itoa(def)
}

// do performs a request with rate limiting and retry on 429/5xx.
func (c *Client) do(ctx context.Context, method, path string, q url.Values, contentType string, body []byte) ([]byte, int, error) {
	u := c.prefix() + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	maxRetries := c.MaxRetries
	if maxRetries == 0 {
		maxRetries = 5
	}
	for attempt := 0; ; attempt++ {
		if c.Limiter != nil {
			if err := c.Limiter.Wait(ctx); err != nil {
				return nil, 0, err
			}
		}
		var rdr io.Reader
		if body != nil {
			rdr = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, u, rdr)
		if err != nil {
			return nil, 0, err
		}
		req.Header.Set("Authorization", "Api-Token "+c.Token)
		req.Header.Set("Accept", "application/json")
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		ua := c.UserAgent
		if ua == "" {
			ua = "kawal/0.1"
		}
		req.Header.Set("User-Agent", ua)
		resp, err := c.httpClient().Do(req)
		if err != nil {
			if attempt < maxRetries && ctx.Err() == nil {
				if err := sleep(ctx, backoff(attempt)); err != nil {
					return nil, 0, err
				}
				continue
			}
			return nil, 0, err
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		resp.Body.Close()
		if err != nil {
			return nil, resp.StatusCode, err
		}
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			if attempt < maxRetries {
				wait := backoff(attempt)
				if ra := resp.Header.Get("Retry-After"); ra != "" {
					if s, err := strconv.Atoi(ra); err == nil && s > 0 {
						wait = time.Duration(s) * time.Second
					}
				}
				if err := sleep(ctx, wait); err != nil {
					return nil, resp.StatusCode, err
				}
				continue
			}
		}
		if c.Recorder != nil && method == http.MethodGet {
			c.Recorder(Fetch{Method: method, URL: u, Status: resp.StatusCode, Body: data, At: time.Now().UTC()})
		}
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			return data, resp.StatusCode, &APIError{Status: resp.StatusCode, URL: method + " " + path, Body: string(data)}
		}
		return data, resp.StatusCode, nil
	}
}

func backoff(attempt int) time.Duration {
	d := time.Duration(100*(1<<attempt)) * time.Millisecond
	if d > 10*time.Second {
		d = 10 * time.Second
	}
	return d
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (c *Client) getJSON(ctx context.Context, path string, q url.Values, out any) error {
	data, _, err := c.do(ctx, http.MethodGet, path, q, "", nil)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("decode %s: %w", path, err)
	}
	return nil
}

// paginate follows nextPageKey. Dynatrace v2 requires nextPageKey to be the
// only query parameter on follow-up requests.
func paginate[P any](ctx context.Context, c *Client, path string, q url.Values, next func(*P) string, each func(*P) error) error {
	for {
		var page P
		if err := c.getJSON(ctx, path, q, &page); err != nil {
			return err
		}
		if err := each(&page); err != nil {
			return err
		}
		k := next(&page)
		if k == "" {
			return nil
		}
		q = url.Values{"nextPageKey": {k}}
	}
}

// Entities lists entities matching selector. fields e.g. "+properties,+tags".
func (c *Client) Entities(ctx context.Context, selector, fields, from string) ([]Entity, error) {
	q := url.Values{"entitySelector": {selector}, "pageSize": {c.pageSize(500)}}
	if fields != "" {
		q.Set("fields", fields)
	}
	if from != "" {
		q.Set("from", from)
	}
	var out []Entity
	err := paginate(ctx, c, "/api/v2/entities", q,
		func(p *entitiesPage) string { return p.NextPageKey },
		func(p *entitiesPage) error { out = append(out, p.Entities...); return nil })
	return out, err
}

// Problems lists problems in [from, now].
func (c *Client) Problems(ctx context.Context, from, problemSelector string) ([]Problem, error) {
	q := url.Values{"from": {from}, "pageSize": {c.pageSize(500)}}
	if problemSelector != "" {
		q.Set("problemSelector", problemSelector)
	}
	var out []Problem
	err := paginate(ctx, c, "/api/v2/problems", q,
		func(p *problemsPage) string { return p.NextPageKey },
		func(p *problemsPage) error { out = append(out, p.Problems...); return nil })
	return out, err
}

// Events lists events in [from, now].
func (c *Client) Events(ctx context.Context, from, eventSelector string) ([]Event, error) {
	q := url.Values{"from": {from}, "pageSize": {c.pageSize(1000)}}
	if eventSelector != "" {
		q.Set("eventSelector", eventSelector)
	}
	var out []Event
	err := paginate(ctx, c, "/api/v2/events", q,
		func(p *eventsPage) string { return p.NextPageKey },
		func(p *eventsPage) error { out = append(out, p.Events...); return nil })
	return out, err
}

// MetricByEntity queries a metric selector that is split by one entity
// dimension with resolution=Inf, returning a single value per entity.
func (c *Client) MetricByEntity(ctx context.Context, metricSelector, entitySelector, from, dimension string) (map[string]float64, error) {
	q := url.Values{"metricSelector": {metricSelector}, "resolution": {"Inf"}, "from": {from}}
	if entitySelector != "" {
		q.Set("entitySelector", entitySelector)
	}
	out := map[string]float64{}
	err := paginate(ctx, c, "/api/v2/metrics/query", q,
		func(p *metricsPage) string { return p.NextPageKey },
		func(p *metricsPage) error {
			for _, r := range p.Result {
				for _, s := range r.Data {
					id := s.DimensionMap[dimension]
					if id == "" && len(s.Dimensions) > 0 {
						id = s.Dimensions[0]
					}
					for i := len(s.Values) - 1; i >= 0; i-- {
						if s.Values[i] != nil {
							out[id] = *s.Values[i]
							break
						}
					}
				}
			}
			return nil
		})
	return out, err
}

// SecurityProblems lists security problems (Application Security licence).
func (c *Client) SecurityProblems(ctx context.Context) ([]SecurityProblem, error) {
	q := url.Values{"fields": {"+riskAssessment,+affectedEntities"}, "pageSize": {c.pageSize(500)}}
	var out []SecurityProblem
	err := paginate(ctx, c, "/api/v2/securityProblems", q,
		func(p *securityProblemsPage) string { return p.NextPageKey },
		func(p *securityProblemsPage) error { out = append(out, p.SecurityProblems...); return nil })
	return out, err
}

// OneAgents lists hosts and their OneAgent state (/api/v1/oneagents).
func (c *Client) OneAgents(ctx context.Context) ([]OneAgentHost, error) {
	q := url.Values{"includeDetails": {"true"}}
	var out []OneAgentHost
	err := paginate(ctx, c, "/api/v1/oneagents", q,
		func(p *oneAgentsPage) string { return p.NextPageKey },
		func(p *oneAgentsPage) error { out = append(out, p.Hosts...); return nil })
	return out, err
}

// SettingsObjects lists Settings 2.0 objects of one schema.
func (c *Client) SettingsObjects(ctx context.Context, schemaID, scope string) ([]SettingsObject, error) {
	q := url.Values{"schemaIds": {schemaID}, "fields": {"objectId,schemaId,scope,value"}, "pageSize": {c.pageSize(500)}}
	if scope != "" {
		q.Set("scopes", scope)
	}
	var out []SettingsObject
	err := paginate(ctx, c, "/api/v2/settings/objects", q,
		func(p *settingsPage) string { return p.NextPageKey },
		func(p *settingsPage) error { out = append(out, p.Items...); return nil })
	return out, err
}

// ClusterUsers lists Dynatrace users (Cluster API; client EnvID must be empty).
func (c *Client) ClusterUsers(ctx context.Context) ([]ClusterUser, error) {
	var out []ClusterUser
	err := c.getJSON(ctx, "/api/v1.0/onpremise/users", nil, &out)
	return out, err
}

// ClusterGroups lists Dynatrace user groups (Cluster API).
func (c *Client) ClusterGroups(ctx context.Context) ([]ClusterGroup, error) {
	var out []ClusterGroup
	err := c.getJSON(ctx, "/api/v1.0/onpremise/groups", nil, &out)
	return out, err
}

// IngestMetrics posts metric lines (line protocol) to /api/v2/metrics/ingest.
func (c *Client) IngestMetrics(ctx context.Context, lines []string) error {
	if len(lines) == 0 {
		return nil
	}
	// The ingest API accepts up to 1000 lines per request.
	for i := 0; i < len(lines); i += 1000 {
		j := min(i+1000, len(lines))
		body := []byte(strings.Join(lines[i:j], "\n"))
		if _, _, err := c.do(ctx, http.MethodPost, "/api/v2/metrics/ingest", nil, "text/plain; charset=utf-8", body); err != nil {
			return err
		}
	}
	return nil
}

// EventIngest is the body of POST /api/v2/events/ingest.
type EventIngest struct {
	EventType      string            `json:"eventType"`
	Title          string            `json:"title"`
	EntitySelector string            `json:"entitySelector,omitempty"`
	Properties     map[string]string `json:"properties,omitempty"`
	TimeoutMinutes int               `json:"timeout,omitempty"`
}

// IngestEvent posts one event.
func (c *Client) IngestEvent(ctx context.Context, ev EventIngest) error {
	body, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	_, _, err = c.do(ctx, http.MethodPost, "/api/v2/events/ingest", nil, "application/json", body)
	return err
}

// Limiter is a simple per-environment request spacer.
type Limiter struct {
	mu       sync.Mutex
	interval time.Duration
	next     time.Time
}

// NewLimiter allows perMinute requests per minute; 0 means unlimited.
func NewLimiter(perMinute int) *Limiter {
	if perMinute <= 0 {
		return nil
	}
	return &Limiter{interval: time.Minute / time.Duration(perMinute)}
}

// Wait blocks until the next request may be sent.
func (l *Limiter) Wait(ctx context.Context) error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	now := time.Now()
	at := l.next
	if at.Before(now) {
		at = now
	}
	l.next = at.Add(l.interval)
	l.mu.Unlock()
	return sleep(ctx, time.Until(at))
}
