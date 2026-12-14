// Package export pushes rmit.* metrics and events into Dynatrace and
// renders the Prometheus exposition served at /metrics.
package export

import (
	"context"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"

	dt "github.com/yahrghrr/dynatrace-app-rmit_managed/internal/connectors/dtmanaged"
	"github.com/yahrghrr/dynatrace-app-rmit_managed/internal/controls"
	"github.com/yahrghrr/dynatrace-app-rmit_managed/internal/store"
)

// Point is one metric data point, rendered either as Dynatrace line
// protocol or as Prometheus exposition.
type Point struct {
	Key   string // dotted, e.g. rmit.control.status
	Dims  map[string]string
	Value float64
}

// Points derives all rmit.* data points from the latest evaluations and findings.
func Points(evals []controls.Evaluation, findings []store.Finding) []Point {
	var out []Point
	post := controls.ComputePosture(evals)
	if post.Overall >= 0 {
		out = append(out, Point{"rmit.posture.score", map[string]string{"domain": "overall"}, post.Overall})
	}
	for _, d := range post.Domains {
		if d.Score >= 0 {
			out = append(out, Point{"rmit.posture.score", map[string]string{"domain": d.Domain}, d.Score})
		}
	}
	for _, e := range evals {
		out = append(out, Point{"rmit.control.status", map[string]string{"control": e.ControlID, "domain": e.Domain}, controls.StatusCode(e.Status)})
		for _, r := range e.Results {
			dims := map[string]string{"control": e.ControlID}
			switch r.SubjectType {
			case "host":
				dims["dt.entity.host"] = r.Subject
			case "system":
				dims["system"] = r.Subject
			default:
				dims["subject"] = r.Subject
			}
			if r.System != "" {
				dims["system"] = r.System
			}
			out = append(out, Point{"rmit.control.subject_status", dims, controls.StatusCode(r.Status)})
			keys := make([]string, 0, len(r.Values))
			for k := range r.Values {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				out = append(out, Point{"rmit." + e.Domain + "." + k, dims, r.Values[k]})
			}
		}
	}
	open := map[[2]string]int{}
	for _, f := range findings {
		if f.Status == store.FindingOpen {
			open[[2]string{f.Severity, f.Domain}]++
		}
	}
	for k, n := range open {
		out = append(out, Point{"rmit.findings.open", map[string]string{"severity": k[0], "domain": k[1]}, float64(n)})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

var dimKeyRe = regexp.MustCompile(`[^a-zA-Z0-9_.\-:]`)

func dtDimValue(v string) string {
	if strings.ContainsAny(v, " ,=\"\\") {
		return strconv.Quote(v)
	}
	return v
}

// LineProtocol renders points in the Dynatrace metrics ingest format.
func LineProtocol(ps []Point) []string {
	var out []string
	for _, p := range ps {
		var b strings.Builder
		b.WriteString(p.Key)
		keys := sortedKeys(p.Dims)
		for _, k := range keys {
			fmt.Fprintf(&b, ",%s=%s", dimKeyRe.ReplaceAllString(k, "_"), dtDimValue(p.Dims[k]))
		}
		fmt.Fprintf(&b, " gauge,%s", strconv.FormatFloat(p.Value, 'f', -1, 64))
		out = append(out, b.String())
	}
	return out
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

var promRe = regexp.MustCompile(`[^a-zA-Z0-9_]`)

// WritePrometheus renders points (plus extra Kawal self-metrics) in the
// Prometheus text exposition format.
func WritePrometheus(w io.Writer, ps []Point) {
	lastKey := ""
	for _, p := range ps {
		name := promRe.ReplaceAllString(p.Key, "_")
		if p.Key != lastKey {
			fmt.Fprintf(w, "# TYPE %s gauge\n", name)
			lastKey = p.Key
		}
		var labels []string
		for _, k := range sortedKeys(p.Dims) {
			v := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(p.Dims[k])
			labels = append(labels, fmt.Sprintf(`%s="%s"`, promRe.ReplaceAllString(k, "_"), v))
		}
		if len(labels) > 0 {
			fmt.Fprintf(w, "%s{%s} %s\n", name, strings.Join(labels, ","), strconv.FormatFloat(p.Value, 'f', -1, 64))
		} else {
			fmt.Fprintf(w, "%s %s\n", name, strconv.FormatFloat(p.Value, 'f', -1, 64))
		}
	}
}

// Exporter pushes to the Dynatrace ingest APIs.
type Exporter struct {
	Client    *dt.Client
	Metrics   bool
	Events    bool
	PublicURL string
	Pack      *controls.Pack
}

// Push sends metrics, and events for newly opened findings. It returns the
// IDs of findings whose events were sent.
func (x *Exporter) Push(ctx context.Context, evals []controls.Evaluation, all []store.Finding, newFindings []*store.Finding) ([]string, error) {
	if x.Metrics {
		if err := x.Client.IngestMetrics(ctx, LineProtocol(Points(evals, all))); err != nil {
			return nil, fmt.Errorf("metrics ingest: %w", err)
		}
	}
	var sent []string
	if !x.Events {
		return sent, nil
	}
	for _, f := range newFindings {
		c := x.Pack.Get(f.ControlID)
		if c == nil || c.Push != "event" || f.Exported {
			continue
		}
		ev := dt.EventIngest{
			EventType: "CUSTOM_INFO",
			Title:     fmt.Sprintf("RMiT %s: %s", f.ControlID, f.ControlTitle),
			Properties: map[string]string{
				"rmit.control": f.ControlID, "rmit.severity": f.Severity, "rmit.domain": f.Domain,
				"rmit.subject": f.SubjectName, "kawal.detail": truncate(f.Detail, 900),
				"kawal.finding":     strings.TrimRight(x.PublicURL, "/") + "/api/v1/findings/" + f.ID,
				"kawal.evidence_id": f.EvidenceID,
			},
		}
		if c.RaiseProblem {
			ev.EventType = "ERROR_EVENT"
		}
		if ids := firstN(f.EntityIDs, 20); len(ids) > 0 {
			ev.EntitySelector = "entityId(" + quoteAll(ids) + ")"
		}
		if err := x.Client.IngestEvent(ctx, ev); err != nil {
			return sent, fmt.Errorf("event ingest for %s: %w", f.ID, err)
		}
		sent = append(sent, f.ID)
	}
	return sent, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func firstN(in []string, n int) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] && len(out) < n {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func quoteAll(ids []string) string {
	q := make([]string, len(ids))
	for i, s := range ids {
		q[i] = strconv.Quote(s)
	}
	return strings.Join(q, ",")
}
