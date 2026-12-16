package controls

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/yahrghrr/dynatrace-app-rmit_managed/internal/eol"
	"github.com/yahrghrr/dynatrace-app-rmit_managed/internal/facts"
)

// Status values, ordered by severity for roll-up.
const (
	Pass          = "pass"
	Warn          = "warn"
	Fail          = "fail"
	NotAssessable = "not_assessable"
	Error         = "error"
)

var rank = map[string]int{NotAssessable: 0, Pass: 1, Warn: 2, Fail: 3, Error: 4}

// Worse returns the more severe of two statuses.
func Worse(a, b string) string {
	if rank[b] > rank[a] {
		return b
	}
	return a
}

// SubjectResult is the outcome for one subject (system, host, user, …).
type SubjectResult struct {
	Subject     string             `json:"subject"`
	SubjectType string             `json:"subjectType"`
	SubjectName string             `json:"subjectName"`
	System      string             `json:"system,omitempty"`
	Status      string             `json:"status"`
	Detail      string             `json:"detail"`
	EntityIDs   []string           `json:"dtEntityIds,omitempty"`
	Values      map[string]float64 `json:"values,omitempty"`
}

// Evaluation is the outcome of one control in one run.
type Evaluation struct {
	ControlID      string          `json:"controlId"`
	Title          string          `json:"title"`
	Domain         string          `json:"domain"`
	Severity       string          `json:"severity"`
	Status         string          `json:"status"`
	Summary        string          `json:"summary"`
	RunID          string          `json:"runId"`
	EvaluatedAt    time.Time       `json:"evaluatedAt"`
	PackVersion    string          `json:"packVersion"`
	Results        []SubjectResult `json:"results"`
	SourceEvidence []string        `json:"sourceEvidence,omitempty"`
	EvidenceID     string          `json:"evidenceId,omitempty"`
}

// Ctx is what a check gets to work with.
type Ctx struct {
	Snap          *facts.Snapshot
	Catalog       *eol.Catalog
	Now           time.Time
	DatacentreTag string
}

type check struct {
	sources func(*Control) []string
	run     func(*Control, *Ctx) ([]SubjectResult, error)
}

func fixed(s ...string) func(*Control) []string { return func(*Control) []string { return s } }

// checks is the registry of built-in check types the policy pack can use.
var checks = map[string]check{
	"availability.unplanned_downtime": {fixed("entities", "problems", "maintenance_windows"), checkDowntime},
	"dr.recovery_time":                {fixed("entities", "problems"), checkRecoveryTime},
	"dr.multi_datacentre":             {fixed("entities"), checkMultiDC},
	"capacity.host_metric": {func(c *Control) []string {
		return []string{"entities", "metrics:" + c.Params.String("metric", "cpu")}
	}, checkHostMetric},
	"change.ticket_reference":         {fixed("entities", "events"), checkChangeTickets},
	"change.failure_rate":             {fixed("entities", "events", "problems"), checkChangeFailure},
	"patch.eol":                       {fixed("entities", "eol_catalog"), checkEOL},
	"patch.oneagent_version":          {fixed("entities", "oneagents"), checkAgentVersion},
	"vuln.remediation_sla":            {fixed("entities", "security_problems"), checkVulnSLA},
	"monitoring.coverage":             {fixed("entities", "oneagents"), checkCoverage},
	"access.leavers":                  {fixed("cluster_users", "iam_leavers"), checkLeavers},
	"access.admin_group":              {fixed("cluster_users", "cluster_groups"), checkAdmins},
	"governance.register_consistency": {fixed("entities", "register"), checkRegister},
}

// CheckTypes lists the registered check types.
func CheckTypes() []string {
	var out []string
	for k := range checks {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Evaluate runs one control.
func Evaluate(c *Control, x *Ctx, runID, packVersion string) Evaluation {
	ev := Evaluation{
		ControlID: c.ID, Title: c.Title, Domain: c.Domain, Severity: c.Severity,
		RunID: runID, EvaluatedAt: x.Now, PackVersion: packVersion,
		SourceEvidence: x.Snap.EvidenceFor(c.Sources...),
	}
	if ok, why := x.Snap.SourceOK(c.Sources...); !ok {
		ev.Status = NotAssessable
		ev.Summary = "Not assessable: " + why
		return ev
	}
	res, err := func() (r []SubjectResult, err error) {
		defer func() {
			if p := recover(); p != nil {
				err = fmt.Errorf("check panicked: %v", p)
			}
		}()
		return checks[c.Check].run(c, x)
	}()
	if err != nil {
		ev.Status = Error
		ev.Summary = err.Error()
		return ev
	}
	ev.Results = res
	if len(res) == 0 {
		ev.Status = NotAssessable
		ev.Summary = "Nothing in scope (no critical systems or subjects found)"
		return ev
	}
	counts := map[string]int{}
	ev.Status = NotAssessable
	for _, r := range res {
		counts[r.Status]++
		ev.Status = Worse(ev.Status, r.Status)
	}
	var parts []string
	for _, s := range []string{Fail, Warn, Pass, NotAssessable, Error} {
		if counts[s] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[s], s))
		}
	}
	ev.Summary = strings.Join(parts, ", ")
	return ev
}
