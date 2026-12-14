// Package incident handles Dynatrace problem notifications: it starts the
// regulator-notification clock for problems on critical systems and drafts
// the incident report.
package incident

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/yahrghrr/dynatrace-app-rmit_managed/internal/evidence"
	"github.com/yahrghrr/dynatrace-app-rmit_managed/internal/store"
)

// Notification is the Custom Integration payload (docs/PROPOSAL.md §6.3).
type Notification struct {
	ProblemID        string          `json:"problemId"`
	DisplayID        string          `json:"displayId"`
	State            string          `json:"state"`
	Severity         string          `json:"severity"`
	Impact           string          `json:"impact"`
	Title            string          `json:"title"`
	URL              string          `json:"url"`
	Tags             string          `json:"tags"`
	ImpactedEntities json.RawMessage `json:"impactedEntities"`
}

// ImpactedEntity is one element of {ImpactedEntities}.
type ImpactedEntity struct {
	Type   string `json:"type"`
	Name   string `json:"name"`
	Entity string `json:"entity"`
}

// Entities decodes impactedEntities, which arrives as a JSON array or, if
// the template quoted the placeholder, as a string holding one.
func (n Notification) Entities() []ImpactedEntity {
	var out []ImpactedEntity
	if json.Unmarshal(n.ImpactedEntities, &out) == nil {
		return out
	}
	var s string
	if json.Unmarshal(n.ImpactedEntities, &s) == nil {
		_ = json.Unmarshal([]byte(s), &out)
	}
	return out
}

// Handler processes notifications.
type Handler struct {
	Store        *store.Store
	Vault        *evidence.Vault
	NotifyWithin time.Duration
	CriticalTag  string
	SystemTagKey string
	Now          func() time.Time
}

// Result tells the caller what happened.
type Result struct {
	Tracked    bool       `json:"tracked"`
	Reason     string     `json:"reason,omitempty"`
	IncidentID string     `json:"incidentId,omitempty"`
	Deadline   *time.Time `json:"notifyDeadline,omitempty"`
	EvidenceID string     `json:"evidenceId,omitempty"`
}

// Handle records the notification as evidence and updates incidents.
func (h *Handler) Handle(raw []byte) (Result, error) {
	var n Notification
	if err := json.Unmarshal(raw, &n); err != nil {
		return Result{}, fmt.Errorf("invalid notification payload: %w", err)
	}
	if n.ProblemID == "" {
		return Result{}, fmt.Errorf("problemId is required")
	}
	now := time.Now().UTC()
	if h.Now != nil {
		now = h.Now().UTC()
	}
	rec, err := h.Vault.Put(evidence.Meta{Kind: "incident", Source: "dynatrace:webhook:problem-notification:" + n.ProblemID,
		Request: "POST /hooks/dynatrace/problems " + n.ProblemID + " " + n.State, At: now}, raw)
	if err != nil {
		return Result{}, err
	}
	ents := n.Entities()
	systems := map[string]bool{}
	for _, e := range ents {
		if sys := h.Store.SystemOf(e.Entity); sys != "" {
			if s, ok := h.Store.System(sys); ok && s.Critical {
				systems[sys] = true
			}
		}
	}
	// Fall back on tags in the payload, e.g. "rmit-critical, system:ibanking".
	tags := splitTags(n.Tags)
	if len(systems) == 0 && contains(tags, h.CriticalTag) {
		for _, t := range tags {
			if v, ok := strings.CutPrefix(t, h.SystemTagKey+":"); ok {
				systems[v] = true
			}
		}
		if len(systems) == 0 {
			systems["unknown"] = true
		}
	}
	res := Result{EvidenceID: rec.ID}
	inc, err := h.Store.UpsertIncident(n.ProblemID, func(inc *store.Incident, isNew bool) {
		if isNew && len(systems) == 0 {
			return // not a critical system: not tracked
		}
		if isNew {
			if n.State == "RESOLVED" || n.State == "CLOSED" {
				// We only saw the close: start the clock from now, but flag it.
				n.Title += " (opening notification not received)"
			}
			inc.ID = evidence.NewID("inc_")
			inc.ProblemID, inc.DetectedAt = n.ProblemID, now
			inc.NotifyDeadline = now.Add(h.NotifyWithin)
			inc.State = "OPEN"
		}
		inc.DisplayID, inc.Title, inc.Severity, inc.Impact, inc.URL, inc.Tags = n.DisplayID, n.Title, n.Severity, n.Impact, n.URL, n.Tags
		for s := range systems {
			if !contains(inc.Systems, s) {
				inc.Systems = append(inc.Systems, s)
			}
		}
		sort.Strings(inc.Systems)
		for _, e := range ents {
			if !contains(inc.EntityIDs, e.Entity) {
				inc.EntityIDs = append(inc.EntityIDs, e.Entity)
				inc.EntityNames = append(inc.EntityNames, e.Name)
			}
		}
		inc.EvidenceIDs = append(inc.EvidenceIDs, rec.ID)
		if n.State == "RESOLVED" || n.State == "CLOSED" {
			if inc.ResolvedAt == nil {
				t := now
				inc.ResolvedAt = &t
			}
			inc.State = "RESOLVED"
		} else if n.State == "OPEN" {
			inc.State, inc.ResolvedAt = "OPEN", nil
		}
	})
	if err != nil {
		return res, err
	}
	if inc.ID == "" {
		res.Reason = "no impacted entity belongs to a critical system"
		return res, nil
	}
	res.Tracked, res.IncidentID = true, inc.ID
	d := inc.NotifyDeadline
	res.Deadline = &d
	return res, nil
}

func splitTags(s string) []string {
	var out []string
	for _, t := range strings.Split(s, ",") {
		if t = strings.TrimSpace(t); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// Clock describes the notification clock at a point in time.
type Clock struct {
	ElapsedMinutes   float64 `json:"elapsedMinutes"`
	RemainingMinutes float64 `json:"remainingMinutes"`
	Overdue          bool    `json:"overdue"`
}

// ClockAt computes the clock for an incident.
func ClockAt(inc store.Incident, now time.Time) Clock {
	c := Clock{ElapsedMinutes: now.Sub(inc.DetectedAt).Minutes(), RemainingMinutes: inc.NotifyDeadline.Sub(now).Minutes()}
	c.Overdue = c.RemainingMinutes < 0 && inc.NotifiedAt == nil
	c.ElapsedMinutes = float64(int(c.ElapsedMinutes*10)) / 10
	c.RemainingMinutes = float64(int(c.RemainingMinutes*10)) / 10
	return c
}

// Report renders the draft incident notification as Markdown.
func Report(inc store.Incident, systemNames map[string]string, institution string, now time.Time) string {
	myt := time.FixedZone("MYT (UTC+8)", 8*3600)
	f := func(t time.Time) string {
		return t.In(myt).Format("2006-01-02 15:04:05 MST") + " / " + t.UTC().Format("15:04:05Z")
	}
	var sys []string
	for _, s := range inc.Systems {
		name := systemNames[s]
		if name == "" {
			name = s
		}
		sys = append(sys, fmt.Sprintf("%s (`%s`)", name, s))
	}
	clock := ClockAt(inc, now)
	status := "Ongoing"
	duration := now.Sub(inc.DetectedAt)
	if inc.ResolvedAt != nil {
		status = "Resolved at " + f(*inc.ResolvedAt)
		duration = inc.ResolvedAt.Sub(inc.DetectedAt)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# DRAFT: Technology incident notification\n\n")
	fmt.Fprintf(&b, "> Generated by Kawal from Dynatrace problem data. **Draft: must be reviewed and signed off before submission.** Field layout must be aligned with the regulator's current reporting template.\n\n")
	fmt.Fprintf(&b, "| Field | Value |\n|---|---|\n")
	fmt.Fprintf(&b, "| Financial institution | %s |\n", institution)
	fmt.Fprintf(&b, "| Internal reference | %s (Dynatrace %s) |\n", inc.ID, inc.DisplayID)
	fmt.Fprintf(&b, "| Incident title | %s |\n", inc.Title)
	fmt.Fprintf(&b, "| Critical system(s) affected | %s |\n", strings.Join(sys, ", "))
	fmt.Fprintf(&b, "| Components affected | %s |\n", strings.Join(inc.EntityNames, ", "))
	fmt.Fprintf(&b, "| Category (Dynatrace) | %s, impact %s |\n", inc.Severity, inc.Impact)
	fmt.Fprintf(&b, "| Detected at | %s |\n", f(inc.DetectedAt))
	fmt.Fprintf(&b, "| Status | %s |\n", status)
	fmt.Fprintf(&b, "| Duration so far | %s |\n", duration.Round(time.Minute))
	fmt.Fprintf(&b, "| Notification deadline | %s |\n", f(inc.NotifyDeadline))
	if clock.Overdue {
		fmt.Fprintf(&b, "| Clock | **OVERDUE by %.0f min** |\n", -clock.RemainingMinutes)
	} else if inc.NotifiedAt == nil {
		fmt.Fprintf(&b, "| Clock | %.0f min remaining |\n", clock.RemainingMinutes)
	}
	fmt.Fprintf(&b, "\n## Description of the incident\n\n%s. Detected automatically by Dynatrace Davis on %s.\n", inc.Title, strings.Join(inc.EntityNames, ", "))
	fmt.Fprintf(&b, "\n## Impact on customers and services\n\n_[To be completed by the incident manager: affected channels, number of customers, transactions impacted.]_\n")
	fmt.Fprintf(&b, "\n## Root cause (preliminary)\n\n_[To be completed. See the Dynatrace root-cause analysis: %s]_\n", inc.URL)
	fmt.Fprintf(&b, "\n## Actions taken / recovery\n\n_[To be completed.]_\n")
	fmt.Fprintf(&b, "\n## Evidence\n\nTamper-evident records in the Kawal evidence vault: %s.\n", strings.Join(inc.EvidenceIDs, ", "))
	fmt.Fprintf(&b, "\n---\nPrepared by: ____________  Reviewed by: ____________  Approved by: ____________\n")
	return b.String()
}
