package controls

import (
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/yahrghrr/dynatrace-app-rmit_managed/internal/facts"
)

// ---------- helpers ----------

type interval struct{ s, e time.Time }

func mergeIntervals(in []interval) []interval {
	if len(in) == 0 {
		return nil
	}
	sort.Slice(in, func(i, j int) bool { return in[i].s.Before(in[j].s) })
	out := []interval{in[0]}
	for _, iv := range in[1:] {
		last := &out[len(out)-1]
		if !iv.s.After(last.e) {
			if iv.e.After(last.e) {
				last.e = iv.e
			}
			continue
		}
		out = append(out, iv)
	}
	return out
}

func subtractIntervals(a, b []interval) []interval {
	b = mergeIntervals(b)
	var out []interval
	for _, x := range a {
		cur := []interval{x}
		for _, y := range b {
			var next []interval
			for _, c := range cur {
				if !y.e.After(c.s) || !y.s.Before(c.e) { // no overlap
					next = append(next, c)
					continue
				}
				if y.s.After(c.s) {
					next = append(next, interval{c.s, y.s})
				}
				if y.e.Before(c.e) {
					next = append(next, interval{y.e, c.e})
				}
			}
			cur = next
		}
		out = append(out, cur...)
	}
	return out
}

func minutes(ivs []interval) float64 {
	var d time.Duration
	for _, iv := range ivs {
		d += iv.e.Sub(iv.s)
	}
	return d.Minutes()
}

func intersects(a, b []string) bool {
	set := make(map[string]bool, len(a))
	for _, x := range a {
		set[x] = true
	}
	for _, y := range b {
		if set[y] {
			return true
		}
	}
	return false
}

func round1(f float64) float64 { return math.Round(f*10) / 10 }

func contains(list []string, s string) bool {
	for _, x := range list {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

// systemProblems returns problems of the given severities that touch the system.
func systemProblems(x *Ctx, sys *facts.System, severities []string, since time.Time) []facts.Problem {
	var out []facts.Problem
	for _, p := range x.Snap.Problems {
		if len(severities) > 0 && !contains(severities, p.Severity) {
			continue
		}
		if p.EndOr(x.Now).Before(since) {
			continue
		}
		if intersects(p.EntityIDs, sys.EntityIDs) {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Start.Before(out[j].Start) })
	return out
}

// plannedWindows returns the PLANNED maintenance windows that cover any of
// the problem's entities belonging to sys.
func plannedWindows(x *Ctx, sys *facts.System, p facts.Problem) []interval {
	var out []interval
	for _, w := range x.Snap.MaintenanceWindows {
		if w.Type != "PLANNED" {
			continue
		}
		for _, id := range p.EntityIDs {
			if e, ok := x.Snap.Entities[id]; ok && contains(sys.EntityIDs, id) && w.Applies(e) {
				out = append(out, interval{w.Start, w.End})
				break
			}
		}
	}
	return out
}

func sysResult(sys *facts.System) SubjectResult {
	return SubjectResult{Subject: sys.ID, SubjectType: "system", SubjectName: sys.Name, System: sys.ID}
}

// ---------- availability ----------

func checkDowntime(c *Control, x *Ctx) ([]SubjectResult, error) {
	window := c.Params.Days("window_days", 365)
	since := x.Now.Add(-window)
	sev := c.Params.Strings("severities", []string{"AVAILABILITY"})
	warnPct := c.Params.Float("warn_pct", 75)
	var out []SubjectResult
	for _, sys := range x.Snap.CriticalSystems() {
		budget := float64(sys.DowntimeBudgetMinutes)
		if budget == 0 {
			budget = c.Params.Float("budget_minutes", 240)
		}
		var down, planned []interval
		var ids []string
		for _, p := range systemProblems(x, sys, sev, since) {
			s, e := p.Start, p.EndOr(x.Now)
			if s.Before(since) {
				s = since
			}
			down = append(down, interval{s, e})
			ids = append(ids, p.DisplayID)
			planned = append(planned, plannedWindows(x, sys, p)...)
		}
		all := mergeIntervals(down)
		unplanned := subtractIntervals(all, planned)
		used := minutes(unplanned)
		excluded := minutes(all) - used
		pct := 0.0
		if budget > 0 {
			pct = used / budget * 100
		}
		r := sysResult(sys)
		r.EntityIDs = sys.EntityIDs
		r.Values = map[string]float64{
			"unplanned_downtime_minutes":    round1(used),
			"planned_excluded_minutes":      round1(excluded),
			"budget_minutes":                budget,
			"budget_used_pct":               round1(pct),
			"downtime_budget_remaining_pct": round1(math.Max(0, 100-pct)),
		}
		r.Detail = fmt.Sprintf("Unplanned downtime %.0f min of %.0f min budget (rolling %dd)", used, budget, int(window.Hours()/24))
		if excluded > 0 {
			r.Detail += fmt.Sprintf("; %.0f min excluded as planned maintenance", excluded)
		}
		if len(ids) > 0 {
			r.Detail += "; problems: " + strings.Join(ids, ", ")
		}
		switch {
		case used > budget:
			r.Status = Fail
		case pct >= warnPct:
			r.Status = Warn
		default:
			r.Status = Pass
		}
		out = append(out, r)
	}
	return out, nil
}

// ---------- DR ----------

func checkRecoveryTime(c *Control, x *Ctx) ([]SubjectResult, error) {
	since := x.Now.Add(-c.Params.Days("window_days", 365))
	sev := c.Params.Strings("severities", []string{"AVAILABILITY"})
	var out []SubjectResult
	for _, sys := range x.Snap.CriticalSystems() {
		rto := float64(sys.RTOMinutes)
		if rto == 0 {
			rto = c.Params.Float("rto_minutes", 240)
		}
		r := sysResult(sys)
		r.Status = Pass
		var worst float64
		var worstID string
		var breaches []string
		for _, p := range systemProblems(x, sys, sev, since) {
			span := []interval{{p.Start, p.EndOr(x.Now)}}
			if minutes(subtractIntervals(span, plannedWindows(x, sys, p))) == 0 {
				continue // entirely inside planned maintenance: not an incident recovery
			}
			d := p.EndOr(x.Now).Sub(p.Start).Minutes()
			if d > worst {
				worst, worstID = d, p.DisplayID
			}
			if d > rto {
				r.Status = Fail
				state := "recovered"
				if p.End == nil {
					state = "still open"
				}
				breaches = append(breaches, fmt.Sprintf("%s %.0f min (%s)", p.DisplayID, d, state))
				r.EntityIDs = append(r.EntityIDs, p.EntityIDs...)
			}
		}
		r.Values = map[string]float64{"worst_recovery_minutes": round1(worst), "rto_minutes": rto}
		switch {
		case worstID == "":
			r.Detail = fmt.Sprintf("No availability incidents in window; RTO %.0f min", rto)
		case len(breaches) > 0:
			r.Detail = fmt.Sprintf("Recovery exceeded RTO %.0f min: %s", rto, strings.Join(breaches, "; "))
		default:
			r.Detail = fmt.Sprintf("Worst recovery %.0f min (%s) within RTO %.0f min", worst, worstID, rto)
		}
		out = append(out, r)
	}
	return out, nil
}

func checkMultiDC(c *Control, x *Ctx) ([]SubjectResult, error) {
	need := c.Params.Int("min_datacentres", 2)
	key := c.Params.String("tag_key", x.DatacentreTag)
	var out []SubjectResult
	for _, sys := range x.Snap.CriticalSystems() {
		r := sysResult(sys)
		hosts := x.Snap.EntitiesOfType(sys, "HOST")
		dcs := map[string][]string{}
		var unknown []string
		for _, h := range hosts {
			dc := h.TagValue(key)
			if dc == "" {
				dc = h.NetworkZone
			}
			if dc == "" {
				unknown = append(unknown, h.Name)
				continue
			}
			dcs[dc] = append(dcs[dc], h.Name)
		}
		var names []string
		for dc, hs := range dcs {
			names = append(names, fmt.Sprintf("%s (%s)", dc, strings.Join(hs, ", ")))
		}
		sort.Strings(names)
		r.Values = map[string]float64{"datacentres": float64(len(dcs)), "hosts": float64(len(hosts))}
		switch {
		case len(hosts) == 0:
			r.Status = Warn
			r.Detail = "No monitored hosts found for this system"
		case len(dcs) < need:
			r.Status = Fail
			r.Detail = fmt.Sprintf("Hosts in %d data centre(s), need ≥%d: %s", len(dcs), need, strings.Join(names, "; "))
			for _, h := range hosts {
				r.EntityIDs = append(r.EntityIDs, h.ID)
			}
		default:
			r.Status = Pass
			r.Detail = fmt.Sprintf("Hosts in %d data centres: %s", len(dcs), strings.Join(names, "; "))
		}
		if len(unknown) > 0 {
			r.Detail += fmt.Sprintf("; no %q tag or network zone on: %s", key, strings.Join(unknown, ", "))
		}
		out = append(out, r)
	}
	return out, nil
}

// ---------- capacity ----------

func checkHostMetric(c *Control, x *Ctx) ([]SubjectResult, error) {
	metric := c.Params.String("metric", "cpu")
	warn := c.Params.Float("warn_pct", 80)
	fail := c.Params.Float("fail_pct", 90)
	vals := x.Snap.HostMetrics[metric]
	var out []SubjectResult
	for _, h := range x.Snap.CriticalHosts() {
		r := SubjectResult{Subject: h.ID, SubjectType: "host", SubjectName: h.Name, System: x.Snap.SystemOf(h.ID), EntityIDs: []string{h.ID}}
		v, ok := vals[h.ID]
		if !ok {
			r.Status = NotAssessable
			r.Detail = "No " + metric + " data for host"
			out = append(out, r)
			continue
		}
		r.Values = map[string]float64{metric + "_used_pct": round1(v), "headroom_pct": round1(100 - v)}
		switch {
		case v >= fail:
			r.Status = Fail
		case v >= warn:
			r.Status = Warn
		default:
			r.Status = Pass
		}
		r.Detail = fmt.Sprintf("%s usage %.1f%% (warn ≥%.0f%%, fail ≥%.0f%%) over %s", metric, v, warn, fail, c.Params.String("timeframe", "now-7d"))
		out = append(out, r)
	}
	return out, nil
}

// ---------- change ----------

func ticketOf(e facts.Event, props []string, re *regexp.Regexp) (string, bool) {
	for _, p := range props {
		if v, ok := e.Properties[p]; ok && v != "" {
			return v, re.MatchString(v)
		}
	}
	return "", false
}

func deployments(c *Control, x *Ctx, sys *facts.System) []facts.Event {
	types := c.Params.Strings("event_types", []string{"CUSTOM_DEPLOYMENT"})
	since := x.Now.Add(-c.Params.Days("window_days", 30))
	var out []facts.Event
	for _, e := range x.Snap.Events {
		if contains(types, e.Type) && !e.Start.Before(since) && contains(sys.EntityIDs, e.EntityID) {
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Start.Before(out[j].Start) })
	return out
}

func checkChangeTickets(c *Control, x *Ctx) ([]SubjectResult, error) {
	props := c.Params.Strings("ticket_properties", []string{"change.ticket", "changeTicket", "ticket"})
	re, err := regexp.Compile(c.Params.String("ticket_pattern", `^(CHG|CR)[0-9]+$`))
	if err != nil {
		return nil, fmt.Errorf("ticket_pattern: %w", err)
	}
	var out []SubjectResult
	for _, sys := range x.Snap.CriticalSystems() {
		r := sysResult(sys)
		deps := deployments(c, x, sys)
		var bad []string
		for _, d := range deps {
			if t, ok := ticketOf(d, props, re); !ok {
				why := "no change ticket"
				if t != "" {
					why = "invalid ticket " + strconv.Quote(t)
				}
				bad = append(bad, fmt.Sprintf("%s on %s at %s (%s)", d.Title, d.EntityName, d.Start.Format("2006-01-02 15:04Z"), why))
				r.EntityIDs = append(r.EntityIDs, d.EntityID)
			}
		}
		r.Values = map[string]float64{"deployments": float64(len(deps)), "unticketed": float64(len(bad))}
		if len(bad) > 0 {
			r.Status = Fail
			r.Detail = fmt.Sprintf("%d of %d deployments without an approved change ticket: %s", len(bad), len(deps), strings.Join(bad, "; "))
		} else {
			r.Status = Pass
			r.Detail = fmt.Sprintf("All %d deployments reference a change ticket", len(deps))
		}
		out = append(out, r)
	}
	return out, nil
}

func checkChangeFailure(c *Control, x *Ctx) ([]SubjectResult, error) {
	after := time.Duration(c.Params.Float("problem_within_hours", 4) * float64(time.Hour))
	warn := c.Params.Float("warn_pct", 15)
	fail := c.Params.Float("fail_pct", 30)
	var out []SubjectResult
	for _, sys := range x.Snap.CriticalSystems() {
		r := sysResult(sys)
		deps := deployments(c, x, sys)
		var failed []string
		for _, d := range deps {
			for _, p := range x.Snap.Problems {
				if !p.Start.Before(d.Start) && p.Start.Sub(d.Start) <= after && intersects(p.EntityIDs, sys.EntityIDs) {
					failed = append(failed, fmt.Sprintf("%s → %s", d.Title, p.DisplayID))
					break
				}
			}
		}
		rate := 0.0
		if len(deps) > 0 {
			rate = float64(len(failed)) / float64(len(deps)) * 100
		}
		r.Values = map[string]float64{"deployments": float64(len(deps)), "failed_changes": float64(len(failed)), "change_failure_rate_pct": round1(rate)}
		switch {
		case len(deps) == 0:
			r.Status = Pass
			r.Detail = "No deployments in window"
		case rate >= fail:
			r.Status = Fail
		case rate >= warn:
			r.Status = Warn
		default:
			r.Status = Pass
		}
		if len(deps) > 0 {
			r.Detail = fmt.Sprintf("Change failure rate %.0f%% (%d of %d deployments followed by a problem within %gh)", rate, len(failed), len(deps), after.Hours())
			if len(failed) > 0 {
				r.Detail += ": " + strings.Join(failed, "; ")
			}
		}
		out = append(out, r)
	}
	return out, nil
}

// ---------- patch / EOL ----------

func checkEOL(c *Control, x *Ctx) ([]SubjectResult, error) {
	if x.Catalog == nil {
		return nil, fmt.Errorf("EOL catalogue not loaded")
	}
	warnBefore := c.Params.Days("warn_days_before", 180)
	var out []SubjectResult
	for _, sys := range x.Snap.CriticalSystems() {
		r := sysResult(sys)
		r.Status = Pass
		var past, soon, unknown []string
		checked := 0
		flag := func(e *facts.Entity, label, kind, version string) {
			res := x.Catalog.Lookup(kind, version)
			checked++
			switch {
			case !res.Known:
				unknown = append(unknown, label)
			case res.Past(x.Now):
				past = append(past, fmt.Sprintf("%s on %s (EOL %s)", label, e.Name, res.EOL.Format("2006-01-02")))
				r.EntityIDs = append(r.EntityIDs, e.ID)
			case !res.EOL.IsZero() && res.EOL.Sub(x.Now) < warnBefore:
				soon = append(soon, fmt.Sprintf("%s on %s (EOL %s)", label, e.Name, res.EOL.Format("2006-01-02")))
				r.EntityIDs = append(r.EntityIDs, e.ID)
			}
		}
		for _, pg := range x.Snap.EntitiesOfType(sys, "PROCESS_GROUP") {
			for _, t := range pg.Technologies {
				flag(pg, strings.TrimSpace(t.Type+" "+t.Version), t.Type, t.Version)
			}
		}
		for _, h := range x.Snap.EntitiesOfType(sys, "HOST") {
			if h.OSVersion != "" {
				flag(h, h.OSVersion, h.OSVersion, "")
			}
		}
		var parts []string
		if len(past) > 0 {
			r.Status = Fail
			parts = append(parts, "Past EOL: "+strings.Join(past, "; "))
		}
		if len(soon) > 0 {
			r.Status = Worse(r.Status, Warn)
			parts = append(parts, fmt.Sprintf("EOL within %dd: %s", int(warnBefore.Hours()/24), strings.Join(soon, "; ")))
		}
		if len(parts) == 0 {
			parts = append(parts, fmt.Sprintf("%d software components checked, none past EOL", checked))
		}
		if len(unknown) > 0 {
			sort.Strings(unknown)
			parts = append(parts, "not in catalogue: "+strings.Join(dedupe(unknown), ", "))
		}
		r.Detail = strings.Join(parts, ". ")
		r.Values = map[string]float64{"components": float64(checked), "past_eol": float64(len(past)), "eol_soon": float64(len(soon))}
		out = append(out, r)
	}
	return out, nil
}

func dedupe(in []string) []string {
	var out []string
	for i, s := range in {
		if i == 0 || in[i-1] != s {
			out = append(out, s)
		}
	}
	return out
}

func parseVersion(v string) []int {
	var out []int
	for _, p := range strings.Split(v, ".") {
		n, err := strconv.Atoi(p)
		if err != nil {
			break
		}
		out = append(out, n)
	}
	return out
}

func versionLess(a, b string) bool {
	x, y := parseVersion(a), parseVersion(b)
	for i := 0; i < max(len(x), len(y)); i++ {
		var p, q int
		if i < len(x) {
			p = x[i]
		}
		if i < len(y) {
			q = y[i]
		}
		if p != q {
			return p < q
		}
	}
	return false
}

func agentsByHost(x *Ctx) map[string]facts.OneAgent {
	m := map[string]facts.OneAgent{}
	for _, a := range x.Snap.OneAgents {
		m[a.HostID] = a
	}
	return m
}

func checkAgentVersion(c *Control, x *Ctx) ([]SubjectResult, error) {
	minV := c.Params.String("min_version", "1.295")
	agents := agentsByHost(x)
	var out []SubjectResult
	for _, h := range x.Snap.CriticalHosts() {
		r := SubjectResult{Subject: h.ID, SubjectType: "host", SubjectName: h.Name, System: x.Snap.SystemOf(h.ID), EntityIDs: []string{h.ID}}
		a, ok := agents[h.ID]
		switch {
		case !ok || a.Version == "":
			r.Status = NotAssessable
			r.Detail = "No OneAgent on host (see monitoring coverage)"
		case versionLess(a.Version, minV):
			r.Status = Fail
			r.Detail = fmt.Sprintf("OneAgent %s is older than minimum %s", a.Version, minV)
		default:
			r.Status = Pass
			r.Detail = fmt.Sprintf("OneAgent %s (minimum %s)", a.Version, minV)
		}
		out = append(out, r)
	}
	return out, nil
}

// ---------- vulnerabilities ----------

func checkVulnSLA(c *Control, x *Ctx) ([]SubjectResult, error) {
	sla := c.Params.FloatMap("sla_days")
	for k, v := range map[string]float64{"CRITICAL": 14, "HIGH": 30, "MEDIUM": 90, "LOW": 180} {
		if _, ok := sla[k]; !ok {
			sla[k] = v
		}
	}
	warnPct := c.Params.Float("warn_pct", 75)
	var out []SubjectResult
	for _, sys := range x.Snap.CriticalSystems() {
		r := sysResult(sys)
		r.Status = Pass
		var breached, nearing []string
		open := 0
		for _, v := range x.Snap.SecurityProblems {
			if v.Status != "OPEN" || v.Muted || !intersects(v.EntityIDs, sys.EntityIDs) {
				continue
			}
			open++
			days := x.Now.Sub(v.FirstSeen).Hours() / 24
			limit, ok := sla[v.RiskLevel]
			if !ok {
				continue
			}
			label := fmt.Sprintf("%s %s %s (%.0fd open, SLA %.0fd)", v.DisplayID, v.RiskLevel, firstOr(v.CVEs, v.Title), days, limit)
			switch {
			case days > limit:
				breached = append(breached, label)
				r.EntityIDs = append(r.EntityIDs, v.EntityIDs...)
			case days >= limit*warnPct/100:
				nearing = append(nearing, label)
			}
		}
		r.Values = map[string]float64{"open": float64(open), "sla_breached": float64(len(breached)), "sla_nearing": float64(len(nearing))}
		switch {
		case len(breached) > 0:
			r.Status = Fail
			r.Detail = "Remediation SLA breached: " + strings.Join(breached, "; ")
		case len(nearing) > 0:
			r.Status = Warn
			r.Detail = "Nearing remediation SLA: " + strings.Join(nearing, "; ")
		default:
			r.Detail = fmt.Sprintf("%d open vulnerabilities, all within SLA", open)
		}
		out = append(out, r)
	}
	return out, nil
}

func firstOr(list []string, def string) string {
	if len(list) > 0 {
		return list[0]
	}
	return def
}

// ---------- monitoring coverage ----------

func checkCoverage(c *Control, x *Ctx) ([]SubjectResult, error) {
	mode := c.Params.String("required_mode", "FULL_STACK")
	agents := agentsByHost(x)
	var out []SubjectResult
	for _, h := range x.Snap.CriticalHosts() {
		r := SubjectResult{Subject: h.ID, SubjectType: "host", SubjectName: h.Name, System: x.Snap.SystemOf(h.ID), EntityIDs: []string{h.ID}}
		a, ok := agents[h.ID]
		switch {
		case !ok:
			r.Status = Fail
			r.Detail = "No OneAgent reported for host"
		case a.AvailabilityState != "MONITORED":
			r.Status = Fail
			r.Detail = fmt.Sprintf("OneAgent is %s (silent agent)", a.AvailabilityState)
		case a.MonitoringType != mode:
			r.Status = Fail
			r.Detail = fmt.Sprintf("Monitoring mode %s, required %s", a.MonitoringType, mode)
		default:
			r.Status = Pass
			r.Detail = fmt.Sprintf("%s, %s", a.MonitoringType, a.AvailabilityState)
		}
		out = append(out, r)
	}
	return out, nil
}

// ---------- access ----------

func checkLeavers(c *Control, x *Ctx) ([]SubjectResult, error) {
	leavers := map[string]bool{}
	for _, l := range x.Snap.Leavers {
		leavers[strings.ToLower(l)] = true
	}
	var out []SubjectResult
	for _, u := range x.Snap.Users {
		if !leavers[strings.ToLower(u.Email)] && !leavers[strings.ToLower(u.ID)] {
			continue
		}
		out = append(out, SubjectResult{
			Subject: u.ID, SubjectType: "user", SubjectName: u.Email, Status: Fail,
			Detail: fmt.Sprintf("Leaver %s still has a Dynatrace account (groups: %s)", u.Email, strings.Join(u.Groups, ", ")),
		})
	}
	if len(out) == 0 {
		out = append(out, SubjectResult{Subject: "dynatrace-users", SubjectType: "user-population", SubjectName: "Dynatrace users", Status: Pass,
			Detail: fmt.Sprintf("%d Dynatrace users checked against %d leavers: no matches", len(x.Snap.Users), len(leavers))})
	}
	return out, nil
}

func checkAdmins(c *Control, x *Ctx) ([]SubjectResult, error) {
	maxAdmins := c.Params.Int("max_members", 3)
	extra := c.Params.Strings("admin_groups", nil)
	var out []SubjectResult
	for _, g := range x.Snap.Groups {
		if !g.ClusterAdmin && !contains(extra, g.Name) && !contains(extra, g.ID) {
			continue
		}
		var members []string
		for _, u := range x.Snap.Users {
			if contains(u.Groups, g.ID) || contains(u.Groups, g.Name) {
				members = append(members, u.Email)
			}
		}
		sort.Strings(members)
		r := SubjectResult{Subject: g.ID, SubjectType: "group", SubjectName: g.Name,
			Values: map[string]float64{"members": float64(len(members)), "max_members": float64(maxAdmins)}}
		if len(members) > maxAdmins {
			r.Status = Fail
			r.Detail = fmt.Sprintf("%d members in privileged group (max %d): %s", len(members), maxAdmins, strings.Join(members, ", "))
		} else {
			r.Status = Pass
			r.Detail = fmt.Sprintf("%d members (max %d): %s", len(members), maxAdmins, strings.Join(members, ", "))
		}
		out = append(out, r)
	}
	return out, nil
}

// ---------- governance ----------

func checkRegister(c *Control, x *Ctx) ([]SubjectResult, error) {
	var out []SubjectResult
	ids := make([]string, 0, len(x.Snap.Systems))
	for id := range x.Snap.Systems {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		sys := x.Snap.Systems[id]
		if !sys.Critical && !sys.TaggedInDynatrace {
			continue
		}
		r := sysResult(sys)
		switch {
		case sys.InRegister && sys.Critical && len(sys.EntityIDs) == 0:
			r.Status = Fail
			r.Detail = "Critical in the register but no Dynatrace entities are tagged for it"
		case sys.InRegister && sys.Critical && !sys.TaggedInDynatrace:
			r.Status = Fail
			r.Detail = "Critical in the register but its entities lack the critical-system tag in Dynatrace"
		case !sys.InRegister && sys.TaggedInDynatrace:
			r.Status = Warn
			r.Detail = "Tagged critical in Dynatrace but missing from the critical-system register"
		case sys.InRegister && !sys.Critical && sys.TaggedInDynatrace:
			r.Status = Warn
			r.Detail = "Tagged critical in Dynatrace but not critical in the register"
		default:
			r.Status = Pass
			r.Detail = fmt.Sprintf("Register and Dynatrace agree (%d entities)", len(sys.EntityIDs))
		}
		out = append(out, r)
	}
	return out, nil
}
