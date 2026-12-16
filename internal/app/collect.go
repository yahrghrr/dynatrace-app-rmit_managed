package app

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"
	_ "time/tzdata" // maintenance windows carry IANA time zones; don't depend on the host's tzdata

	"github.com/yahrghrr/dynatrace-app-rmit_managed/internal/config"
	dt "github.com/yahrghrr/dynatrace-app-rmit_managed/internal/connectors/dtmanaged"
	"github.com/yahrghrr/dynatrace-app-rmit_managed/internal/evidence"
	"github.com/yahrghrr/dynatrace-app-rmit_managed/internal/facts"
)

// Collector reads every configured Dynatrace environment into a Snapshot,
// storing each raw API response in the evidence vault.
type Collector struct {
	Cfg      *config.Config
	Vault    *evidence.Vault
	HTTP     *http.Client
	Log      *slog.Logger
	PageSize int // override for tests; 0 = API defaults
}

type sourceRun struct {
	snap   *facts.Snapshot
	name   string
	ids    []string
	vault  *evidence.Vault
	runID  string
	prefix string
}

func (c *Collector) client(base, envID, token, label string, cur **sourceRun) *dt.Client {
	return &dt.Client{
		BaseURL: base, EnvID: envID, Token: token, HTTP: c.HTTP,
		Limiter:  dt.NewLimiter(c.Cfg.Dynatrace.RateLimitPerMinute),
		PageSize: c.PageSize,
		Recorder: func(f dt.Fetch) {
			sr := *cur
			if sr == nil {
				return
			}
			u, _ := url.Parse(f.URL)
			src := fmt.Sprintf("dynatrace:%s:%s", label, u.RequestURI())
			payload, _ := json.Marshal(map[string]any{
				"request": map[string]any{"method": f.Method, "url": f.URL}, "status": f.Status,
				"receivedAt": f.At, "body": json.RawMessage(validJSON(f.Body)),
			})
			rec, err := sr.vault.Put(evidence.Meta{Kind: "source", RunID: sr.runID, Source: src, Request: f.Method + " " + f.URL, At: f.At}, payload)
			if err != nil {
				c.Log.Error("evidence write failed", "err", err)
				return
			}
			sr.ids = append(sr.ids, rec.ID)
		},
	}
}

func validJSON(b []byte) []byte {
	if json.Valid(b) {
		return b
	}
	q, _ := json.Marshal(string(b))
	return q
}

// Collect builds a snapshot from all clusters and environments.
func (c *Collector) Collect(ctx context.Context, runID string) (*facts.Snapshot, error) {
	snap := facts.NewSnapshot(time.Now().UTC())
	var cur *sourceRun
	// track runs one source at a time, merging status across environments.
	track := func(name string, fn func() (int, error)) {
		cur = &sourceRun{snap: snap, name: name, vault: c.Vault, runID: runID}
		n, err := fn()
		st := snap.Source(name)
		first := len(st.EvidenceIDs) == 0 && st.Records == 0 && st.Error == ""
		st.EvidenceIDs = append(st.EvidenceIDs, cur.ids...)
		st.Records += n
		switch {
		case err != nil:
			st.OK = false
			st.Unavailable = st.Unavailable || dt.IsUnavailable(err)
			if st.Error != "" {
				st.Error += "; "
			}
			st.Error += err.Error()
			c.Log.Warn("source failed", "source", name, "err", err)
		case first:
			st.OK = true
		}
		cur = nil
	}

	for _, cl := range c.Cfg.Dynatrace.Clusters {
		for _, envCfg := range cl.Environments {
			label := cl.Name + "/" + firstNonEmpty(envCfg.Name, envCfg.ID)
			snap.Environments = append(snap.Environments, label)
			tok, err := envCfg.Token.Resolve()
			if err != nil {
				return nil, fmt.Errorf("token for %s: %w", label, err)
			}
			cli := c.client(cl.URL, envCfg.ID, tok, label, &cur)
			c.collectEnv(ctx, cli, label, snap, track)
		}
		if cl.ClusterToken != "" {
			tok, err := cl.ClusterToken.Resolve()
			if err != nil {
				return nil, fmt.Errorf("cluster token for %s: %w", cl.Name, err)
			}
			cli := c.client(cl.URL, "", tok, cl.Name+"/cluster", &cur)
			track("cluster_users", func() (int, error) {
				us, err := cli.ClusterUsers(ctx)
				for _, u := range us {
					snap.Users = append(snap.Users, facts.User{ID: u.ID, Email: u.Email, Name: strings.TrimSpace(u.FirstName + " " + u.LastName), Groups: u.Groups})
				}
				return len(us), err
			})
			track("cluster_groups", func() (int, error) {
				gs, err := cli.ClusterGroups(ctx)
				for _, g := range gs {
					snap.Groups = append(snap.Groups, facts.Group{ID: g.ID, Name: g.Name, ClusterAdmin: g.IsClusterAdminGroup})
				}
				return len(gs), err
			})
		}
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	// IAM leavers (file-based stand-in for the IAM connector).
	leavers, err := c.Cfg.LoadLeavers()
	st := snap.Source("iam_leavers")
	if err != nil {
		st.Error = err.Error()
	} else if len(leavers) == 0 && c.Cfg.Access.LeaversFile == "" {
		st.Unavailable, st.Error = true, "no IAM leaver source configured"
	} else {
		st.OK, st.Records = true, len(leavers)
		snap.Leavers = leavers
	}
	c.buildSystems(snap)
	return snap, nil
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func ms(v int64) time.Time { return time.UnixMilli(v).UTC() }

func (c *Collector) collectEnv(ctx context.Context, cli *dt.Client, env string, snap *facts.Snapshot, track func(string, func() (int, error))) {
	from := "now-365d"
	track("entities", func() (int, error) {
		n := 0
		for _, typ := range []string{"HOST", "PROCESS_GROUP", "SERVICE", "APPLICATION"} {
			ents, err := cli.Entities(ctx, fmt.Sprintf("type(%q)", typ), "+properties,+tags,+fromRelationships", "now-3d")
			if err != nil {
				return n, err
			}
			for _, e := range ents {
				snap.Entities[e.EntityID] = normEntity(e, env)
			}
			n += len(ents)
		}
		return n, nil
	})
	track("problems", func() (int, error) {
		ps, err := cli.Problems(ctx, from, "")
		for _, p := range ps {
			fp := facts.Problem{ID: p.ProblemID, DisplayID: p.DisplayID, Title: p.Title, Severity: p.SeverityLevel,
				Impact: p.ImpactLevel, Status: p.Status, Start: ms(p.StartTime), Env: env}
			if p.EndTime > 0 {
				t := ms(p.EndTime)
				fp.End = &t
			}
			seen := map[string]bool{}
			for _, e := range append(p.AffectedEntities, p.ImpactedEntities...) {
				if !seen[e.EntityID.ID] {
					seen[e.EntityID.ID] = true
					fp.EntityIDs = append(fp.EntityIDs, e.EntityID.ID)
				}
			}
			if p.RootCauseEntity != nil {
				fp.RootCause = p.RootCauseEntity.EntityID.ID
			}
			snap.Problems = append(snap.Problems, fp)
		}
		return len(ps), err
	})
	track("events", func() (int, error) {
		evs, err := cli.Events(ctx, "now-90d", `eventType("CUSTOM_DEPLOYMENT","CUSTOM_CONFIGURATION","CUSTOM_ANNOTATION")`)
		for _, e := range evs {
			props := map[string]string{}
			for _, p := range e.Properties {
				props[p.Key] = p.Value
			}
			snap.Events = append(snap.Events, facts.Event{ID: e.EventID, Type: e.EventType, Title: e.Title, Start: ms(e.StartTime),
				EntityID: e.EntityID.EntityID.ID, EntityName: e.EntityID.Name, Properties: props, Env: env})
		}
		return len(evs), err
	})
	track("maintenance_windows", func() (int, error) {
		objs, err := cli.SettingsObjects(ctx, "builtin:alerting.maintenance-window", "environment")
		n := 0
		for _, o := range objs {
			mw, ok := normMaintenance(o, env)
			if ok {
				snap.MaintenanceWindows = append(snap.MaintenanceWindows, mw)
				n++
			} else {
				c.Log.Info("maintenance window skipped (recurring schedules not yet supported)", "objectId", o.ObjectID)
			}
		}
		return n, err
	})
	track("security_problems", func() (int, error) {
		sps, err := cli.SecurityProblems(ctx)
		for _, s := range sps {
			snap.SecurityProblems = append(snap.SecurityProblems, facts.SecurityProblem{
				ID: s.SecurityProblemID, DisplayID: s.DisplayID, Title: s.Title, Status: s.Status, Muted: s.Muted,
				RiskLevel: s.RiskAssessment.RiskLevel, RiskScore: s.RiskAssessment.RiskScore, Exposure: s.RiskAssessment.Exposure,
				CVEs: s.CVEIDs, FirstSeen: ms(s.FirstSeenTimestamp), EntityIDs: s.AffectedEntities,
				Technology: s.Technology, PackageName: s.PackageName, Env: env})
		}
		return len(sps), err
	})
	track("oneagents", func() (int, error) {
		hs, err := cli.OneAgents(ctx)
		for _, h := range hs {
			a := facts.OneAgent{HostID: h.HostInfo.EntityID, HostName: h.HostInfo.DisplayName, MonitoringType: h.MonitoringType,
				AvailabilityState: h.AvailabilityState, Env: env}
			if h.AgentVersion != nil {
				a.Version = fmt.Sprintf("%d.%d.%d", h.AgentVersion.Major, h.AgentVersion.Minor, h.AgentVersion.Revision)
			}
			snap.OneAgents = append(snap.OneAgents, a)
		}
		return len(hs), err
	})
	for name, sel := range map[string]string{
		"cpu":    `builtin:host.cpu.usage:splitBy("dt.entity.host"):avg`,
		"memory": `builtin:host.mem.usage:splitBy("dt.entity.host"):avg`,
		"disk":   `builtin:host.disk.usedPct:splitBy("dt.entity.host"):max`,
	} {
		track("metrics:"+name, func() (int, error) {
			vals, err := cli.MetricByEntity(ctx, sel, `type("HOST"),tag("`+c.Cfg.Dynatrace.CriticalTag+`")`, "now-7d", "dt.entity.host")
			if snap.HostMetrics[name] == nil {
				snap.HostMetrics[name] = map[string]float64{}
			}
			for k, v := range vals {
				snap.HostMetrics[name][k] = v
			}
			return len(vals), err
		})
	}
	// The EOL catalogue is local; record it as available.
	st := snap.Source("eol_catalog")
	st.OK = true
}

func normEntity(e dt.Entity, env string) *facts.Entity {
	fe := &facts.Entity{ID: e.EntityID, Type: e.Type, Name: e.DisplayName, Env: env}
	for _, t := range e.Tags {
		fe.Tags = append(fe.Tags, facts.Tag{Key: t.Key, Value: t.Value})
	}
	str := func(k string) string {
		var s string
		if raw, ok := e.Properties[k]; ok {
			_ = json.Unmarshal(raw, &s)
		}
		return s
	}
	fe.OSType, fe.OSVersion, fe.HostGroup, fe.NetworkZone = str("osType"), str("osVersion"), str("hostGroupName"), str("networkZone")
	if raw, ok := e.Properties["softwareTechnologies"]; ok {
		var techs []facts.Technology
		if json.Unmarshal(raw, &techs) == nil {
			fe.Technologies = techs
		}
	}
	for _, h := range e.FromRel["runsOn"] {
		fe.Hosts = append(fe.Hosts, h.ID)
	}
	for _, h := range e.FromRel["runsOnHost"] {
		fe.Hosts = append(fe.Hosts, h.ID)
	}
	return fe
}

func normMaintenance(o dt.SettingsObject, env string) (facts.MaintenanceWindow, bool) {
	var v dt.MaintenanceWindowValue
	if err := json.Unmarshal(o.Value, &v); err != nil || !v.Enabled {
		return facts.MaintenanceWindow{}, false
	}
	if v.Schedule.ScheduleType != "ONCE" || v.Schedule.OnceRecurrence == nil {
		return facts.MaintenanceWindow{}, false
	}
	loc, err := time.LoadLocation(v.Schedule.OnceRecurrence.TimeZone)
	if err != nil {
		loc = time.UTC
	}
	const layout = "2006-01-02T15:04:05"
	s, err1 := time.ParseInLocation(layout, v.Schedule.OnceRecurrence.StartTime, loc)
	e, err2 := time.ParseInLocation(layout, v.Schedule.OnceRecurrence.EndTime, loc)
	if err1 != nil || err2 != nil {
		return facts.MaintenanceWindow{}, false
	}
	mw := facts.MaintenanceWindow{ID: o.ObjectID, Name: v.GeneralProperties.Name, Type: v.GeneralProperties.MaintenanceType,
		Start: s.UTC(), End: e.UTC(), Env: env, Global: len(v.Filters) == 0}
	for _, f := range v.Filters {
		if f.EntityID != "" {
			mw.EntityIDs = append(mw.EntityIDs, f.EntityID)
		}
		mw.Tags = append(mw.Tags, f.EntityTags...)
	}
	return mw, true
}

// buildSystems joins the critical-system register with Dynatrace tags.
func (c *Collector) buildSystems(snap *facts.Snapshot) {
	key, crit := c.Cfg.Dynatrace.SystemTagKey, c.Cfg.Dynatrace.CriticalTag
	for _, e := range snap.Entities {
		id := e.TagValue(key)
		if id == "" {
			continue
		}
		sys, ok := snap.Systems[id]
		if !ok {
			sys = &facts.System{ID: id, Name: id}
			snap.Systems[id] = sys
		}
		sys.EntityIDs = append(sys.EntityIDs, e.ID)
		if e.HasTag(crit) {
			sys.TaggedInDynatrace = true
		}
	}
	for _, r := range c.Cfg.Systems {
		sys, ok := snap.Systems[r.ID]
		if !ok {
			sys = &facts.System{ID: r.ID}
			snap.Systems[r.ID] = sys
		}
		sys.Name, sys.InRegister, sys.Critical = firstNonEmpty(r.Name, r.ID), true, r.Critical
		sys.RTOMinutes, sys.DowntimeBudgetMinutes, sys.Owner = r.RTOMinutes, r.DowntimeBudgetMinutes, r.Owner
	}
	for _, sys := range snap.Systems {
		// Conservative: a system tagged critical in Dynatrace but absent from the register is treated as critical.
		if !sys.InRegister && sys.TaggedInDynatrace {
			sys.Critical = true
		}
	}
	st := snap.Source("register")
	st.OK, st.Records = true, len(c.Cfg.Systems)
}
