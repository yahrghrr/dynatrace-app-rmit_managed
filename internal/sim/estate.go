// Package sim is a Dynatrace Managed simulator: it serves the subset of
// the Environment v1/v2, Settings 2.0, Cluster and ingest APIs that Kawal
// uses, over a deterministic fictional bank estate. It lets Kawal be built,
// demonstrated and tested without a Managed cluster.
//
// The estate is designed so every control in the RMiT pack has a known,
// mixed outcome (see docs/SIMULATOR.md).
package sim

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// EnvID is the simulated PROD environment ID.
const EnvID = "3f1b6a0e-5c8d-4c1e-9b2a-7d0e4f6a1c22"

// Default tokens accepted by the simulator.
const (
	ReadToken    = "dt0c01.SIMREAD.kawal-read-only"
	IngestToken  = "dt0c01.SIMINGEST.kawal-ingest-only"
	ClusterToken = "dt0c01.SIMCLUSTER.kawal-cluster-read"
)

// Entity in the simulated estate.
type Entity struct {
	ID          string
	Type        string
	Name        string
	Tags        []string // "key" or "key:value"
	Properties  map[string]any
	RunsOnHosts []string
	FirstSeen   time.Time
}

// Problem in the simulated estate.
type Problem struct {
	ID        string
	DisplayID string
	Title     string
	Severity  string
	Impact    string
	Start     time.Time
	End       *time.Time
	Entities  []string
}

// Event in the simulated estate.
type Event struct {
	ID         string
	Type       string
	Title      string
	Start      time.Time
	EntityID   string
	Properties map[string]string
}

// MaintenanceWindow (ONCE schedule).
type MaintenanceWindow struct {
	ID         string
	Name       string
	Type       string
	Start, End time.Time
	EntityIDs  []string
	Tags       []string
}

// SecurityProblem in the simulated estate.
type SecurityProblem struct {
	ID, DisplayID, Title, Status, Risk, Technology, Package, Exposure string
	Score                                                             float64
	Muted                                                             bool
	CVEs                                                              []string
	FirstSeen                                                         time.Time
	Entities                                                          []string
}

// Agent is a OneAgent record.
type Agent struct {
	HostID, Mode, State, Version string
}

// User / Group for the Cluster API.
type User struct {
	ID, Email, First, Last string
	Groups                 []string
}

// Group is a Dynatrace user group.
type Group struct {
	ID, Name string
	Admin    bool
}

// Estate is the whole simulated tenant.
type Estate struct {
	Now                time.Time
	Entities           []*Entity
	Problems           []*Problem
	Events             []*Event
	MaintenanceWindows []*MaintenanceWindow
	SecurityProblems   []*SecurityProblem
	Agents             []*Agent
	Metrics            map[string]map[string]float64 // builtin metric key → host ID → value
	Users              []*User
	Groups             []*Group
	byName             map[string]*Entity
	seq                int
}

// ID builds a Dynatrace-style entity ID from a type and a name.
func ID(typ, name string) string {
	h := sha256.Sum256([]byte(typ + "/" + name))
	return typ + "-" + strings.ToUpper(hex.EncodeToString(h[:8]))
}

// Entity returns the entity with display name n.
func (e *Estate) Entity(n string) *Entity { return e.byName[n] }

func (e *Estate) add(typ, name string, tags []string, props map[string]any, hosts ...string) *Entity {
	en := &Entity{ID: ID(typ, name), Type: typ, Name: name, Tags: tags, Properties: props, FirstSeen: e.Now.AddDate(-2, 0, 0)}
	for _, h := range hosts {
		en.RunsOnHosts = append(en.RunsOnHosts, e.byName[h].ID)
	}
	e.Entities = append(e.Entities, en)
	e.byName[name] = en
	return en
}

func tags(system string, critical bool, extra ...string) []string {
	t := []string{"system:" + system, "env:prod"}
	if critical {
		t = append(t, "rmit-critical")
	}
	return append(t, extra...)
}

func (e *Estate) host(name, system, dc, osType, osVersion string, critical bool) {
	e.add("HOST", name, tags(system, critical, "dc:"+dc), map[string]any{
		"osType": osType, "osVersion": osVersion, "hostGroupName": system + "-prod",
		"networkZone": strings.ToLower(dc), "monitoringMode": "FULL_STACK", "state": "RUNNING",
	})
}

func tech(pairs ...string) []map[string]string {
	var out []map[string]string
	for i := 0; i+1 < len(pairs); i += 2 {
		out = append(out, map[string]string{"type": pairs[i], "version": pairs[i+1]})
	}
	return out
}

func (e *Estate) pg(name, system string, critical bool, technologies []map[string]string, hosts ...string) {
	e.add("PROCESS_GROUP", name, tags(system, critical), map[string]any{"softwareTechnologies": technologies}, hosts...)
}

func (e *Estate) problem(title, severity string, ago, minutes time.Duration, entities ...string) *Problem {
	e.seq++
	start := e.Now.Add(-ago)
	p := &Problem{
		ID:        fmt.Sprintf("-%019d_%d", int64(e.seq)*1234567, start.UnixMilli()),
		DisplayID: fmt.Sprintf("P-%d", 2600000+e.seq*13),
		Title:     title, Severity: severity, Impact: "SERVICES", Start: start,
	}
	if minutes > 0 {
		end := start.Add(minutes)
		p.End = &end
	}
	for _, n := range entities {
		p.Entities = append(p.Entities, e.byName[n].ID)
	}
	e.Problems = append(e.Problems, p)
	return p
}

func (e *Estate) deploy(entity, title string, ago time.Duration, ticket string) {
	e.seq++
	props := map[string]string{"deploymentName": title, "deploymentVersion": fmt.Sprintf("2026.%d", e.seq), "source": "jenkins"}
	if ticket != "" {
		props["change.ticket"] = ticket
	}
	e.Events = append(e.Events, &Event{
		ID: fmt.Sprintf("%d_%d", 5000+e.seq, e.Now.Add(-ago).UnixMilli()), Type: "CUSTOM_DEPLOYMENT", Title: title,
		Start: e.Now.Add(-ago), EntityID: e.byName[entity].ID, Properties: props,
	})
}

const day = 24 * time.Hour

// NewEstate builds the deterministic demo estate relative to now.
func NewEstate(now time.Time) *Estate {
	now = now.UTC().Truncate(time.Minute)
	e := &Estate{Now: now, byName: map[string]*Entity{}, Metrics: map[string]map[string]float64{}}

	// --- Internet Banking: two DCs, mostly healthy, downtime budget at ~79% (warn).
	e.host("ib-web-01", "ibanking", "DC1", "LINUX", "Red Hat Enterprise Linux 9.4 (Plow)", true)
	e.host("ib-web-02", "ibanking", "DC2", "LINUX", "Red Hat Enterprise Linux 9.4 (Plow)", true)
	e.host("ib-app-01", "ibanking", "DC1", "LINUX", "Red Hat Enterprise Linux 8.10 (Ootpa)", true)
	e.host("ib-app-02", "ibanking", "DC2", "LINUX", "Red Hat Enterprise Linux 8.10 (Ootpa)", true)
	e.pg("ib-tomcat", "ibanking", true, tech("JAVA", "21.0.5", "APACHE_TOMCAT", "10.1.31"), "ib-app-01", "ib-app-02")
	e.pg("ib-nginx", "ibanking", true, tech("NGINX", "1.26.2"), "ib-web-01", "ib-web-02")
	e.add("SERVICE", "ibanking-frontend", tags("ibanking", true), map[string]any{"serviceType": "WEB_REQUEST"})

	// --- Core Banking: single DC, EOL Java 8 + RHEL 7, over budget, RTO breach.
	e.host("core-db-01", "core", "DC1", "LINUX", "Red Hat Enterprise Linux 8.10 (Ootpa)", true)
	e.host("core-db-02", "core", "DC1", "LINUX", "Red Hat Enterprise Linux 8.10 (Ootpa)", true)
	e.host("core-app-01", "core", "DC1", "LINUX", "Red Hat Enterprise Linux 7.9 (Maipo)", true)
	e.pg("core-ledger", "core", true, tech("JAVA", "1.8.0_202"), "core-app-01")
	e.pg("core-oracle", "core", true, tech("ORACLE_DB", "19.21"), "core-db-01", "core-db-02")
	e.add("SERVICE", "core-ledger-api", tags("core", true), map[string]any{"serviceType": "WEB_SERVICE"})

	// --- Payments: Node.js 16 (EOL), one host infra-only, change failure.
	e.host("pay-01", "payments", "DC1", "LINUX", "Red Hat Enterprise Linux 9.4 (Plow)", true)
	e.host("pay-02", "payments", "DC2", "LINUX", "Red Hat Enterprise Linux 9.4 (Plow)", true)
	e.pg("pay-gateway", "payments", true, tech("NODE_JS", "16.20.2"), "pay-01", "pay-02")
	e.add("SERVICE", "payment-gateway-api", tags("payments", true), map[string]any{"serviceType": "WEB_REQUEST"})

	// --- Mobile Banking: healthy apart from CPU saturation on one node.
	e.host("mb-01", "mobile", "DC1", "WINDOWS", "Windows Server 2022 Datacenter", true)
	e.host("mb-02", "mobile", "DC2", "WINDOWS", "Windows Server 2022 Datacenter", true)
	e.pg("mb-api", "mobile", true, tech("DOTNET", "10.0.1"), "mb-01", "mb-02")

	// --- Treasury: tagged critical in Dynatrace but not in the register (governance warn).
	e.host("trs-01", "treasury", "DC1", "LINUX", "Red Hat Enterprise Linux 9.4 (Plow)", true)
	e.host("trs-02", "treasury", "DC2", "LINUX", "Red Hat Enterprise Linux 9.4 (Plow)", true)
	e.pg("trs-engine", "treasury", true, tech("JAVA", "21.0.5"), "trs-01", "trs-02")

	// --- HR portal: not critical; its EOL software and outage must be ignored.
	e.host("hr-01", "hrportal", "DC1", "LINUX", "Red Hat Enterprise Linux 7.9 (Maipo)", false)
	e.pg("hr-app", "hrportal", false, tech("JAVA", "1.8.0_202"), "hr-01")

	// Problems (rolling 12 months).
	e.problem("Internet Banking login unavailable", "AVAILABILITY", 200*day, 110*time.Minute, "ibanking-frontend", "ib-app-01")
	e.problem("Web tier connectivity lost", "AVAILABILITY", 40*day, 80*time.Minute, "ib-web-01")
	planned := e.problem("Internet Banking unavailable (upgrade)", "AVAILABILITY", 90*day, 120*time.Minute, "ibanking-frontend")
	e.problem("Response time degradation", "PERFORMANCE", 10*day, 30*time.Minute, "ibanking-frontend")
	e.problem("Core ledger database unavailable", "AVAILABILITY", 120*day, 300*time.Minute, "core-db-01", "core-ledger-api")
	e.problem("Core ledger JVM crash", "AVAILABILITY", 15*day, 45*time.Minute, "core-app-01")
	e.problem("Payment gateway unavailable", "AVAILABILITY", 60*day, 25*time.Minute, "pay-01")
	e.problem("Failure rate increase on payment-gateway-api", "ERROR", 3*day-time.Hour, 40*time.Minute, "payment-gateway-api", "pay-gateway")
	e.problem("CPU saturation", "RESOURCE_CONTENTION", 2*time.Hour, 0, "mb-02")
	e.problem("HR portal down", "AVAILABILITY", 30*day, 600*time.Minute, "hr-01")

	// Planned maintenance windows.
	e.MaintenanceWindows = append(e.MaintenanceWindows,
		&MaintenanceWindow{ID: "mw-ib-upgrade", Name: "Internet Banking platform upgrade", Type: "PLANNED",
			Start: planned.Start.Add(-30 * time.Minute), End: planned.End.Add(30 * time.Minute), Tags: []string{"system:ibanking"}},
		&MaintenanceWindow{ID: "mw-core-patch", Name: "Core DB patching", Type: "PLANNED",
			Start: now.Add(-20 * day), End: now.Add(-20*day + 3*time.Hour), EntityIDs: []string{e.byName["core-db-01"].ID}},
	)

	// Deployments (last 30 days).
	e.deploy("ib-tomcat", "ibanking release 2026.11.1", 20*day, "CHG0031001")
	e.deploy("ib-tomcat", "ibanking release 2026.12.1", 6*day, "CHG0031077")
	e.deploy("core-ledger", "core-ledger hotfix", 8*day, "")
	e.deploy("core-ledger", "core-ledger config change", 25*day, "TBD")
	e.deploy("pay-gateway", "payments release 4.2.0", 12*day, "CHG0031050")
	e.deploy("pay-gateway", "payments release 4.3.0", 3*day, "CHG0031102")
	e.deploy("mb-api", "mobile api 7.1", 9*day, "CHG0031088")
	e.Events = append(e.Events, &Event{ID: "9001_dr", Type: "CUSTOM_ANNOTATION", Title: "DR test: core banking failover",
		Start: now.Add(-45 * day), EntityID: e.byName["core-ledger"].ID, Properties: map[string]string{"annotationType": "DR test"}})

	// Application Security.
	e.SecurityProblems = []*SecurityProblem{
		{ID: "SP-1001", DisplayID: "S-1001", Title: "Remote code execution in log4j-core", Status: "OPEN", Risk: "CRITICAL", Score: 10, Technology: "JAVA", Package: "org.apache.logging.log4j:log4j-core", Exposure: "PUBLIC_NETWORK", CVEs: []string{"CVE-2021-44228"}, FirstSeen: now.Add(-20 * day), Entities: []string{e.byName["core-ledger"].ID}},
		{ID: "SP-1002", DisplayID: "S-1002", Title: "Path traversal in spring-webmvc", Status: "OPEN", Risk: "HIGH", Score: 7.5, Technology: "JAVA", Package: "org.springframework:spring-webmvc", Exposure: "PUBLIC_NETWORK", CVEs: []string{"CVE-2024-38816"}, FirstSeen: now.Add(-25 * day), Entities: []string{e.byName["ib-tomcat"].ID}},
		{ID: "SP-1003", DisplayID: "S-1003", Title: "HTTP/2 rapid reset", Status: "RESOLVED", Risk: "CRITICAL", Score: 9.1, Technology: "NODE_JS", Package: "nghttp2", Exposure: "PUBLIC_NETWORK", CVEs: []string{"CVE-2023-44487"}, FirstSeen: now.Add(-80 * day), Entities: []string{e.byName["pay-gateway"].ID}},
		{ID: "SP-1004", DisplayID: "S-1004", Title: "Prototype pollution in a dev dependency", Status: "OPEN", Risk: "HIGH", Score: 7.1, Technology: "NODE_JS", Package: "minimist", Muted: true, CVEs: []string{"CVE-2021-44906"}, FirstSeen: now.Add(-100 * day), Entities: []string{e.byName["pay-gateway"].ID}},
		{ID: "SP-1005", DisplayID: "S-1005", Title: "Denial of service in System.Text.Json", Status: "OPEN", Risk: "MEDIUM", Score: 5.3, Technology: "DOTNET", Package: "System.Text.Json", Exposure: "NOT_DETECTED", CVEs: []string{"CVE-2024-30105"}, FirstSeen: now.Add(-10 * day), Entities: []string{e.byName["mb-api"].ID}},
		{ID: "SP-1006", DisplayID: "S-1006", Title: "Deserialization in commons-collections", Status: "OPEN", Risk: "CRITICAL", Score: 9.8, Technology: "JAVA", Package: "commons-collections", CVEs: []string{"CVE-2015-7501"}, FirstSeen: now.Add(-300 * day), Entities: []string{e.byName["hr-app"].ID}},
	}

	// OneAgents.
	for _, en := range e.Entities {
		if en.Type != "HOST" {
			continue
		}
		a := &Agent{HostID: en.ID, Mode: "FULL_STACK", State: "MONITORED", Version: "1.305.57.20241119-120022"}
		switch en.Name {
		case "pay-02":
			a.Mode = "INFRA_ONLY"
		case "core-app-01":
			a.State = "LOST"
		case "core-db-02":
			a.Version = "1.271.103.20230712-080211"
		}
		e.Agents = append(e.Agents, a)
	}

	// Host metrics (7-day averages, %).
	cpu := map[string]float64{"ib-app-01": 82.4, "mb-02": 93.1}
	mem := map[string]float64{"core-db-01": 86.0}
	disk := map[string]float64{"core-db-01": 91.5, "pay-01": 81.0}
	e.Metrics["builtin:host.cpu.usage"] = map[string]float64{}
	e.Metrics["builtin:host.mem.usage"] = map[string]float64{}
	e.Metrics["builtin:host.disk.usedPct"] = map[string]float64{}
	for i, en := range e.Entities {
		if en.Type != "HOST" || en.Name == "core-app-01" { // lost agent → no data
			continue
		}
		base := float64(30 + (i*7)%25)
		e.Metrics["builtin:host.cpu.usage"][en.ID] = pick(cpu, en.Name, base)
		e.Metrics["builtin:host.mem.usage"][en.ID] = pick(mem, en.Name, base+15)
		e.Metrics["builtin:host.disk.usedPct"][en.ID] = pick(disk, en.Name, base+10)
	}

	// Dynatrace users and groups (Cluster API).
	e.Groups = []*Group{
		{ID: "grp-cluster-admins", Name: "Cluster Admins", Admin: true},
		{ID: "grp-ops", Name: "Operations"},
		{ID: "grp-audit", Name: "Internal Audit (read-only)"},
	}
	e.Users = []*User{
		{ID: "aisyah", Email: "aisyah@bank.example", First: "Aisyah", Last: "Rahman", Groups: []string{"grp-cluster-admins"}},
		{ID: "ravi", Email: "ravi@bank.example", First: "Ravi", Last: "Kumar", Groups: []string{"grp-cluster-admins", "grp-ops"}},
		{ID: "meiling", Email: "meiling@bank.example", First: "Mei Ling", Last: "Tan", Groups: []string{"grp-cluster-admins"}},
		{ID: "daniel", Email: "daniel@bank.example", First: "Daniel", Last: "Lee", Groups: []string{"grp-cluster-admins"}},
		{ID: "farid", Email: "farid@bank.example", First: "Farid", Last: "Ismail", Groups: []string{"grp-ops"}},
		{ID: "former.staff", Email: "former.staff@bank.example", First: "Former", Last: "Staff", Groups: []string{"grp-ops"}},
		{ID: "auditor1", Email: "auditor1@bank.example", First: "Nurul", Last: "Huda", Groups: []string{"grp-audit"}},
	}
	return e
}

func pick(m map[string]float64, k string, def float64) float64 {
	if v, ok := m[k]; ok {
		return v
	}
	return def
}

// entityJSON renders an entity as /api/v2/entities returns it.
func (e *Estate) entityJSON(en *Entity, withProps, withTags bool) map[string]any {
	out := map[string]any{"entityId": en.ID, "type": en.Type, "displayName": en.Name,
		"firstSeenTms": en.FirstSeen.UnixMilli(), "lastSeenTms": e.Now.UnixMilli()}
	if withProps {
		props := map[string]any{}
		for k, v := range en.Properties {
			props[k] = v
		}
		out["properties"] = props
	}
	if withTags {
		var ts []map[string]string
		for _, t := range en.Tags {
			k, v, _ := strings.Cut(t, ":")
			m := map[string]string{"context": "CONTEXTLESS", "key": k, "stringRepresentation": t}
			if v != "" {
				m["value"] = v
			}
			ts = append(ts, m)
		}
		out["tags"] = ts
	}
	if len(en.RunsOnHosts) > 0 {
		var rel []map[string]string
		for _, h := range en.RunsOnHosts {
			rel = append(rel, map[string]string{"id": h, "type": "HOST"})
		}
		out["fromRelationships"] = map[string]any{"runsOn": rel}
	}
	return out
}

func (e *Estate) stub(id string) map[string]any {
	for _, en := range e.Entities {
		if en.ID == id {
			return map[string]any{"entityId": map[string]string{"id": en.ID, "type": en.Type}, "name": en.Name}
		}
	}
	return map[string]any{"entityId": map[string]string{"id": id, "type": strings.SplitN(id, "-", 2)[0]}, "name": id}
}

func (e *Estate) problemJSON(p *Problem) map[string]any {
	status, end := "OPEN", int64(-1)
	if p.End != nil {
		status, end = "CLOSED", p.End.UnixMilli()
	}
	var ents []map[string]any
	var tagSet []map[string]string
	seen := map[string]bool{}
	for _, id := range p.Entities {
		ents = append(ents, e.stub(id))
		for _, en := range e.Entities {
			if en.ID == id {
				for _, t := range en.Tags {
					if !seen[t] {
						seen[t] = true
						k, v, _ := strings.Cut(t, ":")
						tagSet = append(tagSet, map[string]string{"context": "CONTEXTLESS", "key": k, "value": v, "stringRepresentation": t})
					}
				}
			}
		}
	}
	out := map[string]any{
		"problemId": p.ID, "displayId": p.DisplayID, "title": p.Title, "impactLevel": p.Impact,
		"severityLevel": p.Severity, "status": status, "startTime": p.Start.UnixMilli(), "endTime": end,
		"affectedEntities": ents, "impactedEntities": ents, "entityTags": tagSet,
	}
	if len(ents) > 0 {
		out["rootCauseEntity"] = ents[0]
	}
	return out
}

func (e *Estate) maintenanceJSON(w *MaintenanceWindow) json.RawMessage {
	const layout = "2006-01-02T15:04:05"
	kl := time.FixedZone("MYT", 8*3600) // Asia/Kuala_Lumpur
	var filters []map[string]any
	for _, id := range w.EntityIDs {
		filters = append(filters, map[string]any{"entityId": id, "entityTags": []string{}, "managementZones": []string{}})
	}
	if len(w.Tags) > 0 {
		filters = append(filters, map[string]any{"entityTags": w.Tags, "managementZones": []string{}})
	}
	v := map[string]any{
		"enabled": true,
		"generalProperties": map[string]any{"name": w.Name, "description": "", "maintenanceType": w.Type,
			"suppression": "DETECT_PROBLEMS_DONT_ALERT", "disableSyntheticMonitorExecution": false},
		"schedule": map[string]any{"scheduleType": "ONCE", "onceRecurrence": map[string]string{
			"startTime": w.Start.In(kl).Format(layout), "endTime": w.End.In(kl).Format(layout), "timeZone": "Asia/Kuala_Lumpur"}},
		"filters": filters,
	}
	b, _ := json.Marshal(v)
	return b
}
