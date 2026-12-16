// Package facts holds the normalised view of the estate that controls
// are evaluated against: one Snapshot per collection run.
package facts

import (
	"sort"
	"strings"
	"time"
)

// Tag is a normalised entity tag.
type Tag struct {
	Key   string `json:"key"`
	Value string `json:"value,omitempty"`
}

func (t Tag) String() string {
	if t.Value == "" {
		return t.Key
	}
	return t.Key + ":" + t.Value
}

// Technology is a detected software technology on a process group.
type Technology struct {
	Type    string `json:"type"`
	Edition string `json:"edition,omitempty"`
	Version string `json:"version"`
}

// Entity is a Dynatrace entity (host, process group, service, application).
type Entity struct {
	ID           string       `json:"id"`
	Type         string       `json:"type"`
	Name         string       `json:"name"`
	Env          string       `json:"env"`
	Tags         []Tag        `json:"tags,omitempty"`
	OSType       string       `json:"osType,omitempty"`
	OSVersion    string       `json:"osVersion,omitempty"`
	HostGroup    string       `json:"hostGroup,omitempty"`
	NetworkZone  string       `json:"networkZone,omitempty"`
	Technologies []Technology `json:"technologies,omitempty"`
	Hosts        []string     `json:"hosts,omitempty"` // process group → hosts it runs on
}

// HasTag reports whether the entity carries tag key (any value) or key:value.
func (e *Entity) HasTag(t string) bool {
	k, v, hasV := strings.Cut(t, ":")
	for _, x := range e.Tags {
		if x.Key == k && (!hasV || x.Value == v) {
			return true
		}
	}
	return false
}

// TagValue returns the value of the first tag with key k.
func (e *Entity) TagValue(k string) string {
	for _, x := range e.Tags {
		if x.Key == k {
			return x.Value
		}
	}
	return ""
}

// Problem is a Dynatrace problem.
type Problem struct {
	ID        string     `json:"id"`
	DisplayID string     `json:"displayId"`
	Title     string     `json:"title"`
	Severity  string     `json:"severity"` // AVAILABILITY, ERROR, PERFORMANCE, RESOURCE_CONTENTION, CUSTOM_ALERT
	Impact    string     `json:"impact"`
	Status    string     `json:"status"` // OPEN, CLOSED
	Start     time.Time  `json:"start"`
	End       *time.Time `json:"end,omitempty"`
	EntityIDs []string   `json:"entityIds"` // affected ∪ impacted
	RootCause string     `json:"rootCause,omitempty"`
	Env       string     `json:"env"`
}

// EndOr returns End, or t if the problem is still open.
func (p Problem) EndOr(t time.Time) time.Time {
	if p.End == nil {
		return t
	}
	return *p.End
}

// Event is a Dynatrace event (deployments, config changes, annotations).
type Event struct {
	ID         string            `json:"id"`
	Type       string            `json:"type"`
	Title      string            `json:"title"`
	Start      time.Time         `json:"start"`
	EntityID   string            `json:"entityId"`
	EntityName string            `json:"entityName"`
	Properties map[string]string `json:"properties,omitempty"`
	Env        string            `json:"env"`
}

// MaintenanceWindow is a planned maintenance window (ONCE schedules).
type MaintenanceWindow struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Type      string    `json:"type"` // PLANNED | UNPLANNED
	Start     time.Time `json:"start"`
	End       time.Time `json:"end"`
	EntityIDs []string  `json:"entityIds,omitempty"`
	Tags      []string  `json:"tags,omitempty"`
	Global    bool      `json:"global"` // no filters: applies to everything
	Env       string    `json:"env"`
}

// Applies reports whether the window covers entity e.
func (w MaintenanceWindow) Applies(e *Entity) bool {
	if w.Global {
		return true
	}
	for _, id := range w.EntityIDs {
		if id == e.ID {
			return true
		}
	}
	for _, t := range w.Tags {
		if e.HasTag(t) {
			return true
		}
	}
	return false
}

// SecurityProblem is a Dynatrace Application Security finding.
type SecurityProblem struct {
	ID          string    `json:"id"`
	DisplayID   string    `json:"displayId"`
	Title       string    `json:"title"`
	Status      string    `json:"status"` // OPEN, RESOLVED
	Muted       bool      `json:"muted"`
	RiskLevel   string    `json:"riskLevel"` // CRITICAL, HIGH, MEDIUM, LOW
	RiskScore   float64   `json:"riskScore"`
	Exposure    string    `json:"exposure,omitempty"`
	CVEs        []string  `json:"cves,omitempty"`
	FirstSeen   time.Time `json:"firstSeen"`
	EntityIDs   []string  `json:"entityIds"`
	Technology  string    `json:"technology,omitempty"`
	PackageName string    `json:"packageName,omitempty"`
	Env         string    `json:"env"`
}

// OneAgent is the agent state on one host.
type OneAgent struct {
	HostID            string `json:"hostId"`
	HostName          string `json:"hostName"`
	MonitoringType    string `json:"monitoringType"`    // FULL_STACK, INFRA_ONLY, DISCOVERY
	AvailabilityState string `json:"availabilityState"` // MONITORED, UNMONITORED, CRASHED, LOST, ...
	Version           string `json:"version"`           // 1.305.57
	Env               string `json:"env"`
}

// User is a Dynatrace (cluster) user.
type User struct {
	ID     string   `json:"id"`
	Email  string   `json:"email"`
	Name   string   `json:"name"`
	Groups []string `json:"groups"`
}

// Group is a Dynatrace user group.
type Group struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	ClusterAdmin bool   `json:"clusterAdmin"`
}

// SourceStatus records whether a source could be read.
type SourceStatus struct {
	Name        string   `json:"name"`
	OK          bool     `json:"ok"`
	Unavailable bool     `json:"unavailable"` // 401/403/404: not licensed / not permitted
	Error       string   `json:"error,omitempty"`
	Records     int      `json:"records"`
	EvidenceIDs []string `json:"evidenceIds,omitempty"`
}

// System is a critical system from the register, joined with its entities.
type System struct {
	ID                    string   `json:"id"`
	Name                  string   `json:"name"`
	Critical              bool     `json:"critical"`
	RTOMinutes            int      `json:"rtoMinutes,omitempty"`
	DowntimeBudgetMinutes int      `json:"downtimeBudgetMinutes,omitempty"`
	Owner                 string   `json:"owner,omitempty"`
	EntityIDs             []string `json:"entityIds"`
	InRegister            bool     `json:"inRegister"`
	TaggedInDynatrace     bool     `json:"taggedInDynatrace"`
}

// Snapshot is everything collected in one run.
type Snapshot struct {
	CollectedAt        time.Time                     `json:"collectedAt"`
	Entities           map[string]*Entity            `json:"entities"`
	Problems           []Problem                     `json:"problems"`
	Events             []Event                       `json:"events"`
	MaintenanceWindows []MaintenanceWindow           `json:"maintenanceWindows"`
	SecurityProblems   []SecurityProblem             `json:"securityProblems"`
	OneAgents          []OneAgent                    `json:"oneAgents"`
	HostMetrics        map[string]map[string]float64 `json:"hostMetrics"` // metric → hostID → value
	Users              []User                        `json:"users"`
	Groups             []Group                       `json:"groups"`
	Leavers            []string                      `json:"leavers"`
	Systems            map[string]*System            `json:"systems"`
	Sources            map[string]*SourceStatus      `json:"sources"`
	Environments       []string                      `json:"environments"`
}

// NewSnapshot returns an empty snapshot.
func NewSnapshot(at time.Time) *Snapshot {
	return &Snapshot{
		CollectedAt: at,
		Entities:    map[string]*Entity{},
		HostMetrics: map[string]map[string]float64{},
		Systems:     map[string]*System{},
		Sources:     map[string]*SourceStatus{},
	}
}

// Source returns (creating if needed) the status entry for a source.
func (s *Snapshot) Source(name string) *SourceStatus {
	st, ok := s.Sources[name]
	if !ok {
		st = &SourceStatus{Name: name}
		s.Sources[name] = st
	}
	return st
}

// SourceOK reports whether all named sources were read successfully.
func (s *Snapshot) SourceOK(names ...string) (bool, string) {
	for _, n := range names {
		st, ok := s.Sources[n]
		if !ok {
			return false, n + ": not collected"
		}
		if !st.OK {
			if st.Unavailable {
				return false, n + ": not available (licence or token scope)"
			}
			return false, n + ": " + st.Error
		}
	}
	return true, ""
}

// EvidenceFor returns the evidence IDs of the named sources.
func (s *Snapshot) EvidenceFor(names ...string) []string {
	var out []string
	for _, n := range names {
		if st, ok := s.Sources[n]; ok {
			out = append(out, st.EvidenceIDs...)
		}
	}
	return out
}

// CriticalSystems returns critical systems sorted by ID.
func (s *Snapshot) CriticalSystems() []*System {
	var out []*System
	for _, sys := range s.Systems {
		if sys.Critical {
			out = append(out, sys)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// SystemOf returns the system ID an entity belongs to ("" if none).
func (s *Snapshot) SystemOf(entityID string) string {
	for _, sys := range s.Systems {
		for _, id := range sys.EntityIDs {
			if id == entityID {
				return sys.ID
			}
		}
	}
	return ""
}

// EntitiesOfType returns the entities of one type belonging to a system, sorted.
func (s *Snapshot) EntitiesOfType(sys *System, typ string) []*Entity {
	var out []*Entity
	for _, id := range sys.EntityIDs {
		if e, ok := s.Entities[id]; ok && e.Type == typ {
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// CriticalHosts returns every host in a critical system, sorted by name.
func (s *Snapshot) CriticalHosts() []*Entity {
	seen := map[string]bool{}
	var out []*Entity
	for _, sys := range s.CriticalSystems() {
		for _, h := range s.EntitiesOfType(sys, "HOST") {
			if !seen[h.ID] {
				seen[h.ID] = true
				out = append(out, h)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
