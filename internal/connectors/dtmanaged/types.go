package dtmanaged

import "encoding/json"

// Wire types for the subset of the Dynatrace Managed APIs Kawal reads.
// Only the fields Kawal uses are declared; unknown fields are ignored.

// Tag is a Dynatrace entity tag.
type Tag struct {
	Context              string `json:"context"`
	Key                  string `json:"key"`
	Value                string `json:"value,omitempty"`
	StringRepresentation string `json:"stringRepresentation"`
}

// Entity is an entry from /api/v2/entities.
type Entity struct {
	EntityID    string                     `json:"entityId"`
	Type        string                     `json:"type"`
	DisplayName string                     `json:"displayName"`
	FirstSeen   int64                      `json:"firstSeenTms"`
	LastSeen    int64                      `json:"lastSeenTms"`
	Properties  map[string]json.RawMessage `json:"properties"`
	Tags        []Tag                      `json:"tags"`
	FromRel     map[string][]EntityID      `json:"fromRelationships"`
	ToRel       map[string][]EntityID      `json:"toRelationships"`
}

// EntityID is {id,type} as used in relationships and problems.
type EntityID struct {
	ID   string `json:"id"`
	Type string `json:"type"`
}

type entitiesPage struct {
	TotalCount  int      `json:"totalCount"`
	PageSize    int      `json:"pageSize"`
	NextPageKey string   `json:"nextPageKey"`
	Entities    []Entity `json:"entities"`
}

// EntityStub is {entityId:{id,type}, name} as used in problems and events.
type EntityStub struct {
	EntityID EntityID `json:"entityId"`
	Name     string   `json:"name"`
}

// Problem is an entry from /api/v2/problems.
type Problem struct {
	ProblemID        string       `json:"problemId"`
	DisplayID        string       `json:"displayId"`
	Title            string       `json:"title"`
	ImpactLevel      string       `json:"impactLevel"`
	SeverityLevel    string       `json:"severityLevel"`
	Status           string       `json:"status"`
	StartTime        int64        `json:"startTime"`
	EndTime          int64        `json:"endTime"` // -1 while open
	AffectedEntities []EntityStub `json:"affectedEntities"`
	ImpactedEntities []EntityStub `json:"impactedEntities"`
	RootCauseEntity  *EntityStub  `json:"rootCauseEntity"`
	EntityTags       []Tag        `json:"entityTags"`
}

type problemsPage struct {
	TotalCount  int       `json:"totalCount"`
	NextPageKey string    `json:"nextPageKey"`
	Problems    []Problem `json:"problems"`
}

// Event is an entry from /api/v2/events.
type Event struct {
	EventID    string          `json:"eventId"`
	StartTime  int64           `json:"startTime"`
	EndTime    int64           `json:"endTime"`
	EventType  string          `json:"eventType"`
	Title      string          `json:"title"`
	EntityID   EntityStub      `json:"entityId"`
	Properties []EventProperty `json:"properties"`
	Status     string          `json:"status"`
}

// EventProperty is a key/value pair on an event.
type EventProperty struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type eventsPage struct {
	TotalCount  int     `json:"totalCount"`
	NextPageKey string  `json:"nextPageKey"`
	Events      []Event `json:"events"`
}

// MetricSeries is one series from /api/v2/metrics/query.
type MetricSeries struct {
	Dimensions   []string          `json:"dimensions"`
	DimensionMap map[string]string `json:"dimensionMap"`
	Timestamps   []int64           `json:"timestamps"`
	Values       []*float64        `json:"values"`
}

type metricsResult struct {
	MetricID string         `json:"metricId"`
	Data     []MetricSeries `json:"data"`
}

type metricsPage struct {
	TotalCount  int             `json:"totalCount"`
	NextPageKey string          `json:"nextPageKey"`
	Resolution  string          `json:"resolution"`
	Result      []metricsResult `json:"result"`
}

// RiskAssessment is the Davis security risk assessment.
type RiskAssessment struct {
	RiskLevel     string  `json:"riskLevel"`
	RiskScore     float64 `json:"riskScore"`
	BaseRiskScore float64 `json:"baseRiskScore"`
	Exposure      string  `json:"exposure"`
	DataAssets    string  `json:"dataAssets"`
}

// SecurityProblem is an entry from /api/v2/securityProblems.
type SecurityProblem struct {
	SecurityProblemID       string         `json:"securityProblemId"`
	DisplayID               string         `json:"displayId"`
	Status                  string         `json:"status"`
	Muted                   bool           `json:"muted"`
	VulnerabilityType       string         `json:"vulnerabilityType"`
	Technology              string         `json:"technology"`
	ExternalVulnerabilityID string         `json:"externalVulnerabilityId"`
	Title                   string         `json:"title"`
	PackageName             string         `json:"packageName"`
	FirstSeenTimestamp      int64          `json:"firstSeenTimestamp"`
	LastUpdatedTimestamp    int64          `json:"lastUpdatedTimestamp"`
	RiskAssessment          RiskAssessment `json:"riskAssessment"`
	CVEIDs                  []string       `json:"cveIds"`
	AffectedEntities        []string       `json:"affectedEntities"`
}

type securityProblemsPage struct {
	TotalCount       int               `json:"totalCount"`
	NextPageKey      string            `json:"nextPageKey"`
	SecurityProblems []SecurityProblem `json:"securityProblems"`
}

// OneAgentHost is an entry from /api/v1/oneagents.
type OneAgentHost struct {
	HostInfo struct {
		EntityID    string `json:"entityId"`
		DisplayName string `json:"displayName"`
	} `json:"hostInfo"`
	MonitoringType    string `json:"monitoringType"`
	AvailabilityState string `json:"availabilityState"`
	AgentVersion      *struct {
		Major     int    `json:"major"`
		Minor     int    `json:"minor"`
		Revision  int    `json:"revision"`
		Timestamp string `json:"timestamp"`
	} `json:"agentVersion"`
	MonitoringEnabled bool `json:"monitoringEnabled"`
}

type oneAgentsPage struct {
	Hosts       []OneAgentHost `json:"hosts"`
	NextPageKey string         `json:"nextPageKey"`
}

// SettingsObject is an entry from /api/v2/settings/objects.
type SettingsObject struct {
	ObjectID string          `json:"objectId"`
	SchemaID string          `json:"schemaId"`
	Scope    string          `json:"scope"`
	Value    json.RawMessage `json:"value"`
}

type settingsPage struct {
	Items       []SettingsObject `json:"items"`
	TotalCount  int              `json:"totalCount"`
	NextPageKey string           `json:"nextPageKey"`
}

// MaintenanceWindowValue is the value of a builtin:alerting.maintenance-window object.
type MaintenanceWindowValue struct {
	Enabled           bool `json:"enabled"`
	GeneralProperties struct {
		Name            string `json:"name"`
		Description     string `json:"description"`
		MaintenanceType string `json:"maintenanceType"` // PLANNED | UNPLANNED
		Suppression     string `json:"suppression"`
	} `json:"generalProperties"`
	Schedule struct {
		ScheduleType   string `json:"scheduleType"` // ONCE | DAILY | WEEKLY | MONTHLY
		OnceRecurrence *struct {
			StartTime string `json:"startTime"` // 2026-03-01T01:00:00
			EndTime   string `json:"endTime"`
			TimeZone  string `json:"timeZone"`
		} `json:"onceRecurrence"`
	} `json:"schedule"`
	Filters []struct {
		EntityType      string   `json:"entityType"`
		EntityID        string   `json:"entityId"`
		EntityTags      []string `json:"entityTags"`
		ManagementZones []string `json:"managementZones"`
	} `json:"filters"`
}

// ClusterUser is an entry from the Cluster API /api/v1.0/onpremise/users.
type ClusterUser struct {
	ID        string   `json:"id"`
	Email     string   `json:"email"`
	FirstName string   `json:"firstName"`
	LastName  string   `json:"lastName"`
	Groups    []string `json:"groups"`
}

// ClusterGroup is an entry from the Cluster API /api/v1.0/onpremise/groups.
type ClusterGroup struct {
	ID                   string `json:"id"`
	Name                 string `json:"name"`
	IsClusterAdminGroup  bool   `json:"isClusterAdminGroup"`
	HasAccessAccountRole bool   `json:"hasAccessAccountRole"`
}
