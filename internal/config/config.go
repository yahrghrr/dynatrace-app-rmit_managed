// Package config loads kawal.yaml.
package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config is the top-level kawal.yaml document.
type Config struct {
	Listen     string          `yaml:"listen"`
	PublicURL  string          `yaml:"public_url"` // used in links pushed to Dynatrace
	DataDir    string          `yaml:"data_dir"`
	Schedule   Schedule        `yaml:"schedule"`
	Dynatrace  Dynatrace       `yaml:"dynatrace"`
	Systems    []System        `yaml:"systems"`
	Access     Access          `yaml:"access"`
	PolicyPack string          `yaml:"policy_pack"`
	EOLCatalog string          `yaml:"eol_catalog"`
	Evidence   Evidence        `yaml:"evidence"`
	API        API             `yaml:"api"`
	Hooks      Hooks           `yaml:"hooks"`
	Incidents  IncidentsConfig `yaml:"incidents"`
}

// Schedule controls how often the collection + evaluation cycle runs.
type Schedule struct {
	Interval   Duration `yaml:"interval"`
	RunOnStart bool     `yaml:"run_on_start"`
}

// Dynatrace describes the Managed clusters Kawal reads and the export target.
type Dynatrace struct {
	Clusters           []Cluster `yaml:"clusters"`
	RateLimitPerMinute int       `yaml:"rate_limit_per_minute"`
	CACertFile         string    `yaml:"ca_cert_file"`
	CriticalTag        string    `yaml:"critical_system_tag"`
	SystemTagKey       string    `yaml:"system_tag_key"`
	DatacentreTagKey   string    `yaml:"datacentre_tag_key"`
	Export             Export    `yaml:"export"`
}

// Cluster is one Dynatrace Managed cluster.
type Cluster struct {
	Name         string        `yaml:"name"`
	URL          string        `yaml:"url"`
	ClusterToken Secret        `yaml:"cluster_token"`
	Environments []Environment `yaml:"environments"`
}

// Environment is one environment inside a Managed cluster.
type Environment struct {
	ID    string `yaml:"id"`
	Name  string `yaml:"name"`
	Token Secret `yaml:"token"`
}

// Export configures pushing rmit.* metrics and events back into Dynatrace.
type Export struct {
	Enabled     bool   `yaml:"enabled"`
	URL         string `yaml:"url"`         // cluster URL
	Environment string `yaml:"environment"` // environment ID
	Token       Secret `yaml:"token"`       // ingest-only token
	Metrics     bool   `yaml:"metrics"`
	Events      bool   `yaml:"events"`
}

// System is an entry in the critical-system register (CMDB stand-in for v1).
type System struct {
	ID                    string `yaml:"id"`
	Name                  string `yaml:"name"`
	Critical              bool   `yaml:"critical"`
	RTOMinutes            int    `yaml:"rto_minutes"`
	DowntimeBudgetMinutes int    `yaml:"downtime_budget_minutes"`
	Owner                 string `yaml:"owner"`
}

// Access holds the IAM stand-in for the Dynatrace access review.
type Access struct {
	Leavers     []string `yaml:"leavers"`
	LeaversFile string   `yaml:"leavers_file"`
}

// Evidence configures the evidence vault.
type Evidence struct {
	Dir            string `yaml:"dir"`
	SigningKeyFile string `yaml:"signing_key_file"`
	NodeName       string `yaml:"node_name"`
}

// API configures Kawal's own REST API.
type API struct {
	Tokens        []APIToken `yaml:"tokens"`
	MetricsPublic bool       `yaml:"metrics_public"`
}

// APIToken is a bearer token with scopes.
type APIToken struct {
	Name   string   `yaml:"name"`
	Token  Secret   `yaml:"token"`
	Scopes []string `yaml:"scopes"`
}

// Hooks configures the Dynatrace problem-notification webhook receiver.
type Hooks struct {
	Token Secret `yaml:"token"`
}

// IncidentsConfig holds the incident-clock parameters.
type IncidentsConfig struct {
	// NotifyWithinMinutes is the regulator notification window. TBC by Compliance.
	NotifyWithinMinutes int    `yaml:"notify_within_minutes"`
	Institution         string `yaml:"institution"`
}

// Secret is a reference to a secret value: "env:NAME", "file:/path" or a
// literal (only acceptable for local development and the simulator).
// "vault:..." references are reserved for the Vault/CyberArk integration.
type Secret string

// Resolve returns the secret value.
func (s Secret) Resolve() (string, error) {
	v := string(s)
	switch {
	case v == "":
		return "", nil
	case strings.HasPrefix(v, "env:"):
		name := strings.TrimPrefix(v, "env:")
		val, ok := os.LookupEnv(name)
		if !ok {
			return "", fmt.Errorf("environment variable %s is not set", name)
		}
		return val, nil
	case strings.HasPrefix(v, "file:"):
		b, err := os.ReadFile(strings.TrimPrefix(v, "file:"))
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(b)), nil
	case strings.HasPrefix(v, "vault:"):
		return "", errors.New("vault: secret references are not supported in this version; use env: or file:")
	default:
		return v, nil
	}
}

// Duration is a time.Duration that unmarshals from "24h"-style strings.
type Duration time.Duration

// UnmarshalYAML implements yaml.Unmarshaler.
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	v, err := time.ParseDuration(n.Value)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

// Load reads and validates a config file. Relative paths are resolved
// against the config file's directory.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	base := filepath.Dir(path)
	c.applyDefaults(base)
	return &c, c.Validate()
}

func rel(base, p string) string {
	if p == "" || filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(base, p)
}

func (c *Config) applyDefaults(base string) {
	if c.Listen == "" {
		c.Listen = "127.0.0.1:8080"
	}
	if c.PublicURL == "" {
		c.PublicURL = "http://" + c.Listen
	}
	if c.DataDir == "" {
		c.DataDir = "data"
	}
	c.DataDir = rel(base, c.DataDir)
	if c.Schedule.Interval == 0 {
		c.Schedule.Interval = Duration(24 * time.Hour)
	}
	if c.Dynatrace.CriticalTag == "" {
		c.Dynatrace.CriticalTag = "rmit-critical"
	}
	if c.Dynatrace.SystemTagKey == "" {
		c.Dynatrace.SystemTagKey = "system"
	}
	if c.Dynatrace.DatacentreTagKey == "" {
		c.Dynatrace.DatacentreTagKey = "dc"
	}
	c.Dynatrace.CACertFile = rel(base, c.Dynatrace.CACertFile)
	if c.PolicyPack == "" {
		c.PolicyPack = "policy/rmit"
	}
	c.PolicyPack = rel(base, c.PolicyPack)
	if c.EOLCatalog == "" {
		c.EOLCatalog = "policy/eol/catalog.yaml"
	}
	c.EOLCatalog = rel(base, c.EOLCatalog)
	if c.Evidence.Dir == "" {
		c.Evidence.Dir = filepath.Join(c.DataDir, "evidence")
	} else {
		c.Evidence.Dir = rel(base, c.Evidence.Dir)
	}
	if c.Evidence.SigningKeyFile == "" {
		c.Evidence.SigningKeyFile = filepath.Join(c.DataDir, "signing.key")
	} else {
		c.Evidence.SigningKeyFile = rel(base, c.Evidence.SigningKeyFile)
	}
	if c.Evidence.NodeName == "" {
		h, _ := os.Hostname()
		c.Evidence.NodeName = h
	}
	c.Access.LeaversFile = rel(base, c.Access.LeaversFile)
	if c.Incidents.NotifyWithinMinutes == 0 {
		c.Incidents.NotifyWithinMinutes = 120
	}
	if c.Incidents.Institution == "" {
		c.Incidents.Institution = "Financial Institution"
	}
}

// Validate checks the config for obvious mistakes.
func (c *Config) Validate() error {
	var errs []error
	if len(c.Dynatrace.Clusters) == 0 {
		errs = append(errs, errors.New("dynatrace.clusters: at least one cluster is required"))
	}
	for i, cl := range c.Dynatrace.Clusters {
		if cl.URL == "" {
			errs = append(errs, fmt.Errorf("dynatrace.clusters[%d].url is required", i))
		}
		if len(cl.Environments) == 0 {
			errs = append(errs, fmt.Errorf("dynatrace.clusters[%d]: at least one environment is required", i))
		}
		for j, e := range cl.Environments {
			if e.ID == "" {
				errs = append(errs, fmt.Errorf("dynatrace.clusters[%d].environments[%d].id is required", i, j))
			}
		}
	}
	seen := map[string]bool{}
	for i, s := range c.Systems {
		if s.ID == "" {
			errs = append(errs, fmt.Errorf("systems[%d].id is required", i))
		}
		if seen[s.ID] {
			errs = append(errs, fmt.Errorf("systems[%d]: duplicate id %q", i, s.ID))
		}
		seen[s.ID] = true
	}
	for i, t := range c.API.Tokens {
		if t.Token == "" {
			errs = append(errs, fmt.Errorf("api.tokens[%d].token is required", i))
		}
	}
	if c.Dynatrace.Export.Enabled && (c.Dynatrace.Export.URL == "" || c.Dynatrace.Export.Environment == "") {
		errs = append(errs, errors.New("dynatrace.export: url and environment are required when enabled"))
	}
	return errors.Join(errs...)
}

// SystemByID returns the register entry for a system ID.
func (c *Config) SystemByID(id string) (System, bool) {
	for _, s := range c.Systems {
		if s.ID == id {
			return s, true
		}
	}
	return System{}, false
}

// LoadLeavers returns the leaver list (inline plus file, one identity per line).
func (c *Config) LoadLeavers() ([]string, error) {
	out := append([]string(nil), c.Access.Leavers...)
	if c.Access.LeaversFile != "" {
		b, err := os.ReadFile(c.Access.LeaversFile)
		if err != nil {
			return nil, err
		}
		for _, l := range strings.Split(string(b), "\n") {
			l = strings.TrimSpace(l)
			if l != "" && !strings.HasPrefix(l, "#") {
				out = append(out, l)
			}
		}
	}
	return out, nil
}
