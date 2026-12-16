// Package controls loads the RMiT policy pack and evaluates controls
// against a facts.Snapshot.
package controls

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Control is one entry in the policy pack.
type Control struct {
	ID           string   `yaml:"id" json:"id"`
	Title        string   `yaml:"title" json:"title"`
	Description  string   `yaml:"description" json:"description,omitempty"`
	Domain       string   `yaml:"domain" json:"domain"`
	DomainName   string   `yaml:"domain_name" json:"domainName"`
	RMiTRef      string   `yaml:"rmit_ref" json:"rmitRef"`
	Severity     string   `yaml:"severity" json:"severity"`
	Check        string   `yaml:"check" json:"check"`
	Params       Params   `yaml:"params" json:"params,omitempty"`
	Enabled      *bool    `yaml:"enabled" json:"-"`
	Push         string   `yaml:"push_to_dynatrace" json:"pushToDynatrace,omitempty"` // event | none
	RaiseProblem bool     `yaml:"raise_problem" json:"raiseProblem,omitempty"`
	Sources      []string `yaml:"-" json:"sources"`
	File         string   `yaml:"-" json:"file"`
}

// IsEnabled reports whether the control should run.
func (c *Control) IsEnabled() bool { return c.Enabled == nil || *c.Enabled }

// Pack is a loaded policy pack.
type Pack struct {
	Dir      string
	Version  string // sha256 over all files, recorded with every evaluation
	Controls []*Control
}

// Get returns a control by ID.
func (p *Pack) Get(id string) *Control {
	for _, c := range p.Controls {
		if c.ID == id {
			return c
		}
	}
	return nil
}

var validSeverity = map[string]bool{"critical": true, "high": true, "medium": true, "low": true}

// LoadPack reads every *.yaml file in dir (one control per file).
func LoadPack(dir string) (*Pack, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	if len(files) == 0 {
		return nil, fmt.Errorf("policy pack %s: no *.yaml files", dir)
	}
	h := sha256.New()
	p := &Pack{Dir: dir}
	seen := map[string]bool{}
	var errs []string
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		h.Write([]byte(filepath.Base(f)))
		h.Write(b)
		var c Control
		dec := yaml.NewDecoder(strings.NewReader(string(b)))
		dec.KnownFields(true)
		if err := dec.Decode(&c); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", filepath.Base(f), err))
			continue
		}
		c.File = filepath.Base(f)
		chk, ok := checks[c.Check]
		switch {
		case c.ID == "":
			errs = append(errs, c.File+": id is required")
		case seen[c.ID]:
			errs = append(errs, c.File+": duplicate id "+c.ID)
		case !ok:
			errs = append(errs, fmt.Sprintf("%s: unknown check %q", c.File, c.Check))
		case !validSeverity[c.Severity]:
			errs = append(errs, fmt.Sprintf("%s: severity must be critical|high|medium|low", c.File))
		}
		if ok {
			c.Sources = chk.sources(&c)
		}
		seen[c.ID] = true
		p.Controls = append(p.Controls, &c)
	}
	if len(errs) > 0 {
		return nil, fmt.Errorf("policy pack %s:\n  %s", dir, strings.Join(errs, "\n  "))
	}
	p.Version = "sha256:" + hex.EncodeToString(h.Sum(nil))[:16]
	return p, nil
}

// Params are the control's tunable thresholds.
type Params map[string]any

// Float returns a numeric param.
func (p Params) Float(k string, def float64) float64 {
	switch v := p[k].(type) {
	case int:
		return float64(v)
	case float64:
		return v
	}
	return def
}

// Int returns an integer param.
func (p Params) Int(k string, def int) int { return int(p.Float(k, float64(def))) }

// String returns a string param.
func (p Params) String(k, def string) string {
	if v, ok := p[k].(string); ok {
		return v
	}
	return def
}

// Strings returns a string-list param.
func (p Params) Strings(k string, def []string) []string {
	v, ok := p[k].([]any)
	if !ok {
		return def
	}
	var out []string
	for _, x := range v {
		out = append(out, fmt.Sprint(x))
	}
	return out
}

// FloatMap returns a map param (e.g. SLA days per risk level).
func (p Params) FloatMap(k string) map[string]float64 {
	out := map[string]float64{}
	m, ok := p[k].(map[string]any)
	if !ok {
		return out
	}
	for kk, v := range m {
		switch n := v.(type) {
		case int:
			out[strings.ToUpper(kk)] = float64(n)
		case float64:
			out[strings.ToUpper(kk)] = n
		}
	}
	return out
}

// Days returns a duration param given in days.
func (p Params) Days(k string, def int) time.Duration {
	return time.Duration(p.Int(k, def)) * 24 * time.Hour
}
