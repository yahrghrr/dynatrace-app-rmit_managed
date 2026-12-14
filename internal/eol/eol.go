// Package eol is the offline end-of-life catalogue.
package eol

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Cycle is one release line of a product.
type Cycle struct {
	Cycle string `yaml:"cycle"`
	EOL   string `yaml:"eol"` // YYYY-MM-DD; empty = not announced
}

// Product is a catalogue entry.
type Product struct {
	Name string `yaml:"name"`
	// Match lists Dynatrace technology types (e.g. JAVA, NODE_JS) or OS
	// version prefixes (e.g. "Red Hat Enterprise Linux") for this product.
	Match []string `yaml:"match"`
	// CycleDepth: 1 = major ("17"), 2 = major.minor ("10.1").
	CycleDepth int     `yaml:"cycle_depth"`
	Cycles     []Cycle `yaml:"cycles"`
}

// Catalog is the whole catalogue.
type Catalog struct {
	Snapshot string    `yaml:"snapshot"` // date the catalogue was refreshed
	Source   string    `yaml:"source"`
	Products []Product `yaml:"products"`
}

// Load reads a catalogue YAML file.
func Load(path string) (*Catalog, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Catalog
	if err := yaml.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return &c, nil
}

// Result is a lookup outcome.
type Result struct {
	Known   bool
	Product string
	Cycle   string
	EOL     time.Time // zero if not announced
}

// Past reports whether the release is past EOL at t.
func (r Result) Past(t time.Time) bool { return r.Known && !r.EOL.IsZero() && !t.Before(r.EOL) }

var numRe = regexp.MustCompile(`\d+(?:\.\d+)*`)

// cycleOf extracts the release cycle from a version string.
// Java "1.8.0_202" is cycle "8".
func cycleOf(version string, depth int) string {
	m := numRe.FindString(version)
	if m == "" {
		return ""
	}
	parts := strings.Split(m, ".")
	if parts[0] == "1" && len(parts) > 1 && depth == 1 { // legacy Java 1.x scheme
		parts = parts[1:]
	}
	if depth < 1 {
		depth = 1
	}
	if len(parts) > depth {
		parts = parts[:depth]
	}
	return strings.Join(parts, ".")
}

// Lookup finds a technology (type + version) or OS string in the catalogue.
func (c *Catalog) Lookup(kind, version string) Result {
	for _, p := range c.Products {
		for _, m := range p.Match {
			// Technologies match on the exact type; OS strings match on prefix.
			if version != "" && !strings.EqualFold(m, kind) {
				continue
			}
			if version == "" && !strings.HasPrefix(strings.ToLower(kind), strings.ToLower(m)) {
				continue
			}
			v := version
			if v == "" {
				v = strings.TrimSpace(kind[len(m):])
			}
			cyc := cycleOf(v, p.CycleDepth)
			for _, cy := range p.Cycles {
				if cy.Cycle == cyc {
					r := Result{Known: true, Product: p.Name, Cycle: cyc}
					if cy.EOL != "" {
						if t, err := time.Parse("2006-01-02", cy.EOL); err == nil {
							r.EOL = t
						}
					}
					return r
				}
			}
			return Result{Product: p.Name, Cycle: cyc}
		}
	}
	return Result{}
}
