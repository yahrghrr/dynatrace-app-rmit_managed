package eol

import (
	"path/filepath"
	"testing"
	"time"
)

func TestLookup(t *testing.T) {
	c, err := Load(filepath.Join("..", "..", "policy", "eol", "catalog.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		kind, version, cycle string
		known, past          bool
	}{
		{"JAVA", "1.8.0_202", "8", true, true},
		{"JAVA", "21.0.5", "21", true, false},
		{"NODE_JS", "16.20.2", "16", true, true},
		{"APACHE_TOMCAT", "10.1.31", "10.1", true, false},
		{"Red Hat Enterprise Linux 7.9 (Maipo)", "", "7", true, true},
		{"Windows Server 2012 R2 Standard", "", "2012", true, true},
		{"NGINX", "1.26.2", "", false, false},
		{"JAVASCRIPT", "1.0", "", false, false}, // must not match JAVA by prefix
	} {
		r := c.Lookup(tc.kind, tc.version)
		if r.Known != tc.known || r.Past(at) != tc.past || (tc.cycle != "" && r.Cycle != tc.cycle) {
			t.Errorf("%s %s: %+v past=%v", tc.kind, tc.version, r, r.Past(at))
		}
	}
}
