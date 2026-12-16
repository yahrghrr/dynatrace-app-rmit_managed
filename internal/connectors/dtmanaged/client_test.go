package dtmanaged_test

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	dt "github.com/yahrghrr/dynatrace-app-rmit_managed/internal/connectors/dtmanaged"
	"github.com/yahrghrr/dynatrace-app-rmit_managed/internal/sim"
)

func TestPaginationRetriesAndErrors(t *testing.T) {
	s := sim.New(sim.NewEstate(time.Now()), sim.Options{MaxPageSize: 2, RateLimitEvery: 3, NoAppSec: true})
	srv := httptest.NewServer(s)
	defer srv.Close()
	var fetches int
	c := &dt.Client{BaseURL: srv.URL, EnvID: sim.EnvID, Token: sim.ReadToken, Recorder: func(dt.Fetch) { fetches++ }}
	ctx := context.Background()

	hosts, err := c.Entities(ctx, `type("HOST"),tag("rmit-critical")`, "+properties,+tags", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 13 {
		t.Fatalf("critical hosts = %d, want 13", len(hosts))
	}
	if fetches < 7 {
		t.Errorf("expected ≥7 pages at pageSize 2, recorded %d", fetches)
	}
	for _, h := range hosts {
		if len(h.Tags) == 0 || h.Properties["osVersion"] == nil {
			t.Fatalf("fields not returned: %+v", h)
		}
	}

	ps, err := c.Problems(ctx, "now-365d", `severityLevel("AVAILABILITY")`)
	if err != nil || len(ps) != 7 {
		t.Fatalf("availability problems = %d, %v", len(ps), err)
	}

	_, err = c.SecurityProblems(ctx)
	if !dt.IsUnavailable(err) {
		t.Fatalf("no AppSec should be 'unavailable', got %v", err)
	}

	bad := &dt.Client{BaseURL: srv.URL, EnvID: sim.EnvID, Token: "wrong"}
	if _, err := bad.Problems(ctx, "now-1d", ""); !dt.IsUnavailable(err) {
		t.Fatalf("bad token: %v", err)
	}
	ingestWithReadToken := c.IngestMetrics(ctx, []string{"rmit.test gauge,1"})
	if !dt.IsUnavailable(ingestWithReadToken) {
		t.Fatalf("read token must not ingest: %v", ingestWithReadToken)
	}
}
