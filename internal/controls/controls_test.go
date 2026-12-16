package controls

import (
	"path/filepath"
	"testing"
	"time"
)

func TestIntervals(t *testing.T) {
	at := func(m int) time.Time { return time.Date(2026, 1, 1, 0, m, 0, 0, time.UTC) }
	down := mergeIntervals([]interval{{at(0), at(60)}, {at(30), at(90)}, {at(200), at(260)}})
	if len(down) != 2 || minutes(down) != 150 {
		t.Fatalf("merge: %v (%v min)", down, minutes(down))
	}
	// Maintenance covers 40..220 → remaining 0..40 and 220..260.
	left := subtractIntervals(down, []interval{{at(40), at(220)}})
	if minutes(left) != 80 {
		t.Fatalf("subtract: %v min, want 80", minutes(left))
	}
}

func TestVersionLess(t *testing.T) {
	for _, c := range []struct {
		a, b string
		less bool
	}{{"1.271.103", "1.295", true}, {"1.305.57", "1.295", false}, {"1.295", "1.295.0", false}} {
		if got := versionLess(c.a, c.b); got != c.less {
			t.Errorf("versionLess(%s,%s) = %v", c.a, c.b, got)
		}
	}
}

func TestPolicyPackLoads(t *testing.T) {
	p, err := LoadPack(filepath.Join("..", "..", "policy", "rmit"))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Controls) < 12 {
		t.Fatalf("only %d controls", len(p.Controls))
	}
	for _, c := range p.Controls {
		if len(c.Sources) == 0 || c.RMiTRef == "" || c.Domain == "" {
			t.Errorf("%s incomplete: %+v", c.ID, c)
		}
	}
}

func TestPosture(t *testing.T) {
	evals := []Evaluation{
		{Domain: "a", Status: Fail, Results: []SubjectResult{{Status: Pass}, {Status: Pass}, {Status: Pass}, {Status: Fail}}},
		{Domain: "a", Status: Pass, Results: []SubjectResult{{Status: Pass}}},
		{Domain: "b", Status: NotAssessable},
	}
	p := ComputePosture(evals)
	if p.Domains["a"].Score != 87.5 || p.Overall != 87.5 || p.Domains["b"].Score != -1 {
		t.Fatalf("posture: overall %v, a %v, b %v", p.Overall, p.Domains["a"].Score, p.Domains["b"].Score)
	}
}
