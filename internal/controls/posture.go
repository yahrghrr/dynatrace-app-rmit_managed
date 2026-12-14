package controls

import "math"

// DomainScore summarises one RMiT domain (Pass/Warn/Fail count controls).
type DomainScore struct {
	Domain        string  `json:"domain"`
	Score         float64 `json:"score"` // 0..100, -1 when nothing assessable
	Pass          int     `json:"pass"`
	Warn          int     `json:"warn"`
	Fail          int     `json:"fail"`
	NotAssessable int     `json:"notAssessable"`
	Error         int     `json:"error"`
}

// Posture is the overall score plus per-domain scores.
type Posture struct {
	Overall float64                 `json:"overall"`
	Domains map[string]*DomainScore `json:"domains"`
}

// StatusCode maps a status to the numeric value pushed to Dynatrace:
// 0 pass, 1 warn, 2 fail, 3 not assessable, 4 error.
func StatusCode(s string) float64 {
	switch s {
	case Pass:
		return 0
	case Warn:
		return 1
	case Fail:
		return 2
	case NotAssessable:
		return 3
	}
	return 4
}

func score(pass, warn, fail int) float64 {
	n := pass + warn + fail
	if n == 0 {
		return -1
	}
	return math.Round((float64(pass)+0.5*float64(warn))/float64(n)*1000) / 10
}

// ControlScore is the share of a control's assessable subjects that comply
// (pass = 1, warn = 0.5, fail = 0), in percent; -1 if none are assessable.
// A control's status is its worst subject, but the score is subject-weighted
// so one failing host out of twelve doesn't read as 0%.
func ControlScore(e Evaluation) float64 {
	var p, w, f int
	for _, r := range e.Results {
		switch r.Status {
		case Pass:
			p++
		case Warn:
			w++
		case Fail:
			f++
		}
	}
	return score(p, w, f)
}

// ComputePosture averages control scores per domain and overall.
// Not-assessable and errored controls are excluded from the score.
func ComputePosture(evals []Evaluation) Posture {
	p := Posture{Domains: map[string]*DomainScore{}}
	sums := map[string][2]float64{}
	var tot, n float64
	for _, e := range evals {
		d, ok := p.Domains[e.Domain]
		if !ok {
			d = &DomainScore{Domain: e.Domain}
			p.Domains[e.Domain] = d
		}
		switch e.Status {
		case Pass:
			d.Pass++
		case Warn:
			d.Warn++
		case Fail:
			d.Fail++
		case NotAssessable:
			d.NotAssessable++
		default:
			d.Error++
		}
		if e.Status == Pass || e.Status == Warn || e.Status == Fail {
			if cs := ControlScore(e); cs >= 0 {
				x := sums[e.Domain]
				sums[e.Domain] = [2]float64{x[0] + cs, x[1] + 1}
				tot, n = tot+cs, n+1
			}
		}
	}
	for k, d := range p.Domains {
		d.Score = -1
		if x := sums[k]; x[1] > 0 {
			d.Score = math.Round(x[0]/x[1]*10) / 10
		}
	}
	p.Overall = -1
	if n > 0 {
		p.Overall = math.Round(tot/n*10) / 10
	}
	return p
}
