package egress

// "What did the target see" — detection measurement for attack simulation.
//
// The point of simulating an attack on your own site is verifying the
// defenses notice. This classifier tallies, per simulation source, how the
// edge responded: passed, challenged, rate-limited, or blocked — including
// Cloudflare's cf-mitigated header — so the report can state plainly what
// was detected and what sailed through. It reads responses only; it never
// alters or deletes anything on the target.

import (
	"net/http"
	"sort"
	"strings"
	"sync"
)

// Verdict is how the target edge treated one simulated request.
type Verdict string

const (
	VerdictPassed      Verdict = "passed"
	VerdictChallenged  Verdict = "challenged"
	VerdictRateLimited Verdict = "rate_limited"
	VerdictBlocked     Verdict = "blocked"
)

// ClassifyResponse judges one response. bodySnippet may be empty; when given
// (first bytes are enough) it catches challenge interstitials served as 200.
func ClassifyResponse(resp *http.Response, bodySnippet string) Verdict {
	if resp == nil {
		return VerdictBlocked
	}
	switch strings.ToLower(resp.Header.Get("cf-mitigated")) {
	case "challenge":
		return VerdictChallenged
	case "block":
		return VerdictBlocked
	}
	switch resp.StatusCode {
	case http.StatusTooManyRequests:
		return VerdictRateLimited
	case http.StatusForbidden:
		if strings.Contains(bodySnippet, "challenge") || strings.Contains(bodySnippet, "cf-chl") {
			return VerdictChallenged
		}
		return VerdictBlocked
	case http.StatusServiceUnavailable:
		if resp.Header.Get("Retry-After") != "" {
			return VerdictRateLimited
		}
	}
	if strings.Contains(bodySnippet, "cf-chl") || strings.Contains(bodySnippet, "Just a moment") {
		return VerdictChallenged
	}
	return VerdictPassed
}

// DetectionTally accumulates verdicts per simulation source tag.
type DetectionTally struct {
	mu     sync.Mutex
	counts map[string]map[Verdict]int
}

// NewDetectionTally returns an empty tally.
func NewDetectionTally() *DetectionTally {
	return &DetectionTally{counts: map[string]map[Verdict]int{}}
}

// Record adds one verdict for a source tag ("" means direct source).
func (t *DetectionTally) Record(sourceTag string, v Verdict) {
	if sourceTag == "" {
		sourceTag = "direct"
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.counts[sourceTag] == nil {
		t.counts[sourceTag] = map[Verdict]int{}
	}
	t.counts[sourceTag][v]++
}

// SourceReport is one row of the detection report.
type SourceReport struct {
	Source      string
	Total       int
	Passed      int
	Challenged  int
	RateLimited int
	Blocked     int
	// DetectedPct is the share the defenses visibly reacted to.
	DetectedPct float64
}

// Report returns per-source rows sorted by source tag.
func (t *DetectionTally) Report() []SourceReport {
	t.mu.Lock()
	defer t.mu.Unlock()
	var rows []SourceReport
	for src, c := range t.counts {
		r := SourceReport{Source: src, Passed: c[VerdictPassed],
			Challenged: c[VerdictChallenged], RateLimited: c[VerdictRateLimited],
			Blocked: c[VerdictBlocked]}
		r.Total = r.Passed + r.Challenged + r.RateLimited + r.Blocked
		if r.Total > 0 {
			r.DetectedPct = 100 * float64(r.Total-r.Passed) / float64(r.Total)
		}
		rows = append(rows, r)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Source < rows[j].Source })
	return rows
}
