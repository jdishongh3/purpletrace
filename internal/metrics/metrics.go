// Package metrics computes Purple-Team detection coverage, confusion matrices,
// 95% Wilson confidence bounds, MTTD distributions, prioritized blind-spot gaps,
// and cross-plane kill-chain defense-in-depth analytics.
package metrics

import (
	"math"
	"sort"
	"strings"

	"github.com/jdishongh3/purpletrace/internal/engine"
	"github.com/jdishongh3/purpletrace/internal/schema"
)

const z95 = 1.959963984540054

// WilsonCI holds the 95% Wilson score confidence interval [Lower, Upper].
type WilsonCI struct {
	Lower float64 `json:"lower"`
	Upper float64 `json:"upper"`
}

// Wilson95 computes the exact 95% Wilson score confidence interval for k successes in n trials.
func Wilson95(k, n int) WilsonCI {
	if n <= 0 {
		return WilsonCI{Lower: 0, Upper: 0}
	}
	if k < 0 {
		k = 0
	}
	if k > n {
		k = n
	}
	nf := float64(n)
	p := float64(k) / nf
	z2 := z95 * z95
	denom := 1.0 + z2/nf
	center := (p + z2/(2.0*nf)) / denom
	radicand := math.Max(0.0, (p*(1.0-p))/nf+z2/(4.0*nf*nf))
	margin := (z95 * math.Sqrt(radicand)) / denom
	lo := math.Max(0.0, center-margin)
	hi := math.Min(1.0, center+margin)
	return WilsonCI{
		Lower: round4(lo),
		Upper: round4(hi),
	}
}

// FrameworkSummary aggregates detection efficacy for a single MITRE framework ("ATLAS" or "ATT&CK").
type FrameworkSummary struct {
	Framework       string   `json:"framework"`
	TotalTechniques int      `json:"total_techniques"`
	Detected        int      `json:"detected"`
	BlindSpots      int      `json:"blind_spots"`
	CoverageRate    float64  `json:"coverage_rate"`
	CoverageCI95    WilsonCI `json:"coverage_ci_95"`
}

// TechniqueCoverage records per-technique Purple-Team test outcome.
type TechniqueCoverage struct {
	ScenarioID    string   `json:"scenario_id"`
	Framework     string   `json:"framework"`
	Tactic        string   `json:"tactic"`
	TechniqueID   string   `json:"technique_id"`
	TechniqueName string   `json:"technique_name"`
	Severity      string   `json:"severity"`
	Status        string   `json:"status"` // "DETECTED" or "BLIND_SPOT"
	FiredRules    []string `json:"fired_rules"`
	MTTDSeconds   int64    `json:"mttd_seconds"`
	PriorityScore int      `json:"priority_score"`
}

// BlindSpotGap captures an uncovered MITRE technique along with prioritized remediation guidance.
type BlindSpotGap struct {
	Framework            string `json:"framework"`
	Tactic               string `json:"tactic"`
	TechniqueID          string `json:"technique_id"`
	TechniqueName        string `json:"technique_name"`
	Severity             string `json:"severity"`
	PriorityScore        int    `json:"priority_score"`
	ScenarioID           string `json:"scenario_id"`
	RecommendedRuleTitle string `json:"recommended_rule_title"`
	DetectionBlueprint   string `json:"detection_blueprint"`
}

// KillChainResult quantifies layered defense-in-depth against a cross-domain synthetic chain.
type KillChainResult struct {
	ChainID         string   `json:"chain_id"`
	Name            string   `json:"name"`
	Techniques      []string `json:"techniques"`
	TotalEvents     int      `json:"total_events"`
	Intercepted     bool     `json:"intercepted"`
	FirstAlertEvent int      `json:"first_alert_event"` // 1-based index of earliest event causing an alert
	DefenseDepth    int      `json:"defense_depth"`     // count of distinct rules fired across the chain
	FiredRuleIDs    []string `json:"fired_rule_ids"`
}

// ScorecardReport is the complete statistical output of a Purple-Team evaluation run.
type ScorecardReport struct {
	RulesetID            string              `json:"ruleset_id"`
	RulesLoaded          int                 `json:"rules_loaded"`
	MaliciousScenarios   int                 `json:"malicious_scenarios"`
	BenignScenarios      int                 `json:"benign_scenarios"`
	TP                   int                 `json:"tp"`
	FN                   int                 `json:"fn"`
	FP                   int                 `json:"fp"`
	TN                   int                 `json:"tn"`
	Recall               float64             `json:"recall"`
	RecallCI95           WilsonCI            `json:"recall_ci_95"`
	Precision            float64             `json:"precision"`
	FPR                  float64             `json:"fpr"`
	FPRCI95              WilsonCI            `json:"fpr_ci_95"`
	F1Score              float64             `json:"f1_score"`
	MeanMTTDSeconds      float64             `json:"mean_mttd_seconds"`
	P95MTTDSeconds       float64             `json:"p95_mttd_seconds"`
	FrameworkSummaries   []FrameworkSummary  `json:"framework_summaries"`
	TechniqueMatrix      []TechniqueCoverage `json:"technique_matrix"`
	BlindSpots           []BlindSpotGap      `json:"blind_spots"`
	KillChainResults     []KillChainResult   `json:"kill_chain_results"`
	KillChainIntercepted int                 `json:"kill_chain_intercepted"`
}

// Evaluate executes the compiled engine over the labeled synthetic corpus and cross-plane
// kill chains to generate a complete statistical Purple-Team ScorecardReport.
func Evaluate(
	eng *engine.Engine,
	scenarios []schema.Scenario,
	killChains []schema.KillChainScenario,
) ScorecardReport {
	rep := ScorecardReport{
		FrameworkSummaries: make([]FrameworkSummary, 0, 2),
		TechniqueMatrix:    make([]TechniqueCoverage, 0),
		BlindSpots:         make([]BlindSpotGap, 0),
		KillChainResults:   make([]KillChainResult, 0, len(killChains)),
	}
	if eng == nil {
		return rep
	}
	rs := eng.Ruleset()
	rep.RulesetID = rs.RulesetID
	rep.RulesLoaded = len(rs.Rules)

	var mttds []float64
	fwTotal := map[string]int{"ATLAS": 0, "ATT&CK": 0}
	fwHit := map[string]int{"ATLAS": 0, "ATT&CK": 0}

	for _, sc := range scenarios {
		alerts := eng.EvaluateScenario(sc)
		if sc.IsMalicious {
			rep.MaliciousScenarios++
			fwTotal[sc.Framework]++

			firedSet := make(map[string]struct{})
			var firedIDs []string
			minMTTD := int64(-1)
			for _, al := range alerts {
				if _, seen := firedSet[al.RuleID]; !seen {
					firedSet[al.RuleID] = struct{}{}
					firedIDs = append(firedIDs, al.RuleID)
				}
				if minMTTD == -1 || al.MTTDSeconds < minMTTD {
					minMTTD = al.MTTDSeconds
				}
			}
			sort.Strings(firedIDs)

			prio := computePriorityScore(sc.Severity, sc.Tactic)
			if len(firedIDs) > 0 {
				rep.TP++
				fwHit[sc.Framework]++
				mttds = append(mttds, float64(minMTTD))
				rep.TechniqueMatrix = append(rep.TechniqueMatrix, TechniqueCoverage{
					ScenarioID:    sc.ID,
					Framework:     sc.Framework,
					Tactic:        sc.Tactic,
					TechniqueID:   sc.TechniqueID,
					TechniqueName: sc.TechniqueName,
					Severity:      sc.Severity,
					Status:        "DETECTED",
					FiredRules:    firedIDs,
					MTTDSeconds:   minMTTD,
					PriorityScore: prio,
				})
			} else {
				rep.FN++
				rep.TechniqueMatrix = append(rep.TechniqueMatrix, TechniqueCoverage{
					ScenarioID:    sc.ID,
					Framework:     sc.Framework,
					Tactic:        sc.Tactic,
					TechniqueID:   sc.TechniqueID,
					TechniqueName: sc.TechniqueName,
					Severity:      sc.Severity,
					Status:        "BLIND_SPOT",
					FiredRules:    []string{},
					MTTDSeconds:   -1,
					PriorityScore: prio,
				})
				title, blueprint := recommendBlueprint(sc)
				rep.BlindSpots = append(rep.BlindSpots, BlindSpotGap{
					Framework:            sc.Framework,
					Tactic:               sc.Tactic,
					TechniqueID:          sc.TechniqueID,
					TechniqueName:        sc.TechniqueName,
					Severity:             sc.Severity,
					PriorityScore:        prio,
					ScenarioID:           sc.ID,
					RecommendedRuleTitle: title,
					DetectionBlueprint:   blueprint,
				})
			}
		} else {
			rep.BenignScenarios++
			if len(alerts) > 0 {
				rep.FP++
			} else {
				rep.TN++
			}
		}
	}

	var rawRecall, rawPrecision float64
	if rep.MaliciousScenarios > 0 {
		rawRecall = float64(rep.TP) / float64(rep.MaliciousScenarios)
		rep.Recall = round4(rawRecall)
		rep.RecallCI95 = Wilson95(rep.TP, rep.MaliciousScenarios)
	}
	if rep.TP+rep.FP > 0 {
		rawPrecision = float64(rep.TP) / float64(rep.TP+rep.FP)
		rep.Precision = round4(rawPrecision)
	}
	if rep.BenignScenarios > 0 {
		rep.FPR = round4(float64(rep.FP) / float64(rep.BenignScenarios))
		rep.FPRCI95 = Wilson95(rep.FP, rep.BenignScenarios)
	}
	if rawPrecision+rawRecall > 0 {
		rep.F1Score = round4(2.0 * rawPrecision * rawRecall / (rawPrecision + rawRecall))
	}

	if len(mttds) > 0 {
		sum := 0.0
		for _, v := range mttds {
			sum += v
		}
		rep.MeanMTTDSeconds = round2(sum / float64(len(mttds)))
		sort.Float64s(mttds)
		idx := int(math.Ceil(0.95*float64(len(mttds)))) - 1
		if idx < 0 {
			idx = 0
		}
		if idx >= len(mttds) {
			idx = len(mttds) - 1
		}
		rep.P95MTTDSeconds = round2(mttds[idx])
	}

	frameworks := []string{"ATLAS", "ATT&CK"}
	var extraFrameworks []string
	for fw := range fwTotal {
		if fw != "ATLAS" && fw != "ATT&CK" {
			extraFrameworks = append(extraFrameworks, fw)
		}
	}
	sort.Strings(extraFrameworks)
	frameworks = append(frameworks, extraFrameworks...)

	for _, fw := range frameworks {
		tot := fwTotal[fw]
		hit := fwHit[fw]
		cov := 0.0
		if tot > 0 {
			cov = round4(float64(hit) / float64(tot))
		}
		rep.FrameworkSummaries = append(rep.FrameworkSummaries, FrameworkSummary{
			Framework:       fw,
			TotalTechniques: tot,
			Detected:        hit,
			BlindSpots:      tot - hit,
			CoverageRate:    cov,
			CoverageCI95:    Wilson95(hit, tot),
		})
	}

	sort.Slice(rep.BlindSpots, func(i, j int) bool {
		if rep.BlindSpots[i].PriorityScore != rep.BlindSpots[j].PriorityScore {
			return rep.BlindSpots[i].PriorityScore > rep.BlindSpots[j].PriorityScore
		}
		return rep.BlindSpots[i].TechniqueID < rep.BlindSpots[j].TechniqueID
	})

	// Evaluate Cross-Plane Kill-Chain Defense-in-Depth.
	for _, kc := range killChains {
		alerts := eng.EvaluateStream(kc.Events)
		eventIdxByID := make(map[string]int, len(kc.Events))
		for idx, ev := range kc.Events {
			if ev.EventID != "" {
				if _, exists := eventIdxByID[ev.EventID]; !exists {
					eventIdxByID[ev.EventID] = idx + 1
				}
			}
		}

		ruleSet := make(map[string]struct{})
		ruleIDs := make([]string, 0)
		earliest := 0
		for _, al := range alerts {
			if _, ok := ruleSet[al.RuleID]; !ok {
				ruleSet[al.RuleID] = struct{}{}
				ruleIDs = append(ruleIDs, al.RuleID)
			}
			if len(al.MatchedEventIDs) > 0 {
				lastEv := al.MatchedEventIDs[len(al.MatchedEventIDs)-1]
				if pos, ok := eventIdxByID[lastEv]; ok && (earliest == 0 || pos < earliest) {
					earliest = pos
				}
			}
		}
		sort.Strings(ruleIDs)
		intercepted := len(ruleIDs) > 0
		if intercepted {
			rep.KillChainIntercepted++
		}
		rep.KillChainResults = append(rep.KillChainResults, KillChainResult{
			ChainID:         kc.ID,
			Name:            kc.Name,
			Techniques:      kc.Techniques,
			TotalEvents:     len(kc.Events),
			Intercepted:     intercepted,
			FirstAlertEvent: earliest,
			DefenseDepth:    len(ruleIDs),
			FiredRuleIDs:    ruleIDs,
		})
	}

	return rep
}

func computePriorityScore(severity, tactic string) int {
	base := 40
	switch strings.ToUpper(severity) {
	case "CRITICAL":
		base = 85
	case "HIGH":
		base = 70
	case "MEDIUM":
		base = 50
	case "LOW":
		base = 30
	}
	bonus := 0
	switch tactic {
	case "Exfiltration", "Credential Access":
		bonus = 15
	case "Persistence", "Privilege Escalation", "Defense Evasion":
		bonus = 10
	case "Resource Development", "Lateral Movement":
		bonus = 8
	}
	score := base + bonus
	if score > 100 {
		score = 100
	}
	return score
}

func recommendBlueprint(sc schema.Scenario) (string, string) {
	switch sc.TechniqueID {
	case "AML.T0048":
		return "PT-ATLAS-007: Unverified RAG Bulk Upsert & Retrieval Dominance Shift",
			"2-stage session_id correlation (window=600s): stage 1 event_kind==rag_index_upsert & provenance_signed==false -> stage 2 event_kind==rag_retrieval_stats & single_source_topk_ratio>=0.80"
	case "T1048":
		return "PT-ATTACK-007: High-Entropy DNS Exfiltration Telemetry Burst",
			"1-stage host_id rule: event_kind==dns_query_stats & query_type in_ci [TXT,A] & label_entropy_bits>=4.2 & queries_per_min>=60"
	default:
		return "Draft Detection Rule for " + sc.TechniqueID,
			"Correlate telemetry event_kind sequence from scenario " + sc.ID + " using case-insensitive predicates and sliding window grouping."
	}
}

func round4(v float64) float64 {
	return math.Round(v*10000) / 10000
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
