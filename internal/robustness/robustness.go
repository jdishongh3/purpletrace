// Package robustness stress-tests defensive detection rules against 5 benign
// telemetry-pipeline perturbations (case normalization drift, noise interleaving,
// clock jitter, optional enrichment omission, and benign FP stress replay) to
// quantify rule resilience and flag brittle detections before SOC deployment.
package robustness

import (
	"fmt"
	"math"
	"strings"

	"github.com/jdishongh3/purpletrace/internal/engine"
	"github.com/jdishongh3/purpletrace/internal/schema"
)

// PerturbationOutcome records pass/fail status for one robustness QA stress test.
type PerturbationOutcome struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail"`
}

// RuleQAResult summarizes a single detection rule's Robustness Score (0-100) and Grade (A-F).
type RuleQAResult struct {
	RuleID           string                `json:"rule_id"`
	RuleName         string                `json:"rule_name"`
	Framework        string                `json:"framework"`
	TechniqueID      string                `json:"technique_id"`
	Stages           int                   `json:"stages"`
	BaselineMatched  bool                  `json:"baseline_matched"`
	Score            int                   `json:"score"`
	Grade            string                `json:"grade"`
	Perturbations    []PerturbationOutcome `json:"perturbations"`
	DiagnosticAlerts []string              `json:"diagnostic_alerts,omitempty"`
}

// QAReport aggregates Rule Robustness QA grades across an entire ruleset.
type QAReport struct {
	RulesetID     string         `json:"ruleset_id"`
	TotalRules    int            `json:"total_rules"`
	GradeACount   int            `json:"grade_a_count"`
	BrittleCount  int            `json:"brittle_count"`
	MeanScore     float64        `json:"mean_score"`
	Perturbations []string       `json:"perturbations"`
	Results       []RuleQAResult `json:"results"`
}

var perturbationNames = []string{
	"CaseNormalizationDrift",
	"NoiseInterleaving",
	"ClockJitterSkew",
	"OptionalFieldOmission",
	"BenignFPStressReplay",
}

// RunQA stress-tests every rule in `rs` against the 5 telemetry-pipeline perturbations.
func RunQA(rs schema.Ruleset, scenarios []schema.Scenario) (QAReport, error) {
	rep := QAReport{
		RulesetID:     rs.RulesetID,
		TotalRules:    len(rs.Rules),
		Perturbations: perturbationNames,
		Results:       make([]RuleQAResult, 0, len(rs.Rules)),
	}

	var malicious []schema.Scenario
	var benign []schema.Scenario
	for _, sc := range scenarios {
		if sc.IsMalicious {
			malicious = append(malicious, sc)
		} else {
			benign = append(benign, sc)
		}
	}

	totalScore := 0
	for _, rule := range rs.Rules {
		singleRS := schema.Ruleset{RulesetID: rule.ID, Rules: []schema.DetectionRule{rule}}
		eng, err := engine.Compile(singleRS)
		if err != nil {
			return QAReport{}, fmt.Errorf("compile rule %s for QA: %w", rule.ID, err)
		}

		// Identify canonical positive scenario(s) for this rule.
		var positiveScenarios []schema.Scenario
		for _, sc := range malicious {
			if len(eng.EvaluateScenario(sc)) > 0 {
				positiveScenarios = append(positiveScenarios, sc)
			}
		}

		res := RuleQAResult{
			RuleID:          rule.ID,
			RuleName:        rule.Name,
			Framework:       rule.Framework,
			TechniqueID:     rule.TechniqueID,
			Stages:          len(rule.Stages),
			BaselineMatched: len(positiveScenarios) > 0,
		}

		if len(positiveScenarios) == 0 {
			for _, pName := range perturbationNames {
				res.Perturbations = append(res.Perturbations, PerturbationOutcome{
					Name:   pName,
					Passed: false,
					Detail: "No baseline malicious scenario matched this rule",
				})
			}
			res.Score = 0
			res.Grade = "F"
			res.DiagnosticAlerts = append(res.DiagnosticAlerts, "Rule has zero coverage on synthetic corpus (untested/dead rule)")
			rep.BrittleCount++
			rep.Results = append(rep.Results, res)
			continue
		}

		score := 0

		// 1. CaseNormalizationDrift
		p1Pass := true
		for _, sc := range positiveScenarios {
			mut := perturbCaseDrift(sc)
			if len(eng.EvaluateScenario(mut)) == 0 {
				p1Pass = false
				break
			}
		}
		if p1Pass {
			score += 20
			res.Perturbations = append(res.Perturbations, PerturbationOutcome{
				Name: "CaseNormalizationDrift", Passed: true, Detail: "Resilient to UPPER/MixedCase telemetry string drift",
			})
		} else {
			res.Perturbations = append(res.Perturbations, PerturbationOutcome{
				Name: "CaseNormalizationDrift", Passed: false, Detail: "Missed alert under case drift — replace eq/in with eq_ci/in_ci",
			})
			res.DiagnosticAlerts = append(res.DiagnosticAlerts, "Brittle case-sensitive string predicate detected")
		}

		// 2. NoiseInterleaving (25 benign events injected between stages)
		p2Pass := true
		for _, sc := range positiveScenarios {
			mut := perturbNoiseInterleaving(sc, 25)
			if len(eng.EvaluateScenario(mut)) == 0 {
				p2Pass = false
				break
			}
		}
		if p2Pass {
			score += 20
			res.Perturbations = append(res.Perturbations, PerturbationOutcome{
				Name: "NoiseInterleaving", Passed: true, Detail: "Sustained match across 25 interleaved benign background events",
			})
		} else {
			res.Perturbations = append(res.Perturbations, PerturbationOutcome{
				Name: "NoiseInterleaving", Passed: false, Detail: "Lost correlation chain when benign background telemetry was interleaved",
			})
			res.DiagnosticAlerts = append(res.DiagnosticAlerts, "Correlation state broken by background event interleaving")
		}

		// 3. ClockJitterSkew (base epoch shifted +3600s, multi-stage stretched to 80% of window)
		p3Pass := true
		for _, sc := range positiveScenarios {
			mut := perturbClockJitter(sc, rule.WindowSeconds)
			if len(eng.EvaluateScenario(mut)) == 0 {
				p3Pass = false
				break
			}
		}
		if p3Pass {
			score += 20
			res.Perturbations = append(res.Perturbations, PerturbationOutcome{
				Name: "ClockJitterSkew", Passed: true, Detail: "Survived +3600s skew and 80% sliding-window interval stretch",
			})
		} else {
			res.Perturbations = append(res.Perturbations, PerturbationOutcome{
				Name: "ClockJitterSkew", Passed: false, Detail: "Failed under clock offset or 80% window stretch",
			})
			res.DiagnosticAlerts = append(res.DiagnosticAlerts, "Correlation window too tight for normal telemetry ingestion jitter")
		}

		// 4. OptionalFieldOmission (drop SIEM enrichment metadata)
		p4Pass := true
		for _, sc := range positiveScenarios {
			mut := perturbOptionalFieldOmission(sc)
			if len(eng.EvaluateScenario(mut)) == 0 {
				p4Pass = false
				break
			}
		}
		if p4Pass {
			score += 20
			res.Perturbations = append(res.Perturbations, PerturbationOutcome{
				Name: "OptionalFieldOmission", Passed: true, Detail: "Matched cleanly with region/collector/sensor enrichment stripped",
			})
		} else {
			res.Perturbations = append(res.Perturbations, PerturbationOutcome{
				Name: "OptionalFieldOmission", Passed: false, Detail: "Rule depends on optional SIEM enrichment fields that may lag or drop",
			})
			res.DiagnosticAlerts = append(res.DiagnosticAlerts, "Over-coupled to optional collector enrichment attributes")
		}

		// 5. BenignFPStressReplay (zero FPs across all benign baseline scenarios)
		fpHits := 0
		for _, bsc := range benign {
			if len(eng.EvaluateScenario(bsc)) > 0 {
				fpHits++
			}
		}
		if fpHits == 0 {
			score += 20
			res.Perturbations = append(res.Perturbations, PerturbationOutcome{
				Name:   "BenignFPStressReplay",
				Passed: true,
				Detail: fmt.Sprintf("0/%d false positives across benign operational baselines", len(benign)),
			})
		} else {
			res.Perturbations = append(res.Perturbations, PerturbationOutcome{
				Name:   "BenignFPStressReplay",
				Passed: false,
				Detail: fmt.Sprintf("Triggered %d/%d false positives on benign operational baselines", fpHits, len(benign)),
			})
			res.DiagnosticAlerts = append(res.DiagnosticAlerts, fmt.Sprintf("Excessive noise: %d benign baseline false positives", fpHits))
		}

		res.Score = score
		res.Grade = gradeForScore(score)
		if res.Grade == "A" {
			rep.GradeACount++
		} else {
			rep.BrittleCount++
		}
		totalScore += score
		rep.Results = append(rep.Results, res)
	}

	if rep.TotalRules > 0 {
		rep.MeanScore = math.Round((float64(totalScore)/float64(rep.TotalRules))*100) / 100
	}
	return rep, nil
}

func gradeForScore(score int) string {
	switch {
	case score >= 95:
		return "A"
	case score >= 80:
		return "B"
	case score >= 60:
		return "C"
	case score >= 40:
		return "D"
	default:
		return "F"
	}
}

func perturbCaseDrift(sc schema.Scenario) schema.Scenario {
	cp := sc.Clone()
	for i := range cp.Events {
		cp.Events[i].EventKind = alternateCase(cp.Events[i].EventKind)
		for k, v := range cp.Events[i].Attributes {
			if s, ok := v.(string); ok {
				cp.Events[i].Attributes[k] = strings.ToUpper(s)
			}
		}
	}
	return cp
}

func alternateCase(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i, r := range s {
		if i%2 == 0 {
			b.WriteString(strings.ToUpper(string(r)))
		} else {
			b.WriteString(strings.ToLower(string(r)))
		}
	}
	return b.String()
}

func perturbNoiseInterleaving(sc schema.Scenario, noiseCount int) schema.Scenario {
	cp := sc.Clone()
	if len(cp.Events) == 0 {
		return cp
	}
	var out []schema.TelemetryEvent
	for idx, ev := range cp.Events {
		out = append(out, ev)
		// Insert benign telemetry on both the same entity and neighboring entities.
		for j := 0; j < noiseCount; j++ {
			ts := ev.Timestamp
			if idx+1 < len(cp.Events) {
				delta := cp.Events[idx+1].Timestamp - ev.Timestamp
				if delta > 1 {
					ts = ev.Timestamp + (delta*int64(j+1))/int64(noiseCount+1)
				}
			}
			sid := ev.SessionID
			if j%2 == 1 {
				sid = fmt.Sprintf("sess-noise-bg-%d", j)
			}
			out = append(out, schema.TelemetryEvent{
				EventID:     fmt.Sprintf("noise-%d-%d", idx, j),
				Timestamp:   ts,
				EventKind:   "health_heartbeat",
				SessionID:   sid,
				HostID:      ev.HostID,
				PrincipalID: ev.PrincipalID,
				Attributes: map[string]any{
					"status": "ok",
					"cpu":    0.18,
				},
			})
		}
	}
	cp.Events = out
	return cp
}

func perturbClockJitter(sc schema.Scenario, windowSeconds int64) schema.Scenario {
	cp := sc.Clone()
	if len(cp.Events) == 0 {
		return cp
	}
	base := cp.Events[0].Timestamp + 3600
	if len(cp.Events) == 1 || windowSeconds <= 0 {
		for i := range cp.Events {
			cp.Events[i].Timestamp += 3600
		}
		return cp
	}
	targetSpan := int64(float64(windowSeconds) * 0.80)
	step := targetSpan / int64(len(cp.Events)-1)
	if step < 1 {
		step = 1
	}
	for i := range cp.Events {
		cp.Events[i].Timestamp = base + int64(i)*step
	}
	return cp
}

func perturbOptionalFieldOmission(sc schema.Scenario) schema.Scenario {
	cp := sc.Clone()
	optionalKeys := []string{"region", "collector_version", "env", "sensor_tags", "hostname_alias", "source_channel", "vault_namespace"}
	for i := range cp.Events {
		for _, k := range optionalKeys {
			delete(cp.Events[i].Attributes, k)
		}
	}
	return cp
}
