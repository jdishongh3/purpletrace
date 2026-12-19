package robustness_test

import (
	"testing"

	"github.com/jdishongh3/purpletrace/internal/corpus"
	"github.com/jdishongh3/purpletrace/internal/robustness"
	"github.com/jdishongh3/purpletrace/internal/schema"
	"github.com/jdishongh3/purpletrace/rules"
)

func TestDefaultRulesEarnGradeA(t *testing.T) {
	rs, err := schema.LoadRulesetBytes(rules.DefaultRulesJSON)
	if err != nil {
		t.Fatalf("load rules: %v", err)
	}
	qaRep, err := robustness.RunQA(rs, corpus.BuildSyntheticCorpus())
	if err != nil {
		t.Fatalf("run QA: %v", err)
	}
	if qaRep.TotalRules != 12 {
		t.Fatalf("expected 12 rules, got %d", qaRep.TotalRules)
	}
	if qaRep.GradeACount != 12 || qaRep.BrittleCount != 0 {
		for _, r := range qaRep.Results {
			if r.Grade != "A" {
				t.Errorf("rule %s got grade %s (score=%d): %+v", r.RuleID, r.Grade, r.Score, r.Perturbations)
			}
		}
		t.Fatalf("expected all 12 rules to achieve Grade A, got %d/12", qaRep.GradeACount)
	}
}

func TestQACatchesBrittleCaseSensitiveAndNoisyRules(t *testing.T) {
	brittleRS := schema.Ruleset{
		RulesetID: "brittle-qa-fixture",
		Rules: []schema.DetectionRule{
			{
				ID:            "BRITTLE-CASE-1",
				Name:          "Brittle Case-Sensitive IMDS Rule",
				Framework:     "ATT&CK",
				Tactic:        "Credential Access",
				TechniqueID:   "T1552.005",
				Severity:      "CRITICAL",
				GroupBy:       "host_id",
				WindowSeconds: 0,
				Stages: []schema.CorrelationStage{
					{
						StageName: "strict_case",
						AllOf: []schema.Predicate{
							{Field: "event_kind", Op: "eq", Value: "network_connect"},
							{Field: "destination_class", Op: "eq", Value: "cloud_metadata"},
							{Field: "principal_role", Op: "neq", Value: "cloud_init"},
						},
					},
				},
			},
			{
				ID:            "NOISY-FP-1",
				Name:          "Over-Broad Network Connect Rule",
				Framework:     "ATT&CK",
				Tactic:        "Credential Access",
				TechniqueID:   "T1552.005",
				Severity:      "HIGH",
				GroupBy:       "host_id",
				WindowSeconds: 0,
				Stages: []schema.CorrelationStage{
					{
						StageName: "too_broad",
						AllOf: []schema.Predicate{
							{Field: "event_kind", Op: "eq_ci", Value: "network_connect"},
							{Field: "destination_class", Op: "eq_ci", Value: "cloud_metadata"},
						},
					},
				},
			},
		},
	}

	qaRep, err := robustness.RunQA(brittleRS, corpus.BuildSyntheticCorpus())
	if err != nil {
		t.Fatalf("run QA on brittle ruleset: %v", err)
	}
	if qaRep.BrittleCount != 2 {
		t.Fatalf("expected both brittle rules to be flagged, got BrittleCount=%d", qaRep.BrittleCount)
	}
	if qaRep.Results[0].Score != 80 || qaRep.Results[0].Grade != "B" {
		t.Fatalf("expected BRITTLE-CASE-1 to score 80 (B), got %d (%s)", qaRep.Results[0].Score, qaRep.Results[0].Grade)
	}
	if qaRep.Results[1].Score != 80 || qaRep.Results[1].Grade != "B" {
		t.Fatalf("expected NOISY-FP-1 to score 80 (B), got %d (%s)", qaRep.Results[1].Score, qaRep.Results[1].Grade)
	}
}
