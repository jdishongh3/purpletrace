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

func TestQACatchesBrittleNegationUnderCaseDrift(t *testing.T) {
	// Uses eq_ci on positive fields, but brittle case-sensitive neq on exclusion predicate.
	// Must fail CaseNormalizationDrift due to drift-induced FP when "cloud_init" drifts to "CLOUD_INIT".
	rs := schema.Ruleset{
		RulesetID: "brittle-neq-fixture",
		Rules: []schema.DetectionRule{
			{
				ID:            "BRITTLE-NEQ-1",
				Name:          "Brittle Case-Sensitive Exclusion Rule",
				Framework:     "ATT&CK",
				Tactic:        "Credential Access",
				TechniqueID:   "T1552.005",
				Severity:      "CRITICAL",
				GroupBy:       "host_id",
				WindowSeconds: 0,
				Stages: []schema.CorrelationStage{
					{
						StageName: "imds_brittle_neq",
						AllOf: []schema.Predicate{
							{Field: "event_kind", Op: "eq_ci", Value: "network_connect"},
							{Field: "destination_class", Op: "eq_ci", Value: "cloud_metadata"},
							{Field: "principal_role", Op: "neq", Value: "cloud_init"},
						},
					},
				},
			},
		},
	}

	qaRep, err := robustness.RunQA(rs, corpus.BuildSyntheticCorpus())
	if err != nil {
		t.Fatalf("run QA: %v", err)
	}
	if qaRep.BrittleCount != 1 || qaRep.GradeACount != 0 {
		t.Fatalf("expected BRITTLE-NEQ-1 to be flagged as brittle, got %+v", qaRep.Results[0])
	}
	if qaRep.Results[0].Score != 80 || qaRep.Results[0].Grade != "B" {
		t.Fatalf("expected score 80 (B), got %d (%s)", qaRep.Results[0].Score, qaRep.Results[0].Grade)
	}
	if qaRep.Results[0].Perturbations[0].Passed {
		t.Fatalf("expected CaseNormalizationDrift to fail on brittle neq rule")
	}
}

func TestQAPerturbationSliceImmutabilityAndTightWindow(t *testing.T) {
	rs := schema.Ruleset{
		RulesetID: "tight-window-fixture",
		Rules: []schema.DetectionRule{
			{
				ID:            "TIGHT-WIN-1",
				Name:          "Tight Window Multi-Stage Rule",
				Framework:     "ATLAS",
				Tactic:        "Exfiltration",
				TechniqueID:   "AML.T0051",
				Severity:      "CRITICAL",
				GroupBy:       "session_id",
				WindowSeconds: 2,
				Stages: []schema.CorrelationStage{
					{
						StageName: "s0",
						AllOf: []schema.Predicate{
							{Field: "event_kind", Op: "eq_ci", Value: "agent_context_read"},
							{Field: "trust_tier", Op: "eq_ci", Value: "untrusted"},
						},
					},
					{
						StageName: "s1",
						AllOf: []schema.Predicate{
							{Field: "event_kind", Op: "eq_ci", Value: "secret_store_read"},
						},
					},
					{
						StageName: "s2",
						AllOf: []schema.Predicate{
							{Field: "event_kind", Op: "eq_ci", Value: "outbound_egress"},
							{Field: "destination_class", Op: "eq_ci", Value: "external"},
						},
					},
				},
			},
		},
	}

	sc := schema.Scenario{
		ID:          "SCEN-TIGHT",
		Framework:   "ATLAS",
		IsMalicious: true,
		Events: []schema.TelemetryEvent{
			{EventID: "e1", Timestamp: 100, EventKind: "agent_context_read", SessionID: "s1", Attributes: map[string]any{"trust_tier": "untrusted"}},
			{EventID: "e2", Timestamp: 101, EventKind: "secret_store_read", SessionID: "s1"},
			{EventID: "e3", Timestamp: 102, EventKind: "outbound_egress", SessionID: "s1", Attributes: map[string]any{"destination_class": "external"}},
		},
	}

	rep1, err := robustness.RunQA(rs, []schema.Scenario{sc})
	if err != nil {
		t.Fatalf("run QA: %v", err)
	}
	if rep1.Results[0].Score != 100 {
		t.Fatalf("expected tight-window rule to pass 80%% jitter stretch, got %+v", rep1.Results[0])
	}

	// Mutating returned Perturbations slice must not corrupt subsequent RunQA calls.
	rep1.Perturbations[0] = "MUTATED"
	rep2, err := robustness.RunQA(rs, []schema.Scenario{sc})
	if err != nil {
		t.Fatalf("run QA second call: %v", err)
	}
	if rep2.Perturbations[0] != "CaseNormalizationDrift" {
		t.Fatalf("package perturbationNames was corrupted by caller mutation: %q", rep2.Perturbations[0])
	}
}

func TestRunQARejectsInvalidRulesetAndGradesDeadRuleF(t *testing.T) {
	// Duplicate rule ID must fail closed in RunQA identically to Compile/LoadRulesetBytes.
	stage := schema.CorrelationStage{
		StageName: "s0",
		AllOf:     []schema.Predicate{{Field: "event_kind", Op: "eq_ci", Value: "never_emitted"}},
	}
	dupRS := schema.Ruleset{
		RulesetID: "dup",
		Rules: []schema.DetectionRule{
			{ID: "DUP-1", Stages: []schema.CorrelationStage{stage}},
			{ID: "DUP-1", Stages: []schema.CorrelationStage{stage}},
		},
	}
	if _, err := robustness.RunQA(dupRS, corpus.BuildSyntheticCorpus()); err == nil {
		t.Fatalf("expected RunQA to reject duplicate rule IDs")
	}

	// Dead rule matching zero scenarios gets score 0 and Grade F.
	deadRS := schema.Ruleset{
		RulesetID: "dead",
		Rules: []schema.DetectionRule{
			{ID: "DEAD-1", Framework: "ATLAS", TechniqueID: "AML.T0000", Stages: []schema.CorrelationStage{stage}},
		},
	}
	rep, err := robustness.RunQA(deadRS, corpus.BuildSyntheticCorpus())
	if err != nil {
		t.Fatalf("run QA on dead rule: %v", err)
	}
	if rep.BrittleCount != 1 || rep.Results[0].Grade != "F" || rep.Results[0].Score != 0 {
		t.Fatalf("expected Grade F (0) for dead rule, got %+v", rep.Results[0])
	}
}
