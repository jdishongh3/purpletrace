package corpus_test

import (
	"testing"

	"github.com/jdishongh3/purpletrace/internal/corpus"
)

func TestSyntheticCorpusInvariants(t *testing.T) {
	scenarios := corpus.BuildSyntheticCorpus()
	if len(scenarios) != 74 {
		t.Fatalf("expected 74 synthetic scenarios, got %d", len(scenarios))
	}

	var atlasCount, attackCount, benignCount int
	seenScenID := make(map[string]struct{}, len(scenarios))
	for _, sc := range scenarios {
		if sc.ID == "" {
			t.Fatalf("scenario has empty ID")
		}
		if _, dup := seenScenID[sc.ID]; dup {
			t.Fatalf("duplicate scenario ID %q", sc.ID)
		}
		seenScenID[sc.ID] = struct{}{}

		if len(sc.Events) == 0 {
			t.Fatalf("scenario %s has zero events", sc.ID)
		}
		switch sc.Framework {
		case "ATLAS":
			if !sc.IsMalicious {
				t.Fatalf("ATLAS scenario %s must be marked malicious", sc.ID)
			}
			atlasCount++
		case "ATT&CK":
			if !sc.IsMalicious {
				t.Fatalf("ATT&CK scenario %s must be marked malicious", sc.ID)
			}
			attackCount++
		case "BENIGN":
			if sc.IsMalicious {
				t.Fatalf("BENIGN scenario %s must not be marked malicious", sc.ID)
			}
			benignCount++
		default:
			t.Fatalf("unexpected framework %q in scenario %s", sc.Framework, sc.ID)
		}

		seenEvID := make(map[string]struct{}, len(sc.Events))
		for i, ev := range sc.Events {
			if ev.EventID == "" || ev.EventKind == "" || ev.SessionID == "" || ev.HostID == "" || ev.PrincipalID == "" {
				t.Fatalf("scenario %s event[%d] missing required telemetry fields: %+v", sc.ID, i, ev)
			}
			if _, dup := seenEvID[ev.EventID]; dup {
				t.Fatalf("scenario %s has duplicate event_id %q", sc.ID, ev.EventID)
			}
			seenEvID[ev.EventID] = struct{}{}
			if i > 0 && ev.Timestamp < sc.Events[i-1].Timestamp {
				t.Fatalf("scenario %s event[%d] timestamp decreased (%d < %d)", sc.ID, i, ev.Timestamp, sc.Events[i-1].Timestamp)
			}
		}
	}

	if atlasCount != 7 || attackCount != 7 || benignCount != 60 {
		t.Fatalf("unexpected scenario distribution: ATLAS=%d ATT&CK=%d BENIGN=%d", atlasCount, attackCount, benignCount)
	}

	// Verify fresh independent instances across calls.
	scenarios[0].Events[0].EventKind = "mutated"
	fresh := corpus.BuildSyntheticCorpus()
	if fresh[0].Events[0].EventKind == "mutated" {
		t.Fatalf("BuildSyntheticCorpus returned shared mutable state")
	}
}

func TestKillChainScenariosInvariants(t *testing.T) {
	chains := corpus.BuildKillChainScenarios()
	if len(chains) != 3 {
		t.Fatalf("expected 3 cross-plane kill chains, got %d", len(chains))
	}
	seenID := make(map[string]struct{}, len(chains))
	for _, kc := range chains {
		if kc.ID == "" || len(kc.Techniques) < 3 || len(kc.Events) < 3 {
			t.Fatalf("invalid kill chain %+v", kc)
		}
		if _, dup := seenID[kc.ID]; dup {
			t.Fatalf("duplicate kill chain ID %q", kc.ID)
		}
		seenID[kc.ID] = struct{}{}
		for i, ev := range kc.Events {
			if ev.EventID == "" || ev.EventKind == "" {
				t.Fatalf("kill chain %s event[%d] missing ID or kind", kc.ID, i)
			}
			if i > 0 && ev.Timestamp < kc.Events[i-1].Timestamp {
				t.Fatalf("kill chain %s event[%d] timestamp not monotonic", kc.ID, i)
			}
		}
	}
}
