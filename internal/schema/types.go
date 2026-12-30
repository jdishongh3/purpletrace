// Package schema defines telemetry event contracts, stateful detection rules,
// synthetic purple-team scenarios, and emitted correlation alerts.
package schema

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
)

const maxRulesetBytes = 16 << 20 // 16 MiB defensive upper bound for custom JSON rulesets

// TelemetryEvent represents a single normalized, non-weaponized security telemetry record
// emitted by an AI agent runtime, MCP proxy, IAM broker, or Linux kernel sandbox audit log.
type TelemetryEvent struct {
	EventID     string         `json:"event_id"`
	Timestamp   int64          `json:"timestamp"`
	EventKind   string         `json:"event_kind"`
	SessionID   string         `json:"session_id,omitempty"`
	HostID      string         `json:"host_id,omitempty"`
	PrincipalID string         `json:"principal_id,omitempty"`
	Attributes  map[string]any `json:"attributes,omitempty"`
}

// GetField resolves top-level canonical fields or nested attributes for predicate matching.
func (e TelemetryEvent) GetField(field string) (any, bool) {
	switch field {
	case "event_id":
		return e.EventID, e.EventID != ""
	case "timestamp":
		return e.Timestamp, true
	case "event_kind":
		return e.EventKind, e.EventKind != ""
	case "session_id":
		return e.SessionID, e.SessionID != ""
	case "host_id":
		return e.HostID, e.HostID != ""
	case "principal_id":
		return e.PrincipalID, e.PrincipalID != ""
	default:
		if e.Attributes == nil {
			return nil, false
		}
		v, ok := e.Attributes[field]
		return v, ok
	}
}

// GroupKey returns the entity identifier used to isolate stateful sliding-window tracking.
func (e TelemetryEvent) GroupKey(groupBy string) string {
	switch groupBy {
	case "session_id":
		if e.SessionID != "" {
			return e.SessionID
		}
	case "host_id":
		if e.HostID != "" {
			return e.HostID
		}
	case "principal_id":
		if e.PrincipalID != "" {
			return e.PrincipalID
		}
	case "":
		// Fall through to default entity precedence below.
	default:
		if v, ok := e.GetField(groupBy); ok && v != nil {
			if s, isStr := v.(string); isStr {
				if s != "" {
					return s
				}
			} else {
				return fmt.Sprint(v)
			}
		}
	}
	// Fallback chain when a specific correlation key is omitted.
	// When groupBy was explicitly requested but missing, namespace the fallback key
	// so it cannot collide with legitimate entities in the requested namespace.
	if groupBy == "" {
		if e.SessionID != "" {
			return e.SessionID
		}
		if e.HostID != "" {
			return e.HostID
		}
		if e.PrincipalID != "" {
			return e.PrincipalID
		}
		return "global"
	}
	if e.SessionID != "" {
		return "fallback:session_id:" + e.SessionID
	}
	if e.HostID != "" {
		return "fallback:host_id:" + e.HostID
	}
	if e.PrincipalID != "" {
		return "fallback:principal_id:" + e.PrincipalID
	}
	return "fallback:global"
}

// Clone returns a deep copy of the TelemetryEvent safe for perturbation testing.
func (e TelemetryEvent) Clone() TelemetryEvent {
	cp := e
	if e.Attributes != nil {
		cp.Attributes = make(map[string]any, len(e.Attributes))
		for k, v := range e.Attributes {
			cp.Attributes[k] = cloneValue(v)
		}
	}
	return cp
}

func cloneValue(v any) any {
	switch val := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, elem := range val {
			out[k] = cloneValue(elem)
		}
		return out
	case []any:
		out := make([]any, len(val))
		for i, elem := range val {
			out[i] = cloneValue(elem)
		}
		return out
	case []string:
		out := make([]string, len(val))
		copy(out, val)
		return out
	default:
		return v
	}
}

// Predicate defines a single deterministic field comparison inside a detection stage.
type Predicate struct {
	Field string `json:"field"`
	Op    string `json:"op"`
	Value any    `json:"value"`
}

// CorrelationStage represents one ordered step in a detection rule.
// An event satisfies a stage when every predicate in AllOf matches (if non-empty)
// and at least one predicate in AnyOf matches (if non-empty).
type CorrelationStage struct {
	StageName string      `json:"stage_name"`
	AllOf     []Predicate `json:"all_of,omitempty"`
	AnyOf     []Predicate `json:"any_of,omitempty"`
}

// DetectionRule defines a MITRE ATT&CK or MITRE ATLAS detection-as-code rule.
type DetectionRule struct {
	ID            string             `json:"id"`
	Name          string             `json:"name"`
	Framework     string             `json:"framework"` // "ATLAS" or "ATT&CK"
	Tactic        string             `json:"tactic"`
	TechniqueID   string             `json:"technique_id"`
	TechniqueName string             `json:"technique_name"`
	Severity      string             `json:"severity"` // CRITICAL, HIGH, MEDIUM, LOW
	GroupBy       string             `json:"group_by"` // session_id, host_id, principal_id
	WindowSeconds int64              `json:"window_seconds"`
	Stages        []CorrelationStage `json:"stages"`
}

// Ruleset wraps a versioned collection of defensive detection rules.
type Ruleset struct {
	RulesetID   string          `json:"ruleset_id"`
	Description string          `json:"description"`
	Rules       []DetectionRule `json:"rules"`
}

// Clone returns a deep copy of the Ruleset, isolating rules, stages, and predicates.
func (rs Ruleset) Clone() Ruleset {
	cp := Ruleset{
		RulesetID:   rs.RulesetID,
		Description: rs.Description,
		Rules:       make([]DetectionRule, len(rs.Rules)),
	}
	for i, r := range rs.Rules {
		rcp := r
		rcp.Stages = make([]CorrelationStage, len(r.Stages))
		for j, st := range r.Stages {
			scp := CorrelationStage{
				StageName: st.StageName,
			}
			if len(st.AllOf) > 0 {
				scp.AllOf = make([]Predicate, len(st.AllOf))
				for k, p := range st.AllOf {
					p.Value = cloneValue(p.Value)
					scp.AllOf[k] = p
				}
			}
			if len(st.AnyOf) > 0 {
				scp.AnyOf = make([]Predicate, len(st.AnyOf))
				for k, p := range st.AnyOf {
					p.Value = cloneValue(p.Value)
					scp.AnyOf[k] = p
				}
			}
			rcp.Stages[j] = scp
		}
		cp.Rules[i] = rcp
	}
	return cp
}

// ValidateRuleset enforces structural invariants on a Ruleset prior to compilation.
func ValidateRuleset(rs Ruleset) error {
	if len(rs.Rules) == 0 {
		return fmt.Errorf("ruleset %q contains zero rules", rs.RulesetID)
	}
	seenIDs := make(map[string]struct{}, len(rs.Rules))
	for i, r := range rs.Rules {
		if strings.TrimSpace(r.ID) == "" {
			return fmt.Errorf("rule[%d] missing id", i)
		}
		if _, dup := seenIDs[r.ID]; dup {
			return fmt.Errorf("duplicate rule id %q", r.ID)
		}
		seenIDs[r.ID] = struct{}{}
		if r.WindowSeconds < 0 {
			return fmt.Errorf("rule %q has negative window_seconds %d", r.ID, r.WindowSeconds)
		}
		if len(r.Stages) == 0 {
			return fmt.Errorf("rule[%d] (%q) missing stages", i, r.ID)
		}
		for j, st := range r.Stages {
			if len(st.AllOf) == 0 && len(st.AnyOf) == 0 {
				return fmt.Errorf("rule %q stage[%d] (%q) has zero predicates", r.ID, j, st.StageName)
			}
			for _, p := range st.AllOf {
				if strings.TrimSpace(p.Field) == "" {
					return fmt.Errorf("rule %q stage %q has predicate with empty field", r.ID, st.StageName)
				}
			}
			for _, p := range st.AnyOf {
				if strings.TrimSpace(p.Field) == "" {
					return fmt.Errorf("rule %q stage %q has predicate with empty field", r.ID, st.StageName)
				}
			}
		}
	}
	return nil
}

// LoadRulesetBytes parses a JSON ruleset payload into a validated Ruleset.
// Numbers are decoded with json.Number to preserve exact 64-bit integer precision.
func LoadRulesetBytes(data []byte) (Ruleset, error) {
	if len(data) > maxRulesetBytes {
		return Ruleset{}, fmt.Errorf("ruleset payload exceeds maximum allowed size (%d bytes)", maxRulesetBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var rs Ruleset
	if err := dec.Decode(&rs); err != nil {
		return Ruleset{}, fmt.Errorf("parse ruleset JSON: %w", err)
	}
	// Reject trailing tokens after the root JSON object.
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return Ruleset{}, fmt.Errorf("parse ruleset JSON: unexpected trailing content")
	}
	if err := ValidateRuleset(rs); err != nil {
		return Ruleset{}, err
	}
	return rs, nil
}

// LoadRulesetFile reads and parses a JSON ruleset from disk with bounded read size.
func LoadRulesetFile(path string) (Ruleset, error) {
	f, err := os.Open(path)
	if err != nil {
		return Ruleset{}, fmt.Errorf("read ruleset %s: %w", path, err)
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, maxRulesetBytes+1))
	if err != nil {
		return Ruleset{}, fmt.Errorf("read ruleset %s: %w", path, err)
	}
	if len(raw) > maxRulesetBytes {
		return Ruleset{}, fmt.Errorf("read ruleset %s: file exceeds maximum allowed size (%d bytes)", path, maxRulesetBytes)
	}
	return LoadRulesetBytes(raw)
}

// Alert is emitted when a rule completes all ordered correlation stages within its window.
type Alert struct {
	RuleID          string   `json:"rule_id"`
	RuleName        string   `json:"rule_name"`
	Framework       string   `json:"framework"`
	Tactic          string   `json:"tactic"`
	TechniqueID     string   `json:"technique_id"`
	Severity        string   `json:"severity"`
	EntityKey       string   `json:"entity_key"`
	MatchedEventIDs []string `json:"matched_event_ids"`
	FirstStageTS    int64    `json:"first_stage_ts"`
	AlertTS         int64    `json:"alert_ts"`
	MTTDSeconds     int64    `json:"mttd_seconds"`
}

// Scenario represents a labeled synthetic purple-team telemetry trace (either a benign
// operational baseline or an abstract adversary-emulation technique trace).
type Scenario struct {
	ID            string           `json:"id"`
	Name          string           `json:"name"`
	Description   string           `json:"description"`
	Framework     string           `json:"framework"` // "ATLAS", "ATT&CK", or "BENIGN"
	Tactic        string           `json:"tactic,omitempty"`
	TechniqueID   string           `json:"technique_id,omitempty"`
	TechniqueName string           `json:"technique_name,omitempty"`
	Severity      string           `json:"severity,omitempty"`
	IsMalicious   bool             `json:"is_malicious"`
	Events        []TelemetryEvent `json:"events"`
}

// Clone returns a deep copy of a Scenario and all its events.
func (s Scenario) Clone() Scenario {
	cp := s
	cp.Events = make([]TelemetryEvent, len(s.Events))
	for i, ev := range s.Events {
		cp.Events[i] = ev.Clone()
	}
	return cp
}

// KillChainScenario models a realistic multi-stage cross-domain (ATLAS -> ATT&CK)
// synthetic telemetry trajectory used to quantify defense-in-depth interception.
type KillChainScenario struct {
	ID          string           `json:"id"`
	Name        string           `json:"name"`
	Description string           `json:"description"`
	Techniques  []string         `json:"techniques"`
	Events      []TelemetryEvent `json:"events"`
}
