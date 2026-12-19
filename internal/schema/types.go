// Package schema defines telemetry event contracts, stateful detection rules,
// synthetic purple-team scenarios, and emitted correlation alerts.
package schema

import (
	"encoding/json"
	"fmt"
	"os"
)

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
	default:
		if v, ok := e.GetField(groupBy); ok {
			return fmt.Sprint(v)
		}
	}
	// Fallback chain when a specific correlation key is omitted.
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

// Clone returns a deep copy of the TelemetryEvent safe for perturbation testing.
func (e TelemetryEvent) Clone() TelemetryEvent {
	cp := e
	if e.Attributes != nil {
		cp.Attributes = make(map[string]any, len(e.Attributes))
		for k, v := range e.Attributes {
			cp.Attributes[k] = v
		}
	}
	return cp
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

// LoadRulesetBytes parses a JSON ruleset payload into a validated Ruleset.
func LoadRulesetBytes(data []byte) (Ruleset, error) {
	var rs Ruleset
	if err := json.Unmarshal(data, &rs); err != nil {
		return Ruleset{}, fmt.Errorf("parse ruleset JSON: %w", err)
	}
	if len(rs.Rules) == 0 {
		return Ruleset{}, fmt.Errorf("ruleset %q contains zero rules", rs.RulesetID)
	}
	for i, r := range rs.Rules {
		if r.ID == "" || len(r.Stages) == 0 {
			return Ruleset{}, fmt.Errorf("rule[%d] (%q) missing id or stages", i, r.ID)
		}
	}
	return rs, nil
}

// LoadRulesetFile reads and parses a JSON ruleset from disk.
func LoadRulesetFile(path string) (Ruleset, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Ruleset{}, fmt.Errorf("read ruleset %s: %w", path, err)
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
