// Package engine implements a zero-dependency compiled stateful sliding-window
// telemetry correlation engine for MITRE ATT&CK and MITRE ATLAS detection rules.
package engine

import (
	"fmt"
	"math"
	"regexp"
	"strings"

	"github.com/jdishongh3/purpletrace/internal/schema"
)

type compiledPredicate struct {
	field     string
	op        string
	rawValue  any
	strLower  string
	numValue  float64
	hasNum    bool
	setExact  map[string]struct{}
	setLower  map[string]struct{}
	regexComp *regexp.Regexp
}

type compiledStage struct {
	name  string
	allOf []compiledPredicate
	anyOf []compiledPredicate
}

type compiledRule struct {
	meta   schema.DetectionRule
	stages []compiledStage
}

// Engine executes pre-compiled detection rules against streaming or batched telemetry.
type Engine struct {
	ruleset schema.Ruleset
	rules   []compiledRule
}

// Compile validates and pre-compiles a Ruleset for high-throughput evaluation.
func Compile(rs schema.Ruleset) (*Engine, error) {
	compiled := make([]compiledRule, 0, len(rs.Rules))
	for _, r := range rs.Rules {
		cr := compiledRule{
			meta:   r,
			stages: make([]compiledStage, 0, len(r.Stages)),
		}
		for _, st := range r.Stages {
			cs := compiledStage{
				name:  st.StageName,
				allOf: make([]compiledPredicate, 0, len(st.AllOf)),
				anyOf: make([]compiledPredicate, 0, len(st.AnyOf)),
			}
			for _, p := range st.AllOf {
				cp, err := compilePredicate(p)
				if err != nil {
					return nil, fmt.Errorf("rule %s stage %s: %w", r.ID, st.StageName, err)
				}
				cs.allOf = append(cs.allOf, cp)
			}
			for _, p := range st.AnyOf {
				cp, err := compilePredicate(p)
				if err != nil {
					return nil, fmt.Errorf("rule %s stage %s: %w", r.ID, st.StageName, err)
				}
				cs.anyOf = append(cs.anyOf, cp)
			}
			cr.stages = append(cr.stages, cs)
		}
		compiled = append(compiled, cr)
	}
	return &Engine{ruleset: rs, rules: compiled}, nil
}

// Ruleset returns the underlying ruleset loaded in the engine.
func (e *Engine) Ruleset() schema.Ruleset {
	return e.ruleset
}

func compilePredicate(p schema.Predicate) (compiledPredicate, error) {
	cp := compiledPredicate{
		field:    p.Field,
		op:       p.Op,
		rawValue: p.Value,
	}
	if s, ok := p.Value.(string); ok {
		cp.strLower = strings.ToLower(s)
	}
	if f, ok := toFloat(p.Value); ok {
		cp.numValue = f
		cp.hasNum = true
	}

	switch p.Op {
	case "eq", "eq_ci", "neq", "neq_ci", "contains", "contains_ci", "prefix_ci":
		// scalar comparison
	case "gt", "gte", "lt", "lte":
		if !cp.hasNum {
			return cp, fmt.Errorf("operator %q requires numeric value on field %q", p.Op, p.Field)
		}
	case "in", "in_ci":
		items, ok := toStringSlice(p.Value)
		if !ok {
			return cp, fmt.Errorf("operator %q requires array value on field %q", p.Op, p.Field)
		}
		cp.setExact = make(map[string]struct{}, len(items))
		cp.setLower = make(map[string]struct{}, len(items))
		for _, item := range items {
			cp.setExact[item] = struct{}{}
			cp.setLower[strings.ToLower(item)] = struct{}{}
		}
	case "regex":
		pattern, ok := p.Value.(string)
		if !ok {
			return cp, fmt.Errorf("operator regex requires string pattern on field %q", p.Field)
		}
		re, err := regexp.Compile(pattern)
		if err != nil {
			return cp, fmt.Errorf("invalid regex %q: %w", pattern, err)
		}
		cp.regexComp = re
	default:
		return cp, fmt.Errorf("unsupported predicate operator %q", p.Op)
	}
	return cp, nil
}

func (cp compiledPredicate) eval(ev schema.TelemetryEvent) bool {
	val, exists := ev.GetField(cp.field)
	if !exists {
		return false
	}

	switch cp.op {
	case "eq":
		return valuesEqualExact(val, cp.rawValue)
	case "eq_ci":
		if s, ok := val.(string); ok {
			return strings.ToLower(s) == cp.strLower
		}
		return valuesEqualExact(val, cp.rawValue)
	case "neq":
		return !valuesEqualExact(val, cp.rawValue)
	case "neq_ci":
		if s, ok := val.(string); ok {
			return strings.ToLower(s) != cp.strLower
		}
		return !valuesEqualExact(val, cp.rawValue)
	case "contains":
		s, ok := val.(string)
		target, ok2 := cp.rawValue.(string)
		return ok && ok2 && strings.Contains(s, target)
	case "contains_ci":
		s, ok := val.(string)
		return ok && strings.Contains(strings.ToLower(s), cp.strLower)
	case "prefix_ci":
		s, ok := val.(string)
		return ok && strings.HasPrefix(strings.ToLower(s), cp.strLower)
	case "gt":
		f, ok := toFloat(val)
		return ok && f > cp.numValue
	case "gte":
		f, ok := toFloat(val)
		return ok && f >= cp.numValue
	case "lt":
		f, ok := toFloat(val)
		return ok && f < cp.numValue
	case "lte":
		f, ok := toFloat(val)
		return ok && f <= cp.numValue
	case "in":
		s, ok := val.(string)
		if !ok {
			return false
		}
		_, found := cp.setExact[s]
		return found
	case "in_ci":
		s, ok := val.(string)
		if !ok {
			return false
		}
		_, found := cp.setLower[strings.ToLower(s)]
		return found
	case "regex":
		s, ok := val.(string)
		return ok && cp.regexComp.MatchString(s)
	default:
		return false
	}
}

func (cs compiledStage) matches(ev schema.TelemetryEvent) bool {
	for _, p := range cs.allOf {
		if !p.eval(ev) {
			return false
		}
	}
	if len(cs.anyOf) > 0 {
		matchedAny := false
		for _, p := range cs.anyOf {
			if p.eval(ev) {
				matchedAny = true
				break
			}
		}
		if !matchedAny {
			return false
		}
	}
	return len(cs.allOf) > 0 || len(cs.anyOf) > 0
}

type partialChain struct {
	nextStage  int
	firstTS    int64
	matchedIDs []string
}

// EvaluateStream runs all compiled rules over a time-ordered stream of TelemetryEvents
// and returns all triggered Alerts.
func (e *Engine) EvaluateStream(events []schema.TelemetryEvent) []schema.Alert {
	var alerts []schema.Alert
	// Per-rule, per-entity active partial matches for multi-stage rules.
	state := make([]map[string][]partialChain, len(e.rules))
	for i, r := range e.rules {
		if len(r.stages) > 1 {
			state[i] = make(map[string][]partialChain, 16)
		}
	}

	for _, ev := range events {
		for rIdx := range e.rules {
			rule := &e.rules[rIdx]
			if len(rule.stages) == 1 {
				if rule.stages[0].matches(ev) {
					alerts = append(alerts, schema.Alert{
						RuleID:          rule.meta.ID,
						RuleName:        rule.meta.Name,
						Framework:       rule.meta.Framework,
						Tactic:          rule.meta.Tactic,
						TechniqueID:     rule.meta.TechniqueID,
						Severity:        rule.meta.Severity,
						EntityKey:       ev.GroupKey(rule.meta.GroupBy),
						MatchedEventIDs: []string{ev.EventID},
						FirstStageTS:    ev.Timestamp,
						AlertTS:         ev.Timestamp,
						MTTDSeconds:     0,
					})
				}
				continue
			}

			// Multi-stage stateful sliding-window correlation.
			entity := ev.GroupKey(rule.meta.GroupBy)
			win := rule.meta.WindowSeconds
			chains := state[rIdx][entity]
			var kept []partialChain
			fired := false

			for _, ch := range chains {
				// Evict expired chains outside the sliding window.
				if win > 0 && ev.Timestamp-ch.firstTS > win {
					continue
				}
				// Guard against negative clock inversion exceeding window tolerance.
				if ev.Timestamp < ch.firstTS {
					kept = append(kept, ch)
					continue
				}
				if rule.stages[ch.nextStage].matches(ev) {
					nextIDs := make([]string, len(ch.matchedIDs)+1)
					copy(nextIDs, ch.matchedIDs)
					nextIDs[len(ch.matchedIDs)] = ev.EventID

					if ch.nextStage+1 == len(rule.stages) {
						if !fired {
							alerts = append(alerts, schema.Alert{
								RuleID:          rule.meta.ID,
								RuleName:        rule.meta.Name,
								Framework:       rule.meta.Framework,
								Tactic:          rule.meta.Tactic,
								TechniqueID:     rule.meta.TechniqueID,
								Severity:        rule.meta.Severity,
								EntityKey:       entity,
								MatchedEventIDs: nextIDs,
								FirstStageTS:    ch.firstTS,
								AlertTS:         ev.Timestamp,
								MTTDSeconds:     ev.Timestamp - ch.firstTS,
							})
							fired = true
						}
						// Consumed completed chain.
						continue
					}
					kept = append(kept, partialChain{
						nextStage:  ch.nextStage + 1,
						firstTS:    ch.firstTS,
						matchedIDs: nextIDs,
					})
				} else {
					kept = append(kept, ch)
				}
			}

			// Check if this event also opens a fresh stage-0 chain.
			if rule.stages[0].matches(ev) {
				kept = append(kept, partialChain{
					nextStage:  1,
					firstTS:    ev.Timestamp,
					matchedIDs: []string{ev.EventID},
				})
				// Cap per-entity open partial chains to bound memory under burst noise.
				if len(kept) > 32 {
					kept = kept[len(kept)-32:]
				}
			}

			if len(kept) == 0 {
				delete(state[rIdx], entity)
			} else {
				state[rIdx][entity] = kept
			}
		}
	}

	return alerts
}

// EvaluateScenario evaluates all rules against a single isolated Scenario.
func (e *Engine) EvaluateScenario(s schema.Scenario) []schema.Alert {
	return e.EvaluateStream(s.Events)
}

func valuesEqualExact(a, b any) bool {
	if fa, ok := toFloat(a); ok {
		if fb, ok2 := toFloat(b); ok2 {
			return math.Abs(fa-fb) < 1e-9
		}
	}
	if ba, ok := a.(bool); ok {
		if bb, ok2 := b.(bool); ok2 {
			return ba == bb
		}
	}
	if sa, ok := a.(string); ok {
		if sb, ok2 := b.(string); ok2 {
			return sa == sb
		}
	}
	return fmt.Sprint(a) == fmt.Sprint(b)
}

func toFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case int32:
		return float64(n), true
	case uint:
		return float64(n), true
	case uint64:
		return float64(n), true
	default:
		return 0, false
	}
}

func toStringSlice(v any) ([]string, bool) {
	switch arr := v.(type) {
	case []string:
		return arr, true
	case []any:
		out := make([]string, 0, len(arr))
		for _, item := range arr {
			out = append(out, fmt.Sprint(item))
		}
		return out, true
	default:
		return nil, false
	}
}
