// Package engine implements a zero-dependency compiled stateful sliding-window
// telemetry correlation engine for MITRE ATT&CK and MITRE ATLAS detection rules.
package engine

import (
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"regexp"
	"strings"

	"github.com/jdishongh3/purpletrace/internal/schema"
)

const (
	maxChainsPerEntity  = 32
	smallSetThreshold   = 8
	initialSweepTrigger = 256
	inlineIDCap         = 3 // stores up to 3 prior IDs inline (covers 1..4-stage rules without heap alloc)
)

type fieldKind uint8

const (
	fieldAttr fieldKind = iota
	fieldEventID
	fieldTimestamp
	fieldEventKind
	fieldSessionID
	fieldHostID
	fieldPrincipalID
)

type compiledPredicate struct {
	field     string
	fKind     fieldKind
	op        string
	rawValue  any
	strRaw    string
	strLower  string
	hasStr    bool
	isASCII   bool
	numValue  float64
	hasNum    bool
	intValue  int64
	hasInt    bool
	boolValue bool
	hasBool   bool
	listExact []string
	listLower []string
	listASCII bool
	setExact  map[string]struct{}
	setLower  map[string]struct{}
	regexComp *regexp.Regexp
}

type compiledStage struct {
	name        string
	allOf       []compiledPredicate
	allOfNoKind []compiledPredicate // allOf excluding allOf[kindPredIdx] when kindPredIdx >= 0
	anyOf       []compiledPredicate
	fixedKind   string // lowercased event_kind from eq/eq_ci in allOf, if any
	kindPredIdx int    // index in allOf of eq_ci event_kind predicate (-1 if none or case-sensitive eq)
}

type compiledRule struct {
	meta   schema.DetectionRule
	stages []compiledStage
}

// Engine executes pre-compiled detection rules against streaming or batched telemetry.
// A compiled Engine is immutable and safe for concurrent use across goroutines.
type Engine struct {
	ruleset       schema.Ruleset
	rules         []compiledRule
	byKind        map[string][]int // lowercased event_kind -> sorted rule indices
	wildcardRules []int            // sorted rule indices with >= 1 stage unconstrained on event_kind
}

// Compile validates and pre-compiles a Ruleset for high-throughput evaluation.
func Compile(rs schema.Ruleset) (*Engine, error) {
	if err := schema.ValidateRuleset(rs); err != nil {
		return nil, err
	}
	clonedRS := rs.Clone()
	compiled := make([]compiledRule, 0, len(clonedRS.Rules))
	byKind := make(map[string][]int, len(clonedRS.Rules)*2)
	var wildcardRules []int

	for rIdx, r := range clonedRS.Rules {
		cr := compiledRule{
			meta:   r,
			stages: make([]compiledStage, 0, len(r.Stages)),
		}
		stageKinds := make([]string, 0, len(r.Stages))
		isWildcard := false

		for _, st := range r.Stages {
			cs := compiledStage{
				name:        st.StageName,
				allOf:       make([]compiledPredicate, 0, len(st.AllOf)),
				anyOf:       make([]compiledPredicate, 0, len(st.AnyOf)),
				kindPredIdx: -1,
			}
			for idx, p := range st.AllOf {
				cp, err := compilePredicate(p)
				if err != nil {
					return nil, fmt.Errorf("rule %s stage %s: %w", r.ID, st.StageName, err)
				}
				if cs.fixedKind == "" && cp.fKind == fieldEventKind && cp.hasStr && cp.strLower != "" && (cp.op == "eq" || cp.op == "eq_ci") {
					cs.fixedKind = cp.strLower
					if cp.op == "eq_ci" {
						cs.kindPredIdx = idx
					}
				}
				cs.allOf = append(cs.allOf, cp)
			}
			if cs.kindPredIdx >= 0 {
				cs.allOfNoKind = make([]compiledPredicate, 0, len(cs.allOf)-1)
				for idx, cp := range cs.allOf {
					if idx != cs.kindPredIdx {
						cs.allOfNoKind = append(cs.allOfNoKind, cp)
					}
				}
			}
			for _, p := range st.AnyOf {
				cp, err := compilePredicate(p)
				if err != nil {
					return nil, fmt.Errorf("rule %s stage %s: %w", r.ID, st.StageName, err)
				}
				cs.anyOf = append(cs.anyOf, cp)
			}
			if cs.fixedKind == "" {
				isWildcard = true
			} else {
				stageKinds = append(stageKinds, cs.fixedKind)
			}
			cr.stages = append(cr.stages, cs)
		}

		compiled = append(compiled, cr)
		if isWildcard {
			wildcardRules = append(wildcardRules, rIdx)
		} else {
			seenKind := make(map[string]struct{}, len(stageKinds))
			for _, k := range stageKinds {
				if _, exists := seenKind[k]; exists {
					continue
				}
				seenKind[k] = struct{}{}
				byKind[k] = append(byKind[k], rIdx)
			}
		}
	}

	return &Engine{
		ruleset:       clonedRS,
		rules:         compiled,
		byKind:        byKind,
		wildcardRules: wildcardRules,
	}, nil
}

// Ruleset returns a defensive copy of the underlying ruleset loaded in the engine.
func (e *Engine) Ruleset() schema.Ruleset {
	return e.ruleset.Clone()
}

func resolveFieldKind(field string) fieldKind {
	switch field {
	case "event_id":
		return fieldEventID
	case "timestamp":
		return fieldTimestamp
	case "event_kind":
		return fieldEventKind
	case "session_id":
		return fieldSessionID
	case "host_id":
		return fieldHostID
	case "principal_id":
		return fieldPrincipalID
	default:
		return fieldAttr
	}
}

func compilePredicate(p schema.Predicate) (compiledPredicate, error) {
	cp := compiledPredicate{
		field:    p.Field,
		fKind:    resolveFieldKind(p.Field),
		op:       p.Op,
		rawValue: p.Value,
	}
	if s, ok := p.Value.(string); ok {
		cp.strRaw = s
		cp.strLower = strings.ToLower(s)
		cp.hasStr = true
		cp.isASCII = isASCII(s)
	}
	if b, ok := p.Value.(bool); ok {
		cp.boolValue = b
		cp.hasBool = true
	}
	if i64, ok := toExactInt64(p.Value); ok {
		cp.intValue = i64
		cp.hasInt = true
	}
	if f, ok := toFloat(p.Value); ok {
		cp.numValue = f
		cp.hasNum = true
	}

	switch p.Op {
	case "eq", "eq_ci", "neq", "neq_ci":
		if cp.hasNum && math.IsNaN(cp.numValue) {
			return cp, fmt.Errorf("operator %q cannot use NaN on field %q", p.Op, p.Field)
		}
	case "contains", "contains_ci", "prefix_ci":
		if !cp.hasStr {
			return cp, fmt.Errorf("operator %q requires string value on field %q", p.Op, p.Field)
		}
	case "gt", "gte", "lt", "lte":
		if !cp.hasNum || math.IsNaN(cp.numValue) || math.IsInf(cp.numValue, 0) {
			return cp, fmt.Errorf("operator %q requires finite numeric value on field %q", p.Op, p.Field)
		}
	case "in", "in_ci":
		items, ok := toStringSlice(p.Value)
		if !ok {
			return cp, fmt.Errorf("operator %q requires string array value on field %q", p.Op, p.Field)
		}
		allASCII := true
		for _, item := range items {
			if !isASCII(item) {
				allASCII = false
				break
			}
		}
		cp.listASCII = allASCII
		if len(items) <= smallSetThreshold {
			cp.listExact = make([]string, len(items))
			cp.listLower = make([]string, len(items))
			for i, item := range items {
				cp.listExact[i] = item
				cp.listLower[i] = strings.ToLower(item)
			}
		} else {
			cp.setExact = make(map[string]struct{}, len(items))
			cp.setLower = make(map[string]struct{}, len(items))
			for _, item := range items {
				cp.setExact[item] = struct{}{}
				cp.setLower[strings.ToLower(item)] = struct{}{}
			}
		}
	case "regex":
		if !cp.hasStr {
			return cp, fmt.Errorf("operator regex requires string pattern on field %q", p.Field)
		}
		re, err := regexp.Compile(cp.strRaw)
		if err != nil {
			return cp, fmt.Errorf("invalid regex %q: %w", cp.strRaw, err)
		}
		cp.regexComp = re
	default:
		return cp, fmt.Errorf("unsupported predicate operator %q", p.Op)
	}
	return cp, nil
}

func (cp *compiledPredicate) evalString(s string) bool {
	switch cp.op {
	case "eq":
		return cp.hasStr && s == cp.strRaw
	case "eq_ci":
		return cp.hasStr && equalFoldTarget(s, cp.strLower, cp.isASCII)
	case "neq":
		return !cp.hasStr || s != cp.strRaw
	case "neq_ci":
		return !cp.hasStr || !equalFoldTarget(s, cp.strLower, cp.isASCII)
	case "contains":
		return strings.Contains(s, cp.strRaw)
	case "contains_ci":
		return containsFoldTarget(s, cp.strLower, cp.isASCII)
	case "prefix_ci":
		return hasPrefixFoldTarget(s, cp.strLower, cp.isASCII)
	case "in":
		if cp.setExact != nil {
			_, found := cp.setExact[s]
			return found
		}
		for _, item := range cp.listExact {
			if s == item {
				return true
			}
		}
		return false
	case "in_ci":
		if cp.setLower != nil {
			if len(s) <= 64 {
				var buf [64]byte
				ascii := true
				for i := 0; i < len(s); i++ {
					c := s[i]
					if c >= 0x80 {
						ascii = false
						break
					}
					if c >= 'A' && c <= 'Z' {
						c += 'a' - 'A'
					}
					buf[i] = c
				}
				if ascii {
					_, found := cp.setLower[string(buf[:len(s)])]
					return found
				}
			}
			_, found := cp.setLower[strings.ToLower(s)]
			return found
		}
		for _, item := range cp.listLower {
			if equalFoldTarget(s, item, cp.listASCII) {
				return true
			}
		}
		return false
	case "regex":
		return cp.regexComp.MatchString(s)
	default:
		return false
	}
}

func (cp *compiledPredicate) evalTimestamp(ts int64) bool {
	switch cp.op {
	case "eq", "eq_ci":
		if cp.hasInt {
			return ts == cp.intValue
		}
		return cp.hasNum && !math.IsNaN(cp.numValue) && math.Abs(float64(ts)-cp.numValue) < 1e-9
	case "neq", "neq_ci":
		if cp.hasInt {
			return ts != cp.intValue
		}
		return !cp.hasNum || math.IsNaN(cp.numValue) || math.Abs(float64(ts)-cp.numValue) >= 1e-9
	case "gt":
		if cp.hasInt {
			return ts > cp.intValue
		}
		return float64(ts) > cp.numValue
	case "gte":
		if cp.hasInt {
			return ts >= cp.intValue
		}
		return float64(ts) >= cp.numValue
	case "lt":
		if cp.hasInt {
			return ts < cp.intValue
		}
		return float64(ts) < cp.numValue
	case "lte":
		if cp.hasInt {
			return ts <= cp.intValue
		}
		return float64(ts) <= cp.numValue
	default:
		return false
	}
}

func (cp *compiledPredicate) eval(ev *schema.TelemetryEvent) bool {
	switch cp.fKind {
	case fieldEventKind:
		if ev.EventKind == "" {
			return false
		}
		return cp.evalString(ev.EventKind)
	case fieldSessionID:
		if ev.SessionID == "" {
			return false
		}
		return cp.evalString(ev.SessionID)
	case fieldHostID:
		if ev.HostID == "" {
			return false
		}
		return cp.evalString(ev.HostID)
	case fieldPrincipalID:
		if ev.PrincipalID == "" {
			return false
		}
		return cp.evalString(ev.PrincipalID)
	case fieldEventID:
		if ev.EventID == "" {
			return false
		}
		return cp.evalString(ev.EventID)
	case fieldTimestamp:
		return cp.evalTimestamp(ev.Timestamp)
	}

	if ev.Attributes == nil {
		return false
	}
	val, exists := ev.Attributes[cp.field]
	if !exists {
		return false
	}

	if s, ok := val.(string); ok {
		return cp.evalString(s)
	}

	switch cp.op {
	case "eq", "eq_ci":
		if cp.hasBool {
			b, ok := val.(bool)
			return ok && b == cp.boolValue
		}
		if cp.hasStr {
			return false
		}
		return valuesEqualExact(val, cp.rawValue)
	case "neq", "neq_ci":
		if cp.hasBool {
			b, ok := val.(bool)
			return !ok || b != cp.boolValue
		}
		if cp.hasStr {
			return true
		}
		return !valuesEqualExact(val, cp.rawValue)
	case "gt":
		if cp.hasInt {
			if i64, ok := toExactInt64(val); ok {
				return i64 > cp.intValue
			}
		}
		f, ok := toFloat(val)
		return ok && !math.IsNaN(f) && f > cp.numValue
	case "gte":
		if cp.hasInt {
			if i64, ok := toExactInt64(val); ok {
				return i64 >= cp.intValue
			}
		}
		f, ok := toFloat(val)
		return ok && !math.IsNaN(f) && f >= cp.numValue
	case "lt":
		if cp.hasInt {
			if i64, ok := toExactInt64(val); ok {
				return i64 < cp.intValue
			}
		}
		f, ok := toFloat(val)
		return ok && !math.IsNaN(f) && f < cp.numValue
	case "lte":
		if cp.hasInt {
			if i64, ok := toExactInt64(val); ok {
				return i64 <= cp.intValue
			}
		}
		f, ok := toFloat(val)
		return ok && !math.IsNaN(f) && f <= cp.numValue
	default:
		return false
	}
}

func (cs *compiledStage) matches(ev *schema.TelemetryEvent) bool {
	for i := range cs.allOf {
		if !cs.allOf[i].eval(ev) {
			return false
		}
	}
	if len(cs.anyOf) > 0 {
		matchedAny := false
		for i := range cs.anyOf {
			if cs.anyOf[i].eval(ev) {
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

// matchesAfterKind evaluates a stage whose eq_ci event_kind predicate (kindPredIdx >= 0)
// has already been proven true by the caller's event_kind pre-match.
func (cs *compiledStage) matchesAfterKind(ev *schema.TelemetryEvent) bool {
	for i := range cs.allOfNoKind {
		if !cs.allOfNoKind[i].eval(ev) {
			return false
		}
	}
	if len(cs.anyOf) > 0 {
		matchedAny := false
		for i := range cs.anyOf {
			if cs.anyOf[i].eval(ev) {
				matchedAny = true
				break
			}
		}
		if !matchedAny {
			return false
		}
	}
	return true
}

type partialChain struct {
	firstTS   int64
	lastTS    int64
	nextStage int32
	idCount   int32
	inlineIDs [inlineIDCap]string
	extraIDs  []string // overflow storage only when stage count > inlineIDCap+1
}

func newPartialChain(evID string, ts int64) partialChain {
	var ch partialChain
	ch.firstTS = ts
	ch.lastTS = ts
	ch.nextStage = 1
	ch.idCount = 1
	ch.inlineIDs[0] = evID
	return ch
}

func (ch *partialChain) advance(evID string, ts int64) partialChain {
	next := partialChain{
		firstTS:   ch.firstTS,
		lastTS:    ts,
		nextStage: ch.nextStage + 1,
		idCount:   ch.idCount + 1,
		inlineIDs: ch.inlineIDs,
	}
	cnt := int(ch.idCount)
	if cnt < inlineIDCap {
		next.inlineIDs[cnt] = evID
	} else {
		extraLen := cnt - inlineIDCap
		next.extraIDs = make([]string, extraLen+1)
		copy(next.extraIDs, ch.extraIDs)
		next.extraIDs[extraLen] = evID
	}
	return next
}

func (ch *partialChain) finalizeIDs(finalEvID string) []string {
	cnt := int(ch.idCount)
	out := make([]string, cnt+1)
	inlineN := cnt
	if inlineN > inlineIDCap {
		inlineN = inlineIDCap
	}
	copy(out, ch.inlineIDs[:inlineN])
	if cnt > inlineIDCap {
		copy(out[inlineIDCap:], ch.extraIDs)
	}
	out[cnt] = finalEvID
	return out
}

// entityState is kept <= 128 bytes (120 bytes on 64-bit) so Go's map stores values
// directly inline without per-entry indirect heap allocation. When multi == nil,
// single holds the sole open chain; when multi != nil, multi holds >= 2 chains.
type entityState struct {
	single partialChain
	multi  []partialChain
}

type streamRunner struct {
	engine   *Engine
	alerts   []schema.Alert
	state    []map[string]entityState
	sweepAt  []int
	maxTS    int64
	hasMaxTS bool

	// Per-event lowercased event_kind state (stack-backed for ASCII <= 64 bytes).
	kindPresent bool
	kindFromBuf bool
	kindLen     int
	kindBuf     [64]byte
	kindLower   string
}

func (sr *streamRunner) stageMatches(st *compiledStage, ev *schema.TelemetryEvent) bool {
	if st.fixedKind == "" {
		return st.matches(ev)
	}
	if !sr.kindPresent {
		return false
	}
	if sr.kindFromBuf {
		if len(st.fixedKind) != sr.kindLen || string(sr.kindBuf[:sr.kindLen]) != st.fixedKind {
			return false
		}
	} else if sr.kindLower != st.fixedKind {
		return false
	}
	if st.kindPredIdx >= 0 {
		return st.matchesAfterKind(ev)
	}
	return st.matches(ev)
}

func (sr *streamRunner) evalRule(rIdx int, ev *schema.TelemetryEvent, kindGuaranteed bool) {
	rule := &sr.engine.rules[rIdx]
	if len(rule.stages) == 1 {
		st0 := &rule.stages[0]
		var matched bool
		if kindGuaranteed && st0.kindPredIdx >= 0 {
			matched = st0.matchesAfterKind(ev)
		} else {
			matched = sr.stageMatches(st0, ev)
		}
		if matched {
			sr.alerts = append(sr.alerts, schema.Alert{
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
		return
	}

	// Multi-stage stateful sliding-window correlation.
	win := rule.meta.WindowSeconds
	ruleState := sr.state[rIdx]

	// Fast path: if no chains are open anywhere for this rule, only stage 0 can match.
	if len(ruleState) == 0 {
		if sr.stageMatches(&rule.stages[0], ev) {
			entity := ev.GroupKey(rule.meta.GroupBy)
			ruleState[entity] = entityState{
				single: newPartialChain(ev.EventID, ev.Timestamp),
			}
		}
		return
	}

	entity := ev.GroupKey(rule.meta.GroupBy)
	ent, hasEntity := ruleState[entity]
	if !hasEntity {
		if sr.stageMatches(&rule.stages[0], ev) {
			ruleState[entity] = entityState{
				single: newPartialChain(ev.EventID, ev.Timestamp),
			}
			if win > 0 && len(ruleState) > sr.sweepAt[rIdx] {
				sweepExpiredEntities(ruleState, sr.maxTS, win)
				next := len(ruleState) * 2
				if next < initialSweepTrigger {
					next = initialSweepTrigger
				}
				sr.sweepAt[rIdx] = next
			}
		}
		return
	}

	// Fast path: entity has exactly one open chain stored inline (ent.multi == nil).
	if ent.multi == nil {
		ch := &ent.single
		keepSingle := true
		changed := false

		if ev.Timestamp >= ch.lastTS {
			if win > 0 && uint64(ev.Timestamp)-uint64(ch.firstTS) > uint64(win) {
				keepSingle = false
				changed = true
			} else if sr.stageMatches(&rule.stages[int(ch.nextStage)], ev) {
				if int(ch.nextStage)+1 == len(rule.stages) {
					sr.alerts = append(sr.alerts, schema.Alert{
						RuleID:          rule.meta.ID,
						RuleName:        rule.meta.Name,
						Framework:       rule.meta.Framework,
						Tactic:          rule.meta.Tactic,
						TechniqueID:     rule.meta.TechniqueID,
						Severity:        rule.meta.Severity,
						EntityKey:       entity,
						MatchedEventIDs: ch.finalizeIDs(ev.EventID),
						FirstStageTS:    ch.firstTS,
						AlertTS:         ev.Timestamp,
						MTTDSeconds:     safeNonNegDiff(ev.Timestamp, ch.firstTS),
					})
					keepSingle = false
					changed = true
				} else {
					ent.single = ch.advance(ev.EventID, ev.Timestamp)
					changed = true
				}
			}
		}

		if sr.stageMatches(&rule.stages[0], ev) {
			fresh := newPartialChain(ev.EventID, ev.Timestamp)
			if !keepSingle {
				ruleState[entity] = entityState{single: fresh}
			} else {
				ruleState[entity] = entityState{multi: []partialChain{ent.single, fresh}}
			}
			return
		}

		if !keepSingle {
			delete(ruleState, entity)
		} else if changed {
			ruleState[entity] = ent
		}
		return
	}

	// General path: entity has multiple concurrent open chains.
	chains := ent.multi
	kept := chains[:0]
	fired := false

	for i := range chains {
		ch := &chains[i]
		// Guard against backwards clock inversion violating causal stage order.
		if ev.Timestamp < ch.lastTS {
			kept = append(kept, *ch)
			continue
		}
		// Overflow-safe eviction of expired chains outside the sliding window.
		if win > 0 && uint64(ev.Timestamp)-uint64(ch.firstTS) > uint64(win) {
			continue
		}
		if sr.stageMatches(&rule.stages[int(ch.nextStage)], ev) {
			if int(ch.nextStage)+1 == len(rule.stages) {
				if !fired {
					sr.alerts = append(sr.alerts, schema.Alert{
						RuleID:          rule.meta.ID,
						RuleName:        rule.meta.Name,
						Framework:       rule.meta.Framework,
						Tactic:          rule.meta.Tactic,
						TechniqueID:     rule.meta.TechniqueID,
						Severity:        rule.meta.Severity,
						EntityKey:       entity,
						MatchedEventIDs: ch.finalizeIDs(ev.EventID),
						FirstStageTS:    ch.firstTS,
						AlertTS:         ev.Timestamp,
						MTTDSeconds:     safeNonNegDiff(ev.Timestamp, ch.firstTS),
					})
					fired = true
				}
				// Consumed completed chain.
				continue
			}
			kept = append(kept, ch.advance(ev.EventID, ev.Timestamp))
		} else {
			kept = append(kept, *ch)
		}
	}

	// Check if this event also opens a fresh stage-0 chain.
	if sr.stageMatches(&rule.stages[0], ev) {
		kept = append(kept, newPartialChain(ev.EventID, ev.Timestamp))
		if len(kept) > maxChainsPerEntity {
			kept = pruneChains(kept, maxChainsPerEntity)
		}
	}

	switch len(kept) {
	case 0:
		delete(ruleState, entity)
	case 1:
		ruleState[entity] = entityState{single: kept[0]}
	default:
		for j := len(kept); j < len(chains); j++ {
			chains[j] = partialChain{}
		}
		ruleState[entity] = entityState{multi: kept}
	}
}

// EvaluateStream runs all compiled rules over a time-ordered stream of TelemetryEvents
// and returns all triggered Alerts.
func (e *Engine) EvaluateStream(events []schema.TelemetryEvent) []schema.Alert {
	if len(events) == 0 || len(e.rules) == 0 {
		return nil
	}

	runner := streamRunner{
		engine:  e,
		state:   make([]map[string]entityState, len(e.rules)),
		sweepAt: make([]int, len(e.rules)),
	}
	for i := range e.rules {
		if len(e.rules[i].stages) > 1 {
			runner.state[i] = make(map[string]entityState, 16)
			runner.sweepAt[i] = initialSweepTrigger
		}
	}

	hasByKind := len(e.byKind) > 0
	hasWildcards := len(e.wildcardRules) > 0

	for i := range events {
		ev := &events[i]
		if !runner.hasMaxTS || ev.Timestamp > runner.maxTS {
			runner.maxTS = ev.Timestamp
			runner.hasMaxTS = true
		}

		var kindRules []int
		if ev.EventKind != "" {
			runner.kindPresent = true
			if len(ev.EventKind) <= len(runner.kindBuf) {
				ascii := true
				for j := 0; j < len(ev.EventKind); j++ {
					c := ev.EventKind[j]
					if c >= 0x80 {
						ascii = false
						break
					}
					if c >= 'A' && c <= 'Z' {
						c += 'a' - 'A'
					}
					runner.kindBuf[j] = c
				}
				if ascii {
					runner.kindFromBuf = true
					runner.kindLen = len(ev.EventKind)
					if hasByKind {
						kindRules = e.byKind[string(runner.kindBuf[:runner.kindLen])]
					}
				} else {
					runner.kindFromBuf = false
					runner.kindLower = strings.ToLower(ev.EventKind)
					if hasByKind {
						kindRules = e.byKind[runner.kindLower]
					}
				}
			} else {
				runner.kindFromBuf = false
				runner.kindLower = strings.ToLower(ev.EventKind)
				if hasByKind {
					kindRules = e.byKind[runner.kindLower]
				}
			}
		} else {
			runner.kindPresent = false
		}

		if !hasWildcards {
			for _, rIdx := range kindRules {
				runner.evalRule(rIdx, ev, true)
			}
			continue
		}
		if len(kindRules) == 0 {
			for _, rIdx := range e.wildcardRules {
				runner.evalRule(rIdx, ev, false)
			}
			continue
		}
		// Merge-iterate kindRules and wildcardRules in deterministic ascending rule-index order.
		ki, wi := 0, 0
		for ki < len(kindRules) && wi < len(e.wildcardRules) {
			if kindRules[ki] < e.wildcardRules[wi] {
				runner.evalRule(kindRules[ki], ev, true)
				ki++
			} else {
				runner.evalRule(e.wildcardRules[wi], ev, false)
				wi++
			}
		}
		for ; ki < len(kindRules); ki++ {
			runner.evalRule(kindRules[ki], ev, true)
		}
		for ; wi < len(e.wildcardRules); wi++ {
			runner.evalRule(e.wildcardRules[wi], ev, false)
		}
	}

	return runner.alerts
}

// EvaluateScenario evaluates all rules against a single isolated Scenario.
func (e *Engine) EvaluateScenario(s schema.Scenario) []schema.Alert {
	return e.EvaluateStream(s.Events)
}

// pruneChains bounds open partial chains per entity while preserving higher-stage progress
// so stage-0 flooding cannot evict advanced partial chains waiting on later stages.
func pruneChains(chains []partialChain, maxChains int) []partialChain {
	for len(chains) > maxChains {
		var smallCounts [64]int
		var overflowCounts map[int]int
		for i := range chains {
			st := int(chains[i].nextStage)
			if st >= 0 && st < len(smallCounts) {
				smallCounts[st]++
			} else {
				if overflowCounts == nil {
					overflowCounts = make(map[int]int, 4)
				}
				overflowCounts[st]++
			}
		}

		minDupStage := math.MaxInt
		for st, cnt := range smallCounts {
			if cnt > 1 && st < minDupStage {
				minDupStage = st
			}
		}
		for st, cnt := range overflowCounts {
			if cnt > 1 && st < minDupStage {
				minDupStage = st
			}
		}

		victimIdx := -1
		if minDupStage != math.MaxInt {
			for i := range chains {
				if int(chains[i].nextStage) != minDupStage {
					continue
				}
				if victimIdx == -1 || chains[i].firstTS < chains[victimIdx].firstTS {
					victimIdx = i
				}
			}
		} else {
			for i := range chains {
				if victimIdx == -1 || chains[i].nextStage < chains[victimIdx].nextStage ||
					(chains[i].nextStage == chains[victimIdx].nextStage && chains[i].firstTS < chains[victimIdx].firstTS) {
					victimIdx = i
				}
			}
		}

		copy(chains[victimIdx:], chains[victimIdx+1:])
		chains[len(chains)-1] = partialChain{}
		chains = chains[:len(chains)-1]
	}
	return chains
}

func sweepExpiredEntities(ruleState map[string]entityState, watermarkTS, win int64) {
	uwin := uint64(win)
	for entKey, ent := range ruleState {
		if ent.multi == nil {
			if watermarkTS >= ent.single.firstTS && uint64(watermarkTS)-uint64(ent.single.firstTS) > uwin {
				delete(ruleState, entKey)
			}
			continue
		}
		chains := ent.multi
		kept := chains[:0]
		for i := range chains {
			if watermarkTS >= chains[i].firstTS && uint64(watermarkTS)-uint64(chains[i].firstTS) > uwin {
				continue
			}
			kept = append(kept, chains[i])
		}
		switch len(kept) {
		case 0:
			delete(ruleState, entKey)
		case 1:
			ruleState[entKey] = entityState{single: kept[0]}
		default:
			for j := len(kept); j < len(chains); j++ {
				chains[j] = partialChain{}
			}
			ruleState[entKey] = entityState{multi: kept}
		}
	}
}

func safeNonNegDiff(later, earlier int64) int64 {
	if later <= earlier {
		return 0
	}
	diff := uint64(later) - uint64(earlier)
	if diff > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(diff)
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func equalFoldTarget(s, lowerTarget string, targetASCII bool) bool {
	if targetASCII {
		if len(s) == len(lowerTarget) {
			for i := 0; i < len(s); i++ {
				c := s[i]
				if c >= 'A' && c <= 'Z' {
					c += 'a' - 'A'
				} else if c >= 0x80 {
					return strings.ToLower(s) == lowerTarget
				}
				if c != lowerTarget[i] {
					return false
				}
			}
			return true
		}
		if isASCII(s) {
			return false
		}
	}
	return strings.ToLower(s) == lowerTarget
}

func hasPrefixFoldTarget(s, lowerPrefix string, prefixASCII bool) bool {
	n := len(lowerPrefix)
	if n == 0 {
		return true
	}
	if prefixASCII {
		if len(s) >= n {
			for i := 0; i < n; i++ {
				c := s[i]
				if c >= 'A' && c <= 'Z' {
					c += 'a' - 'A'
				} else if c >= 0x80 {
					return strings.HasPrefix(strings.ToLower(s), lowerPrefix)
				}
				if c != lowerPrefix[i] {
					return false
				}
			}
			return true
		}
		if isASCII(s) {
			return false
		}
	}
	return strings.HasPrefix(strings.ToLower(s), lowerPrefix)
}

func containsFoldTarget(s, lowerNeedle string, needleASCII bool) bool {
	n := len(lowerNeedle)
	if n == 0 {
		return true
	}
	if needleASCII && isASCII(s) {
		if len(s) < n {
			return false
		}
		first := lowerNeedle[0]
		limit := len(s) - n
		for i := 0; i <= limit; i++ {
			c := s[i]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != first {
				continue
			}
			matched := true
			for j := 1; j < n; j++ {
				cj := s[i+j]
				if cj >= 'A' && cj <= 'Z' {
					cj += 'a' - 'A'
				}
				if cj != lowerNeedle[j] {
					matched = false
					break
				}
			}
			if matched {
				return true
			}
		}
		return false
	}
	return strings.Contains(strings.ToLower(s), lowerNeedle)
}

func valuesEqualExact(a, b any) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	if ia, ok := toExactInt64(a); ok {
		if ib, ok2 := toExactInt64(b); ok2 {
			return ia == ib
		}
	}
	if ua, ok := a.(uint64); ok {
		if ub, ok2 := b.(uint64); ok2 {
			return ua == ub
		}
		if ib, ok2 := toExactInt64(b); ok2 {
			return ib >= 0 && ua == uint64(ib)
		}
	}
	if ub, ok := b.(uint64); ok {
		if ia, ok2 := toExactInt64(a); ok2 {
			return ia >= 0 && uint64(ia) == ub
		}
	}
	if fa, ok := toFloat(a); ok {
		fb, ok2 := toFloat(b)
		if !ok2 {
			return false
		}
		if math.IsNaN(fa) || math.IsNaN(fb) {
			return false
		}
		if math.IsInf(fa, 0) || math.IsInf(fb, 0) {
			return fa == fb
		}
		return math.Abs(fa-fb) < 1e-9
	}
	if _, ok := toFloat(b); ok {
		return false
	}
	if ba, ok := a.(bool); ok {
		bb, ok2 := b.(bool)
		return ok2 && ba == bb
	}
	if _, ok := b.(bool); ok {
		return false
	}
	if sa, ok := a.(string); ok {
		sb, ok2 := b.(string)
		return ok2 && sa == sb
	}
	if _, ok := b.(string); ok {
		return false
	}
	return reflect.DeepEqual(a, b)
}

func toExactInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case int:
		return int64(n), true
	case int64:
		return n, true
	case int32:
		return int64(n), true
	case int16:
		return int64(n), true
	case int8:
		return int64(n), true
	case uint:
		if uint64(n) <= math.MaxInt64 {
			return int64(n), true
		}
		return 0, false
	case uint32:
		return int64(n), true
	case uint16:
		return int64(n), true
	case uint8:
		return int64(n), true
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	default:
		return 0, false
	}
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
	case int16:
		return float64(n), true
	case int8:
		return float64(n), true
	case uint:
		return float64(n), true
	case uint64:
		return float64(n), true
	case uint32:
		return float64(n), true
	case uint16:
		return float64(n), true
	case uint8:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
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
			s, ok := item.(string)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	default:
		return nil, false
	}
}
