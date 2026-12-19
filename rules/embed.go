package rules

import _ "embed"

// DefaultRulesJSON holds the embedded unified MITRE ATT&CK + MITRE ATLAS defensive ruleset.
//
//go:embed enterprise_atlas_attack.json
var DefaultRulesJSON []byte
