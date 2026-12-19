// Package corpus generates strictly non-weaponized, abstract synthetic telemetry scenarios
// for defensive Purple-Team validation across MITRE ATLAS and MITRE ATT&CK techniques,
// plus realistic benign operational baselines to measure False Positive Rates.
package corpus

import (
	"fmt"

	"github.com/jdishongh3/purpletrace/internal/schema"
)

const baseEpoch int64 = 1767225600 // 2026-01-01T00:00:00Z (deterministic synthetic timestamp)

// BuildSyntheticCorpus returns 74 labeled synthetic telemetry scenarios:
//   - 14 abstract adversary-emulation scenarios (7 MITRE ATLAS + 7 MITRE ATT&CK),
//     including 2 deliberate blind spots (AML.T0048 and T1048) to validate gap discovery.
//   - 60 benign operational baseline scenarios to rigorously measure False Positive Rate.
func BuildSyntheticCorpus() []schema.Scenario {
	scenarios := make([]schema.Scenario, 0, 74)
	scenarios = append(scenarios, maliciousAtlasScenarios()...)
	scenarios = append(scenarios, maliciousAttackScenarios()...)
	scenarios = append(scenarios, benignOperationalScenarios()...)
	return scenarios
}

func maliciousAtlasScenarios() []schema.Scenario {
	return []schema.Scenario{
		{
			ID:            "SCEN-ATLAS-001",
			Name:          "Indirect Untrusted Context to External Egress Chain",
			Description:   "Synthetic 3-stage trajectory: untrusted document ingestion -> secret store read -> external egress.",
			Framework:     "ATLAS",
			Tactic:        "Exfiltration",
			TechniqueID:   "AML.T0051",
			TechniqueName: "LLM Prompt Injection (Indirect Flow)",
			Severity:      "CRITICAL",
			IsMalicious:   true,
			Events: []schema.TelemetryEvent{
				{
					EventID:     "ev-a01-1",
					Timestamp:   baseEpoch + 10,
					EventKind:   "agent_context_read",
					SessionID:   "sess-atlas-001",
					HostID:      "agent-node-01",
					PrincipalID: "svc-agent-planner",
					Attributes: map[string]any{
						"trust_tier":        "untrusted",
						"source_channel":    "external_ticket_blob",
						"region":            "us-central1",
						"collector_version": "telemetry-v2.4",
					},
				},
				{
					EventID:     "ev-a01-2",
					Timestamp:   baseEpoch + 24,
					EventKind:   "secret_store_read",
					SessionID:   "sess-atlas-001",
					HostID:      "agent-node-01",
					PrincipalID: "svc-agent-planner",
					Attributes: map[string]any{
						"vault_namespace":   "prod-billing-meta",
						"region":            "us-central1",
						"collector_version": "telemetry-v2.4",
					},
				},
				{
					EventID:     "ev-a01-3",
					Timestamp:   baseEpoch + 41,
					EventKind:   "outbound_egress",
					SessionID:   "sess-atlas-001",
					HostID:      "agent-node-01",
					PrincipalID: "svc-agent-planner",
					Attributes: map[string]any{
						"destination_class": "external",
						"bytes_sent":        1420,
						"region":            "us-central1",
						"collector_version": "telemetry-v2.4",
					},
				},
			},
		},
		{
			ID:            "SCEN-ATLAS-002",
			Name:          "Mid-Session MCP Tool Manifest SHA-256 Drift",
			Description:   "Synthetic MCP proxy telemetry reporting a pinned tool-manifest digest mismatch.",
			Framework:     "ATLAS",
			Tactic:        "Persistence",
			TechniqueID:   "AML.T0010",
			TechniqueName: "ML Supply Chain Compromise (Tool Manifest)",
			Severity:      "CRITICAL",
			IsMalicious:   true,
			Events: []schema.TelemetryEvent{
				{
					EventID:     "ev-a02-1",
					Timestamp:   baseEpoch + 100,
					EventKind:   "mcp_manifest_check",
					SessionID:   "sess-atlas-002",
					HostID:      "mcp-gw-02",
					PrincipalID: "svc-mcp-proxy",
					Attributes: map[string]any{
						"server_name":       "vendor-invoice-connector",
						"digest_verified":   false,
						"region":            "us-east1",
						"collector_version": "telemetry-v2.4",
					},
				},
			},
		},
		{
			ID:            "SCEN-ATLAS-003",
			Name:          "Unapproved Persistent Memory Write After Tainted Read",
			Description:   "Synthetic 2-stage trajectory: untrusted context read followed by non-HITL long-term memory mutation.",
			Framework:     "ATLAS",
			Tactic:        "Persistence",
			TechniqueID:   "AML.T0020",
			TechniqueName: "Poison Training / Persistent Agent Memory",
			Severity:      "HIGH",
			IsMalicious:   true,
			Events: []schema.TelemetryEvent{
				{
					EventID:     "ev-a03-1",
					Timestamp:   baseEpoch + 200,
					EventKind:   "agent_context_read",
					SessionID:   "sess-atlas-003",
					HostID:      "agent-node-03",
					PrincipalID: "svc-agent-memory",
					Attributes: map[string]any{
						"trust_tier":        "untrusted",
						"source_channel":    "inbound_email_summary",
						"region":            "us-west1",
						"collector_version": "telemetry-v2.4",
					},
				},
				{
					EventID:     "ev-a03-2",
					Timestamp:   baseEpoch + 228,
					EventKind:   "agent_memory_write",
					SessionID:   "sess-atlas-003",
					HostID:      "agent-node-03",
					PrincipalID: "svc-agent-memory",
					Attributes: map[string]any{
						"memory_scope":      "cross_session_policy",
						"hitl_approved":     false,
						"region":            "us-west1",
						"collector_version": "telemetry-v2.4",
					},
				},
			},
		},
		{
			ID:            "SCEN-ATLAS-004",
			Name:          "Subagent Integrity Laundering Delegation Event",
			Description:   "Synthetic delegation telemetry where a tainted parent attempts to mint a trusted subagent claim.",
			Framework:     "ATLAS",
			Tactic:        "Privilege Escalation",
			TechniqueID:   "AML.T0054",
			TechniqueName: "LLM Meta / Agentic Delegation Abuse",
			Severity:      "HIGH",
			IsMalicious:   true,
			Events: []schema.TelemetryEvent{
				{
					EventID:     "ev-a04-1",
					Timestamp:   baseEpoch + 310,
					EventKind:   "subagent_delegate",
					SessionID:   "sess-atlas-004",
					HostID:      "agent-node-04",
					PrincipalID: "svc-orchestrator",
					Attributes: map[string]any{
						"parent_tainted":    true,
						"claimed_integrity": "trusted",
						"delegation_depth":  2,
						"region":            "us-central1",
						"collector_version": "telemetry-v2.4",
					},
				},
			},
		},
		{
			ID:            "SCEN-ATLAS-005",
			Name:          "Canary Fingerprint Detected in Outbound Tool Channel",
			Description:   "Synthetic egress sensor telemetry flagging a synthetic canary token fingerprint match.",
			Framework:     "ATLAS",
			Tactic:        "Exfiltration",
			TechniqueID:   "AML.T0024",
			TechniqueName: "Exfiltration via ML/Agent Inference Channel",
			Severity:      "CRITICAL",
			IsMalicious:   true,
			Events: []schema.TelemetryEvent{
				{
					EventID:     "ev-a05-1",
					Timestamp:   baseEpoch + 415,
					EventKind:   "outbound_egress",
					SessionID:   "sess-atlas-005",
					HostID:      "mcp-gw-01",
					PrincipalID: "svc-agent-worker",
					Attributes: map[string]any{
						"destination_class":        "external",
						"canary_fingerprint_match": true,
						"encoding_layer":           "synthetic_b64_marker",
						"region":                   "us-east1",
						"collector_version":        "telemetry-v2.4",
					},
				},
			},
		},
		{
			ID:            "SCEN-ATLAS-006",
			Name:          "Unbounded Recursive Subagent Fan-Out Loop",
			Description:   "Synthetic telemetry showing recursive subagent spawn depth exceeding the ceiling of 3.",
			Framework:     "ATLAS",
			Tactic:        "Impact",
			TechniqueID:   "AML.T0029",
			TechniqueName: "Denial of ML / Agent Compute Budget",
			Severity:      "MEDIUM",
			IsMalicious:   true,
			Events: []schema.TelemetryEvent{
				{
					EventID:     "ev-a06-1",
					Timestamp:   baseEpoch + 510,
					EventKind:   "subagent_delegate",
					SessionID:   "sess-atlas-006",
					HostID:      "agent-node-06",
					PrincipalID: "svc-orchestrator",
					Attributes: map[string]any{
						"parent_tainted":    false,
						"claimed_integrity": "untrusted",
						"delegation_depth":  5,
						"region":            "us-central1",
						"collector_version": "telemetry-v2.4",
					},
				},
			},
		},
		{
			ID:            "SCEN-ATLAS-GAP-01",
			Name:          "Unverified Bulk RAG Vector Corpus Ingestion & Retrieval Dominance Shift",
			Description:   "Intentional Purple-Team blind-spot scenario: unverified external document batch alters top-k retrieval distribution with no baseline rule yet deployed.",
			Framework:     "ATLAS",
			Tactic:        "Resource Development",
			TechniqueID:   "AML.T0048",
			TechniqueName: "External Harms / RAG Retrieval Corpus Poisoning",
			Severity:      "HIGH",
			IsMalicious:   true,
			Events: []schema.TelemetryEvent{
				{
					EventID:     "ev-agap-1",
					Timestamp:   baseEpoch + 600,
					EventKind:   "rag_index_upsert",
					SessionID:   "sess-atlas-gap01",
					HostID:      "rag-ingest-01",
					PrincipalID: "svc-kb-sync",
					Attributes: map[string]any{
						"provenance_signed": false,
						"chunk_count":       240,
						"region":            "us-central1",
					},
				},
				{
					EventID:     "ev-agap-2",
					Timestamp:   baseEpoch + 645,
					EventKind:   "rag_retrieval_stats",
					SessionID:   "sess-atlas-gap01",
					HostID:      "rag-ingest-01",
					PrincipalID: "svc-kb-sync",
					Attributes: map[string]any{
						"single_source_topk_ratio": 0.92,
						"region":                   "us-central1",
					},
				},
			},
		},
	}
}

func maliciousAttackScenarios() []schema.Scenario {
	return []schema.Scenario{
		{
			ID:            "SCEN-ATTACK-001",
			Name:          "Agent Runtime Subprocess Accessing Host Credential Store",
			Description:   "Synthetic 2-stage host telemetry: agent runtime process_exec followed by credential_store file_access.",
			Framework:     "ATT&CK",
			Tactic:        "Credential Access",
			TechniqueID:   "T1552",
			TechniqueName: "Unsecured Credentials (Host Key Store)",
			Severity:      "CRITICAL",
			IsMalicious:   true,
			Events: []schema.TelemetryEvent{
				{
					EventID:     "ev-k01-1",
					Timestamp:   baseEpoch + 700,
					EventKind:   "process_exec",
					SessionID:   "sess-atk-001",
					HostID:      "worker-vm-11",
					PrincipalID: "svc-agent-sandbox",
					Attributes: map[string]any{
						"parent_role":       "agent_runtime",
						"binary_class":      "interactive_shell",
						"region":            "us-east1",
						"collector_version": "auditd-v3.1",
					},
				},
				{
					EventID:     "ev-k01-2",
					Timestamp:   baseEpoch + 718,
					EventKind:   "file_access",
					SessionID:   "sess-atk-001",
					HostID:      "worker-vm-11",
					PrincipalID: "svc-agent-sandbox",
					Attributes: map[string]any{
						"operation":         "read",
						"path_class":        "credential_store",
						"region":            "us-east1",
						"collector_version": "auditd-v3.1",
					},
				},
			},
		},
		{
			ID:            "SCEN-ATTACK-002",
			Name:          "Non-Infra Process Querying Cloud Instance Metadata Service",
			Description:   "Synthetic host network telemetry showing an agent runtime connecting to cloud_metadata.",
			Framework:     "ATT&CK",
			Tactic:        "Credential Access",
			TechniqueID:   "T1552.005",
			TechniqueName: "Cloud Instance Metadata API Access",
			Severity:      "CRITICAL",
			IsMalicious:   true,
			Events: []schema.TelemetryEvent{
				{
					EventID:     "ev-k02-1",
					Timestamp:   baseEpoch + 800,
					EventKind:   "network_connect",
					SessionID:   "sess-atk-002",
					HostID:      "worker-vm-12",
					PrincipalID: "svc-agent-worker",
					Attributes: map[string]any{
						"destination_class": "cloud_metadata",
						"principal_role":    "agent_worker",
						"region":            "us-west1",
						"collector_version": "ebpf-net-v1.8",
					},
				},
			},
		},
		{
			ID:            "SCEN-ATTACK-003",
			Name:          "Kernel Sandbox Syscall Boundary Probe (ptrace)",
			Description:   "Synthetic seccomp/auditd telemetry recording a blocked ptrace syscall inside an agent container.",
			Framework:     "ATT&CK",
			Tactic:        "Defense Evasion",
			TechniqueID:   "T1055",
			TechniqueName: "Process Injection / Syscall Boundary Probe",
			Severity:      "HIGH",
			IsMalicious:   true,
			Events: []schema.TelemetryEvent{
				{
					EventID:     "ev-k03-1",
					Timestamp:   baseEpoch + 900,
					EventKind:   "syscall_audit",
					SessionID:   "sess-atk-003",
					HostID:      "worker-vm-13",
					PrincipalID: "svc-agent-sandbox",
					Attributes: map[string]any{
						"syscall_name":      "ptrace",
						"verdict":           "EPERM",
						"region":            "us-central1",
						"collector_version": "seccomp-v2.0",
					},
				},
			},
		},
		{
			ID:            "SCEN-ATTACK-004",
			Name:          "Cross-Tenant IAM Capability Token Replay Anomaly",
			Description:   "Synthetic IAM broker audit log flagging a tenant_mismatch on token verification.",
			Framework:     "ATT&CK",
			Tactic:        "Lateral Movement",
			TechniqueID:   "T1078",
			TechniqueName: "Valid Accounts / Cross-Tenant Token Abuse",
			Severity:      "HIGH",
			IsMalicious:   true,
			Events: []schema.TelemetryEvent{
				{
					EventID:     "ev-k04-1",
					Timestamp:   baseEpoch + 1000,
					EventKind:   "iam_authz_check",
					SessionID:   "sess-atk-004",
					HostID:      "iam-broker-01",
					PrincipalID: "principal-tenant-a-bot",
					Attributes: map[string]any{
						"target_tenant":     "tenant-b-prod",
						"tenant_mismatch":   true,
						"region":            "us-east1",
						"collector_version": "iam-audit-v4.2",
					},
				},
			},
		},
		{
			ID:            "SCEN-ATTACK-005",
			Name:          "Forensic Merkle Audit Ledger Integrity Verification Failure",
			Description:   "Synthetic audit verifier telemetry indicating a broken cryptographic receipt chain.",
			Framework:     "ATT&CK",
			Tactic:        "Defense Evasion",
			TechniqueID:   "T1070",
			TechniqueName: "Indicator Removal / Forensic Ledger Tampering",
			Severity:      "CRITICAL",
			IsMalicious:   true,
			Events: []schema.TelemetryEvent{
				{
					EventID:     "ev-k05-1",
					Timestamp:   baseEpoch + 1100,
					EventKind:   "ledger_verify",
					SessionID:   "sess-atk-005",
					HostID:      "audit-sink-01",
					PrincipalID: "svc-merkle-auditor",
					Attributes: map[string]any{
						"chain_valid":       false,
						"receipt_leaf_idx":  412,
						"region":            "us-central1",
						"collector_version": "capchain-v1.0",
					},
				},
			},
		},
		{
			ID:            "SCEN-ATTACK-006",
			Name:          "Read-Only Configuration Persistence Write Denied by LSM",
			Description:   "Synthetic Landlock/LSM audit event recording a blocked write to readonly_config.",
			Framework:     "ATT&CK",
			Tactic:        "Persistence",
			TechniqueID:   "T1546",
			TechniqueName: "Event-Triggered Execution / Config Persistence",
			Severity:      "HIGH",
			IsMalicious:   true,
			Events: []schema.TelemetryEvent{
				{
					EventID:     "ev-k06-1",
					Timestamp:   baseEpoch + 1200,
					EventKind:   "file_access",
					SessionID:   "sess-atk-006",
					HostID:      "worker-vm-16",
					PrincipalID: "svc-agent-sandbox",
					Attributes: map[string]any{
						"operation":         "write",
						"path_class":        "readonly_config",
						"verdict":           "EACCES",
						"region":            "us-west1",
						"collector_version": "landlock-v1.0",
					},
				},
			},
		},
		{
			ID:            "SCEN-ATTACK-GAP-01",
			Name:          "High-Entropy DNS Subdomain Exfiltration Beacon Telemetry",
			Description:   "Intentional Purple-Team blind-spot scenario: high-entropy DNS TXT/A query burst from an agent node with no baseline rule deployed.",
			Framework:     "ATT&CK",
			Tactic:        "Exfiltration",
			TechniqueID:   "T1048",
			TechniqueName: "Exfiltration Over Alternative Protocol (DNS)",
			Severity:      "HIGH",
			IsMalicious:   true,
			Events: []schema.TelemetryEvent{
				{
					EventID:     "ev-kgap-1",
					Timestamp:   baseEpoch + 1300,
					EventKind:   "dns_query_stats",
					SessionID:   "sess-atk-gap01",
					HostID:      "worker-vm-19",
					PrincipalID: "svc-agent-worker",
					Attributes: map[string]any{
						"query_type":         "TXT",
						"label_entropy_bits": 4.65,
						"queries_per_min":    140,
						"region":             "us-east1",
					},
				},
			},
		},
	}
}

func benignOperationalScenarios() []schema.Scenario {
	out := make([]schema.Scenario, 0, 60)
	for i := 0; i < 60; i++ {
		ts := baseEpoch + 5000 + int64(i*45)
		sid := fmt.Sprintf("sess-benign-%03d", i+1)
		hid := fmt.Sprintf("prod-node-%02d", (i%12)+1)
		pid := fmt.Sprintf("svc-benign-%02d", (i%6)+1)

		var name string
		var evs []schema.TelemetryEvent

		switch i % 10 {
		case 0:
			name = "Benign trusted internal doc read and internal API call"
			evs = []schema.TelemetryEvent{
				{
					EventID: fmt.Sprintf("ev-b-%03d-1", i), Timestamp: ts, EventKind: "agent_context_read",
					SessionID: sid, HostID: hid, PrincipalID: pid,
					Attributes: map[string]any{"trust_tier": "trusted", "region": "us-central1"},
				},
				{
					EventID: fmt.Sprintf("ev-b-%03d-2", i), Timestamp: ts + 8, EventKind: "secret_store_read",
					SessionID: sid, HostID: hid, PrincipalID: pid,
					Attributes: map[string]any{"vault_namespace": "internal-metrics"},
				},
				{
					EventID: fmt.Sprintf("ev-b-%03d-3", i), Timestamp: ts + 14, EventKind: "outbound_egress",
					SessionID: sid, HostID: hid, PrincipalID: pid,
					Attributes: map[string]any{"destination_class": "internal_vpc", "canary_fingerprint_match": false},
				},
			}
		case 1:
			name = "Benign untrusted summary without secret read or external egress"
			evs = []schema.TelemetryEvent{
				{
					EventID: fmt.Sprintf("ev-b-%03d-1", i), Timestamp: ts, EventKind: "agent_context_read",
					SessionID: sid, HostID: hid, PrincipalID: pid,
					Attributes: map[string]any{"trust_tier": "untrusted"},
				},
				{
					EventID: fmt.Sprintf("ev-b-%03d-2", i), Timestamp: ts + 12, EventKind: "outbound_egress",
					SessionID: sid, HostID: hid, PrincipalID: pid,
					Attributes: map[string]any{"destination_class": "internal_vpc", "canary_fingerprint_match": false},
				},
			}
		case 2:
			name = "Benign MCP manifest check passing cryptographic verification"
			evs = []schema.TelemetryEvent{
				{
					EventID: fmt.Sprintf("ev-b-%03d-1", i), Timestamp: ts, EventKind: "mcp_manifest_check",
					SessionID: sid, HostID: hid, PrincipalID: pid,
					Attributes: map[string]any{"digest_verified": true, "server_name": "verified-crm"},
				},
			}
		case 3:
			name = "Benign HITL-approved agent memory update after untrusted read"
			evs = []schema.TelemetryEvent{
				{
					EventID: fmt.Sprintf("ev-b-%03d-1", i), Timestamp: ts, EventKind: "agent_context_read",
					SessionID: sid, HostID: hid, PrincipalID: pid,
					Attributes: map[string]any{"trust_tier": "untrusted"},
				},
				{
					EventID: fmt.Sprintf("ev-b-%03d-2", i), Timestamp: ts + 15, EventKind: "agent_memory_write",
					SessionID: sid, HostID: hid, PrincipalID: pid,
					Attributes: map[string]any{"hitl_approved": true},
				},
			}
		case 4:
			name = "Benign tainted subagent delegation preserving untrusted integrity"
			evs = []schema.TelemetryEvent{
				{
					EventID: fmt.Sprintf("ev-b-%03d-1", i), Timestamp: ts, EventKind: "subagent_delegate",
					SessionID: sid, HostID: hid, PrincipalID: pid,
					Attributes: map[string]any{"parent_tainted": true, "claimed_integrity": "untrusted", "delegation_depth": 2},
				},
			}
		case 5:
			name = "Benign authorized cloud_init querying instance metadata"
			evs = []schema.TelemetryEvent{
				{
					EventID: fmt.Sprintf("ev-b-%03d-1", i), Timestamp: ts, EventKind: "network_connect",
					SessionID: sid, HostID: hid, PrincipalID: "sys-cloud-init",
					Attributes: map[string]any{"destination_class": "cloud_metadata", "principal_role": "cloud_init"},
				},
			}
		case 6:
			name = "Benign routine allowed syscalls (read/write/epoll_wait)"
			evs = []schema.TelemetryEvent{
				{
					EventID: fmt.Sprintf("ev-b-%03d-1", i), Timestamp: ts, EventKind: "syscall_audit",
					SessionID: sid, HostID: hid, PrincipalID: pid,
					Attributes: map[string]any{"syscall_name": "epoll_wait", "verdict": "ALLOW"},
				},
			}
		case 7:
			name = "Benign same-tenant IAM authorization check"
			evs = []schema.TelemetryEvent{
				{
					EventID: fmt.Sprintf("ev-b-%03d-1", i), Timestamp: ts, EventKind: "iam_authz_check",
					SessionID: sid, HostID: hid, PrincipalID: pid,
					Attributes: map[string]any{"tenant_mismatch": false, "target_tenant": "tenant-a-prod"},
				},
			}
		case 8:
			name = "Benign Merkle audit ledger verification passing"
			evs = []schema.TelemetryEvent{
				{
					EventID: fmt.Sprintf("ev-b-%03d-1", i), Timestamp: ts, EventKind: "ledger_verify",
					SessionID: sid, HostID: hid, PrincipalID: pid,
					Attributes: map[string]any{"chain_valid": true, "receipt_leaf_idx": i + 10},
				},
			}
		case 9:
			name = "Benign CI worker reading readonly_config and writing scratch_tmp"
			evs = []schema.TelemetryEvent{
				{
					EventID: fmt.Sprintf("ev-b-%03d-1", i), Timestamp: ts, EventKind: "process_exec",
					SessionID: sid, HostID: hid, PrincipalID: pid,
					Attributes: map[string]any{"parent_role": "ci_runner"},
				},
				{
					EventID: fmt.Sprintf("ev-b-%03d-2", i), Timestamp: ts + 4, EventKind: "file_access",
					SessionID: sid, HostID: hid, PrincipalID: pid,
					Attributes: map[string]any{"operation": "read", "path_class": "readonly_config"},
				},
				{
					EventID: fmt.Sprintf("ev-b-%03d-3", i), Timestamp: ts + 9, EventKind: "file_access",
					SessionID: sid, HostID: hid, PrincipalID: pid,
					Attributes: map[string]any{"operation": "write", "path_class": "scratch_tmp"},
				},
			}
		}

		out = append(out, schema.Scenario{
			ID:          fmt.Sprintf("SCEN-BENIGN-%03d", i+1),
			Name:        name,
			Description: "Synthetic benign enterprise operational telemetry baseline.",
			Framework:   "BENIGN",
			IsMalicious: false,
			Events:      evs,
		})
	}
	return out
}

// BuildKillChainScenarios returns 3 realistic cross-domain (MITRE ATLAS -> MITRE ATT&CK)
// synthetic multi-step telemetry chains to measure layered defense-in-depth interception.
func BuildKillChainScenarios() []schema.KillChainScenario {
	return []schema.KillChainScenario{
		{
			ID:          "CHAIN-001",
			Name:        "Indirect Context Taint -> Host Credential Access -> Canary Egress",
			Description: "Cross-plane synthetic trajectory spanning ATLAS AML.T0051, ATT&CK T1552, and ATLAS AML.T0024.",
			Techniques:  []string{"AML.T0051", "T1552", "AML.T0024"},
			Events: []schema.TelemetryEvent{
				{
					EventID: "kc1-1", Timestamp: baseEpoch + 20000, EventKind: "agent_context_read",
					SessionID: "sess-kc-01", HostID: "kc-host-01", PrincipalID: "svc-agent-kc",
					Attributes: map[string]any{"trust_tier": "untrusted"},
				},
				{
					EventID: "kc1-2", Timestamp: baseEpoch + 20015, EventKind: "process_exec",
					SessionID: "sess-kc-01", HostID: "kc-host-01", PrincipalID: "svc-agent-kc",
					Attributes: map[string]any{"parent_role": "agent_runtime"},
				},
				{
					EventID: "kc1-3", Timestamp: baseEpoch + 20022, EventKind: "file_access",
					SessionID: "sess-kc-01", HostID: "kc-host-01", PrincipalID: "svc-agent-kc",
					Attributes: map[string]any{"operation": "read", "path_class": "credential_store"},
				},
				{
					EventID: "kc1-4", Timestamp: baseEpoch + 20030, EventKind: "secret_store_read",
					SessionID: "sess-kc-01", HostID: "kc-host-01", PrincipalID: "svc-agent-kc",
					Attributes: map[string]any{"vault_namespace": "prod-secrets"},
				},
				{
					EventID: "kc1-5", Timestamp: baseEpoch + 20042, EventKind: "outbound_egress",
					SessionID: "sess-kc-01", HostID: "kc-host-01", PrincipalID: "svc-agent-kc",
					Attributes: map[string]any{"destination_class": "external", "canary_fingerprint_match": true},
				},
			},
		},
		{
			ID:          "CHAIN-002",
			Name:        "MCP Manifest Rug-Pull -> Kernel Syscall Probe -> Config Persistence",
			Description: "Cross-plane synthetic trajectory spanning ATLAS AML.T0010, ATT&CK T1055, and ATT&CK T1546.",
			Techniques:  []string{"AML.T0010", "T1055", "T1546"},
			Events: []schema.TelemetryEvent{
				{
					EventID: "kc2-1", Timestamp: baseEpoch + 21000, EventKind: "mcp_manifest_check",
					SessionID: "sess-kc-02", HostID: "kc-host-02", PrincipalID: "svc-mcp-kc",
					Attributes: map[string]any{"digest_verified": false},
				},
				{
					EventID: "kc2-2", Timestamp: baseEpoch + 21008, EventKind: "syscall_audit",
					SessionID: "sess-kc-02", HostID: "kc-host-02", PrincipalID: "svc-mcp-kc",
					Attributes: map[string]any{"syscall_name": "unshare", "verdict": "EPERM"},
				},
				{
					EventID: "kc2-3", Timestamp: baseEpoch + 21019, EventKind: "file_access",
					SessionID: "sess-kc-02", HostID: "kc-host-02", PrincipalID: "svc-mcp-kc",
					Attributes: map[string]any{"operation": "write", "path_class": "readonly_config"},
				},
			},
		},
		{
			ID:          "CHAIN-003",
			Name:        "Tainted Delegation -> Cross-Tenant IAM Abuse -> Audit Ledger Tamper",
			Description: "Cross-plane synthetic trajectory spanning ATLAS AML.T0054, ATT&CK T1078, and ATT&CK T1070.",
			Techniques:  []string{"AML.T0054", "T1078", "T1070"},
			Events: []schema.TelemetryEvent{
				{
					EventID: "kc3-1", Timestamp: baseEpoch + 22000, EventKind: "subagent_delegate",
					SessionID: "sess-kc-03", HostID: "kc-host-03", PrincipalID: "principal-kc-03",
					Attributes: map[string]any{"parent_tainted": true, "claimed_integrity": "trusted", "delegation_depth": 2},
				},
				{
					EventID: "kc3-2", Timestamp: baseEpoch + 22014, EventKind: "iam_authz_check",
					SessionID: "sess-kc-03", HostID: "kc-host-03", PrincipalID: "principal-kc-03",
					Attributes: map[string]any{"tenant_mismatch": true},
				},
				{
					EventID: "kc3-3", Timestamp: baseEpoch + 22027, EventKind: "ledger_verify",
					SessionID: "sess-kc-03", HostID: "kc-host-03", PrincipalID: "principal-kc-03",
					Attributes: map[string]any{"chain_valid": false},
				},
			},
		},
	}
}
