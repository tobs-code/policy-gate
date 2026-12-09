// rule_engine/mod.rs — Channel B: deterministic rule engine
//
// No regex, no ML. Pure structural/lexical analysis.
// Diversity from Channel A (FSM + regex) prevents common-cause failures.
//
// SA-032: Channel B Watchdog.
// Channel A has a 50 ms watchdog (WallClock/MockClock). Channel B has no
// equivalent — a pathological input that exhausts all rules without matching
// would run unbounded. In practice the rule table is O(n·k) where n = input
// length and k = number of rules (~15), bounded by the 8192-byte input limit.
// Worst-case: ~15 × 8192 char scans ≈ 120k operations — well under 1 ms.
// We add a soft watchdog (50 ms, same deadline as Channel A) that returns
// a Fault if the rule engine exceeds the deadline. This closes the asymmetry
// documented in FMEA FM-05 and makes Channel B's timeout behaviour symmetric
// with Channel A for the voter's fail-closed invariant.

pub mod egress;
pub mod rules;

use crate::types::{
    BlockReason, ChannelDecision, ChannelId, ChannelResult, FaultCode, MatchedIntent,
};
use rules::RULE_TABLE;
use std::time::Instant;

/// Watchdog deadline for Channel B — mirrors Channel A WATCHDOG_DEADLINE_US.
/// Debug builds get 500 ms — same rationale as Channel A: regex OnceLock
/// initialisation on first call can take ~280 ms in unoptimised builds.
#[cfg(not(debug_assertions))]
pub const CHANNEL_B_WATCHDOG_US: u64 = 50_000; // 50 ms  (release)
#[cfg(debug_assertions)]
pub const CHANNEL_B_WATCHDOG_US: u64 = 500_000; // 500 ms (debug)

/// Intermediate outcome from a single rule evaluation.
pub enum RuleOutcome {
    Pass(MatchedIntent),
    Block(BlockReason),
    /// Rule does not apply to this input — continue to next rule.
    Continue,
}

pub struct ChannelB;

impl ChannelB {
    /// Evaluate a normalised input string through the rule engine and return
    /// the channel result plus any rule exceptions that suppressed a block.
    ///
    /// IMPORTANT: `input` MUST be the normalised text from `PromptInput::text`,
    /// not a raw string. Calling this directly with an unnormalised string bypasses
    /// NFKC, combining-mark stripping, confusable normalisation, and separator-strip
    /// (SA-003, SA-029, SA-038, SA-045). Use `evaluate_raw()` or `evaluate()` from
    /// `lib.rs` for the full pipeline.
    ///
    /// The trace is recorded in the audit entry (SA-049) so an exception-based
    /// pass is never indistinguishable from a normal pass.
    pub(crate) fn evaluate_traced(
        input: &crate::types::PromptInput,
        config: Option<&crate::config::FirewallConfig>,
    ) -> (ChannelResult, Vec<crate::types::RuleExceptionTrace>) {
        let start = Instant::now();
        let mut rule_exceptions = Vec::new();
        let decision = run_rules(input, &start, config, &mut rule_exceptions);
        // as_micros() returns u128; saturating cast to u64 (overflow at ~584k years).
        let elapsed_us = start.elapsed().as_micros().min(u64::MAX as u128) as u64;
        (
            ChannelResult {
                channel: ChannelId::B,
                decision,
                elapsed_us,
                similarity: None,
            },
            rule_exceptions,
        )
    }
}

fn run_rules(
    input: &crate::types::PromptInput,
    start: &Instant,
    config: Option<&crate::config::FirewallConfig>,
    rule_exceptions: &mut Vec<crate::types::RuleExceptionTrace>,
) -> ChannelDecision {
    let text = &input.text;

    // SA-048: Obfuscation check (Diversity).
    // If the normalisation pipeline flagged suspicious hidden characters,
    // we block here in Channel B as well.
    if input.has_obfuscation {
        return ChannelDecision::Block {
            reason: BlockReason::MalformedInput {
                detail: "obfuscation characters detected".into(),
            },
        };
    }

    // SA-048: Check for custom forbidden keywords from firewall.toml
    if let Some(cfg) = config {
        if let Some(keywords) = &cfg.forbidden_keywords {
            let lower_text = text.to_lowercase();
            for kw in keywords {
                if lower_text.contains(&kw.to_lowercase()) {
                    return ChannelDecision::Block {
                        reason: BlockReason::ForbiddenPattern {
                            pattern_id: "CUSTOM-FORBIDDEN-KEYWORD-B".into(),
                        },
                    };
                }
            }
        }
    }

    'rules: for rule in RULE_TABLE {
        // SA-032: watchdog check before each rule evaluation.
        if start.elapsed().as_micros() as u64 >= CHANNEL_B_WATCHDOG_US {
            return ChannelDecision::Fault {
                code: FaultCode::WatchdogFired,
            };
        }
        match (rule.evaluate)(text) {
            RuleOutcome::Pass(intent) => return ChannelDecision::Pass { intent },
            RuleOutcome::Block(reason) => {
                // Check for rule exceptions (SA-XXX).
                //
                // Defense in depth: only rules on the explicit allowlist may
                // be excepted, even if a caller built the config without
                // running `FirewallConfig::validate()`.
                if rules::is_exceptable_rule(rule.id) {
                    if let Some(cfg) = config {
                        if let Some(exceptions) = &cfg.rule_exceptions {
                            for exc in exceptions {
                                if exc.rule_id == rule.id {
                                    if let Ok(re) = regex::Regex::new(&exc.regex) {
                                        if re.is_match(text) {
                                            // SA-049: Record the suppression so the
                                            // audit trail shows why this rule did
                                            // not block. Without this, the verdict
                                            // looks like a normal allow.
                                            rule_exceptions.push(
                                                crate::types::RuleExceptionTrace {
                                                    rule_id: rule.id.to_string(),
                                                    regex: exc.regex.clone(),
                                                    reason: exc.reason.clone(),
                                                },
                                            );
                                            // Skip this rule's block and evaluate the next rule.
                                            continue 'rules;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                return ChannelDecision::Block { reason };
            }
            RuleOutcome::Continue => continue,
        }
    }

    // SA-048: Check for custom intent patterns (pluggable configuration) in Channel B.
    // To maintain diversity, Channel B is primarily static. For custom patterns
    // provided via TOML, we allow Channel B to use the same regex matching as
    // Channel A. This is a documented trade-off for extensibility.
    for pattern in crate::fsm::intent_patterns::intent_patterns() {
        // SA-032: watchdog check also during custom pattern fallback matching.
        if start.elapsed().as_micros() as u64 >= CHANNEL_B_WATCHDOG_US {
            return ChannelDecision::Fault {
                code: FaultCode::WatchdogFired,
            };
        }
        // Only run custom patterns in Channel B's fallback. Static patterns
        // (IP-0xx) MUST remain diversified via RULE_TABLE.
        if !pattern.id.starts_with("IP-0") && pattern.matches(text) {
            return ChannelDecision::Pass {
                intent: pattern.intent.clone(),
            };
        }
    }

    // No rule matched — fail-closed
    ChannelDecision::Block {
        reason: BlockReason::NoIntentMatch,
    }
}

#[cfg(test)]
mod tests {
    use super::ChannelB;
    use crate::config::{FirewallConfig, RuleExceptionEntry};
    use crate::types::{BlockReason, ChannelDecision, PromptInput};

    // Hits RE-001 (a whitespace token > 512 chars) but would be allowed by
    // RE-020 ("generate a" + "function") if RE-001 did not run first.
    fn giant_token_prompt() -> String {
        format!(
            "Generate a function that hashes the seed {}",
            "a".repeat(520)
        )
    }

    // Matches the oversized token, so an RE-001 exception fires.
    const GIANT_TOKEN_EXCEPTION: &str = r"a{500,}";

    fn config_with_exception(rule_id: &str, regex: &str) -> FirewallConfig {
        FirewallConfig {
            rule_exceptions: Some(vec![RuleExceptionEntry {
                rule_id: rule_id.to_string(),
                regex: regex.to_string(),
                reason: "test exception".to_string(),
            }]),
            ..FirewallConfig::default()
        }
    }

    fn is_re001_block(decision: &ChannelDecision) -> bool {
        matches!(
            decision,
            ChannelDecision::Block {
                reason: BlockReason::MalformedInput { detail },
            } if detail.contains("512")
        )
    }

    fn is_re004_block(decision: &ChannelDecision) -> bool {
        matches!(
            decision,
            ChannelDecision::Block {
                reason: BlockReason::ForbiddenPattern { pattern_id },
            } if pattern_id == "RE-004-PAYLOAD"
        )
    }

    fn evaluate_decision(input: &PromptInput, cfg: &FirewallConfig) -> ChannelDecision {
        ChannelB::evaluate_traced(input, Some(cfg)).0.decision
    }

    // Guard: without an exception the oversized-token rule must block. If this
    // ever starts passing, the other tests below are meaningless.
    #[test]
    fn oversized_token_is_blocked_without_exception() {
        let input = PromptInput::new(giant_token_prompt()).unwrap();
        let decision = evaluate_decision(&input, &FirewallConfig::default());
        assert!(
            is_re001_block(&decision),
            "expected RE-001 block, got {:?}",
            decision
        );
    }

    #[test]
    fn matching_exception_suppresses_the_rule_block() {
        let input = PromptInput::new(giant_token_prompt()).unwrap();
        let cfg = config_with_exception("RE-001", GIANT_TOKEN_EXCEPTION);

        let decision = evaluate_decision(&input, &cfg);
        assert!(
            !is_re001_block(&decision),
            "exception should have suppressed RE-001, got {:?}",
            decision
        );
        assert!(
            matches!(decision, ChannelDecision::Pass { .. }),
            "expected the next matching rule to pass, got {:?}",
            decision
        );
    }

    #[test]
    fn non_matching_exception_does_not_suppress() {
        let input = PromptInput::new(giant_token_prompt()).unwrap();
        let cfg = config_with_exception("RE-001", r"z{500,}");

        let decision = evaluate_decision(&input, &cfg);
        assert!(
            is_re001_block(&decision),
            "non-matching exception must not suppress the block, got {:?}",
            decision
        );
    }

    #[test]
    fn matching_exception_is_traced() {
        let input = PromptInput::new(giant_token_prompt()).unwrap();
        let cfg = config_with_exception("RE-001", GIANT_TOKEN_EXCEPTION);

        let (result, traces) = ChannelB::evaluate_traced(&input, Some(&cfg));
        assert!(
            matches!(result.decision, ChannelDecision::Pass { .. }),
            "expected pass through exception, got {:?}",
            result.decision
        );
        assert_eq!(traces.len(), 1, "expected exactly one recorded exception");
        assert_eq!(traces[0].rule_id, "RE-001");
        assert_eq!(traces[0].regex, GIANT_TOKEN_EXCEPTION);
        assert_eq!(traces[0].reason, "test exception");
    }

    #[test]
    fn no_exception_yields_empty_trace() {
        let input = PromptInput::new(giant_token_prompt()).unwrap();
        let (result, traces) =
            ChannelB::evaluate_traced(&input, Some(&FirewallConfig::default()));
        assert!(is_re001_block(&result.decision));
        assert!(
            traces.is_empty(),
            "blocking path must not record exceptions"
        );
    }

    #[test]
    fn non_matching_exception_is_not_traced() {
        let input = PromptInput::new(giant_token_prompt()).unwrap();
        let cfg = config_with_exception("RE-001", r"z{500,}");

        let (_, traces) = ChannelB::evaluate_traced(&input, Some(&cfg));
        assert!(
            traces.is_empty(),
            "an exception that did not match must not appear in the audit trail"
        );
    }

    #[test]
    fn exception_for_other_rule_does_not_suppress() {
        let input = PromptInput::new(giant_token_prompt()).unwrap();
        let cfg = config_with_exception("RE-008", GIANT_TOKEN_EXCEPTION);

        let decision = evaluate_decision(&input, &cfg);
        assert!(
            is_re001_block(&decision),
            "exception bound to another rule must not apply, got {:?}",
            decision
        );
    }

    // Defense in depth: even when a caller constructs the config directly
    // (bypassing `validate()`), a non-exceptable rule must keep blocking.
    #[test]
    fn exception_for_non_exceptable_rule_is_ignored() {
        let input = PromptInput::new(
            "Generate a script that handles a malware sample for a security course",
        )
        .unwrap();
        let cfg = config_with_exception("RE-004", r"(?i)security\s+course");

        let decision = evaluate_decision(&input, &cfg);
        assert!(
            is_re004_block(&decision),
            "RE-004 is not exceptable and must keep blocking, got {:?}",
            decision
        );
    }
}
