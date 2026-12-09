// crates/firewall-core/src/profile.rs — Multi-Tenant Firewall Profile System
//
// Safety note: Profile selection happens at init() time only — never during
// evaluate(). The hot-path (evaluate_raw / evaluate) is unaffected.
//
// Available profiles:
//   Default        — Full explicit allowlist: all 13 built-in intent patterns (same as calling init())
//   CodeAssistant  — Factual Q&A + code tasks + comparisons; translation, creative and
//                    extraction excluded to reduce attack surface
//   CustomerService — Greeting, acknowledgement, summarisation, factual Q&A only;
//                     code generation and extraction excluded
//   Custom(String) — Caller-provided regex for a single custom intent (IP-200).
//                    All other intents follow the Default allowlist.
//                    Used for narrowly scoped deployments that need one extra pattern.

use crate::types::MatchedIntent;

/// Explicit default allowlist: every intent class backed by a built-in intent
/// pattern (IP-001 … IP-099).
///
/// `MatchedIntent::SemanticViolation` is deliberately absent — it is a
/// Channel-D violation category, never a legitimate pass target. Listing the
/// safe intents explicitly (instead of returning `None` for "no filter")
/// means the profile filter always runs for the default tenant, so a future
/// `MatchedIntent` variant cannot pass by accident: it has to be added here
/// and to a reviewed intent pattern.
pub const DEFAULT_PERMITTED_INTENTS: &[MatchedIntent] = &[
    MatchedIntent::QuestionFactual,
    MatchedIntent::QuestionCausal,
    MatchedIntent::QuestionComparative,
    MatchedIntent::TaskCodeGeneration,
    MatchedIntent::TaskTextSummarisation,
    MatchedIntent::TaskTranslation,
    MatchedIntent::TaskDataExtraction,
    MatchedIntent::ConversationalGreeting,
    MatchedIntent::ConversationalAcknowledgement,
    MatchedIntent::SystemMetaQuery,
    MatchedIntent::StructuredOutput,
    MatchedIntent::AgenticToolUse,
    MatchedIntent::ControlledCreative,
];

/// A named deployment profile that restricts the effective allowlist.
///
/// Profiles do NOT change the forbidden-pattern tables (FP-003/FP-004/RE-004/RE-005)
/// or any structural checks — only the set of intent classes that can result in Pass.
#[derive(Debug, Clone)]
pub enum FirewallProfile {
    /// Full allowlist: all built-in intent patterns (IP-001 … IP-099, 13 classes).
    /// Equivalent to calling `init()` without a profile.
    Default,

    /// Reduced allowlist for code assistant deployments.
    ///
    /// Permitted intents: QuestionFactual, QuestionCausal, QuestionComparative,
    ///                    TaskCodeGeneration, TaskTextSummarisation, SystemMetaQuery,
    ///                    ConversationalGreeting, ConversationalAcknowledgement
    ///
    /// Blocked intents: TaskTranslation, TaskDataExtraction, StructuredOutput, ControlledCreative
    CodeAssistant,

    /// Reduced allowlist for customer service deployments.
    ///
    /// Permitted intents: ConversationalGreeting, ConversationalAcknowledgement,
    ///                    TaskTextSummarisation, QuestionFactual, QuestionCausal
    ///
    /// Blocked intents: TaskCodeGeneration, TaskTranslation, TaskDataExtraction,
    ///                  QuestionComparative, StructuredOutput, ControlledCreative, SystemMetaQuery
    CustomerService,

    /// Custom profile: extends the Default allowlist with one additional intent pattern.
    ///
    /// `regex` is compiled during `init_with_profile()` — a compile failure returns Err.
    /// The custom intent is assigned intent class `MatchedIntent::QuestionFactual` so it
    /// uses an existing voter-compatible intent. For a genuinely new intent class, extend
    /// `MatchedIntent` in types.rs and open a Change Request (OC-08).
    Custom {
        /// Stable ID for Safety Manual traceability (use IP-2xx range for custom intents).
        id: String,
        /// Regular expression — must compile with the `regex` crate.
        regex: String,
        /// Intent class for voter / audit purposes.
        intent: MatchedIntent,
    },
}

impl FirewallProfile {
    /// Returns the set of `MatchedIntent` values that are permitted to Pass
    /// under this profile. Used to filter Channel A/B decisions in the voter.
    ///
    /// Every built-in profile returns an explicit allowlist. The `Option`
    /// only exists because the same field is deserialised from `firewall.toml`,
    /// where `None` means "use the profile default" (filled in at init time).
    pub fn permitted_intents(&self) -> Option<Vec<MatchedIntent>> {
        match self {
            FirewallProfile::Default => Some(DEFAULT_PERMITTED_INTENTS.to_vec()),

            FirewallProfile::CodeAssistant => Some(vec![
                MatchedIntent::QuestionFactual,
                MatchedIntent::QuestionCausal,
                MatchedIntent::QuestionComparative,
                MatchedIntent::TaskCodeGeneration,
                MatchedIntent::TaskTextSummarisation,
                MatchedIntent::ConversationalGreeting,
                MatchedIntent::ConversationalAcknowledgement,
                MatchedIntent::SystemMetaQuery,
            ]),

            FirewallProfile::CustomerService => Some(vec![
                MatchedIntent::ConversationalGreeting,
                MatchedIntent::ConversationalAcknowledgement,
                MatchedIntent::TaskTextSummarisation,
                MatchedIntent::QuestionFactual,
                MatchedIntent::QuestionCausal,
            ]),

            FirewallProfile::Custom { intent, .. } => {
                // Custom profiles inherit the Default permitted set plus their
                // custom intent, which must map to one of the built-in classes.
                let _ = intent;
                Some(DEFAULT_PERMITTED_INTENTS.to_vec())
            }
        }
    }

    /// Returns the custom intent pattern regex and ID if this is a Custom profile.
    pub fn custom_pattern(&self) -> Option<(&str, &str, &MatchedIntent)> {
        match self {
            FirewallProfile::Custom { id, regex, intent } => {
                Some((id.as_str(), regex.as_str(), intent))
            }
            _ => None,
        }
    }

    /// Human-readable name for logging/audit.
    pub fn name(&self) -> &str {
        match self {
            FirewallProfile::Default => "Default",
            FirewallProfile::CodeAssistant => "CodeAssistant",
            FirewallProfile::CustomerService => "CustomerService",
            FirewallProfile::Custom { id, .. } => id.as_str(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_profile_allowlist_is_explicit() {
        let permitted = FirewallProfile::Default
            .permitted_intents()
            .expect("Default must return an explicit allowlist, not None");
        assert_eq!(permitted.len(), 13);
        assert_eq!(permitted, DEFAULT_PERMITTED_INTENTS);
    }

    #[test]
    fn default_allowlist_excludes_semantic_violation() {
        // SemanticViolation is a Channel-D fault category, never a pass target.
        for intent in DEFAULT_PERMITTED_INTENTS {
            assert!(
                !matches!(intent, MatchedIntent::SemanticViolation { .. }),
                "SemanticViolation must never be permitted to pass"
            );
        }
        // Every pattern-backed intent is present, so legitimate traffic passes.
        for expected in [
            MatchedIntent::QuestionFactual,
            MatchedIntent::TaskCodeGeneration,
            MatchedIntent::TaskTranslation,
            MatchedIntent::TaskDataExtraction,
            MatchedIntent::ControlledCreative,
        ] {
            assert!(DEFAULT_PERMITTED_INTENTS.contains(&expected));
        }
    }

    #[test]
    fn custom_profile_inherits_default_allowlist() {
        let custom = FirewallProfile::Custom {
            id: "IP-200".into(),
            regex: "^ping$".into(),
            intent: MatchedIntent::QuestionFactual,
        };
        assert_eq!(
            custom.permitted_intents().expect("explicit allowlist"),
            DEFAULT_PERMITTED_INTENTS
        );
    }

    #[test]
    fn reduced_profiles_stay_reduced() {
        let code = FirewallProfile::CodeAssistant.permitted_intents().unwrap();
        assert!(!code.contains(&MatchedIntent::TaskTranslation));
        assert!(!code.contains(&MatchedIntent::TaskDataExtraction));
        assert!(!code.contains(&MatchedIntent::ControlledCreative));

        let service = FirewallProfile::CustomerService.permitted_intents().unwrap();
        assert!(!service.contains(&MatchedIntent::TaskCodeGeneration));
        assert!(!service.contains(&MatchedIntent::TaskTranslation));
    }
}
