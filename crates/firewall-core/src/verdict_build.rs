use crate::advisory;
use crate::audit::{attach_chain_hmac, sha256_hex, AuditError};
use crate::review::track_review_item;
use crate::types::{
    AdvisoryTag, AuditDetailLevel, AuditEntry, BlockReason, ChannelDecision, ChannelResult,
    PromptInput, Verdict, VerdictKind,
};

pub(crate) fn advisory_tag(event: &advisory::AdvisoryEvent) -> AdvisoryTag {
    match event {
        advisory::AdvisoryEvent::AdvisoryDisagreement {
            score,
            heuristic_version,
            ..
        } => AdvisoryTag::Disagreement {
            score: *score,
            heuristic_version: *heuristic_version,
        },
        advisory::AdvisoryEvent::AdvisoryFault { .. } => AdvisoryTag::Fault,
        advisory::AdvisoryEvent::None => AdvisoryTag::None,
    }
}

pub(crate) fn block_reason(
    verdict_kind: &VerdictKind,
    channel_a: &ChannelResult,
    channel_b: &ChannelResult,
) -> Option<BlockReason> {
    match verdict_kind {
        VerdictKind::Pass | VerdictKind::DiagnosticAgreement => None,
        VerdictKind::Block
        | VerdictKind::DiagnosticDisagreement
        | VerdictKind::EgressBlock
        | VerdictKind::ShadowPass => match &channel_a.decision {
            ChannelDecision::Block { reason } => Some(reason.clone()),
            ChannelDecision::Fault { .. } => match &channel_b.decision {
                ChannelDecision::Block { reason } => Some(reason.clone()),
                _ => None,
            },
            _ => match &channel_b.decision {
                ChannelDecision::Block { reason } => Some(reason.clone()),
                _ => None,
            },
        },
    }
}

/// F4: turn an audit-write failure into a fail-closed verdict when required.
///
/// The returned kind is what the caller must publish. The audit entry is
/// updated so the reason is visible even though the entry itself could not be
/// persisted.
fn apply_audit_outcome(
    verdict_kind: VerdictKind,
    audit: &mut AuditEntry,
    audit_required: bool,
    result: Result<(), AuditError>,
) -> VerdictKind {
    match result {
        Ok(()) => verdict_kind,
        Err(error) => {
            eprintln!("[audit] ERROR: {error}");
            audit.audit_error = Some(error.to_string());
            if audit_required {
                audit.verdict_kind = VerdictKind::Block;
                audit.block_reason = Some(BlockReason::AuditUnavailable);
                VerdictKind::Block
            } else {
                verdict_kind
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_final_verdict(
    input: &PromptInput,
    sequence: u64,
    verdict_kind: VerdictKind,
    advisory_tag: AdvisoryTag,
    decided_ns: u128,
    total_us: u64,
    channel_a: ChannelResult,
    channel_b: ChannelResult,
    #[cfg(feature = "semantic")] channel_d: ChannelResult,
    #[cfg(feature = "semantic")] semantic_similarity: Option<f32>,
    #[cfg(not(feature = "semantic"))] _semantic_similarity: Option<f32>,
    rule_exceptions: Vec<crate::types::RuleExceptionTrace>,
    audit_required: bool,
    audit_detail_level: AuditDetailLevel,
    tenant_id: Option<String>,
) -> Verdict {
    let block_reason = block_reason(&verdict_kind, &channel_a, &channel_b);
    let input_hash = sha256_hex(&input.text);

    let audit = match audit_detail_level {
        AuditDetailLevel::Detailed => AuditEntry::detailed(
            sequence,
            verdict_kind.clone(),
            block_reason,
            input_hash,
            advisory_tag,
            #[cfg(feature = "semantic")]
            semantic_similarity,
            #[cfg(not(feature = "semantic"))]
            None,
            None,
            None,
            None,
            input.ingested_at_ns,
            decided_ns,
            total_us,
            channel_a.clone(),
            channel_b.clone(),
            tenant_id.clone(),
        ),
        AuditDetailLevel::Basic => AuditEntry::basic(
            sequence,
            verdict_kind.clone(),
            block_reason,
            input_hash,
            advisory_tag,
            #[cfg(feature = "semantic")]
            semantic_similarity,
            #[cfg(not(feature = "semantic"))]
            None,
            None,
            None,
            None,
            input.ingested_at_ns,
            decided_ns,
            total_us,
            tenant_id,
        ),
    };

    let mut final_audit = audit;
    // SA-049: always populated, independent of audit_detail_level. An
    // exception-based verdict must be visible even in Basic mode.
    final_audit.rule_exceptions_applied = rule_exceptions;
    let audit_result = attach_chain_hmac(&mut final_audit);
    let final_kind = apply_audit_outcome(
        verdict_kind,
        &mut final_audit,
        audit_required,
        audit_result,
    );

    let final_verdict = Verdict {
        kind: final_kind,
        channel_a,
        channel_b,
        #[cfg(feature = "semantic")]
        channel_d: Some(channel_d),
        #[cfg(not(feature = "semantic"))]
        channel_d: None,
        audit: final_audit,
    };

    track_review_item(&final_verdict);
    final_verdict
}
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_final_verdict_from_cache(
    raw: &str,
    sequence: u64,
    verdict_kind: VerdictKind,
    advisory_tag: AdvisoryTag,
    decided_ns: u128,
    total_us: u64,
    channel_a_decision: ChannelDecision,
    channel_b_decision: ChannelDecision,
    rule_exceptions: Vec<crate::types::RuleExceptionTrace>,
    audit_required: bool,
    audit_detail_level: AuditDetailLevel,
    tenant_id: Option<String>,
) -> Verdict {
    let channel_a = ChannelResult {
        channel: crate::types::ChannelId::A,
        decision: channel_a_decision,
        elapsed_us: 0, // Cached hit
        similarity: None,
    };
    let channel_b = ChannelResult {
        channel: crate::types::ChannelId::B,
        decision: channel_b_decision,
        elapsed_us: 0, // Cached hit
        similarity: None,
    };

    let block_reason = block_reason(&verdict_kind, &channel_a, &channel_b);
    let input_hash = sha256_hex(raw);

    let audit = match audit_detail_level {
        AuditDetailLevel::Detailed | AuditDetailLevel::Basic => AuditEntry::basic(
            sequence,
            verdict_kind.clone(),
            block_reason,
            input_hash,
            advisory_tag,
            None,
            None,
            None,
            None,
            decided_ns.saturating_sub(total_us as u128 * 1_000), // Approximate ingested_at
            decided_ns,
            total_us,
            tenant_id,
        ),
    };

    let mut final_audit = audit;
    final_audit.rule_exceptions_applied = rule_exceptions;
    let audit_result = attach_chain_hmac(&mut final_audit);
    let final_kind = apply_audit_outcome(
        verdict_kind,
        &mut final_audit,
        audit_required,
        audit_result,
    );

    Verdict {
        kind: final_kind,
        channel_a,
        channel_b,
        channel_d: None, // Semantic channel is bypassed on cache hit
        audit: final_audit,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{
        ChannelId, MatchedIntent, RuleExceptionTrace, VerdictKind,
    };

    fn pass_result(channel: ChannelId) -> ChannelResult {
        ChannelResult {
            channel,
            decision: ChannelDecision::Pass {
                intent: MatchedIntent::ConversationalGreeting,
            },
            elapsed_us: 0,
            similarity: None,
        }
    }

    fn trace() -> RuleExceptionTrace {
        RuleExceptionTrace {
            rule_id: "RE-004".into(),
            regex: r"(?i)security\s+course".into(),
            reason: "operator approved".into(),
        }
    }

    fn build(
        audit_detail_level: AuditDetailLevel,
        rule_exceptions: Vec<RuleExceptionTrace>,
    ) -> Verdict {
        let input = PromptInput::new("hello").unwrap();
        build_final_verdict(
            &input,
            1,
            VerdictKind::Pass,
            AdvisoryTag::None,
            0,
            0,
            pass_result(ChannelId::A),
            pass_result(ChannelId::B),
            #[cfg(feature = "semantic")]
            pass_result(ChannelId::D),
            #[cfg(feature = "semantic")]
            None,
            #[cfg(not(feature = "semantic"))]
            None,
            rule_exceptions,
            true,
            audit_detail_level,
            None,
        )
    }

    #[test]
    fn rule_exceptions_are_recorded_in_basic_audit() {
        let verdict = build(AuditDetailLevel::Basic, vec![trace()]);
        assert_eq!(verdict.audit.rule_exceptions_applied.len(), 1);
        assert_eq!(verdict.audit.rule_exceptions_applied[0].rule_id, "RE-004");
        assert_eq!(
            verdict.audit.rule_exceptions_applied[0].reason,
            "operator approved"
        );
    }

    #[test]
    fn rule_exceptions_are_recorded_in_detailed_audit() {
        let verdict = build(AuditDetailLevel::Detailed, vec![trace()]);
        assert_eq!(verdict.audit.rule_exceptions_applied.len(), 1);
    }

    #[test]
    fn empty_rule_exceptions_are_omitted_from_json() {
        let verdict = build(AuditDetailLevel::Basic, Vec::new());
        let json = serde_json::to_string(&verdict.audit).unwrap();
        assert!(
            !json.contains("rule_exceptions_applied"),
            "empty trace should not add noise to the audit log: {json}"
        );
    }

    #[test]
    fn present_rule_exceptions_are_serialised() {
        let verdict = build(AuditDetailLevel::Basic, vec![trace()]);
        let json = serde_json::to_string(&verdict.audit).unwrap();
        assert!(json.contains("rule_exceptions_applied"));
        assert!(json.contains("RE-004"));
        assert!(json.contains("operator approved"));
    }

    #[test]
    fn audit_schema_version_is_current() {
        let verdict = build(AuditDetailLevel::Basic, Vec::new());
        assert_eq!(
            verdict.audit.schema_version,
            crate::types::AUDIT_SCHEMA_VERSION
        );
    }

    fn audit_entry() -> crate::types::AuditEntry {
        crate::types::AuditEntry::basic(
            1,
            VerdictKind::Pass,
            None,
            "hash".into(),
            AdvisoryTag::None,
            None,
            None,
            None,
            None,
            0,
            0,
            0,
            None,
        )
    }

    #[test]
    fn audit_failure_fails_closed_when_required() {
        let mut audit = audit_entry();
        let kind = apply_audit_outcome(
            VerdictKind::Pass,
            &mut audit,
            true,
            Err(AuditError::KeyNotInitialised),
        );
        assert_eq!(kind, VerdictKind::Block);
        assert_eq!(audit.verdict_kind, VerdictKind::Block);
        assert_eq!(audit.block_reason, Some(BlockReason::AuditUnavailable));
        assert!(audit.audit_error.is_some());
    }

    #[test]
    fn audit_failure_is_tolerated_when_not_required() {
        let mut audit = audit_entry();
        let kind = apply_audit_outcome(
            VerdictKind::Pass,
            &mut audit,
            false,
            Err(AuditError::LogWrite("disk full".into())),
        );
        assert_eq!(kind, VerdictKind::Pass);
        assert_eq!(audit.verdict_kind, VerdictKind::Pass);
        assert_eq!(audit.block_reason, None);
        assert!(audit.audit_error.as_deref().unwrap().contains("disk full"));
    }

    #[test]
    fn successful_audit_leaves_verdict_untouched() {
        let mut audit = audit_entry();
        let kind =
            apply_audit_outcome(VerdictKind::Pass, &mut audit, true, Ok(()));
        assert_eq!(kind, VerdictKind::Pass);
        assert!(audit.audit_error.is_none());
    }
}
