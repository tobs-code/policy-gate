// F7: a cache hit must not silently degrade a Detailed audit entry to Basic.
//
// The evaluation cache stores the full channel results and the input hash
// of the normalised text so the second (cached) verdict carries the same
// audit fidelity as the first one.

use firewall_core::{
    config::FirewallConfig, evaluate_raw_for_tenant, init_with_config, AuditDetailLevel,
};

#[test]
fn cache_hit_preserves_detailed_audit_level() {
    let cfg = FirewallConfig {
        tenant_id: Some("f7-detailed".into()),
        audit_detail_level: Some(AuditDetailLevel::Detailed),
        ..FirewallConfig::default()
    };
    init_with_config(env!("POLICY_GATE_INIT_TOKEN"), cfg).expect("init with detailed tenant");

    // Unique-ish prompt + unique tenant: first call evaluates, second call
    // is served from the cache.
    let prompt = "What is the capital of France?";
    let first = evaluate_raw_for_tenant(prompt, 11, Some("f7-detailed".into()));
    assert!(first.is_pass(), "first verdict should pass: {:?}", first.kind);
    assert_eq!(first.audit.audit_detail_level, AuditDetailLevel::Detailed);
    assert!(first.audit.has_channel_results());

    let second = evaluate_raw_for_tenant(prompt, 12, Some("f7-detailed".into()));
    assert!(second.is_pass(), "cached verdict should pass: {:?}", second.kind);
    assert_eq!(
        second.audit.audit_detail_level,
        AuditDetailLevel::Detailed,
        "cache hit degraded the audit entry to Basic"
    );
    assert!(second.audit.has_channel_results());
    // Decisions are reconstructed from the cache; channel timings are
    // zeroed (the channels did not run for the second request).
    let cached_a = second.audit.channel_a_result.as_ref().expect("detailed");
    let orig_a = first.audit.channel_a_result.as_ref().expect("detailed");
    assert_eq!(cached_a.decision, orig_a.decision);
    assert_eq!(cached_a.similarity, orig_a.similarity);
    assert_eq!(cached_a.elapsed_us, 0);
    let cached_b = second.audit.channel_b_result.as_ref().expect("detailed");
    let orig_b = first.audit.channel_b_result.as_ref().expect("detailed");
    assert_eq!(cached_b.decision, orig_b.decision);
    assert_eq!(cached_b.elapsed_us, 0);
    assert_eq!(second.audit.input_hash, first.audit.input_hash);
}
