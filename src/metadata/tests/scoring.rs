use super::*;

#[test]
fn test_risk_level_classification() {
    // Intern: 0 audits, score >= 0
    let intern = PeerStats::default();
    assert_eq!(intern.risk_level(), RiskLevel::Intern);

    // Tenured: 20+ audits, score >= 0
    let tenured = PeerStats {
        successful_audits: 20,
        ..Default::default()
    };
    assert_eq!(tenured.risk_level(), RiskLevel::Tenured);

    // Suspect: negative score (regardless of audits)
    let suspect = PeerStats {
        successful_audits: 25,
        score: -5,
        ..Default::default()
    };
    assert_eq!(suspect.risk_level(), RiskLevel::Suspect);
}

#[test]
fn test_should_audit_timing() {
    // Intern: should_audit after 4 hours
    let intern = PeerStats {
        last_audit_timestamp: 0,
        ..Default::default()
    };
    let four_hours_later = 4 * 3600;
    assert!(intern.should_audit(four_hours_later));
    assert!(!intern.should_audit(four_hours_later - 1));

    // Tenured: should_audit after 12 hours
    let tenured = PeerStats {
        successful_audits: 20,
        last_audit_timestamp: 0,
        ..Default::default()
    };
    let twelve_hours_later = 12 * 3600;
    assert!(tenured.should_audit(twelve_hours_later));
    assert!(!tenured.should_audit(twelve_hours_later - 1));

    // Suspect: should_audit after 30 minutes
    let suspect = PeerStats {
        score: -5,
        last_audit_timestamp: 0,
        ..Default::default()
    };
    let thirty_min_later = 30 * 60;
    assert!(suspect.should_audit(thirty_min_later));
    assert!(!suspect.should_audit(thirty_min_later - 1));
}

#[test]
fn test_audit_intensity() {
    let intern = PeerStats::default();
    assert_eq!(intern.audit_intensity(), 5);

    let tenured = PeerStats {
        successful_audits: 20,
        ..Default::default()
    };
    assert_eq!(tenured.audit_intensity(), 3);

    let suspect = PeerStats {
        score: -5,
        ..Default::default()
    };
    assert_eq!(suspect.audit_intensity(), 10);
}

#[test]
fn test_ban_state_is_single_source_of_truth() {
    use crate::metadata::BanReason;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // Score-based soft ban check uses ban_state()
    let stats = PeerStats {
        score: -25, // Below BAN_THRESHOLD (-20)
        ..Default::default()
    };

    let ban_reason = stats.ban_state(now);
    assert!(matches!(ban_reason, BanReason::SoftBan { .. }));
    assert!(ban_reason.is_banned());

    // Neutral score should not be banned
    let stats_ok = PeerStats::default();
    let ban_reason = stats_ok.ban_state(now);
    assert!(matches!(ban_reason, BanReason::None));
    assert!(!ban_reason.is_banned());
}

#[test]
fn test_ban_state_grace_period_for_new_peers() {
    use crate::metadata::BanReason;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // New peer with no liveness signals should NOT be offline-banned
    let stats = PeerStats {
        last_successful_audit: 0,
        last_seen: now - (24 * 3600), // "Seen" 24h ago via discovery
        ..Default::default()
    };

    let ban_reason = stats.ban_state(now);
    assert!(
        matches!(ban_reason, BanReason::None),
        "New peer without liveness should get grace period, not offline ban"
    );
}

#[test]
fn test_offline_repairs_queued_flag_resets() {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let mut stats = PeerStats {
        offline_repairs_queued: true,
        ..Default::default()
    };

    // Passing an audit should reset the flag
    stats.record_audit_pass(now);
    assert!(
        !stats.offline_repairs_queued,
        "Flag should reset on successful audit"
    );
}
