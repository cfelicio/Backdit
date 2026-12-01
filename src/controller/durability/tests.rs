use super::*;
#[test]
fn an_invalidated_observation_cannot_clear_a_replacement_observations_guard() {
    let monitor = std::sync::Arc::new(DurabilityMonitor::default());
    let file = Uuid::new_v4();
    let previous = Uuid::new_v4();
    let replacement = Uuid::new_v4();
    let guard = ObservationGuard {
        monitor: monitor.clone(),
        file,
        token: previous,
    };
    let now = Instant::now();
    {
        let mut cache = monitor.cache.lock().unwrap();
        cache.active = 2;
        cache.entries.insert(
            file,
            Entry {
                token: replacement,
                facts: DurabilityFacts::unknown(1, crate::metadata::StripeProfile::default(), None),
                expires: now,
                retry_at: now,
                refreshing: true,
            },
        );
    }
    drop(guard);
    let cache = monitor.cache.lock().unwrap();
    assert_eq!(cache.active, 1);
    assert!(cache.entries[&file].refreshing);
    assert_eq!(cache.entries[&file].token, replacement);
}

#[test]
fn intentional_small_swarm_policies_omit_repair_queued_copy_when_all_shards_intact() {
    let profile = crate::metadata::StripeProfile::default();
    let private_facts =
        DurabilityFacts::observed(1024, profile, BackupPolicy::DegradedPrivate, 14, 14, 4, 100);
    assert_eq!(private_facts.state, DurabilityState::Degraded);
    assert!(private_facts.is_intentional_small_swarm());
    assert!(!private_facts.reason.contains("Sentinel repair is queued"));

    let alpha_facts =
        DurabilityFacts::observed(1024, profile, BackupPolicy::DegradedAlpha, 14, 14, 6, 100);
    assert_eq!(alpha_facts.state, DurabilityState::Degraded);
    assert!(alpha_facts.is_intentional_small_swarm());
    assert!(!alpha_facts.reason.contains("Sentinel repair is queued"));

    // Missing shards (< 14) must still be treated as real degraded needing repair.
    let missing_shards =
        DurabilityFacts::observed(1024, profile, BackupPolicy::DegradedAlpha, 12, 12, 6, 100);
    assert!(!missing_shards.is_intentional_small_swarm());
    assert!(missing_shards.reason.contains("Sentinel repair is queued"));
}
