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
