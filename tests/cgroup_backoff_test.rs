use std::collections::HashMap;
use std::time::{Duration, Instant};

use hurld::cgroup::{
    CgroupRefreshPolicy, DEFAULT_BASE_STEADY_INTERVAL, DEFAULT_MAX_STEADY_INTERVAL,
    DEFAULT_MAX_UNKNOWN_INTERVAL, DEFAULT_MAX_UNRESOLVED_TRACKED, DEFAULT_MIN_UNKNOWN_INTERVAL,
};
use hurld::schema::Hotspot;

fn hotspot(cg: &str) -> Hotspot {
    Hotspot {
        cgroup_id: cg.to_string(),
        ..Default::default()
    }
}

fn known_map(entries: &[(&str, &str)]) -> HashMap<String, String> {
    entries
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

#[test]
fn steady_state_doubles_up_to_1800s_and_caps() {
    let t0 = Instant::now();
    let mut policy = CgroupRefreshPolicy::new(t0);
    let map = known_map(&[("100", "web")]);
    let hotspots = [hotspot("100")];

    assert_eq!(policy.steady_interval(), DEFAULT_BASE_STEADY_INTERVAL);

    let expected_secs = [60, 120, 240, 480, 960, 1800, 1800];
    let mut now = t0;
    for &secs in &expected_secs {
        assert!(!policy.should_refresh(&hotspots, &map, now + Duration::from_secs(secs - 1)));
        now += Duration::from_secs(secs);
        assert!(policy.should_refresh(&hotspots, &map, now));
        policy.record_refresh(&hotspots, &map, now);
    }
    assert_eq!(policy.steady_interval(), DEFAULT_MAX_STEADY_INTERVAL);
}

#[test]
fn empty_and_zero_cgroup_ids_never_trigger_unknown_refresh() {
    let t0 = Instant::now();
    let mut policy = CgroupRefreshPolicy::new(t0);
    let map = HashMap::new();

    let degenerate = [hotspot(""), hotspot("0")];
    assert!(!policy.should_refresh(&[], &map, t0 + Duration::from_secs(10)));
    assert!(!policy.should_refresh(&degenerate, &map, t0 + Duration::from_secs(10)));
    assert!(!policy.should_refresh(&degenerate, &map, t0 + Duration::from_secs(59)));
    assert!(policy.should_refresh(&degenerate, &map, t0 + Duration::from_secs(60)));
    assert_eq!(policy.unresolved_len(), 0);
}

#[test]
fn unseen_unknown_triggers_after_5s_and_resets_steady_interval_on_resolution() {
    let t0 = Instant::now();
    let mut policy = CgroupRefreshPolicy::new(t0);
    let mut map = known_map(&[("100", "web")]);
    let known = [hotspot("100")];

    // Advance steady-state interval to 240s.
    let mut now = t0 + Duration::from_secs(60);
    assert!(policy.should_refresh(&known, &map, now));
    policy.record_refresh(&known, &map, now);
    now += Duration::from_secs(120);
    assert!(policy.should_refresh(&known, &map, now));
    policy.record_refresh(&known, &map, now);
    assert_eq!(policy.steady_interval(), Duration::from_secs(240));

    // Unseen unknown arrives at +4s: must wait for 5s floor.
    let with_new = [hotspot("100"), hotspot("200")];
    assert!(!policy.should_refresh(&with_new, &map, now + Duration::from_secs(4)));
    assert!(policy.should_refresh(&with_new, &map, now + Duration::from_secs(5)));

    // Refresh resolves "200" -> steady_interval resets to 60s, unknown_interval to 5s.
    now += Duration::from_secs(5);
    map.insert("200".to_string(), "db".to_string());
    policy.record_refresh(&with_new, &map, now);

    assert_eq!(policy.steady_interval(), DEFAULT_BASE_STEADY_INTERVAL);
    assert_eq!(policy.unknown_interval(), DEFAULT_MIN_UNKNOWN_INTERVAL);
    assert_eq!(policy.unresolved_len(), 0);
}

#[test]
fn unresolved_unknown_backs_off_5_to_60s_and_recovers_on_resolution() {
    let t0 = Instant::now();
    let mut policy = CgroupRefreshPolicy::new(t0);
    let mut map = known_map(&[("100", "web")]);
    let hotspots = [hotspot("999")];

    // First refresh at +5s fails to resolve "999".
    let mut now = t0 + Duration::from_secs(5);
    assert!(policy.should_refresh(&hotspots, &map, now));
    policy.record_refresh(&hotspots, &map, now);
    assert_eq!(policy.unresolved_len(), 1);
    assert_eq!(policy.unknown_interval(), Duration::from_secs(10));

    // Subsequent retries back off: 10s -> 20s -> 40s -> 60s -> 60s.
    for &wait_secs in &[10, 20, 40, 60] {
        assert!(!policy.should_refresh(&hotspots, &map, now + Duration::from_secs(wait_secs - 1)));
        now += Duration::from_secs(wait_secs);
        assert!(policy.should_refresh(&hotspots, &map, now));
        policy.record_refresh(&hotspots, &map, now);
    }
    assert_eq!(policy.unknown_interval(), DEFAULT_MAX_UNKNOWN_INTERVAL);

    // A brand-new unseen unknown ("888") resets unknown_interval to 5s immediately.
    let with_brand_new = [hotspot("999"), hotspot("888")];
    assert!(!policy.should_refresh(&with_brand_new, &map, now + Duration::from_secs(4)));
    now += Duration::from_secs(5);
    assert!(policy.should_refresh(&with_brand_new, &map, now));

    // Refresh resolves "999" (from unresolved set) while "888" remains unresolved.
    map.insert("999".to_string(), "worker".to_string());
    policy.record_refresh(&with_brand_new, &map, now);
    assert_eq!(policy.steady_interval(), DEFAULT_BASE_STEADY_INTERVAL);
    assert_eq!(policy.unknown_interval(), DEFAULT_MIN_UNKNOWN_INTERVAL);
    assert_eq!(policy.unresolved_len(), 1);
}

#[test]
fn unresolved_tracking_is_bounded_at_1024() {
    let t0 = Instant::now();
    let mut policy = CgroupRefreshPolicy::new(t0);
    let empty_map = HashMap::new();

    let mut now = t0;
    let total = DEFAULT_MAX_UNRESOLVED_TRACKED + 100;
    for i in 1..=total {
        now += Duration::from_secs(5);
        let h = [hotspot(&format!("cg-{i}"))];
        assert!(policy.should_refresh(&h, &empty_map, now));
        policy.record_refresh(&h, &empty_map, now);
        assert!(policy.unresolved_len() <= DEFAULT_MAX_UNRESOLVED_TRACKED);
    }
    assert_eq!(policy.unresolved_len(), DEFAULT_MAX_UNRESOLVED_TRACKED);
}

#[test]
fn transient_unknown_before_steady_refresh_prevents_steady_doubling() {
    let t0 = Instant::now();
    let mut policy = CgroupRefreshPolicy::new(t0);
    let map = known_map(&[("100", "web")]);

    // Unknown seen at +2s (too soon to refresh).
    assert!(!policy.should_refresh(&[hotspot("200")], &map, t0 + Duration::from_secs(2)));

    // By +60s, only known hotspot is present; steady refresh fires, but should not double
    // because an unknown appeared since the last refresh.
    let t60 = t0 + Duration::from_secs(60);
    assert!(policy.should_refresh(&[hotspot("100")], &map, t60));
    policy.record_refresh(&[hotspot("100")], &map, t60);
    assert_eq!(policy.steady_interval(), DEFAULT_BASE_STEADY_INTERVAL);

    // Next quiet 60s with no unknowns doubles steady_interval to 120s.
    let t120 = t60 + Duration::from_secs(60);
    assert!(policy.should_refresh(&[hotspot("100")], &map, t120));
    policy.record_refresh(&[hotspot("100")], &map, t120);
    assert_eq!(policy.steady_interval(), Duration::from_secs(120));
}
