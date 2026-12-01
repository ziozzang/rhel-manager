use proptest::prelude::*;
use rhel_control::rollout::*;

fn policy() -> Policy {
    Policy {
        max_per_group: 2,
        failure_percent: 25,
        bake_ms: 3,
        timeout_ms: 30,
        manual_rings: false,
        two_person: true,
    }
}
fn initial() -> State {
    State {
        phase: Phase::Running,
        ring: 0,
        outstanding: 1,
        verified: 0,
        failed: 0,
        bake_since: None,
        policy: policy(),
    }
}
proptest! {
    #[test]
    fn dispatch_requires_every_gate(r in 0u8..4,t in 0u8..4,open in any::<bool>(),pending in any::<bool>(),active in 0u32..6,paused in any::<bool>(),remaining in 0u32..3){
        let mut s=initial();s.ring=r;s.outstanding=remaining;if paused{s.phase=Phase::Paused}
        let event=Event::Poll{pending,target_ring:t,window_open:open,group_active:active};
        let command=step(s,event,123);
        prop_assert_eq!(command.contains(&Command::Dispatch),!paused && t==r && open && pending && active<2 && remaining>0);
        prop_assert_eq!(command,step(s,event,123));
    }
    #[test]
    fn breaker_at_first_crossing(r in 0u8..4,ok in 0u32..10000,fail in 0u32..10000,threshold in 0u8..=100){
        let mut s=initial();s.ring=r;s.verified=ok;s.failed=fail;s.policy.failure_percent=threshold;
        prop_assert_eq!(step(s,Event::Failure,0).contains(&Command::TripAndRequestUndo), fail>0 && (r==0 || f64::from(fail)/f64::from(ok+fail)>f64::from(threshold)/100.0));
    }
}

/// Fixed seed sweep supplements shrinking properties with full fleets. Host and
/// completion order differ, groups collide, windows close and reports repeat.
/// A timeout or failed canary trips the current ring in the same simulated tick.
#[test]
fn ten_thousand_seeded_fleets_obey_dispatch_invariants() {
    const N: usize = 1000;
    for seed in 0..10000usize {
        let mut status = [0u8; N]; // waiting, active, verified, failed
        let mut active = [0u32; 50];
        let mut s = initial();
        let mut now = 100;
        // Deterministic noise for replaying a failing seed (never used for keys).
        let mut random = (seed as u64) + 1;
        let mut draw = || {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            random as usize
        };
        let failure_host = if seed % 3 == 0 {
            Some(draw() % N)
        } else {
            None
        };

        for (r, (lo, hi)) in [(0, 1), (1, 100), (100, 500), (500, N)]
            .into_iter()
            .enumerate()
        {
            assert_eq!(s.ring, r as u8);
            s.outstanding = (hi - lo) as u32;
            s.verified = 0;
            s.failed = 0;
            s.bake_since = None;
            let mut cursor = draw() % (hi - lo);
            let mut inflight = Vec::with_capacity(100);
            while s.outstanding > 0 && s.phase == Phase::Running {
                now += 1;
                for _ in 0..128 {
                    let i = lo + (cursor + seed) % (hi - lo);
                    cursor += 1;
                    let g = i % 50;
                    let event = Event::Poll {
                        pending: status[i] == 0,
                        target_ring: ring(i, N),
                        window_open: (now + i as i64) % 7 != 0,
                        group_active: active[g],
                    };
                    if step(s, event, now) == [Command::Dispatch] {
                        assert_eq!(status[i], 0);
                        assert_eq!(ring(i, N), s.ring);
                        status[i] = 1;
                        active[g] += 1;
                        assert!(active[g] <= 2);
                        inflight.push(i);
                    }
                    if cursor % (hi - lo) == 0 {
                        break;
                    }
                }
                let reverse = draw() % 2 == 0;
                if reverse {
                    inflight.reverse();
                }
                let completions = if inflight.is_empty() {
                    0
                } else {
                    1 + draw() % inflight.len()
                };
                for _ in 0..completions {
                    let i = inflight.pop().unwrap();
                    assert_eq!(status[i], 1);
                    active[i % 50] -= 1;
                    s.outstanding -= 1;
                    if failure_host == Some(i) {
                        s.failed += 1;
                        status[i] = 3;
                        let tripped =
                            step(s, Event::Failure, now).contains(&Command::TripAndRequestUndo);
                        assert_eq!(tripped, s.ring == 0 || s.verified < 3 * s.failed);
                        if tripped {
                            s.phase = Phase::Tripped;
                            break;
                        }
                    } else {
                        s.verified += 1;
                        status[i] = 2;
                    }
                    // A delayed duplicate poll for a completed host cannot dispatch it again.
                    assert!(step(
                        s,
                        Event::Poll {
                            pending: false,
                            target_ring: s.ring,
                            window_open: true,
                            group_active: 0
                        },
                        now
                    )
                    .is_empty());
                }
            }
            if s.phase == Phase::Tripped {
                assert!(step(
                    s,
                    Event::Poll {
                        pending: true,
                        target_ring: s.ring,
                        window_open: true,
                        group_active: 0
                    },
                    now
                )
                .is_empty());
                break;
            }
            assert!(status[lo..hi].iter().all(|&x| x >= 2));
            assert!(status[hi..].iter().all(|&x| x == 0));
            assert_eq!(step(s, Event::Tick, now), [Command::StartBake]);
            s.bake_since = Some(now);
            assert!(step(s, Event::Tick, now + 2).is_empty());
            now += 3;
            if r == 3 {
                assert_eq!(step(s, Event::Tick, now), [Command::Finish]);
            } else {
                assert_eq!(step(s, Event::Tick, now), [Command::Advance]);
                s.ring += 1;
            }
        }
    }
}

#[test]
fn breaker_at_quarter_has_an_open_upper_boundary() {
    for (ok, failed, trips) in [
        (4, 1, false),
        (3, 1, false),
        (2, 1, true),
        (0, 0, false),
        (0, 1, true),
    ] {
        let mut s = initial();
        s.ring = 1;
        s.verified = ok;
        s.failed = failed;
        assert_eq!(
            step(s, Event::Failure, 0).contains(&Command::TripAndRequestUndo),
            trips
        );
    }
}
