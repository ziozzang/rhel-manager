//! Deterministic dispatch and ring gates. All clocks, counts and health observations
//! come from a single repository transaction. Percentages are cumulative.
pub use crate::legacy_rollout::{RolloutCampaign, RolloutManager, RolloutTarget};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct Policy {
    pub max_per_group: u32,
    pub failure_percent: u8,
    pub bake_ms: i64,
    pub timeout_ms: i64,
    pub manual_rings: bool,
    pub two_person: bool,
}
impl Policy {
    pub(crate) fn valid(self) -> bool {
        self.max_per_group > 0
            && self.failure_percent <= 100
            && self.bake_ms >= 0
            && self.timeout_ms > 0
    }
}

/// Index zero is the single canary. Empty intermediate rings are valid for small fleets.
pub fn ring(index: usize, total: usize) -> u8 {
    if index == 0 {
        0
    } else if index < total.div_ceil(10) {
        1
    } else if index < total.div_ceil(2) {
        2
    } else {
        3
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Running,
    Paused,
    Tripped,
    Aborted,
    Done,
}
#[derive(Debug, Clone, Copy)]
pub struct State {
    pub phase: Phase,
    pub ring: u8,
    pub outstanding: u32,
    pub verified: u32,
    pub failed: u32,
    pub bake_since: Option<i64>,
    pub policy: Policy,
}
#[derive(Debug, Clone, Copy)]
pub enum Event {
    Poll {
        pending: bool,
        target_ring: u8,
        window_open: bool,
        group_active: u32,
    },
    /// Counts already include this terminal observation or timeout.
    Failure,
    Tick,
    ApproveRing,
    Pause,
    Resume,
    Abort,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Dispatch,
    StartBake,
    Advance,
    Finish,
    Pause,
    Resume,
    TripAndRequestUndo,
    Abort,
}

pub fn step(s: State, event: Event, now_ms: i64) -> Vec<Command> {
    use Command as C;
    use Event as E;
    let running = s.phase == Phase::Running;
    let command = match event {
        E::Abort if !matches!(s.phase, Phase::Aborted | Phase::Done) => C::Abort,
        E::Pause if running => C::Pause,
        E::Resume if matches!(s.phase, Phase::Paused | Phase::Tripped) => C::Resume,
        E::Failure
            if matches!(s.phase, Phase::Running | Phase::Paused)
                && s.failed > 0
                && (s.ring == 0
                    || u64::from(s.failed) * 100
                        > (u64::from(s.failed) + u64::from(s.verified))
                            * u64::from(s.policy.failure_percent)) =>
        {
            C::TripAndRequestUndo
        }
        _ if !running => return vec![],
        E::Poll {
            pending: true,
            target_ring,
            window_open: true,
            group_active,
        } if s.outstanding > 0
            && target_ring == s.ring
            && group_active < s.policy.max_per_group =>
        {
            C::Dispatch
        }
        E::Tick | E::ApproveRing
            if s.outstanding == 0 && (s.verified > 0 || (s.ring != 0 && s.failed == 0)) =>
        {
            match s.bake_since {
                None => C::StartBake,
                Some(t)
                    if now_ms.saturating_sub(t) >= s.policy.bake_ms
                        && (!s.policy.manual_rings || matches!(event, E::ApproveRing)) =>
                {
                    if s.ring == 3 {
                        C::Finish
                    } else {
                        C::Advance
                    }
                }
                _ => return vec![],
            }
        }
        _ => return vec![],
    };
    vec![command]
}
