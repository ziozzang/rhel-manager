//! PROC-13: keep the blocking collection thread below half a CPU while
//! allowing time spent waiting on filesystem I/O to count toward the budget.
use rustix::time::{clock_gettime, ClockId};
use std::time::{Duration, Instant};

pub(crate) struct CpuBudget {
    wall: Instant,
    cpu: Duration,
}
fn cpu_time() -> Duration {
    clock_gettime(ClockId::ThreadCPUTime)
        .try_into()
        .unwrap_or_default()
}
impl CpuBudget {
    pub(crate) fn start() -> Self {
        Self {
            wall: Instant::now(),
            cpu: cpu_time(),
        }
    }
    pub(crate) fn pace(&self) {
        let used = cpu_time().saturating_sub(self.cpu);
        // Leave a small allowance for bookkeeping and returning the snapshot.
        let target = used.mul_f64(2.1);
        if let Some(delay) = target.checked_sub(self.wall.elapsed()) {
            std::thread::sleep(delay);
        }
    }
}
