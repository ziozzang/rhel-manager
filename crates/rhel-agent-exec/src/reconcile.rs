//! Non-network interface for an authenticated desired-state watch. The caller
//! owns the watch cursor and publishes status before advancing its checkpoint.
use crate::{Delivery, ExecutionReport, Executor, PlanVerifier};

pub struct DesiredPlan<'a> {
    pub resource_version: &'a str,
    pub delivery: Delivery,
    pub envelope: &'a [u8],
}
#[derive(Debug, serde::Serialize)]
pub struct NodeStatus<'a> {
    pub resource_version: &'a str,
    pub execution: ExecutionReport,
}
pub trait NodeReconciler {
    fn reconcile<'a>(&self, desired: DesiredPlan<'a>) -> NodeStatus<'a>;
}

impl<V: PlanVerifier> NodeReconciler for Executor<V> {
    fn reconcile<'a>(&self, desired: DesiredPlan<'a>) -> NodeStatus<'a> {
        let mut result = self.execute(desired.delivery, desired.envelope);
        // execute authenticates again even for repeat deliveries. Only replay
        // the original outcome for exactly the same authenticated envelope.
        if matches!(
            result.reason.as_str(),
            "replayed_plan" | "executor_busy" | "previous_transaction_requires_review"
        ) {
            if let Some(id) = &result.plan_id {
                if let Ok(Some(prior)) = self.status(id) {
                    if prior.envelope_sha256.is_some()
                        && prior.envelope_sha256 == result.envelope_sha256
                        && prior.host_id == result.host_id
                        && prior.snapshot_id == result.snapshot_id
                    {
                        result = prior;
                    }
                }
            }
        }
        NodeStatus {
            resource_version: desired.resource_version,
            execution: result,
        }
    }
}
