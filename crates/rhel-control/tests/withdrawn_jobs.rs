use rhel_control::jobs::JobQueue;

// PATCH-05: the withdrawn remote actions must never enter the agent's queue.
#[test]
fn withdrawn_actions_cannot_be_scheduled() {
    let queue = JobQueue::new();
    for action in ["deep-search", "patch-external"] {
        let result = queue.enqueue("agent", "host", action, vec![], false, false, "operator");
        assert!(result.is_err(), "{action} was accepted");
    }
    assert!(queue.poll_next("agent").is_none());
}
