use std::sync::atomic::{AtomicU8, Ordering};
use tokio::sync::Notify;

/// Why the collection is being stopped before all URLs were dispatched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopReason {
    /// The maximum collection duration was reached.
    Deadline,
    /// The operator asked to stop (interrupt menu or termination signal).
    OperatorStop,
}

const RUNNING: u8 = 0;
const DEADLINE: u8 = 1;
const OPERATOR_STOP: u8 = 2;

/// Stop request shared by the coordinator and every request worker.
///
/// The first reason recorded wins and is never overwritten. Workers that have
/// not yet sent their HTTP request consult it to skip the send.
#[derive(Debug, Default)]
pub struct StopSignal {
    state: AtomicU8,
    notify: Notify,
}

impl StopSignal {
    pub fn new() -> Self {
        Self::default()
    }

    /// First trigger wins; later calls are ignored.
    pub fn trigger(&self, reason: StopReason) {
        let value = match reason {
            StopReason::Deadline => DEADLINE,
            StopReason::OperatorStop => OPERATOR_STOP,
        };
        if self
            .state
            .compare_exchange(RUNNING, value, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            self.notify.notify_waiters();
        }
    }

    /// Returns as soon as a stop has been requested (immediately if one already was).
    ///
    /// Each iteration registers on the notifier (`enable`) before re-reading
    /// the state, so a `trigger` landing between the check and the await is
    /// never missed. Cancel-safe: dropping the future leaves no state behind.
    pub async fn stopped(&self) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.reason().is_some() {
                return;
            }
            notified.await;
        }
    }

    /// The reason of the first trigger, or `None` while the collection runs.
    pub fn reason(&self) -> Option<StopReason> {
        match self.state.load(Ordering::Acquire) {
            DEADLINE => Some(StopReason::Deadline),
            OPERATOR_STOP => Some(StopReason::OperatorStop),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;

    #[tokio::test(start_paused = true)]
    async fn stop_signal_stopped_returns_after_trigger() {
        let stop = Arc::new(StopSignal::new());
        let waiter = tokio::spawn({
            let stop = Arc::clone(&stop);
            async move { stop.stopped().await }
        });
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert!(!waiter.is_finished(), "must keep waiting while running");
        stop.trigger(StopReason::Deadline);
        tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("stopped() must return after trigger")
            .expect("task must not panic");
    }

    #[tokio::test(start_paused = true)]
    async fn stop_signal_stopped_returns_immediately_if_already_triggered() {
        let stop = StopSignal::new();
        stop.trigger(StopReason::OperatorStop);
        tokio::time::timeout(Duration::from_millis(1), stop.stopped())
            .await
            .expect("must return immediately");
    }

    #[test]
    fn stop_signal_first_trigger_wins() {
        let stop = StopSignal::new();
        stop.trigger(StopReason::OperatorStop);
        stop.trigger(StopReason::Deadline);
        assert_eq!(stop.reason(), Some(StopReason::OperatorStop));
    }
}
