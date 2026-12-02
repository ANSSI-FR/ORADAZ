//! Tracking of operator reads on stdin.
//!
//! A stdin read runs on a blocking thread that cannot be cancelled. When the
//! task awaiting it is aborted, the thread stays parked in `read` and would keep
//! the process alive at runtime shutdown. Every operator prompt reading stdin
//! goes through [`track_operator_read`] so the end of `collect` knows whether
//! such a thread may be left behind.

use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};

/// True while an operator read is awaiting its line.
static OPERATOR_READ_PENDING: AtomicBool = AtomicBool::new(false);

/// Awaits `read`, flagging an operator read as pending meanwhile. The flag is
/// cleared when `read` completes; a cancellation leaves it set.
pub async fn track_operator_read<F: Future>(read: F) -> F::Output {
    OPERATOR_READ_PENDING.store(true, Ordering::Release);
    let output = read.await;
    OPERATOR_READ_PENDING.store(false, Ordering::Release);
    output
}

/// True when an operator read was interrupted before it got its line, i.e. a
/// thread may still be blocked reading stdin.
pub fn operator_read_abandoned() -> bool {
    OPERATOR_READ_PENDING.load(Ordering::Acquire)
}

/// Clears the abandoned-read state (for tests sharing the process-wide flag).
pub fn reset_operator_read() {
    OPERATOR_READ_PENDING.store(false, Ordering::Release);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn flag_is_set_while_reading_cleared_on_completion_kept_on_abort() {
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(track_operator_read(async move {
            let _ = rx.await;
        }));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(operator_read_abandoned(), "set while the read is pending");
        let _ = tx.send(());
        task.await.unwrap();
        assert!(!operator_read_abandoned(), "cleared once the read returns");

        let aborted = tokio::spawn(track_operator_read(std::future::pending::<()>()));
        tokio::time::sleep(Duration::from_millis(50)).await;
        aborted.abort();
        let _ = aborted.await;
        assert!(operator_read_abandoned(), "kept when the read is aborted");
        reset_operator_read();
    }
}
