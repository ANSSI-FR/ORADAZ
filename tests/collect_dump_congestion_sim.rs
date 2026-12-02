//! Characterization of the transport-failure feedback loop on a degraded link.
//!
//! The controller is driven directly (no HTTP) with a simulated link whose
//! per-request duration grows with the number of requests in flight. Time is
//! paused, so the simulated minutes run instantly.

use oradaz::collect::dump::concurrency::ConcurrencyController;

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::time::{Duration, Instant, sleep};

const SERVICE: &str = "graph";
const ITEMS: usize = 600;
const BUCKETS: usize = 5;
const SECS_PER_IN_FLIGHT: f64 = 0.4;
const TIMEOUT_SECS: f64 = 30.0;
const HORIZON: Duration = Duration::from_secs(30 * 60);

struct SimResult {
    done: usize,
    elapsed: Duration,
    final_window: usize,
}

async fn simulate(transport_feedback: bool) -> SimResult {
    let controller = Arc::new(ConcurrencyController::new(2, 150));
    let queue = Arc::new(Mutex::new(
        (0..ITEMS).map(|i| i % BUCKETS).collect::<VecDeque<_>>(),
    ));
    let done = Arc::new(AtomicUsize::new(0));
    let in_flight = Arc::new(AtomicUsize::new(0));
    let start = Instant::now();

    let mut workers = Vec::new();
    for _ in 0..150 {
        let controller = Arc::clone(&controller);
        let queue = Arc::clone(&queue);
        let done = Arc::clone(&done);
        let in_flight = Arc::clone(&in_flight);
        workers.push(tokio::spawn(async move {
            loop {
                let Some(bucket) = queue.lock().ok().and_then(|mut q| q.pop_front()) else {
                    return;
                };
                controller.acquire_slot(SERVICE).await;
                let epoch = controller.congestion_epoch(SERVICE);
                let load = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                let duration = SECS_PER_IN_FLIGHT * load as f64;
                let failed = duration > TIMEOUT_SECS;
                let wait = if failed { TIMEOUT_SECS } else { duration };
                sleep(Duration::from_secs_f64(wait)).await;
                in_flight.fetch_sub(1, Ordering::SeqCst);
                controller.release_slot(SERVICE);
                if failed {
                    if transport_feedback {
                        let api = format!("api{bucket}");
                        controller.report_transport_failure(SERVICE, &[api.as_str()], epoch);
                    }
                    if let Ok(mut q) = queue.lock() {
                        q.push_back(bucket);
                    }
                } else {
                    controller.report_success(SERVICE);
                    done.fetch_add(1, Ordering::SeqCst);
                }
            }
        }));
    }

    let finished = async {
        for w in workers {
            let _ = w.await;
        }
    };
    let _ = tokio::time::timeout(HORIZON, finished).await;
    SimResult {
        done: done.load(Ordering::SeqCst),
        elapsed: start.elapsed(),
        final_window: controller.current_window(SERVICE),
    }
}

#[tokio::test(start_paused = true)]
async fn sim_without_transport_feedback_collapses() {
    let r = simulate(false).await;
    // Only the first wave completes: requests sent at a load of at most
    // TIMEOUT_SECS / SECS_PER_IN_FLIGHT = 75 in flight finish in time, every
    // later one is sent at a load that times out, and the window never shrinks.
    assert!(
        r.done <= 75 && r.final_window == 150,
        "expected a collapse, got {} of {} items done (window {})",
        r.done,
        ITEMS,
        r.final_window
    );
}

#[tokio::test(start_paused = true)]
async fn sim_with_transport_feedback_completes() {
    let r = simulate(true).await;
    assert_eq!(
        r.done, ITEMS,
        "only {} of {} items done after {:?} (window {})",
        r.done, ITEMS, r.elapsed, r.final_window
    );
    assert!(r.elapsed < HORIZON, "took {:?}", r.elapsed);
}
