/// Module to perform requests to the Azure APIs.
///
/// This module manages a pool of worker tasks that execute API calls provided by the Dumper.
/// It coordinates concurrency limits (per-service) and rate limiting
/// before dispatching requests via the `RequestsThread`.
///
/// - Successful responses are sent to the Response module.
/// - Failures and requests requiring retries send events to the Coordinator.
pub mod executor;
mod thread;
pub use thread::RequestsThread;

use crate::FL;
use crate::collect::auth::tokens::SharedTokenState;
use crate::collect::dump::concurrency::ConcurrencyController;
use crate::collect::dump::orchestration::events::CoordinatorEvent;
use crate::collect::dump::ratelimit::RateLimitManager;
use crate::collect::dump::response::ResponseMsg;
use crate::collect::dump::stop::{StopReason, StopSignal};
use crate::utils::client::OradazClient;
use crate::utils::config::Config;
use crate::utils::errors::Error;
use crate::utils::stats::{NetworkErrorKind, Stats};
use crate::utils::url::{ApiCall, declared_http_timeout_secs};

use dashmap::DashMap;
use log::{debug, error, trace};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::mpsc::{Receiver, Sender};
use tokio::task::JoinSet;

/// Messages received by the `RequestModule` from the Dumper.
pub enum RequestMsg {
    /// A request to execute a specific API call.
    ApiCall(Box<ApiCall>),
    /// Signal to gracefully shut down the module.
    Terminate,
}

/// Global counter for requests that were retried due to transient errors.
pub static RETRY_COUNT: AtomicU64 = AtomicU64::new(0);

/// Cumulative network-error count at which a sub-URL of a failing batch is
/// switched to forced-single dispatch (`Url::force_single`): the second
/// batch-level transport failure proves re-batching rebuilds the same failing
/// envelope, so its sub-URLs degrade to unit requests. Private to the request
/// module — the flip happens only in `RequestsThread::finalize_retry`.
pub(in crate::collect::dump::request) const BATCH_SINGLE_FALLBACK_AFTER_NETWORK_ERRORS: usize = 2;

/// Network-error count at which a batch's sub-URLs degrade to single requests
/// while their service is congestion-reduced. Degrading multiplies requests, so
/// it is deferred on a saturated link, but only up to this bound: a sub-URL that
/// keeps failing is still handed to the single-request budget and escalation,
/// which guarantee its abandonment. The deferral applies only while no call of
/// the service sent after the failed batch has received an HTTP response: such
/// a response shows the failure is local to the batch, not a saturated link.
pub(in crate::collect::dump::request) const CONGESTED_BATCH_FALLBACK_AFTER_NETWORK_ERRORS: usize =
    8;

/// Instantaneous count of request slots currently sleeping in a retry/cooldown
/// backoff. Each counted slot holds an AIMD concurrency permit while its worker
/// waits instead of issuing a request, so a high value is a throttling/transport
/// degradation signal (surfaced as the progress UI's "Backoff: N").
pub static BACKOFF_ACTIVE: AtomicU64 = AtomicU64::new(0);

/// Peak value of [`BACKOFF_ACTIVE`] over the run — the largest number of request
/// slots ever simultaneously parked in a retry/cooldown backoff. Updated at the
/// increment site by [`BackoffGuard::enter`]; a high peak means throttling
/// degraded a large share of the pipeline at once (throttling-severity signal).
pub static PEAK_BACKOFF_ACTIVE: AtomicU64 = AtomicU64::new(0);

/// Peak simultaneous backoff-slot count observed over the run.
pub fn peak_backoff_active() -> u64 {
    PEAK_BACKOFF_ACTIVE.load(Ordering::Relaxed)
}

/// Base delay in ms for backoff, read from Config at dump start (default 250).
pub static BACKOFF_BASE_MS: AtomicU64 = AtomicU64::new(250);

/// Maximum delay cap in ms for backoff, read from Config at dump start (default 8000).
pub static BACKOFF_CAP_MS: AtomicU64 = AtomicU64::new(8000);

/// RAII guard that decrements `BACKOFF_ACTIVE` when dropped.
/// Ensures the counter is never leaked if the owning future is dropped during a backoff sleep.
pub(crate) struct BackoffGuard;

impl BackoffGuard {
    /// Enters a backoff: increments [`BACKOFF_ACTIVE`] (updating its peak) and
    /// returns a guard that decrements it on drop. Pairing the increment with the
    /// guard in one place makes an unbalanced increment impossible and is the sole
    /// update site for [`PEAK_BACKOFF_ACTIVE`].
    pub(crate) fn enter() -> Self {
        let now = BACKOFF_ACTIVE.fetch_add(1, Ordering::Relaxed) + 1;
        PEAK_BACKOFF_ACTIVE.fetch_max(now, Ordering::Relaxed);
        BackoffGuard
    }
}

impl Drop for BackoffGuard {
    fn drop(&mut self) {
        BACKOFF_ACTIVE.fetch_sub(1, Ordering::Relaxed);
    }
}

/// What a transport failure feeds, decided from the failure class alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransportAccounting {
    /// The failure may be reported to the concurrency controller as congestion.
    pub congestion: bool,
    /// The failure may consume the per-URL `networkRetryLimit` budget (subject
    /// to the window being stable when it was sent).
    pub stable_budget: bool,
    /// The failure escalates the URL's next timeout.
    pub timeout_strike: bool,
}

/// Classifies a transport failure. A failure that happened while establishing
/// the connection (`connect_failed`, including a connect timeout, which is
/// also reported as a timeout) says nothing about the server's response time:
/// it feeds neither congestion, the retry budget, nor timeout escalation.
/// Otherwise only a timeout of a single request counts towards the budget and
/// the escalation, and any non-connect failure may be reported as congestion.
pub fn transport_accounting(
    kind: NetworkErrorKind,
    connect_failed: bool,
    is_batch: bool,
) -> TransportAccounting {
    if connect_failed {
        return TransportAccounting {
            congestion: false,
            stable_budget: false,
            timeout_strike: false,
        };
    }
    let single_timeout = kind == NetworkErrorKind::Timeout && !is_batch;
    TransportAccounting {
        congestion: kind != NetworkErrorKind::Connect,
        stable_budget: single_timeout,
        timeout_strike: single_timeout,
    }
}

/// Timeout (seconds) for a single request whose URL already timed out
/// `strikes` times as a single request: the base timeout doubled per strike,
/// bounded by `cap` (`httpTimeoutMaxSeconds`), and never below the base
/// itself — a base above the cap is kept. The base is the service timeout
/// raised by `api_timeout_base_secs`.
pub fn escalated_timeout_secs(base: u64, strikes: usize, cap: u64) -> u64 {
    if strikes == 0 {
        return base;
    }
    let factor = 1u64 << strikes.min(16);
    base.saturating_mul(factor).min(cap).max(base)
}

/// Base timeout (seconds) of a request whose URLs carry the given
/// `api_behavior` maps: the service timeout, raised — never lowered — to
/// the largest valid `http_timeout_seconds` declared among them. A single
/// request passes its own map; a batch envelope passes the maps of its
/// sub-URLs, none of which declares that key, so it gets the service timeout.
/// Non-numeric, empty or zero values are ignored.
pub fn api_timeout_base_secs<'a>(
    service_timeout: u64,
    behaviors: impl IntoIterator<Item = &'a std::collections::HashMap<String, String>>,
) -> u64 {
    behaviors
        .into_iter()
        .filter_map(declared_http_timeout_secs)
        .fold(service_timeout, u64::max)
}

/// Computes an exponential backoff with up to +50 % jitter.
///
/// Sequence (base=250, cap=8000 by default): 250 → 500 → 1000 → 2000 → 4000 → 8000 ms.
/// Base and cap are read from `BACKOFF_BASE_MS` / `BACKOFF_CAP_MS`, which are initialised
/// from `Config::retry_backoff_base_ms` / `Config::retry_backoff_cap_ms` at dump start.
pub fn compute_backoff_ms(retry_number: usize) -> u64 {
    let base = BACKOFF_BASE_MS.load(Ordering::Relaxed);
    let cap = BACKOFF_CAP_MS.load(Ordering::Relaxed);
    let exp = base.saturating_mul(1u64 << retry_number.min(6));
    let clamped = exp.min(cap);
    let half = clamped / 2;
    // random::<f64>() in [0, 1) → jitter in [0, half)
    let jitter = if half > 0 {
        (rand::random::<f64>() * half as f64) as u64
    } else {
        0
    };
    clamped + jitter
}

/// Shared infrastructure needed to execute a single API call.
///
/// Bundling these as one cloneable struct keeps `RequestModule::new` and
/// `RequestsThread::new` to a small number of arguments and makes the
/// per-worker clone site explicit.
#[derive(Clone)]
pub struct RequestExecutionContext {
    pub oradaz_client: OradazClient,
    pub tokens: Arc<DashMap<Arc<str>, SharedTokenState>>,
    pub ratelimit_manager: Arc<RateLimitManager>,
    pub concurrency_controller: Arc<ConcurrencyController>,
    pub stats: Arc<Stats>,
    /// Cached cloneable handle to the run configuration. Carried in the context
    /// so per-service overrides (currently: `httpTimeoutSeconds`) can be
    /// consulted inside the executor without threading `Arc<Config>` through
    /// every call site.
    pub config: Arc<Config>,
    /// Stop request shared with the coordinator: once set, workers that have
    /// not yet sent their HTTP request no longer send it.
    pub stop: Arc<StopSignal>,
}

/// The core request dispatcher that orchestrates API call execution.
pub struct RequestModule {
    receiver: Receiver<RequestMsg>,
    response_sender: Sender<ResponseMsg>,
    update_sender: Sender<CoordinatorEvent>,
    context: RequestExecutionContext,
}

impl RequestModule {
    pub fn new(
        receiver: Receiver<RequestMsg>,
        response_sender: Sender<ResponseMsg>,
        update_sender: Sender<CoordinatorEvent>,
        context: RequestExecutionContext,
    ) -> Self {
        RequestModule {
            receiver,
            response_sender,
            update_sender,
            context,
        }
    }

    /// Starts the request processing loop.
    ///
    /// This loop waits for `RequestMsg` and spawns a `RequestsThread` for each `ApiCall`
    /// after acquiring the necessary concurrency slot.
    pub async fn start(self) -> Result<(), Error> {
        debug!(
            "{:FL$}Attempting to start async loop to perform the dump",
            "RequestModule"
        );
        let mut receiver = self.receiver;
        let response_sender = self.response_sender;
        let update_sender = self.update_sender;
        let context = self.context;
        let mut workers = JoinSet::new();

        loop {
            trace!("{:FL$}Waiting for message from receiver", "RequestModule");
            tokio::select! {
                biased;
                // Reap finished workers as they complete so the JoinSet does not
                // accumulate one entry per dispatched call for the whole run, and
                // detect a panicked worker: a worker that panics before emitting its
                // `RequestCompleted` would strand the coordinator's in-flight counter
                // and hang the run. The `if !workers.is_empty()` guard parks the loop
                // on `recv()` when nothing is in flight.
                Some(joined) = workers.join_next(), if !workers.is_empty() => {
                    if let Err(join_err) = joined
                        && join_err.is_panic()
                    {
                        error!(
                            "{:FL$}A request worker panicked ({join_err}); aborting collection",
                            "RequestModule"
                        );
                        // The coordinator's counter can no longer reach zero, so wake it
                        // to drain into a clean `.broken` archive instead of stalling.
                        let _ = update_sender.send(CoordinatorEvent::Terminate).await;
                        return Err(Error::StringError(format!(
                            "request worker panicked: {join_err}"
                        )));
                    }
                }
                msg = receiver.recv() => match msg {
                    Some(RequestMsg::Terminate) => {
                        debug!("{:FL$}Received Terminate message", "RequestModule");
                        context.stop.trigger(StopReason::OperatorStop);
                        break;
                    }
                    Some(RequestMsg::ApiCall(next_api_call)) => {
                        // Concurrency control is applied inside `RequestsThread::process`
                        // (it acquires the per-service AIMD slot there), not before the
                        // spawn — the worker parks on the slot once running.
                        workers.spawn({
                            let thread_response_sender = response_sender.clone();
                            let thread_update_sender = update_sender.clone();
                            let thread_context = context.clone();
                            async move {
                                // Track this in-flight request worker for memory
                                // observability: it parks on the per-service AIMD
                                // slot and, when throttled, on the rate-limit
                                // cooldown inside `process`, so a throttled service
                                // accumulates parked workers. The guard decrements
                                // the gauge when the worker finishes.
                                let _worker_guard =
                                    crate::utils::sysmem::track_request_worker();
                                let rt = RequestsThread::new(
                                    thread_response_sender,
                                    thread_update_sender,
                                    thread_context,
                                    next_api_call,
                                );
                                rt.process().await;
                            }
                        });
                    }
                    None => {
                        error!(
                            "{:FL$}Could not receive a message due to disconnected channel",
                            "RequestModule"
                        );
                        return Err(Error::RecvError);
                    }
                }
            }
        }

        drop(receiver);
        drop(response_sender);
        drop(update_sender);

        // Drain remaining workers, surfacing a panic that occurs during shutdown.
        while let Some(joined) = workers.join_next().await {
            if let Err(join_err) = joined
                && join_err.is_panic()
            {
                error!(
                    "{:FL$}A request worker panicked during shutdown drain ({join_err})",
                    "RequestModule"
                );
                return Err(Error::StringError(format!(
                    "request worker panicked during drain: {join_err}"
                )));
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod backoff_tests {
    use super::compute_backoff_ms;

    #[test]
    fn test_compute_backoff_ms_exponential_growth() {
        // Base is 250; without jitter the sequence is 250, 500, 1000, 2000, 4000, 8000 (cap).
        // With jitter [0, base/2) the result is in [base, base*1.5).
        let base: [u64; 7] = [250, 500, 1000, 2000, 4000, 8000, 8000];
        for (i, &b) in base.iter().enumerate() {
            let ms = compute_backoff_ms(i);
            assert!(
                ms >= b && ms < b + b / 2 + 1,
                "retry {i}: {ms} not in [{b}, {})",
                b + b / 2 + 1
            );
        }
    }

    #[test]
    fn test_compute_backoff_ms_capped_at_8000() {
        let ms = compute_backoff_ms(100);
        assert!(
            (8000..=12000).contains(&ms),
            "capped result {ms} out of range"
        );
    }
}
