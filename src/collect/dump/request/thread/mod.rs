use crate::FL;
use crate::collect::dump::concurrency::ConcurrencyController;
use crate::collect::dump::orchestration::events::CoordinatorEvent;
use crate::collect::dump::request::executor;
use crate::collect::dump::request::{
    BackoffGuard, RETRY_COUNT, RequestExecutionContext, compute_backoff_ms, transport_accounting,
};
use crate::collect::dump::response::{DumpError, Response, ResponseContent, ResponseMsg};
use crate::collect::dump::stop::StopReason;
use crate::utils::stats::NetworkErrorKind;
use crate::utils::url::{ApiCall, ForcedSingleTracker, Url};

use log::{debug, trace, warn};
use serde_json::json;
use serde_json::value::to_value;
use std::sync::{Arc, atomic::Ordering};
use std::time::Duration;
use tokio::sync::mpsc::Sender;

mod diagnostics;
mod handlers;
pub use handlers::RequestHandlers;

/// RAII guard that releases a concurrency slot when dropped.
struct SlotGuard {
    controller: Arc<ConcurrencyController>,
    service: String,
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        self.controller.release_slot(&self.service);
    }
}

/// A worker that processes a single API call request.
///
/// It handles the full lifecycle of a request: rate limit waiting, token acquisition,
/// execution, and routing the result (success or failure) to the appropriate module.
pub struct RequestsThread {
    pub response_sender: Sender<ResponseMsg>,
    pub update_sender: Sender<CoordinatorEvent>,
    pub context: RequestExecutionContext,
    pub api_call: Box<ApiCall>,
}

impl RequestsThread {
    /// URLs of every sub-request carried by this batch `ApiCall`, used to
    /// re-queue them on a batch-level failure. Empty when this is not a batch
    /// call. Factored out so both batch error arms re-derive the same list
    /// without holding the `batch_data` borrow across the whole match in
    /// `process`.
    fn batch_sub_urls(&self) -> Vec<Url> {
        self.api_call
            .batch_data
            .as_ref()
            .map(|bd| bd.initial_data.values().map(|d| d.url.clone()).collect())
            .unwrap_or_default()
    }

    /// Skips this request when a stop was requested and reports whether it did.
    ///
    /// Only meaningful before the HTTP request is sent. The call is accounted
    /// for with a single `RequestCompleted` and no new URL. On a deadline stop
    /// each URL it carries (every sub-URL of a batch) is recorded as lost data;
    /// on an operator stop nothing is recorded. Retry counters are untouched.
    async fn skip_if_stopped(&self) -> bool {
        let Some(reason) = self.context.stop.reason() else {
            return false;
        };
        trace!(
            "{:FL$}Skipping request [ID: {}] for url {:?}: stop requested ({reason:?})",
            "RequestsThread", self.api_call.id, self.api_call.url.url
        );
        if reason == StopReason::Deadline {
            let urls = if self.api_call.is_batch {
                self.batch_sub_urls()
            } else {
                vec![self.api_call.url.clone()]
            };
            for url in urls {
                self.send_to_response(ResponseMsg::LostData(
                    Box::new(DumpError {
                        folder: url.service_name.clone(),
                        file: url.api.clone(),
                        url: url.url.clone(),
                        status: 0,
                        code: String::from("DumpDeadline"),
                        message: String::from("Not collected: maximum collection duration reached"),
                        expected: false,
                        forced_single_tracker: url.forced_single_tracker.clone(),
                        full_response: None,
                        post_data: None,
                    }),
                    self.api_call.id,
                ))
                .await;
            }
        }
        self.send_to_update(CoordinatorEvent::RequestCompleted {
            service: Arc::from(self.api_call.url.service_name.as_str()),
            id: self.api_call.id,
            new_urls: Vec::new(),
            count: 1,
        })
        .await;
        true
    }

    #[allow(clippy::too_many_arguments)]
    async fn finalize_retry(
        &self,
        urls: Vec<Url>,
        kind: NetworkErrorKind,
        connect_failed: bool,
        attempt_timeout_secs: u64,
        sent_epoch: u64,
        report_congestion: bool,
        sent_seq: u64,
    ) {
        // Backoff grows with the per-URL *network* retry count. A transport
        // failure does not touch `retry_number` (the real-error 4xx/5xx budget)
        // — it has its own `network_retry_number`, and is bounded by the
        // per-bucket liveness ceiling and, for single-request timeouts at a
        // stable concurrency, by `networkRetryLimit`.
        // Locality of a batch failure is judged at failure time, before the
        // backoff: a call answered during the sleep says nothing about whether
        // the link was alive when this batch failed.
        let later_answered = self.api_call.is_batch
            && self
                .context
                .concurrency_controller
                .answered_after(&self.api_call.url.service_name, sent_seq);
        let prev_net_retry = urls.first().map(|u| u.network_retry_number).unwrap_or(0);
        let backoff_ms = compute_backoff_ms(prev_net_retry);
        let _backoff_guard = BackoffGuard::enter(); // dec BACKOFF_ACTIVE on drop
        debug!(
            "{:FL$}Network retry attempt #{} — backoff {}ms for request [ID: {}] at url {:?}",
            "RequestsThread",
            prev_net_retry + 1,
            backoff_ms,
            self.api_call.id,
            self.api_call.url.url
        );
        tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
        RETRY_COUNT.fetch_add(1, Ordering::Relaxed);
        self.context
            .stats
            .record_backoff_wait(&self.api_call.url.service_name, backoff_ms);
        // One HTTP call failed; record it once at the service level for the
        // summary line. The per-API counter below attributes the failure to
        // every sub-URL carried by a failed batch, which is the right
        // granularity for the per-API view but would inflate the global
        // network-error figure if used naively.
        self.context
            .stats
            .record_http_call_failure(&self.api_call.url.service_name);
        // Congestion signal: one report per call that timed out or failed in
        // another way at the transport layer (e.g. an h2 reset), with the
        // distinct APIs it carried. A connection-establishment failure (refused or
        // connect timeout) is an outage, not congestion, and is not reported;
        // `transport_accounting` is the single source of that rule. A complete
        // non-JSON success body proves the round trip worked (proxy page, captive
        // portal), so it is not congestion either. A stop in progress makes
        // failures expected (in-flight calls are being cut), so they are not
        // reported.
        let accounting = transport_accounting(kind, connect_failed, self.api_call.is_batch);
        let mut counts_as_stable_failure = false;
        if report_congestion && accounting.congestion && self.context.stop.reason().is_none() {
            let mut apis: Vec<&str> = urls.iter().map(|u| u.api.as_str()).collect();
            apis.sort_unstable();
            apis.dedup();
            self.context
                .concurrency_controller
                .report_transport_failure(&self.api_call.url.service_name, &apis, sent_epoch);
            // Read after the report: the call whose report lowered the window
            // was not sent at a stable concurrency. Only a single-request timeout
            // that is not a connect failure counts toward the budget (see
            // `transport_accounting`); other transport errors do not. A batch
            // envelope failure never counts: it does not designate the faulty sub-URL (the
            // batch-to-single fallback makes the budget apply to singles; while
            // congestion-reduced that fallback is deferred to
            // `CONGESTED_BATCH_FALLBACK_AFTER_NETWORK_ERRORS` network errors,
            // unless a call of the service sent after the batch has been
            // answered).
            counts_as_stable_failure = accounting.stable_budget
                && self
                    .context
                    .concurrency_controller
                    .congestion_epoch(&self.api_call.url.service_name)
                    == sent_epoch;
        }
        let network_retry_limit =
            crate::utils::config::Config::network_retry_limit(&self.context.config);
        // Whether the failed call was a batch envelope: only batch-level
        // failures may degrade their sub-URLs to forced-single dispatch — a
        // single request that fails at the transport layer stays single.
        let failed_call_was_batch = self.api_call.is_batch;
        // Name every sub-request of a failed batch envelope: the envelope URL
        // alone does not say which endpoint is slow.
        if failed_call_was_batch {
            let total = urls.len();
            for (i, sub) in urls.iter().enumerate() {
                debug!(
                    "{:FL$}{}",
                    "RequestsThread",
                    diagnostics::batch_sub_request_line(self.api_call.id, kind, i + 1, total, sub)
                );
            }
        }
        let svc_timeout = crate::utils::config::Config::http_timeout_seconds_for(
            &self.context.config,
            &self.api_call.url.service_name,
        );
        let max_timeout =
            crate::utils::config::Config::http_timeout_max_seconds(&self.context.config);
        let mut requeue: Vec<Url> = Vec::with_capacity(urls.len());
        let mut kept_batched = 0usize;
        let mut lifted_by_locality = 0usize;
        for mut url in urls {
            // Network-error count with the current failure included: it is the
            // value the liveness abandonment message reports and the one the
            // forced-single threshold reads, so both see this failure.
            let next_network_retry = url.network_retry_number + 1;
            // Single-request timeouts with the current failure included: the
            // abandonment message must count the timeout that just occurred.
            let single_timeouts = if accounting.timeout_strike {
                url.timeout_strikes.saturating_add(1)
            } else {
                url.timeout_strikes
            };
            // Network failures at a stable concurrency, current one included.
            let stable_failures =
                url.stable_network_failures + usize::from(counts_as_stable_failure);
            // Abandon (lost data) iff the bucket has written no data within the
            // liveness ceiling despite retries (NetworkStalled), or the URL used up
            // its budget of failures at a stable concurrency (NetworkRetryLimit);
            // else re-queue. The liveness check comes first.
            let abandonment = if self
                .context
                .stats
                .liveness_should_abandon(&url.service_name, &url.api)
            {
                Some((
                    "NetworkStalled",
                    diagnostics::network_stalled_line(
                        &url,
                        next_network_retry,
                        single_timeouts,
                        attempt_timeout_secs,
                        self.api_call.id,
                    ),
                    format!(
                        "Endpoint {:?} ({}) kept failing at the transport layer with no successful data write within the liveness ceiling; abandoned so the run can terminate ({} network retries, {} single-request timeouts, last attempt timeout {}s).",
                        url.api,
                        url.service_name,
                        next_network_retry,
                        single_timeouts,
                        attempt_timeout_secs
                    ),
                ))
            } else if network_retry_limit > 0 && stable_failures >= network_retry_limit {
                Some((
                    "NetworkRetryLimit",
                    diagnostics::network_retry_limit_line(
                        &url,
                        stable_failures,
                        next_network_retry,
                        attempt_timeout_secs,
                        self.api_call.id,
                    ),
                    format!(
                        "Endpoint {:?} ({}) kept timing out at a stable concurrency; abandoned after {} such timeouts ({} network retries, {} single-request timeouts, last attempt timeout {}s).",
                        url.api,
                        url.service_name,
                        stable_failures,
                        next_network_retry,
                        single_timeouts,
                        attempt_timeout_secs
                    ),
                ))
            } else {
                None
            };
            if let Some((code, line, message)) = abandonment {
                warn!("{:FL$}{}", "RequestsThread", line);
                // Counter-NEUTRAL write (ResponseMsg::LostData): the single
                // RequestCompleted below already accounts for this ApiCall's
                // dispatched item, so an abandoned sub-URL must not emit its own
                // completion (that would double-decrement `current_counter`).
                self.send_to_response(ResponseMsg::LostData(
                    Box::new(DumpError {
                        folder: url.service_name.clone(),
                        file: url.api.clone(),
                        url: url.url.clone(),
                        status: 0,
                        code: String::from(code),
                        message,
                        expected: false,
                        forced_single_tracker: url.forced_single_tracker.clone(),
                        full_response: None,
                        post_data: None,
                    }),
                    self.api_call.id,
                ))
                .await;
                continue;
            }
            // The re-emission is authorized: only now does the counter advance
            // and only now may the forced-single flip happen — an abandoned URL
            // records neither.
            url.network_retry_number = next_network_retry;
            url.stable_network_failures = stable_failures;
            // Timeout escalation: a single request that timed out while waiting for
            // the response (not a connect failure) gets a longer timeout on its
            // next attempt. Batch-envelope timeouts never count (they
            // do not say which sub-request is slow).
            if accounting.timeout_strike {
                url.timeout_strikes = single_timeouts;
                debug!(
                    "{:FL$}{}",
                    "RequestsThread",
                    diagnostics::escalation_line(
                        &url,
                        crate::collect::dump::request::escalated_timeout_secs(
                            crate::collect::dump::request::api_timeout_base_secs(
                                svc_timeout,
                                [url.api_behavior.as_ref()]
                            ),
                            url.timeout_strikes,
                            max_timeout
                        ),
                        self.api_call.id
                    )
                );
            }
            // Network retries are tracked by `record_network_error` alone; they
            // must not feed `retries_real`, which counts real-error (4xx/5xx)
            // retries used to distinguish server errors from transport trouble.
            self.context
                .stats
                .record_network_error(&url.service_name, &url.api);
            // Batch→single fallback: after the cumulative network-error count
            // reaches the threshold on a batch-level failure, this URL must
            // never be re-batched. The flip happens exactly once per URL (the
            // flag guard) and creates the shared outcome tracker that the
            // success/loss chokepoints close.
            // While the service window is congestion-reduced the threshold is
            // raised to `CONGESTED_BATCH_FALLBACK_AFTER_NETWORK_ERRORS`: the
            // fallback multiplies requests, but is only deferred, never
            // suppressed, so a failing sub-URL still reaches the single budget.
            // The deferral applies only while no call sent after this batch
            // has been answered: a saturated link queues later calls behind
            // the failed one, whereas an answered later call shows the
            // failure is local to the batch.
            // A connection that could not be established designates no
            // sub-request: it never degrades a batch, but it still counts in
            // `network_retry_number`, which drives the backoff.
            let batch_failure = failed_call_was_batch && !url.force_single && !connect_failed;
            if batch_failure
                && next_network_retry >= super::BATCH_SINGLE_FALLBACK_AFTER_NETWORK_ERRORS
            {
                let congested = self
                    .context
                    .concurrency_controller
                    .congestion_reduced(&url.service_name);
                let deferrable = congested
                    && next_network_retry < super::CONGESTED_BATCH_FALLBACK_AFTER_NETWORK_ERRORS;
                if deferrable && !later_answered {
                    kept_batched += 1;
                } else {
                    if deferrable {
                        lifted_by_locality += 1;
                    }
                    url.force_single = true;
                    url.forced_single_tracker = Some(Arc::new(ForcedSingleTracker::new()));
                    self.context
                        .stats
                        .record_batch_single_fallback(&url.service_name, &url.api);
                    warn!(
                        "{:FL$}{}",
                        "RequestsThread",
                        diagnostics::degrade_line(&url, next_network_retry, self.api_call.id)
                    );
                }
            }
            requeue.push(url);
        }
        if lifted_by_locality > 0 {
            debug!(
                "{:FL$}Batch fallback not deferred for service {:?}: a later call was answered (call {})",
                "RequestsThread", self.api_call.url.service_name, self.api_call.id
            );
        }
        if kept_batched > 0 {
            debug!(
                "{:FL$}Batch fallback deferred for {} sub-URL(s) of service {:?}: congestion-reduced (call {})",
                "RequestsThread", kept_batched, self.api_call.url.service_name, self.api_call.id
            );
        }
        self.send_to_update(CoordinatorEvent::RequestCompleted {
            service: Arc::from(self.api_call.url.service_name.as_str()),
            id: self.api_call.id,
            new_urls: requeue,
            count: 1,
        })
        .await;
    }

    /// Re-queue after a *permanent* request-construction failure (a malformed URL
    /// such as a corrupt `nextLink`, or an exhausted redirect policy). Retrying
    /// cannot help, so this consumes the real-error `retry_number` budget
    /// (`urlRetryLimit`) — the URL is abandoned as `UrlRetryLimit` at dispatch
    /// after a few attempts, rather than retried on the transport path for the
    /// full liveness ceiling. Backoff grows with `retry_number` to avoid a hot
    /// loop on the few attempts before exhaustion.
    async fn finalize_real_error_retry(&self, mut url: Url) {
        let backoff_ms = compute_backoff_ms(url.retry_number);
        let _backoff_guard = BackoffGuard::enter(); // dec BACKOFF_ACTIVE on drop
        tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
        RETRY_COUNT.fetch_add(1, Ordering::Relaxed);
        self.context
            .stats
            .record_backoff_wait(&self.api_call.url.service_name, backoff_ms);
        self.context
            .stats
            .record_http_call_failure(&self.api_call.url.service_name);
        url.retry_number += 1;
        self.context.stats.record_retry(&url.service_name, &url.api);
        self.send_to_update(CoordinatorEvent::RequestCompleted {
            service: Arc::from(self.api_call.url.service_name.as_str()),
            id: self.api_call.id,
            new_urls: vec![url],
            count: 1,
        })
        .await;
    }

    pub fn new(
        response_sender: Sender<ResponseMsg>,
        update_sender: Sender<CoordinatorEvent>,
        context: RequestExecutionContext,
        api_call: Box<ApiCall>,
    ) -> Self {
        RequestsThread {
            response_sender,
            update_sender,
            context,
            api_call,
        }
    }

    /// Processes the API call.
    ///
    /// The flow is:
    /// 1. Acquire concurrency slot (via `SlotGuard`).
    /// 2. Open the liveness activity span of the call's buckets, then wait out
    ///    any rate-limit cooldown **while holding the slot**.
    /// 3. Acquire and validate the authentication token.
    /// 4. Execute the request (single or batch).
    /// 5. Update concurrency metrics based on the result.
    /// 6. Dispatch results to `ResponseModule` or the Coordinator.
    ///
    /// Order matters: the slot is acquired **before** the cooldown wait. If the
    /// cooldown were waited first, a worker that slept once would fire stale the
    /// moment its slot was finally granted — by then a newer 429 may have
    /// re-armed the cooldown, so requests would go out mid-cooldown at full slot
    /// rate (the 429-storm bypass). Holding the slot first bounds the workers
    /// waiting out a cooldown to `window` per service, and `wait_if_needed`
    /// re-reads the freshest `next_allowed_request` before sending — together
    /// the actual per-cooldown pacing.
    pub async fn process(self) {
        trace!(
            "{:FL$}Processing request [ID: {}] for url {:?} (batch: {})",
            "RequestsThread", self.api_call.id, self.api_call.url.url, self.api_call.is_batch
        );
        self.context
            .concurrency_controller
            .acquire_slot(&self.api_call.url.service_name)
            .await;
        // Epoch in which this call is sent: a transport failure only counts
        // towards the congestion of the epoch it was sent in.
        let sent_epoch = self
            .context
            .concurrency_controller
            .congestion_epoch(&self.api_call.url.service_name);

        // Use SlotGuard to ensure the concurrency slot is released regardless of
        // how the function exits — including if this task is dropped mid-cooldown.
        let _guard = SlotGuard {
            controller: Arc::clone(&self.context.concurrency_controller),
            service: self.api_call.url.service_name.clone(),
        };

        // A stop requested while this worker was parked on the slot: do not
        // send. Checked after the guard exists so the slot is released on return.
        if self.skip_if_stopped().await {
            return;
        }

        // Wait out any 429 cooldown while holding the slot (see the method's
        // doc and the order rationale above). The wait also honours the
        // per-bucket escalated pacing of every API this call is about to hit
        // (the call's own API for a single, the distinct sub-request APIs for
        // a batch).
        let bucket_apis: Vec<&str> = match &self.api_call.batch_data {
            Some(batch_data) => {
                let mut apis: Vec<&str> = batch_data
                    .initial_data
                    .values()
                    .map(|a| a.url.api.as_str())
                    .collect();
                apis.sort_unstable();
                apis.dedup();
                apis
            }
            None => vec![self.api_call.url.api.as_str()],
        };
        // Held until `process()` returns: the cooldown wait, the send and the
        // retry decision all count toward the liveness ceiling of these buckets.
        let _liveness = self
            .context
            .stats
            .liveness_activity(&self.api_call.url.service_name, &bucket_apis);
        // A stop interrupts the cooldown wait (cancel-safe: the wait only holds
        // an RAII backoff gauge guard); the check below then skips the send.
        tokio::select! {
            () = self
                .context
                .ratelimit_manager
                .wait_if_needed(&self.api_call.url.service_name, &bucket_apis) => {}
            () = self.context.stop.stopped() => {}
        }
        // Re-check before sending: a stop may have arrived during the wait.
        if self.skip_if_stopped().await {
            return;
        }
        trace!(
            "{:FL$}Rate limit wait finished for request [ID: {}]",
            "RequestsThread", self.api_call.id
        );
        // Retrieve the token corresponding to the URL to process
        trace!(
            "{:FL$}Acquiring token for request [ID: {}]",
            "RequestsThread", self.api_call.id
        );
        let token_state = match self
            .context
            .tokens
            .get(self.api_call.url.service_name.as_str())
        {
            Some(s) => Arc::clone(s.value()),
            None => {
                self.handle_missing_token().await;
                return;
            }
        };

        let token = token_state.token.read().await.clone();

        // Update token if it will expire
        if token.will_expire() {
            self.handle_token_expiration(&token).await;
            return;
        }

        // Resolve the HTTP timeout once for this request: the per-service
        // timeout, raised to the timeout the schema declares for the request's
        // API (a batch envelope gets the service timeout: no batched URL
        // declares one), then escalated for a single request whose URL already timed out as a
        // single request. A batch envelope is never escalated.
        // Applied only when it differs from the client default.
        let svc_timeout = crate::utils::config::Config::http_timeout_seconds_for(
            &self.context.config,
            &self.api_call.url.service_name,
        );
        let base_timeout = if self.api_call.is_batch {
            crate::collect::dump::request::api_timeout_base_secs(
                svc_timeout,
                self.api_call
                    .batch_data
                    .iter()
                    .flat_map(|bd| bd.initial_data.values())
                    .map(|c| c.url.api_behavior.as_ref()),
            )
        } else {
            crate::collect::dump::request::api_timeout_base_secs(
                svc_timeout,
                [self.api_call.url.api_behavior.as_ref()],
            )
        };
        let effective_timeout = if self.api_call.is_batch {
            base_timeout
        } else {
            crate::collect::dump::request::escalated_timeout_secs(
                base_timeout,
                self.api_call.url.timeout_strikes,
                crate::utils::config::Config::http_timeout_max_seconds(&self.context.config),
            )
        };
        let client_timeout =
            crate::utils::config::Config::http_timeout_seconds(&self.context.config);
        let per_req_timeout = if effective_timeout != client_timeout {
            Some(effective_timeout)
        } else {
            None
        };

        let sent_seq = self
            .context
            .concurrency_controller
            .next_send_seq(&self.api_call.url.service_name);
        match self.api_call.is_batch {
            false => {
                trace!(
                    "{:FL$}Executing single request [ID: {}]",
                    "RequestsThread", self.api_call.id
                );
                match executor::execute_single(
                    &self.context.oradaz_client,
                    self.api_call.as_ref(),
                    &token,
                    per_req_timeout,
                )
                .await
                {
                    Err(executor::ExecutorError::Request(err)) => {
                        if err.is_builder() || err.is_redirect() {
                            // A malformed request (e.g. a corrupt nextLink URL or an
                            // invalid header) or an exhausted redirect policy cannot
                            // succeed on retry — route it through the real-error
                            // budget so it is abandoned as UrlRetryLimit after a few
                            // attempts, not retried on the transport path until the
                            // liveness ceiling.
                            warn!(
                                "{:FL$}Permanent request error for [ID: {}] to url {:?} (kind={}), retrying as a real error.",
                                "RequestsThread",
                                self.api_call.id,
                                self.api_call.url.url,
                                if err.is_builder() {
                                    "builder"
                                } else {
                                    "redirect"
                                }
                            );
                            debug!(
                                "{:FL$}Request error [ID: {}] for url {:?}: {:?}",
                                "RequestsThread", self.api_call.id, self.api_call.url.url, err
                            );
                            self.finalize_real_error_retry(self.api_call.url.clone())
                                .await;
                        } else {
                            let kind = if err.is_timeout() {
                                debug!(
                                    "{:FL$}Timeout after {}s for request [ID: {}] to url {:?}, retrying.",
                                    "RequestsThread",
                                    effective_timeout,
                                    self.api_call.id,
                                    self.api_call.url.url
                                );
                                NetworkErrorKind::Timeout
                            } else if err.is_connect() {
                                debug!(
                                    "{:FL$}Network error for request [ID: {}] to url {:?}, retrying.",
                                    "RequestsThread", self.api_call.id, self.api_call.url.url
                                );
                                NetworkErrorKind::Connect
                            } else {
                                // Reached only when the error is neither a timeout nor a
                                // connect error (both handled above), so the kind is
                                // always "Other"; the full error is logged at debug.
                                warn!(
                                    "{:FL$}Error performing request [ID: {}] to url {:?}, retrying. kind=Other",
                                    "RequestsThread", self.api_call.id, self.api_call.url.url
                                );
                                debug!(
                                    "{:FL$}Request error [ID: {}] for url {:?}: {:?}",
                                    "RequestsThread", self.api_call.id, self.api_call.url.url, err
                                );
                                NetworkErrorKind::Other
                            };
                            self.context
                                .stats
                                .record_network_error_kind(&self.api_call.url.service_name, kind);
                            self.finalize_retry(
                                vec![self.api_call.url.clone()],
                                kind,
                                err.is_connect(),
                                effective_timeout,
                                sent_epoch,
                                true,
                                sent_seq,
                            )
                            .await;
                        }
                    }
                    Ok(res) => {
                        self.context
                            .concurrency_controller
                            .note_answered(&self.api_call.url.service_name, sent_seq);
                        self.context
                            .stats
                            .record_body_bytes(&self.api_call.url.service_name, res.body_len);
                        // Per-API + service HTTP latency (single call: the URL maps
                        // to exactly one API). Recorded for every completed response
                        // regardless of status — latency is a transport property;
                        // the status additionally feeds the success-only trio.
                        self.context.stats.record_http_latency(
                            &self.api_call.url.service_name,
                            Some(&self.api_call.url.api),
                            res.elapsed_ms,
                            res.status,
                        );
                        // A non-JSON body keeps its HTTP status for routing, but a
                        // *success* status carries no parseable records — retry it
                        // rather than letting handle_success write a placeholder
                        // record to the archive.
                        // 429 / 4xx / 5xx fall through to the response module, where
                        // status-based routing (cooldown, refresh, retry) applies.
                        if let Some(excerpt) = &res.body_excerpt {
                            warn!(
                                "{:FL$}Non-JSON response [ID: {}] (HTTP {}, content-type {}) for url {:?}, routing by status",
                                "RequestsThread",
                                self.api_call.id,
                                res.status,
                                res.content_type.as_deref().unwrap_or("?"),
                                self.api_call.url.url
                            );
                            debug!(
                                "{:FL$}Non-JSON body [ID: {}]: {}",
                                "RequestsThread", self.api_call.id, excerpt
                            );
                            if res.status == self.api_call.success_code {
                                self.finalize_retry(
                                    vec![self.api_call.url.clone()],
                                    NetworkErrorKind::Other,
                                    false,
                                    effective_timeout,
                                    sent_epoch,
                                    false,
                                    sent_seq,
                                )
                                .await;
                                return;
                            }
                        }
                        // AIMD window signalling is owned solely by the response
                        // module — only it sees batch sub-statuses. A Graph $batch
                        // returns a 200 envelope that can wrap 429 sub-responses;
                        // reporting success here would miss that throttling. See
                        // `response::thread::process` and `response::batch`.
                        // Move the ApiCall into the ResponseContent instead of
                        // deep-cloning it on every successful response. This is the
                        // last use of `self.api_call`, so the `Box` is moved out and
                        // the message is sent on the disjoint `response_sender` field
                        // directly — `self.send_to_response(&self)` can't be called
                        // after the partial move.
                        let content = ResponseContent {
                            api_call: *self.api_call,
                            response: Response {
                                status: res.status,
                                retry_after: res.retry_after,
                                content: res.content,
                            },
                        };
                        if let Err(err) = self
                            .response_sender
                            .send(ResponseMsg::ResponseData(Box::new(content)))
                            .await
                        {
                            trace!(
                                "{:FL$}Error sending ResponseMsg to ResponseModule (Coordinator likely exited): {:?}",
                                "RequestsThread", err
                            );
                        }
                    }
                }
            }
            true => {
                // Compute the POST body in a short-lived borrow of `batch_data`,
                // bailing with a DumpError when it is missing. Keeping the borrow
                // out of the match below lets the `Ok` arm *move* `self.api_call`
                // into the response instead of deep-cloning it. The two error
                // arms re-derive the sub-URL list via `batch_sub_urls()`.
                let post_data_value = match &self.api_call.batch_data {
                    Some(batch_data) => to_value(&batch_data.post_data).unwrap_or(json!(null)),
                    None => {
                        warn!(
                            "{:FL$}Received POST request [ID: {}] with no data for service {:?}, retrying.",
                            "RequestsThread", self.api_call.id, self.api_call.url.service_name
                        );
                        // Send an error indicating the invalid API
                        self.send_to_response(ResponseMsg::DumpError(
                            Box::new(DumpError {
                                folder: self.api_call.url.service_name.clone(),
                                file: self.api_call.url.api.clone(),
                                url: self.api_call.url.url.clone(),
                                status: 0,
                                code: String::from("MissingBatchData"),
                                message: format!(
                                    "Missing batch_data in ApiCall for service {:?}",
                                    self.api_call.url.service_name.clone()
                                ),
                                expected: false,
                                forced_single_tracker: None,
                                full_response: None,
                                post_data: None,
                            }),
                            self.api_call.id,
                        ))
                        .await;
                        return;
                    }
                };
                trace!(
                    "{:FL$}Executing batch request [ID: {}]",
                    "RequestsThread", self.api_call.id
                );
                match executor::execute_batch(
                    &self.context.oradaz_client,
                    self.api_call.as_ref(),
                    &token,
                    &post_data_value,
                    per_req_timeout,
                )
                .await
                {
                    Err(executor::ExecutorError::Request(err)) => {
                        // Unlike the single-request path, no `is_builder()` /
                        // `is_redirect()` routing to the real-error budget here:
                        // a batch posts to a service-level `$batch` endpoint —
                        // constant for Graph/ARM, and for Exchange the
                        // well-formed `…/adminapi/<ver>/<tenant>` prefix of its
                        // sub-URLs — so a malformed URL or redirect loop cannot
                        // arise per-request. If that endpoint itself were
                        // broken, every batch would fail identically and the
                        // liveness ceiling still bounds the run.
                        let kind = if err.is_timeout() {
                            debug!(
                                "{:FL$}Timeout after {}s for batch request [ID: {}] to url {:?}, retrying.",
                                "RequestsThread",
                                effective_timeout,
                                self.api_call.id,
                                self.api_call.url.url
                            );
                            NetworkErrorKind::Timeout
                        } else if err.is_connect() {
                            debug!(
                                "{:FL$}Network error for request [ID: {}] to url {:?}, retrying.",
                                "RequestsThread", self.api_call.id, self.api_call.url.url
                            );
                            NetworkErrorKind::Connect
                        } else {
                            // Reached only when the error is neither a timeout nor a
                            // connect error (both handled above), so the kind is
                            // always "Other"; the full error is logged at debug.
                            warn!(
                                "{:FL$}Error performing batch request [ID: {}] to url {:?}, retrying. kind=Other",
                                "RequestsThread", self.api_call.id, self.api_call.url.url
                            );
                            debug!(
                                "{:FL$}Batch request error [ID: {}] for url {:?}: {:?}",
                                "RequestsThread", self.api_call.id, self.api_call.url.url, err
                            );
                            NetworkErrorKind::Other
                        };
                        self.context
                            .stats
                            .record_network_error_kind(&self.api_call.url.service_name, kind);
                        self.finalize_retry(
                            self.batch_sub_urls(),
                            kind,
                            err.is_connect(),
                            effective_timeout,
                            sent_epoch,
                            true,
                            sent_seq,
                        )
                        .await;
                    }
                    Ok(res) => {
                        self.context
                            .concurrency_controller
                            .note_answered(&self.api_call.url.service_name, sent_seq);
                        self.context
                            .stats
                            .record_body_bytes(&self.api_call.url.service_name, res.body_len);
                        // Service-level HTTP latency only: a batch envelope carries
                        // one round-trip for up to 20 sub-URLs, so the latency cannot
                        // be attributed to a single API. The envelope status feeds
                        // the success-only trio (a 2xx envelope can still wrap
                        // throttled sub-responses; sub-statuses are the response
                        // module's concern).
                        self.context.stats.record_http_latency(
                            &self.api_call.url.service_name,
                            None,
                            res.elapsed_ms,
                            res.status,
                        );
                        // Non-JSON batch wrapper: a *success* status has no parseable
                        // sub-responses — retry the sub-URLs instead of writing
                        // placeholders. 429 / 4xx / 5xx fall through
                        // to status-based routing in the response module.
                        if let Some(excerpt) = &res.body_excerpt {
                            warn!(
                                "{:FL$}Non-JSON batch response [ID: {}] (HTTP {}, content-type {}) for url {:?}, routing by status",
                                "RequestsThread",
                                self.api_call.id,
                                res.status,
                                res.content_type.as_deref().unwrap_or("?"),
                                self.api_call.url.url
                            );
                            debug!(
                                "{:FL$}Non-JSON batch body [ID: {}]: {}",
                                "RequestsThread", self.api_call.id, excerpt
                            );
                            if res.status == self.api_call.success_code {
                                self.finalize_retry(
                                    self.batch_sub_urls(),
                                    NetworkErrorKind::Other,
                                    false,
                                    effective_timeout,
                                    sent_epoch,
                                    false,
                                    sent_seq,
                                )
                                .await;
                                return;
                            }
                        }
                        // AIMD window signalling is owned solely by the response
                        // module — only it sees batch sub-statuses. A Graph $batch
                        // returns a 200 envelope that can wrap 429 sub-responses;
                        // reporting success here would miss that throttling. See
                        // `response::thread::process` and `response::batch`.
                        // Move the (batch) ApiCall — up to 20 sub-ApiCalls — into
                        // the response instead of deep-cloning it. Sent on the
                        // disjoint `response_sender` field after the partial move.
                        let content = ResponseContent {
                            api_call: *self.api_call,
                            response: Response {
                                status: res.status,
                                retry_after: res.retry_after,
                                content: res.content,
                            },
                        };
                        if let Err(err) = self
                            .response_sender
                            .send(ResponseMsg::ResponseData(Box::new(content)))
                            .await
                        {
                            trace!(
                                "{:FL$}Error sending ResponseMsg to ResponseModule (Coordinator likely exited): {:?}",
                                "RequestsThread", err
                            );
                        }
                    }
                }
            }
        }
    }
}
