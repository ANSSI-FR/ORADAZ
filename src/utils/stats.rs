//! Per-API collection statistics written to `stats.json` at the end of a dump.
//!
//! `Stats` is a single shared `Arc<Stats>` updated lock-light from every actor
//! (dispatch, request, response, coordinator, condition checker). It uses
//! `DashMap` + atomics for the hot counters and `Mutex<Option<DateTime>>` for
//! the rare timestamp touches. Serialization snapshots the state into a
//! deterministic JSON layout sorted by service/api.

use crate::FL;
use crate::utils::errors::Error;
use crate::utils::writer::actor::WriterHandle;

use chrono::{DateTime, Utc};
use dashmap::DashMap;
use log::{debug, error};
use serde::{Serialize, Serializer, ser::SerializeMap, ser::SerializeSeq};
use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::Instant;

/// Transport-failure cause buckets for the per-service network-error breakdown.
/// Distinguishing the dominant cause is what makes the failure actionable:
/// timeouts point at `httpTimeoutSeconds`, connect failures at proxy/firewall
/// trouble, the rest at DNS/protocol/body-read issues.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkErrorKind {
    /// The request (or connection establishment) timed out.
    Timeout,
    /// TCP/TLS connection establishment failed.
    Connect,
    /// Any other transport failure (DNS, protocol error, body read, …).
    Other,
}

pub struct Stats {
    /// Keyed by `"{service}/{api}"`.
    pub apis: DashMap<String, ApiStats>,
    /// Per-service HTTP call totals — one entry per HTTP request actually sent.
    /// Summing `http_batch_calls` across APIs double-counts a batch that targets
    /// several APIs; the per-service numbers reflect the real network cost and
    /// match the global "X requests" line printed at the end of a collection.
    pub services: DashMap<String, ServiceStats>,
    /// Tenant- and user-level condition evaluations (global, all APIs).
    pub conditions: DashMap<String, ConditionStats>,
    /// Number of prerequisite re-check tasks spawned, by service.
    pub prereq_rechecks: DashMap<String, AtomicUsize>,
    pub started_at: Mutex<DateTime<Utc>>,
    pub ended_at: Mutex<Option<DateTime<Utc>>>,
    /// Per-bucket (`"{service}/{api}"`) liveness clock. Backs the per-bucket
    /// **liveness ceiling**, which bounds transient retries (429 / network are
    /// not abandoned on a fixed count, apart from single-request timeouts at a
    /// stable concurrency, see `networkRetryLimit`): a transient retry is
    /// abandoned only when its bucket has spent `liveness_ceiling_secs` of
    /// *activity time* without progress. Activity time is the wall time covered
    /// by at least one open [`LivenessActivity`] span of the bucket; time spent
    /// queued or waiting for a slot is not counted. Progress (a 2xx that wrote
    /// data, or an `$expand` page answered 2xx on which no parent has a child)
    /// resets the count, so a draining bucket is never dropped. A bucket that
    /// never had a span is never abandoned. In-memory only (not in
    /// `stats.json`). Uses `tokio::time::Instant` so tests can drive it with
    /// `tokio::time::pause`/`advance`.
    liveness: DashMap<String, LivenessClock>,
    /// No-progress ceiling (seconds) for the liveness check; `0` disables
    /// abandonment (the value tests use when not exercising liveness). Set once
    /// at dump startup from `livenessCeilingSecs` via `set_liveness_ceiling_secs`.
    liveness_ceiling_secs: AtomicU64,
    /// Expected-error breaker threshold: consecutive schema-declared expected
    /// errors on one bucket (with zero pages ever written) after which the
    /// bucket's remaining URLs are dropped as *skipped*. `0` disables the
    /// breaker. Set once at dump startup from `expectedErrorBreakerThreshold`
    /// via `set_breaker_threshold`.
    breaker_threshold: AtomicUsize,
    /// Exact count of non-HTTP (`status == 0`) entries written to `errors.json`
    /// — the figure the inspect metadata view shows directly, rather than
    /// deriving it from `errors - (expected + unexpected)` (which underflows
    /// when 5xx retries or batch-wrapper attribution inflate the
    /// response-counted figures). In-memory only (surfaced via `metadata.json`).
    non_http_errors: AtomicUsize,
    /// Exact total count of entries written to `errors.json` (HTTP and non-HTTP),
    /// incremented at the single `write_dump_error` write chokepoint. This is the
    /// source for `metadata.errors`: counting the writes themselves guarantees the
    /// figure equals the `errors.json` line count for every error path and every
    /// termination mode, unlike a coordinator-side event count which can miss a
    /// `NewError` emitted after the event loop has stopped (e.g. the counter-neutral
    /// `LostData`/`NetworkStalled` path, whose completion is emitted by a different
    /// sender than its error event). In-memory only (surfaced via `metadata.json`).
    error_lines: AtomicUsize,
    /// Per-service wall-clock pause accounting: time each service spent with its
    /// dispatch gated by a prerequisite re-check or a token refresh (the
    /// coordinator's paused-service union). Explains a duration gap that shows
    /// neither throttling nor writer pressure. Surfaced via `metadata.json`
    /// (`pause_secs_by_service`).
    service_pauses: DashMap<String, ServicePauseStats>,
    /// Per-service count of background token-refresh tasks spawned mid-dump (one
    /// per refresh episode, deduplicated by the coordinator). High counts flag
    /// short token lifetimes relative to the collection length. Surfaced via
    /// `metadata.json` (`token_refreshes_by_service`).
    token_refreshes: DashMap<String, AtomicUsize>,
    /// Number of times the coordinator's stall watchdog fired with requests in
    /// flight (no event for `stallDetectionTimeout`; the run logs and continues).
    /// Surfaced via `metadata.json` (`stall_events`).
    stall_events: AtomicUsize,
    /// Cumulative HTTP response body bytes received. In-memory only (never
    /// serialized); sampled into the periodic `Memory sample:` log line.
    body_bytes: AtomicU64,
}

/// Wall-clock pause accounting for one service: the currently-open pause
/// interval (if any) plus the accumulated total of closed intervals.
pub struct ServicePauseStats {
    /// Start of the currently-open pause interval; `None` while not paused.
    since: Mutex<Option<Instant>>,
    /// Accumulated paused wall-clock (ms) across closed intervals.
    total_ms: AtomicU64,
}

impl ServicePauseStats {
    fn new() -> Self {
        Self {
            since: Mutex::new(None),
            total_ms: AtomicU64::new(0),
        }
    }
}

pub struct ServiceStats {
    pub http_batch_calls: AtomicUsize,
    pub http_single_calls: AtomicUsize,
    /// HTTP-call-level network failures (one per failed request, regardless of
    /// how many sub-URLs the batch carried). The per-API `network_errors` field
    /// counts attribution-per-sub-URL and therefore inflates by the batch size;
    /// this counter is the right one for the global summary line.
    pub http_call_failures: AtomicUsize,
    /// Sum of HTTP round-trip latencies (ms) for this service — `send()` through
    /// reading the response body. With `http_latency_count` it yields the mean
    /// latency; the activity window (`last − first`) cannot, as it conflates
    /// queuing and throttling with server latency. One sample per HTTP call
    /// (batch envelopes count once, not per sub-URL).
    pub http_latency_sum_ms: AtomicU64,
    /// Largest single HTTP round-trip latency (ms) observed for this service.
    pub http_latency_max_ms: AtomicU64,
    /// Number of HTTP round-trips timed for this service (the `*_sum_ms`
    /// denominator).
    pub http_latency_count: AtomicU64,
    /// Success-only (2xx) variant of the latency trio. The all-response figures
    /// above mix fast 429/4xx turnarounds into the mean, making a heavily
    /// throttled service look faster than it is; this trio isolates the latency
    /// of round-trips that actually delivered data.
    pub http_latency_ok_sum_ms: AtomicU64,
    /// Largest single 2xx round-trip latency (ms) for this service.
    pub http_latency_ok_max_ms: AtomicU64,
    /// Number of 2xx round-trips timed (the `*_ok_sum_ms` denominator).
    pub http_latency_ok_count: AtomicU64,
    /// Count of 429s where the server provided a parseable `Retry-After`.
    pub retry_after_server_count: AtomicU64,
    /// Count of 429s with no usable `Retry-After` — the configured default cooldown
    /// was applied. A high ratio here means `defaultRetryAfterSeconds` is load-bearing
    /// for this service and worth tuning.
    pub retry_after_default_count: AtomicU64,
    /// Largest server-provided `Retry-After` (seconds) seen for this service —
    /// reference point for sizing `defaultRetryAfterSeconds` / `rateLimitMaxWaitSecs`.
    pub retry_after_max_secs: AtomicU64,
    /// Total sub-requests packed into this service's batch envelopes (Σ of each
    /// batch's fill). Batch-fill efficiency = `batch_subrequests_total /
    /// http_batch_calls`; a value well below the per-service cap (20 for
    /// Graph/ARM, 10 for Exchange) means batches dispatched under-filled — a
    /// small dispatch frontier, or the Graph v1.0/beta envelope split halving
    /// effective fill. `0` for services that never batch.
    pub batch_subrequests_total: AtomicUsize,
    /// Transport failures whose cause was a timeout (request or connect). With
    /// the two counters below, breaks down the transport-failure portion of
    /// `http_call_failures` by cause (`http_call_failures` also counts
    /// non-transport retries — builder/redirect errors and non-JSON 2xx bodies —
    /// so the three cause buckets sum to **at most** that figure): a
    /// timeout-dominated profile points at `httpTimeoutSeconds`, not the network.
    pub network_timeout_errors: AtomicU64,
    /// Transport failures whose cause was TCP/TLS connection establishment.
    pub network_connect_errors: AtomicU64,
    /// Transport failures with any other cause (DNS, protocol, body read, …).
    pub network_other_errors: AtomicU64,
    /// Total milliseconds spent sleeping in the transient-retry exponential
    /// backoff for this service (network and permanent-request-error retries).
    /// Distinct from the 429 cooldown (tracked by `rate_limit_wait_secs` per API
    /// and `cooldown_active_secs_by_service` in `metadata.json`): this is the
    /// wall-clock cost of transport-level instability.
    pub backoff_wait_ms_total: AtomicU64,
}

impl ServiceStats {
    fn new() -> Self {
        Self {
            http_batch_calls: AtomicUsize::new(0),
            http_single_calls: AtomicUsize::new(0),
            http_call_failures: AtomicUsize::new(0),
            http_latency_sum_ms: AtomicU64::new(0),
            http_latency_max_ms: AtomicU64::new(0),
            http_latency_count: AtomicU64::new(0),
            http_latency_ok_sum_ms: AtomicU64::new(0),
            http_latency_ok_max_ms: AtomicU64::new(0),
            http_latency_ok_count: AtomicU64::new(0),
            retry_after_server_count: AtomicU64::new(0),
            retry_after_default_count: AtomicU64::new(0),
            retry_after_max_secs: AtomicU64::new(0),
            batch_subrequests_total: AtomicUsize::new(0),
            network_timeout_errors: AtomicU64::new(0),
            network_connect_errors: AtomicU64::new(0),
            network_other_errors: AtomicU64::new(0),
            backoff_wait_ms_total: AtomicU64::new(0),
        }
    }
}

pub struct ApiStats {
    pub service: String,
    pub api: String,
    pub requests_sent: AtomicUsize,
    pub http_batch_calls: AtomicUsize,
    pub http_single_calls: AtomicUsize,
    pub responses_by_status: DashMap<u16, AtomicUsize>,
    pub network_errors: AtomicUsize,
    pub retries_real: AtomicUsize,
    pub retries_rate_limit: AtomicUsize,
    pub rate_limit_wait_secs: AtomicU64,
    pub expected_errors: AtomicUsize,
    pub unexpected_errors: AtomicUsize,
    pub first_request_at: Mutex<Option<DateTime<Utc>>>,
    pub last_request_at: Mutex<Option<DateTime<Utc>>>,
    pub condition_checks: DashMap<String, ConditionStats>,
    pub prereq_rechecks_triggered: AtomicUsize,
    /// Per-API HTTP round-trip latency (ms): sum, max, and sample count. Recorded
    /// only for **single** (non-batch) calls — a batch envelope carries one latency
    /// for up to 20 sub-URLs, so per-endpoint latency is meaningful only for the
    /// single-call paths (resources/ARG). Graph and Exchange (batched) get
    /// service-level latency via `ServiceStats` instead.
    pub http_latency_sum_ms: AtomicU64,
    pub http_latency_max_ms: AtomicU64,
    pub http_latency_count: AtomicU64,
    /// Success-only (2xx) variant of the per-API latency trio (single calls
    /// only, like the all-response trio above). Isolates data-delivering
    /// round-trips from the fast 429/4xx turnarounds that skew the mean on a
    /// throttled endpoint.
    pub http_latency_ok_sum_ms: AtomicU64,
    pub http_latency_ok_max_ms: AtomicU64,
    pub http_latency_ok_count: AtomicU64,
    /// Counts of upstream error codes (the `code` field of error responses,
    /// e.g. "UnknownError", "Forbidden", "InvalidAuthenticationToken") for
    /// failed (non-2xx, non-429) responses. Used to give the inspect view
    /// actionable hints when an API is flagged as problematic.
    pub upstream_error_codes: DashMap<String, AtomicUsize>,
    /// HTTP status code breakdown for *unexpected* errors only. Unlike
    /// `responses_by_status` (which mixes expected and unexpected), this field
    /// lets the post-collection summary identify the dominant failure mode for
    /// each API without being confused by benign expected errors.
    pub unexpected_responses_by_status: DashMap<u16, AtomicUsize>,
    /// Pagination follow-ups generated for this API: one per next-page URL
    /// (`@odata.nextLink` or ARG `$skipToken`), i.e. pages **beyond the first**
    /// (`0` = single-page). A high value flags an endpoint worth a per-API
    /// `$top` to fetch larger pages and cut round-trips.
    pub pages_followed: AtomicUsize,
    /// Relationship child URLs generated from this API's response objects
    /// (request fan-out). Concentrated fan-out drives URL-pool growth (cross
    /// with `peak_pool_len`) and flags `$expand` / relationship-pruning
    /// candidates for `schema-light`.
    pub child_urls_generated: AtomicUsize,
    /// Per-code count of *lost-data* failures: `DumpError`s with `status == 0`
    /// and `expected == false` (`UrlRetryLimit`, `ThrottleStalled` /
    /// `NetworkStalled`, `NoTokenForApiCall`, `nextLinkParsingError`,
    /// `MissingBatchData`, …). These never produce an HTTP status, so they bypass
    /// `unexpected_errors`; recorded at the single `write_dump_error` chokepoint.
    /// Feeds the end-of-collection "PARTIAL COLLECTION" summary and is serialized
    /// per API in `stats.json` (with the run total in `metadata.json`
    /// `lost_data_errors`) so cross-run analysis can see which endpoints lost
    /// data and why.
    pub lost_data_by_code: DashMap<String, AtomicUsize>,
    /// Consecutive schema-declared *expected* error responses for this bucket
    /// since it last wrote a page. Feeds the expected-error breaker (see
    /// `Stats::record_expected_error_streak`).
    pub expected_streak: AtomicUsize,
    /// Whether this bucket ever wrote a page. A bucket that has delivered data
    /// is never breaker-skipped, whatever its later error streak.
    pub ever_wrote: AtomicBool,
    /// Whether the expected-error breaker fired for this bucket (at most once).
    pub breaker_tripped: AtomicBool,
    /// URLs of this bucket dropped by the breaker without being requested.
    /// They are *skipped*, not lost: every one of them would have returned the
    /// same schema-declared expected error the streak was made of.
    pub breaker_skipped: AtomicUsize,
    /// Batch→single fallback transitions: URLs of this bucket that were switched
    /// from batch to forced-single dispatch after repeated batch-level network
    /// failures or a 5xx rejection of their batch envelope once already
    /// retried (one count per URL, at the moment its flag flips).
    pub batch_single_fallbacks: AtomicUsize,
    /// Single HTTP dispatches performed for forced-single URLs of this bucket
    /// (each dispatch of a flagged URL counts once, retries included).
    pub forced_single_dispatches: AtomicUsize,
    /// Fallback transitions whose original URL obtained its first written 2xx
    /// as a single request (the fallback recovered the data).
    pub batch_single_fallback_successes: AtomicUsize,
    /// Fallback transitions whose original URL was abandoned as lost data
    /// before any written 2xx (the fallback did not recover the data).
    pub batch_single_fallback_lost: AtomicUsize,
    /// 2xx responses for this bucket whose value array was empty: the endpoint
    /// was queried but the server held no objects for it. Separates "called but
    /// empty" from an error when reading per-API yield (objects / request), so a
    /// high-volume, low-yield endpoint stands out as a request-reduction target.
    pub empty_responses: AtomicUsize,
    /// Parents whose `$expand`ed collection hit the API cap (so it may be
    /// truncated) and triggered a full per-object re-fetch. `0` proves no
    /// truncation was possible on this run; `> 0` means the fallback recovered
    /// the complete collection (no data lost). See the `$expand` extraction path.
    pub expand_cap_hits: AtomicUsize,
}

pub struct ConditionStats {
    pub checks: AtomicUsize,
    pub true_count: AtomicUsize,
    pub false_count: AtomicUsize,
}

impl ApiStats {
    fn new(service: &str, api: &str) -> Self {
        Self {
            service: service.to_string(),
            api: api.to_string(),
            requests_sent: AtomicUsize::new(0),
            http_batch_calls: AtomicUsize::new(0),
            http_single_calls: AtomicUsize::new(0),
            responses_by_status: DashMap::new(),
            network_errors: AtomicUsize::new(0),
            retries_real: AtomicUsize::new(0),
            retries_rate_limit: AtomicUsize::new(0),
            rate_limit_wait_secs: AtomicU64::new(0),
            expected_errors: AtomicUsize::new(0),
            unexpected_errors: AtomicUsize::new(0),
            first_request_at: Mutex::new(None),
            last_request_at: Mutex::new(None),
            condition_checks: DashMap::new(),
            prereq_rechecks_triggered: AtomicUsize::new(0),
            http_latency_sum_ms: AtomicU64::new(0),
            http_latency_max_ms: AtomicU64::new(0),
            http_latency_count: AtomicU64::new(0),
            http_latency_ok_sum_ms: AtomicU64::new(0),
            http_latency_ok_max_ms: AtomicU64::new(0),
            http_latency_ok_count: AtomicU64::new(0),
            upstream_error_codes: DashMap::new(),
            unexpected_responses_by_status: DashMap::new(),
            pages_followed: AtomicUsize::new(0),
            child_urls_generated: AtomicUsize::new(0),
            lost_data_by_code: DashMap::new(),
            expected_streak: AtomicUsize::new(0),
            ever_wrote: AtomicBool::new(false),
            breaker_tripped: AtomicBool::new(false),
            breaker_skipped: AtomicUsize::new(0),
            batch_single_fallbacks: AtomicUsize::new(0),
            forced_single_dispatches: AtomicUsize::new(0),
            batch_single_fallback_successes: AtomicUsize::new(0),
            batch_single_fallback_lost: AtomicUsize::new(0),
            empty_responses: AtomicUsize::new(0),
            expand_cap_hits: AtomicUsize::new(0),
        }
    }
}

impl ConditionStats {
    fn new() -> Self {
        Self {
            checks: AtomicUsize::new(0),
            true_count: AtomicUsize::new(0),
            false_count: AtomicUsize::new(0),
        }
    }

    fn record(&self, result: bool) {
        self.checks.fetch_add(1, Ordering::Relaxed);
        if result {
            self.true_count.fetch_add(1, Ordering::Relaxed);
        } else {
            self.false_count.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn api_key(service: &str, api: &str) -> String {
    format!("{service}/{api}")
}

/// Activity-time accounting of one bucket for the liveness ceiling.
#[derive(Default)]
struct LivenessClock {
    /// Number of open activity spans covering the bucket.
    active: usize,
    /// Start of the current covered interval; `Some` iff `active > 0`.
    active_since: Option<Instant>,
    /// Covered time of closed intervals since the last progress.
    accumulated: Duration,
}

impl LivenessClock {
    fn elapsed(&self, now: Instant) -> Duration {
        self.accumulated
            + self
                .active_since
                .map_or(Duration::ZERO, |since| now.saturating_duration_since(since))
    }
}

/// RAII span during which a call covering these buckets is being processed
/// (slot held). Only time covered by at least one span counts toward the
/// liveness ceiling. Dropping it ends the span.
#[must_use = "dropping the span immediately ends it"]
pub struct LivenessActivity {
    stats: Arc<Stats>,
    service: String,
    apis: Vec<String>,
}

impl Drop for LivenessActivity {
    fn drop(&mut self) {
        let now = Instant::now();
        for api in &self.apis {
            if let Some(mut clock) = self.stats.liveness.get_mut(&api_key(&self.service, api)) {
                clock.active = clock.active.saturating_sub(1);
                if clock.active == 0
                    && let Some(since) = clock.active_since.take()
                {
                    clock.accumulated += now.saturating_duration_since(since);
                }
            }
        }
    }
}

impl Stats {
    pub fn new() -> Self {
        Self {
            apis: DashMap::new(),
            services: DashMap::new(),
            conditions: DashMap::new(),
            prereq_rechecks: DashMap::new(),
            started_at: Mutex::new(Utc::now()),
            ended_at: Mutex::new(None),
            liveness: DashMap::new(),
            liveness_ceiling_secs: AtomicU64::new(0),
            breaker_threshold: AtomicUsize::new(0),
            non_http_errors: AtomicUsize::new(0),
            error_lines: AtomicUsize::new(0),
            service_pauses: DashMap::new(),
            token_refreshes: DashMap::new(),
            stall_events: AtomicUsize::new(0),
            body_bytes: AtomicU64::new(0),
        }
    }

    /// Open a pause interval for `service` (its dispatch is gated by a
    /// prerequisite re-check or token refresh). Idempotent: a service already
    /// paused keeps its original interval start, so overlapping pause causes
    /// (prereq + token refresh) are measured as one union interval.
    pub fn note_service_paused(&self, service: &str) {
        let entry = self
            .service_pauses
            .entry(service.to_string())
            .or_insert_with(ServicePauseStats::new);
        if let Ok(mut since) = entry.value().since.lock()
            && since.is_none()
        {
            *since = Some(Instant::now());
        }
    }

    /// Close the open pause interval for `service` and accumulate its duration.
    /// No-op when the service is not currently paused, so a redundant resume
    /// cannot corrupt the total.
    pub fn note_service_resumed(&self, service: &str) {
        if let Some(entry) = self.service_pauses.get(service)
            && let Ok(mut since) = entry.value().since.lock()
            && let Some(start) = since.take()
        {
            let ms = start.elapsed().as_millis().min(u64::MAX as u128) as u64;
            entry.value().total_ms.fetch_add(ms, Ordering::Relaxed);
        }
    }

    /// Wall-clock seconds each service spent paused (prereq re-check / token
    /// refresh union). An interval still open at read time is counted up to
    /// "now" without being closed, so a service paused when the run aborts is
    /// fully accounted for. A service that paused only briefly keeps its entry
    /// at `0` — the pause *happened*, even if it rounded below one second.
    pub fn pause_secs_by_service(&self) -> BTreeMap<String, u64> {
        self.service_pauses
            .iter()
            .map(|r| {
                let closed_ms = r.value().total_ms.load(Ordering::Relaxed);
                let open_ms = r
                    .value()
                    .since
                    .lock()
                    .ok()
                    .and_then(|g| g.map(|s| s.elapsed().as_millis().min(u64::MAX as u128) as u64))
                    .unwrap_or(0);
                (r.key().clone(), (closed_ms + open_ms) / 1000)
            })
            .collect()
    }

    /// Record that a background token-refresh task was spawned for `service`
    /// (one per refresh episode — the coordinator deduplicates concurrent
    /// expirations before calling this).
    pub fn record_token_refresh(&self, service: &str) {
        let entry = self
            .token_refreshes
            .entry(service.to_string())
            .or_insert_with(|| AtomicUsize::new(0));
        entry.value().fetch_add(1, Ordering::Relaxed);
    }

    /// Per-service count of mid-dump token-refresh episodes.
    pub fn token_refreshes_by_service(&self) -> BTreeMap<String, u64> {
        self.token_refreshes
            .iter()
            .map(|r| (r.key().clone(), r.value().load(Ordering::Relaxed) as u64))
            .collect()
    }

    /// Record one stall-watchdog firing (no coordinator event for
    /// `stallDetectionTimeout` with requests in flight).
    pub fn record_stall(&self) {
        self.stall_events.fetch_add(1, Ordering::Relaxed);
    }

    /// Number of stall-watchdog firings over the run.
    pub fn stall_events(&self) -> usize {
        self.stall_events.load(Ordering::Relaxed)
    }

    /// Add `n` decoded (decompressed) response body bytes to the run-wide total. The total is
    /// not broken down per service: `service` only documents the call site.
    pub fn record_body_bytes(&self, _service: &str, n: u64) {
        self.body_bytes.fetch_add(n, Ordering::Relaxed);
    }

    /// Cumulative decoded (decompressed) response body bytes over the run.
    pub fn body_bytes_total(&self) -> u64 {
        self.body_bytes.load(Ordering::Relaxed)
    }

    /// Record one non-HTTP (`status == 0`) entry written to `errors.json`.
    pub fn record_non_http_error(&self) {
        self.non_http_errors.fetch_add(1, Ordering::Relaxed);
    }

    /// Exact count of non-HTTP (`status == 0`) `errors.json` entries.
    pub fn non_http_errors(&self) -> usize {
        self.non_http_errors.load(Ordering::Relaxed)
    }

    /// Record one entry (HTTP or non-HTTP) written to `errors.json`.
    pub fn record_error_line(&self) {
        self.error_lines.fetch_add(1, Ordering::Relaxed);
    }

    /// Exact total count of entries written to `errors.json`.
    pub fn error_lines(&self) -> usize {
        self.error_lines.load(Ordering::Relaxed)
    }

    /// Set the per-bucket no-progress ceiling (seconds) for the liveness check.
    /// `0` disables transient abandonment. Called once at dump startup from the
    /// configured `livenessCeilingSecs`. It bounds transient retries (429 /
    /// network are not abandoned on a fixed count, apart from single-request
    /// timeouts at a stable concurrency) — leaving it `0` would let a
    /// never-draining bucket retry forever.
    pub fn set_liveness_ceiling_secs(&self, secs: u64) {
        self.liveness_ceiling_secs.store(secs, Ordering::Relaxed);
    }

    pub fn set_breaker_threshold(&self, threshold: usize) {
        self.breaker_threshold.store(threshold, Ordering::Relaxed);
    }

    /// Starts an activity span for each distinct `api` of `service`.
    pub fn liveness_activity(self: &Arc<Self>, service: &str, apis: &[&str]) -> LivenessActivity {
        let now = Instant::now();
        let mut distinct: Vec<String> = apis.iter().map(|a| (*a).to_string()).collect();
        distinct.sort_unstable();
        distinct.dedup();
        for api in &distinct {
            let mut clock = self.liveness.entry(api_key(service, api)).or_default();
            if clock.active == 0 {
                clock.active_since = Some(now);
            }
            clock.active += 1;
        }
        LivenessActivity {
            stats: Arc::clone(self),
            service: service.to_string(),
            apis: distinct,
        }
    }

    /// Resets the bucket's liveness count only: the endpoint answered 2xx, so
    /// the bucket is not stalled, but nothing was delivered, so the
    /// expected-error breaker state is left untouched. A bucket that has never
    /// had an activity span is left unknown.
    pub fn note_liveness_progress(&self, service: &str, api: &str) {
        if let Some(mut clock) = self.liveness.get_mut(&api_key(service, api)) {
            clock.accumulated = Duration::ZERO;
            if clock.active > 0 {
                clock.active_since = Some(Instant::now());
            }
        }
    }

    /// Record *progress* for a bucket: a 2xx response that wrote data. Resets the
    /// per-bucket liveness timer so an actively-draining endpoint is never
    /// abandoned. Must be called ONLY on a data-writing success — never on a 429
    /// or an error (those write nothing and must not reset the timer, or a
    /// pure-429 bucket would never trip the ceiling). Also marks the bucket as
    /// having delivered data, which permanently disarms the expected-error
    /// breaker for it (and restarts its streak).
    pub fn note_progress(&self, service: &str, api: &str) {
        self.note_liveness_progress(service, api);
        self.with_api(service, api, |stats| {
            stats.ever_wrote.store(true, Ordering::Relaxed);
            stats.expected_streak.store(0, Ordering::Relaxed);
        });
    }

    /// Counts one schema-declared *expected* error response into the bucket's
    /// consecutive streak. Returns `true` exactly once per bucket: when the
    /// streak reaches the configured breaker threshold while the bucket has
    /// never written a page — the signal to drop its remaining URLs as
    /// *skipped* (every one of them would return the same declared-benign
    /// error). A bucket that ever delivered data never trips; a `0` threshold
    /// disables the breaker.
    ///
    /// The caller feeds this only for errors the schema flags
    /// `breaker_eligible` — a tenant-wide all-or-nothing failure, where every
    /// URL of the bucket gets the same answer. Per-object errors (a resource
    /// gone, an account type lacking a feature) are left unflagged and must not
    /// be counted here, or they would skip the data-bearing siblings of the
    /// same bucket.
    pub fn record_expected_error_streak(&self, service: &str, api: &str) -> bool {
        let threshold = self.breaker_threshold.load(Ordering::Relaxed);
        if threshold == 0 {
            return false;
        }
        let mut tripped_now = false;
        self.with_api(service, api, |stats| {
            if stats.ever_wrote.load(Ordering::Relaxed)
                || stats.breaker_tripped.load(Ordering::Relaxed)
            {
                return;
            }
            let streak = stats.expected_streak.fetch_add(1, Ordering::Relaxed) + 1;
            if streak >= threshold && !stats.breaker_tripped.swap(true, Ordering::Relaxed) {
                tripped_now = true;
            }
        });
        tripped_now
    }

    /// Counts URLs dropped by the expected-error breaker for a bucket.
    pub fn record_breaker_skipped(&self, service: &str, api: &str, count: usize) {
        if count == 0 {
            return;
        }
        self.with_api(service, api, |stats| {
            stats.breaker_skipped.fetch_add(count, Ordering::Relaxed);
        });
    }

    /// Per-bucket count of breaker-skipped URLs (key `"{service}/{api}"`),
    /// surfaced in `metadata.json` as `breaker_skipped_by_api`. Skipped URLs
    /// are not losses (each would have returned the bucket's schema-declared
    /// expected error) and never make the verdict PARTIAL.
    pub fn breaker_skipped_by_api(&self) -> BTreeMap<String, u64> {
        self.apis
            .iter()
            .filter(|e| e.value().breaker_skipped.load(Ordering::Relaxed) > 0)
            .map(|e| {
                (
                    e.key().clone(),
                    e.value().breaker_skipped.load(Ordering::Relaxed) as u64,
                )
            })
            .collect()
    }

    /// Per-bucket count of `$expand` parents re-fetched per-object after hitting
    /// the API cap (key `"{service}/{api}"`), surfaced in `metadata.json` as
    /// `expand_cap_hits_by_api`. An entry means the fallback recovered a possibly
    /// truncated collection in full — the direct "no data lost" proof for the
    /// `$expand` extraction path.
    pub fn expand_cap_hits_by_api(&self) -> BTreeMap<String, u64> {
        self.apis
            .iter()
            .filter(|e| e.value().expand_cap_hits.load(Ordering::Relaxed) > 0)
            .map(|e| {
                (
                    e.key().clone(),
                    e.value().expand_cap_hits.load(Ordering::Relaxed) as u64,
                )
            })
            .collect()
    }

    /// Number of buckets whose expected-error breaker fired (for the periodic
    /// memory/throttling sample line).
    pub fn breaker_tripped_count(&self) -> usize {
        self.apis
            .iter()
            .filter(|e| e.value().breaker_tripped.load(Ordering::Relaxed))
            .count()
    }

    /// Liveness decision for a *transient* (429 / network) retry: `true` when the
    /// bucket's activity time without progress (see [`LivenessActivity`]) has
    /// reached `liveness_ceiling_secs`. Returns `false` when the ceiling is `0`
    /// (disabled) or the bucket never had an activity span. This is the only
    /// transient-failure bound.
    pub fn liveness_should_abandon(&self, service: &str, api: &str) -> bool {
        let ceiling = self.liveness_ceiling_secs.load(Ordering::Relaxed);
        if ceiling == 0 {
            return false;
        }
        let now = Instant::now();
        self.liveness
            .get(&api_key(service, api))
            .is_some_and(|clock| clock.elapsed(now).as_secs() >= ceiling)
    }

    /// Mark the effective start of the dump (called by the orchestrator just
    /// before request dispatch begins so the duration excludes auth/prereqs).
    pub fn mark_started(&self, started_at: DateTime<Utc>) {
        if let Ok(mut s) = self.started_at.lock() {
            *s = started_at;
        }
    }

    fn touch_timestamps(api: &ApiStats, now: DateTime<Utc>) {
        if let Ok(mut first) = api.first_request_at.lock()
            && first.is_none()
        {
            *first = Some(now);
        }
        if let Ok(mut last) = api.last_request_at.lock() {
            *last = Some(now);
        }
    }

    fn with_api<F: FnOnce(&ApiStats)>(&self, service: &str, api: &str, f: F) {
        let key = api_key(service, api);
        let entry = self
            .apis
            .entry(key)
            .or_insert_with(|| ApiStats::new(service, api));
        f(entry.value());
    }

    fn with_service<F: FnOnce(&ServiceStats)>(&self, service: &str, f: F) {
        let entry = self
            .services
            .entry(service.to_string())
            .or_insert_with(ServiceStats::new);
        f(entry.value());
    }

    /// Record one non-batch HTTP request being sent for `(service, api)`.
    pub fn record_single_dispatch(&self, service: &str, api: &str) {
        let now = Utc::now();
        self.with_api(service, api, |stats| {
            stats.requests_sent.fetch_add(1, Ordering::Relaxed);
            stats.http_single_calls.fetch_add(1, Ordering::Relaxed);
            Self::touch_timestamps(stats, now);
        });
        self.with_service(service, |svc| {
            svc.http_single_calls.fetch_add(1, Ordering::Relaxed);
        });
    }

    /// Record one HTTP batch call dispatched. `service` identifies the service
    /// the wrapper request targets (Graph and Resources batches are always
    /// single-service); `batch_apis` enumerates the `(service, api)` pairs of
    /// the inner sub-requests. `requests_sent` is incremented for each sub-URL;
    /// per-API `http_batch_calls` is incremented once per unique API present in
    /// the batch; service-level `http_batch_calls` is incremented exactly once
    /// — even if the sub-URL list happens to be empty.
    pub fn record_batch_dispatch<I>(&self, service: &str, batch_apis: I)
    where
        I: IntoIterator<Item = (String, String)>,
    {
        let now = Utc::now();
        let pairs: Vec<(String, String)> = batch_apis.into_iter().collect();
        for (svc, api) in &pairs {
            self.with_api(svc, api, |stats| {
                stats.requests_sent.fetch_add(1, Ordering::Relaxed);
                Self::touch_timestamps(stats, now);
            });
        }
        let mut seen: HashSet<(String, String)> = HashSet::new();
        for (svc, api) in &pairs {
            if seen.insert((svc.clone(), api.clone())) {
                self.with_api(svc, api, |stats| {
                    stats.http_batch_calls.fetch_add(1, Ordering::Relaxed);
                });
            }
        }
        self.with_service(service, |svc| {
            svc.http_batch_calls.fetch_add(1, Ordering::Relaxed);
            svc.batch_subrequests_total
                .fetch_add(pairs.len(), Ordering::Relaxed);
        });
    }

    /// Record an HTTP-call-level network failure (one per failed request).
    /// Use this in addition to per-API `record_network_error` so the summary
    /// reflects the count of actual TCP/JSON failures, not the attribution.
    pub fn record_http_call_failure(&self, service: &str) {
        self.with_service(service, |svc| {
            svc.http_call_failures.fetch_add(1, Ordering::Relaxed);
        });
    }

    /// Record a single HTTP response (or batch sub-response) being received.
    pub fn record_response(&self, service: &str, api: &str, status: u16, is_expected: bool) {
        self.with_api(service, api, |stats| {
            let entry = stats
                .responses_by_status
                .entry(status)
                .or_insert_with(|| AtomicUsize::new(0));
            entry.value().fetch_add(1, Ordering::Relaxed);
            if status >= 400 && status != 429 {
                if is_expected {
                    stats.expected_errors.fetch_add(1, Ordering::Relaxed);
                } else {
                    stats.unexpected_errors.fetch_add(1, Ordering::Relaxed);
                    let uentry = stats
                        .unexpected_responses_by_status
                        .entry(status)
                        .or_insert_with(|| AtomicUsize::new(0));
                    uentry.value().fetch_add(1, Ordering::Relaxed);
                }
            }
        });
    }

    /// Record an upstream error code (e.g. "UnknownError", "Forbidden") for a
    /// failed response. The code helps the inspect view show *why* an API is
    /// problematic, not just *that* it is.
    pub fn record_upstream_error_code(&self, service: &str, api: &str, code: &str) {
        if code.is_empty() {
            return;
        }
        self.with_api(service, api, |stats| {
            let entry = stats
                .upstream_error_codes
                .entry(code.to_string())
                .or_insert_with(|| AtomicUsize::new(0));
            entry.value().fetch_add(1, Ordering::Relaxed);
        });
    }

    /// Record a *lost-data* failure for `(service, api)`: a `DumpError` that
    /// never produced an HTTP status (`status == 0`, `expected == false`), keyed
    /// by its `code` (`UrlRetryLimit`, `NoTokenForApiCall`, …). Called once per
    /// persisted error at the `write_dump_error` chokepoint. Feeds the
    /// end-of-collection "PARTIAL COLLECTION" summary; not in `stats.json`.
    pub fn record_lost_data(&self, service: &str, api: &str, code: &str) {
        if code.is_empty() {
            return;
        }
        self.with_api(service, api, |stats| {
            let entry = stats
                .lost_data_by_code
                .entry(code.to_string())
                .or_insert_with(|| AtomicUsize::new(0));
            entry.value().fetch_add(1, Ordering::Relaxed);
        });
    }

    /// Returns the total number of lost-data failures for `(service, api)` and
    /// the dominant code, or `None` when the API collected cleanly. Used by the
    /// end-of-collection summary to flag APIs whose data is (partly) missing.
    pub fn lost_data_summary(&self, service: &str, api: &str) -> Option<(usize, String)> {
        let key = api_key(service, api);
        let entry = self.apis.get(&key)?;
        let codes = &entry.value().lost_data_by_code;
        if codes.is_empty() {
            return None;
        }
        let mut total = 0usize;
        let mut dominant: Option<(String, usize)> = None;
        for r in codes.iter() {
            let n = r.value().load(Ordering::Relaxed);
            total += n;
            // Highest count wins; ties break on the lexicographically smallest
            // code so the displayed reason is stable across runs (DashMap
            // iteration order is non-deterministic).
            match &dominant {
                Some((best_code, best_n))
                    if *best_n > n || (*best_n == n && best_code.as_str() <= r.key().as_str()) => {}
                _ => dominant = Some((r.key().clone(), n)),
            }
        }
        dominant.map(|(code, _)| (total, code))
    }

    /// Total lost-data failures across all APIs (sum of every
    /// `lost_data_by_code` counter). The run-level companion to the per-API
    /// breakdown, persisted in `metadata.json` as `lost_data_errors`.
    pub fn total_lost_data(&self) -> usize {
        self.apis
            .iter()
            .map(|entry| {
                entry
                    .value()
                    .lost_data_by_code
                    .iter()
                    .map(|c| c.value().load(Ordering::Relaxed))
                    .sum::<usize>()
            })
            .sum()
    }

    /// Record a network/JSON error before the HTTP layer produced a status.
    pub fn record_network_error(&self, service: &str, api: &str) {
        self.with_api(service, api, |stats| {
            stats.network_errors.fetch_add(1, Ordering::Relaxed);
        });
    }

    /// Record the *cause* of one transport failure for `service` (one per failed
    /// HTTP call, like `record_http_call_failure` — not per attributed sub-URL).
    pub fn record_network_error_kind(&self, service: &str, kind: NetworkErrorKind) {
        self.with_service(service, |svc| {
            let counter = match kind {
                NetworkErrorKind::Timeout => &svc.network_timeout_errors,
                NetworkErrorKind::Connect => &svc.network_connect_errors,
                NetworkErrorKind::Other => &svc.network_other_errors,
            };
            counter.fetch_add(1, Ordering::Relaxed);
        });
    }

    /// Accumulate one transient-retry backoff sleep (ms) for `service` — the
    /// wall-clock cost of transport-level retries, distinct from 429 cooldowns.
    pub fn record_backoff_wait(&self, service: &str, ms: u64) {
        self.with_service(service, |svc| {
            svc.backoff_wait_ms_total.fetch_add(ms, Ordering::Relaxed);
        });
    }

    /// Record a non-429 retry attempt against `(service, api)`.
    pub fn record_retry(&self, service: &str, api: &str) {
        self.with_api(service, api, |stats| {
            stats.retries_real.fetch_add(1, Ordering::Relaxed);
        });
    }

    /// Record a 429-induced retry and accumulate the Retry-After delay.
    pub fn record_rate_limit_retry(&self, service: &str, api: &str, wait_secs: u64) {
        self.with_api(service, api, |stats| {
            stats.retries_rate_limit.fetch_add(1, Ordering::Relaxed);
            stats
                .rate_limit_wait_secs
                .fetch_add(wait_secs, Ordering::Relaxed);
        });
    }

    /// Record one pagination follow-up for `(service, api)`: a next-page URL was
    /// generated (`@odata.nextLink` or ARG `$skipToken`). Counts pages beyond the
    /// first; both pagination mechanisms flow through `handle_next_link`.
    pub fn record_page_followed(&self, service: &str, api: &str) {
        self.with_api(service, api, |stats| {
            stats.pages_followed.fetch_add(1, Ordering::Relaxed);
        });
    }

    /// Record `n` relationship child URLs generated from `(service, api)`'s
    /// response objects (request fan-out). No-op for `n == 0` so an endpoint whose
    /// children were all filtered out by conditions is not credited with fan-out.
    pub fn record_child_urls_generated(&self, service: &str, api: &str, n: usize) {
        if n == 0 {
            return;
        }
        self.with_api(service, api, |stats| {
            stats.child_urls_generated.fetch_add(n, Ordering::Relaxed);
        });
    }

    /// Record one batch→single fallback transition for `(service, api)`: a URL
    /// of this bucket was switched to forced-single dispatch after repeated
    /// batch-level network failures or a 5xx rejection of its batch envelope
    /// once already retried. Called once per URL, at the flip.
    pub fn record_batch_single_fallback(&self, service: &str, api: &str) {
        self.with_api(service, api, |stats| {
            stats.batch_single_fallbacks.fetch_add(1, Ordering::Relaxed);
        });
    }

    /// Record one single HTTP dispatch of a forced-single URL for
    /// `(service, api)` (each dispatch counts, retries included).
    pub fn record_forced_single_dispatch(&self, service: &str, api: &str) {
        self.with_api(service, api, |stats| {
            stats
                .forced_single_dispatches
                .fetch_add(1, Ordering::Relaxed);
        });
    }

    /// Record that a fallback transition ended in a written 2xx for its
    /// original URL. Called only by `finish_forced_single`
    /// (`collect::dump::response`), which guarantees at most one terminal
    /// outcome per transition.
    pub fn record_batch_single_fallback_success(&self, service: &str, api: &str) {
        self.with_api(service, api, |stats| {
            stats
                .batch_single_fallback_successes
                .fetch_add(1, Ordering::Relaxed);
        });
    }

    /// Record that a fallback transition ended with its original URL abandoned
    /// as lost data. Called only by `finish_forced_single`
    /// (`collect::dump::response`), which guarantees at most one terminal
    /// outcome per transition.
    pub fn record_batch_single_fallback_lost(&self, service: &str, api: &str) {
        self.with_api(service, api, |stats| {
            stats
                .batch_single_fallback_lost
                .fetch_add(1, Ordering::Relaxed);
        });
    }

    /// Run-level total of batch→single fallback transitions (sum of the
    /// per-API counters), persisted in `metadata.json`.
    pub fn total_batch_single_fallbacks(&self) -> usize {
        self.apis
            .iter()
            .map(|e| e.value().batch_single_fallbacks.load(Ordering::Relaxed))
            .sum()
    }

    /// Run-level total of forced-single dispatches, persisted in `metadata.json`.
    pub fn total_forced_single_dispatches(&self) -> usize {
        self.apis
            .iter()
            .map(|e| e.value().forced_single_dispatches.load(Ordering::Relaxed))
            .sum()
    }

    /// Run-level total of fallback transitions recovered by a written 2xx,
    /// persisted in `metadata.json`.
    pub fn total_batch_single_fallback_successes(&self) -> usize {
        self.apis
            .iter()
            .map(|e| {
                e.value()
                    .batch_single_fallback_successes
                    .load(Ordering::Relaxed)
            })
            .sum()
    }

    /// Run-level total of fallback transitions lost before any written 2xx,
    /// persisted in `metadata.json`.
    pub fn total_batch_single_fallback_lost(&self) -> usize {
        self.apis
            .iter()
            .map(|e| e.value().batch_single_fallback_lost.load(Ordering::Relaxed))
            .sum()
    }

    /// Record one 2xx response for `(service, api)` whose value array was empty.
    /// The endpoint answered but held no objects; counting these separates a
    /// legitimately empty endpoint from one that errored, so per-API yield
    /// (objects written / requests sent) reads correctly.
    pub fn record_empty_response(&self, service: &str, api: &str) {
        self.with_api(service, api, |stats| {
            stats.empty_responses.fetch_add(1, Ordering::Relaxed);
        });
    }

    /// Record one parent whose `$expand`ed collection reached the API cap and
    /// was re-fetched in full per-object. Proves no data was lost to truncation:
    /// `0` means no parent could have been truncated; `> 0` means the fallback
    /// recovered the complete collection.
    pub fn record_expand_cap_hit(&self, service: &str, api: &str) {
        self.with_api(service, api, |stats| {
            stats.expand_cap_hits.fetch_add(1, Ordering::Relaxed);
        });
    }

    /// Record one HTTP round-trip latency (ms). Always counts at the service level;
    /// `api` is `Some` only for single (non-batch) calls, where per-endpoint latency
    /// is meaningful (a batch envelope's latency cannot be attributed to one sub-URL).
    /// `status` is the HTTP status of the round-trip: 2xx responses additionally
    /// feed the success-only `*_ok_*` trio, which keeps fast 429/4xx turnarounds
    /// from skewing the mean of data-delivering calls.
    pub fn record_http_latency(
        &self,
        service: &str,
        api: Option<&str>,
        elapsed_ms: u64,
        status: u16,
    ) {
        let ok = (200..300).contains(&status);
        self.with_service(service, |svc| {
            svc.http_latency_sum_ms
                .fetch_add(elapsed_ms, Ordering::Relaxed);
            svc.http_latency_max_ms
                .fetch_max(elapsed_ms, Ordering::Relaxed);
            svc.http_latency_count.fetch_add(1, Ordering::Relaxed);
            if ok {
                svc.http_latency_ok_sum_ms
                    .fetch_add(elapsed_ms, Ordering::Relaxed);
                svc.http_latency_ok_max_ms
                    .fetch_max(elapsed_ms, Ordering::Relaxed);
                svc.http_latency_ok_count.fetch_add(1, Ordering::Relaxed);
            }
        });
        if let Some(api) = api {
            self.with_api(service, api, |stats| {
                stats
                    .http_latency_sum_ms
                    .fetch_add(elapsed_ms, Ordering::Relaxed);
                stats
                    .http_latency_max_ms
                    .fetch_max(elapsed_ms, Ordering::Relaxed);
                stats.http_latency_count.fetch_add(1, Ordering::Relaxed);
                if ok {
                    stats
                        .http_latency_ok_sum_ms
                        .fetch_add(elapsed_ms, Ordering::Relaxed);
                    stats
                        .http_latency_ok_max_ms
                        .fetch_max(elapsed_ms, Ordering::Relaxed);
                    stats.http_latency_ok_count.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
    }

    /// Record the provenance of the `Retry-After` carried by a 429 for `service`:
    /// `Some(secs)` = the server provided a usable value (count it, track the max);
    /// `None` = the configured default cooldown had to be applied. Called from the
    /// single 429 site, so single, batch-envelope, and batch sub-429s are all covered.
    pub fn record_retry_after_provenance(&self, service: &str, retry_after: Option<u64>) {
        self.with_service(service, |svc| match retry_after {
            Some(secs) => {
                svc.retry_after_server_count.fetch_add(1, Ordering::Relaxed);
                svc.retry_after_max_secs.fetch_max(secs, Ordering::Relaxed);
            }
            None => {
                svc.retry_after_default_count
                    .fetch_add(1, Ordering::Relaxed);
            }
        });
    }

    /// Record one evaluation of `condition`. `attribution` attaches the
    /// evaluation to a specific API when known.
    pub fn record_condition_check(
        &self,
        condition: &str,
        result: bool,
        attribution: Option<(&str, &str)>,
    ) {
        let entry = self
            .conditions
            .entry(condition.to_string())
            .or_insert_with(ConditionStats::new);
        entry.value().record(result);

        if let Some((service, api)) = attribution {
            self.with_api(service, api, |stats| {
                let entry = stats
                    .condition_checks
                    .entry(condition.to_string())
                    .or_insert_with(ConditionStats::new);
                entry.value().record(result);
            });
        }
    }

    /// Record that a prerequisite re-check was spawned for `service`.
    pub fn record_prereq_recheck(&self, service: &str) {
        let entry = self
            .prereq_rechecks
            .entry(service.to_string())
            .or_insert_with(|| AtomicUsize::new(0));
        entry.value().fetch_add(1, Ordering::Relaxed);
    }

    /// Record that an URL of `(service, api)` triggered a prereq re-check.
    pub fn record_prereq_trigger(&self, service: &str, api: &str) {
        self.with_api(service, api, |stats| {
            stats
                .prereq_rechecks_triggered
                .fetch_add(1, Ordering::Relaxed);
        });
    }

    /// Returns the HTTP status code that appears most often among *unexpected*
    /// errors for `(service, api)`. Used by the post-collection summary to show
    /// the dominant failure mode per API (e.g. "403 Forbidden (2 occurrences)").
    pub fn dominant_unexpected_status(&self, service: &str, api: &str) -> Option<u16> {
        let key = api_key(service, api);
        let entry = self.apis.get(&key)?;
        let codes = &entry.value().unexpected_responses_by_status;
        codes
            .iter()
            .map(|r| (*r.key(), r.value().load(Ordering::Relaxed)))
            .max_by_key(|(_, count)| *count)
            .map(|(status, _)| status)
    }

    /// Returns the most frequent upstream error code observed on
    /// `(service, api)`, ignoring the synthetic `UrlRetryLimit` marker that
    /// records the give-up event itself. Used to compose a human message when
    /// a URL exhausts its retry budget — so callers can say *why* the endpoint
    /// failed every time, not just that it did.
    pub fn dominant_upstream_code(&self, service: &str, api: &str) -> Option<String> {
        let key = api_key(service, api);
        let entry = self.apis.get(&key)?;
        let codes = &entry.value().upstream_error_codes;
        codes
            .iter()
            .filter(|r| r.key() != "UrlRetryLimit")
            .map(|r| (r.key().clone(), r.value().load(Ordering::Relaxed)))
            .max_by_key(|(_, count)| *count)
            .map(|(code, _)| code)
    }

    pub fn finalize(&self, ended_at: DateTime<Utc>) {
        if let Ok(mut e) = self.ended_at.lock() {
            *e = Some(ended_at);
        }
    }

    /// Serialize to `stats.json` at the archive root.
    pub async fn write(&self, writer: &WriterHandle) -> Result<(), Error> {
        let stats_str = match serde_json::to_string(self) {
            Err(err) => {
                error!("{:FL$}Could not convert stats to json", "Stats");
                debug!("{:FL$}Stats serialization error: {err:?}", "Stats");
                return Err(Error::StatsToJSON);
            }
            Ok(j) => j,
        };
        writer
            .write_file(String::new(), "stats.json".to_string(), stats_str)
            .await?;
        Ok(())
    }
}

impl Default for Stats {
    fn default() -> Self {
        Self::new()
    }
}

fn fmt_time(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

impl Serialize for Stats {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let started_at = self
            .started_at
            .lock()
            .ok()
            .map(|g| *g)
            .unwrap_or_else(Utc::now);
        let ended_at = self.ended_at.lock().ok().and_then(|g| *g);
        let duration_seconds = ended_at.map(|e| (e - started_at).num_seconds().max(0));

        let mut map = serializer.serialize_map(Some(7))?;
        map.serialize_entry("started_at", &fmt_time(started_at))?;
        map.serialize_entry("ended_at", &ended_at.map(fmt_time))?;
        map.serialize_entry("duration_seconds", &duration_seconds)?;

        let mut service_keys: Vec<String> = self.services.iter().map(|r| r.key().clone()).collect();
        service_keys.sort();
        map.serialize_entry("services", &ServicesMap(self, &service_keys))?;

        let mut api_keys: Vec<String> = self.apis.iter().map(|r| r.key().clone()).collect();
        api_keys.sort();
        map.serialize_entry("apis", &ApisSeq(self, &api_keys))?;

        let mut cond_keys: Vec<String> = self.conditions.iter().map(|r| r.key().clone()).collect();
        cond_keys.sort();
        map.serialize_entry("conditions", &ConditionsSeq(&self.conditions, &cond_keys))?;

        let mut prereq_keys: Vec<String> = self
            .prereq_rechecks
            .iter()
            .map(|r| r.key().clone())
            .collect();
        prereq_keys.sort();
        map.serialize_entry("prereq_rechecks", &PrereqMap(self, &prereq_keys))?;

        map.end()
    }
}

struct ServicesMap<'a>(&'a Stats, &'a [String]);

impl Serialize for ServicesMap<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.1.len()))?;
        for svc in self.1 {
            if let Some(entry) = self.0.services.get(svc) {
                map.serialize_entry(svc, &ServiceStatsView(entry.value()))?;
            }
        }
        map.end()
    }
}

struct ServiceStatsView<'a>(&'a ServiceStats);

impl Serialize for ServiceStatsView<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(17))?;
        map.serialize_entry(
            "http_batch_calls",
            &self.0.http_batch_calls.load(Ordering::Relaxed),
        )?;
        map.serialize_entry(
            "http_single_calls",
            &self.0.http_single_calls.load(Ordering::Relaxed),
        )?;
        map.serialize_entry(
            "http_call_failures",
            &self.0.http_call_failures.load(Ordering::Relaxed),
        )?;
        map.serialize_entry(
            "http_latency_sum_ms",
            &self.0.http_latency_sum_ms.load(Ordering::Relaxed),
        )?;
        map.serialize_entry(
            "http_latency_max_ms",
            &self.0.http_latency_max_ms.load(Ordering::Relaxed),
        )?;
        map.serialize_entry(
            "http_latency_count",
            &self.0.http_latency_count.load(Ordering::Relaxed),
        )?;
        map.serialize_entry(
            "http_latency_ok_sum_ms",
            &self.0.http_latency_ok_sum_ms.load(Ordering::Relaxed),
        )?;
        map.serialize_entry(
            "http_latency_ok_max_ms",
            &self.0.http_latency_ok_max_ms.load(Ordering::Relaxed),
        )?;
        map.serialize_entry(
            "http_latency_ok_count",
            &self.0.http_latency_ok_count.load(Ordering::Relaxed),
        )?;
        map.serialize_entry(
            "retry_after_server_count",
            &self.0.retry_after_server_count.load(Ordering::Relaxed),
        )?;
        map.serialize_entry(
            "retry_after_default_count",
            &self.0.retry_after_default_count.load(Ordering::Relaxed),
        )?;
        map.serialize_entry(
            "retry_after_max_secs",
            &self.0.retry_after_max_secs.load(Ordering::Relaxed),
        )?;
        map.serialize_entry(
            "batch_subrequests_total",
            &self.0.batch_subrequests_total.load(Ordering::Relaxed),
        )?;
        map.serialize_entry(
            "network_timeout_errors",
            &self.0.network_timeout_errors.load(Ordering::Relaxed),
        )?;
        map.serialize_entry(
            "network_connect_errors",
            &self.0.network_connect_errors.load(Ordering::Relaxed),
        )?;
        map.serialize_entry(
            "network_other_errors",
            &self.0.network_other_errors.load(Ordering::Relaxed),
        )?;
        map.serialize_entry(
            "backoff_wait_ms_total",
            &self.0.backoff_wait_ms_total.load(Ordering::Relaxed),
        )?;
        map.end()
    }
}

struct ApisSeq<'a>(&'a Stats, &'a [String]);

impl Serialize for ApisSeq<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.1.len()))?;
        for key in self.1 {
            if let Some(entry) = self.0.apis.get(key) {
                seq.serialize_element(&ApiStatsView(entry.value()))?;
            }
        }
        seq.end()
    }
}

struct ApiStatsView<'a>(&'a ApiStats);

impl Serialize for ApiStatsView<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let a = self.0;
        let first = a.first_request_at.lock().ok().and_then(|g| *g);
        let last = a.last_request_at.lock().ok().and_then(|g| *g);
        let mut status_keys: Vec<u16> = a.responses_by_status.iter().map(|r| *r.key()).collect();
        status_keys.sort();
        let mut cond_keys: Vec<String> =
            a.condition_checks.iter().map(|r| r.key().clone()).collect();
        cond_keys.sort();

        let mut map = serializer.serialize_map(Some(34))?;
        map.serialize_entry("service", &a.service)?;
        map.serialize_entry("api", &a.api)?;
        map.serialize_entry("requests_sent", &a.requests_sent.load(Ordering::Relaxed))?;
        map.serialize_entry(
            "http_batch_calls",
            &a.http_batch_calls.load(Ordering::Relaxed),
        )?;
        map.serialize_entry(
            "http_single_calls",
            &a.http_single_calls.load(Ordering::Relaxed),
        )?;
        map.serialize_entry("first_request_at", &first.map(fmt_time))?;
        map.serialize_entry("last_request_at", &last.map(fmt_time))?;
        map.serialize_entry(
            "responses_by_status",
            &StatusMap(&a.responses_by_status, &status_keys),
        )?;
        map.serialize_entry(
            "expected_errors",
            &a.expected_errors.load(Ordering::Relaxed),
        )?;
        map.serialize_entry(
            "unexpected_errors",
            &a.unexpected_errors.load(Ordering::Relaxed),
        )?;
        map.serialize_entry("network_errors", &a.network_errors.load(Ordering::Relaxed))?;
        map.serialize_entry("retries_real", &a.retries_real.load(Ordering::Relaxed))?;
        map.serialize_entry(
            "retries_rate_limit",
            &a.retries_rate_limit.load(Ordering::Relaxed),
        )?;
        map.serialize_entry(
            "rate_limit_wait_secs",
            &a.rate_limit_wait_secs.load(Ordering::Relaxed),
        )?;
        map.serialize_entry(
            "prereq_rechecks_triggered",
            &a.prereq_rechecks_triggered.load(Ordering::Relaxed),
        )?;
        map.serialize_entry(
            "http_latency_sum_ms",
            &a.http_latency_sum_ms.load(Ordering::Relaxed),
        )?;
        map.serialize_entry(
            "http_latency_max_ms",
            &a.http_latency_max_ms.load(Ordering::Relaxed),
        )?;
        map.serialize_entry(
            "http_latency_count",
            &a.http_latency_count.load(Ordering::Relaxed),
        )?;
        map.serialize_entry(
            "http_latency_ok_sum_ms",
            &a.http_latency_ok_sum_ms.load(Ordering::Relaxed),
        )?;
        map.serialize_entry(
            "http_latency_ok_max_ms",
            &a.http_latency_ok_max_ms.load(Ordering::Relaxed),
        )?;
        map.serialize_entry(
            "http_latency_ok_count",
            &a.http_latency_ok_count.load(Ordering::Relaxed),
        )?;
        map.serialize_entry(
            "condition_checks",
            &ConditionsSeq(&a.condition_checks, &cond_keys),
        )?;
        let mut code_keys: Vec<String> = a
            .upstream_error_codes
            .iter()
            .map(|r| r.key().clone())
            .collect();
        code_keys.sort();
        map.serialize_entry(
            "upstream_error_codes",
            &CountMap(&a.upstream_error_codes, &code_keys),
        )?;
        let mut unexpected_status_keys: Vec<u16> = a
            .unexpected_responses_by_status
            .iter()
            .map(|r| *r.key())
            .collect();
        unexpected_status_keys.sort();
        map.serialize_entry(
            "unexpected_responses_by_status",
            &StatusMap(&a.unexpected_responses_by_status, &unexpected_status_keys),
        )?;
        map.serialize_entry("pages_followed", &a.pages_followed.load(Ordering::Relaxed))?;
        map.serialize_entry(
            "child_urls_generated",
            &a.child_urls_generated.load(Ordering::Relaxed),
        )?;
        let mut lost_keys: Vec<String> = a
            .lost_data_by_code
            .iter()
            .map(|r| r.key().clone())
            .collect();
        lost_keys.sort();
        map.serialize_entry(
            "lost_data_by_code",
            &CountMap(&a.lost_data_by_code, &lost_keys),
        )?;
        map.serialize_entry(
            "breaker_skipped",
            &a.breaker_skipped.load(Ordering::Relaxed),
        )?;
        map.serialize_entry(
            "batch_single_fallbacks",
            &a.batch_single_fallbacks.load(Ordering::Relaxed),
        )?;
        map.serialize_entry(
            "forced_single_dispatches",
            &a.forced_single_dispatches.load(Ordering::Relaxed),
        )?;
        map.serialize_entry(
            "batch_single_fallback_successes",
            &a.batch_single_fallback_successes.load(Ordering::Relaxed),
        )?;
        map.serialize_entry(
            "batch_single_fallback_lost",
            &a.batch_single_fallback_lost.load(Ordering::Relaxed),
        )?;
        map.serialize_entry(
            "empty_responses",
            &a.empty_responses.load(Ordering::Relaxed),
        )?;
        map.serialize_entry(
            "expand_cap_hits",
            &a.expand_cap_hits.load(Ordering::Relaxed),
        )?;
        map.end()
    }
}

struct CountMap<'a>(&'a DashMap<String, AtomicUsize>, &'a [String]);

impl Serialize for CountMap<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.1.len()))?;
        for k in self.1 {
            if let Some(entry) = self.0.get(k) {
                map.serialize_entry(k, &entry.value().load(Ordering::Relaxed))?;
            }
        }
        map.end()
    }
}

struct StatusMap<'a>(&'a DashMap<u16, AtomicUsize>, &'a [u16]);

impl Serialize for StatusMap<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.1.len()))?;
        for status in self.1 {
            if let Some(entry) = self.0.get(status) {
                map.serialize_entry(&status.to_string(), &entry.value().load(Ordering::Relaxed))?;
            }
        }
        map.end()
    }
}

struct ConditionsSeq<'a>(&'a DashMap<String, ConditionStats>, &'a [String]);

impl Serialize for ConditionsSeq<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.1.len()))?;
        for name in self.1 {
            if let Some(entry) = self.0.get(name) {
                seq.serialize_element(&ConditionView(name, entry.value()))?;
            }
        }
        seq.end()
    }
}

struct ConditionView<'a>(&'a str, &'a ConditionStats);

impl Serialize for ConditionView<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(4))?;
        map.serialize_entry("name", self.0)?;
        map.serialize_entry("checks", &self.1.checks.load(Ordering::Relaxed))?;
        map.serialize_entry("true_count", &self.1.true_count.load(Ordering::Relaxed))?;
        map.serialize_entry("false_count", &self.1.false_count.load(Ordering::Relaxed))?;
        map.end()
    }
}

struct PrereqMap<'a>(&'a Stats, &'a [String]);

impl Serialize for PrereqMap<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.1.len()))?;
        for svc in self.1 {
            if let Some(entry) = self.0.prereq_rechecks.get(svc) {
                map.serialize_entry(svc, &entry.value().load(Ordering::Relaxed))?;
            }
        }
        map.end()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_stats() -> Stats {
        Stats::new()
    }

    #[test]
    fn test_unexpected_responses_by_status_populated_on_unexpected_error() {
        let stats = make_stats();
        stats.record_response("graph", "users", 403, false);
        stats.record_response("graph", "users", 403, false);
        stats.record_response("graph", "users", 404, true); // expected — must NOT appear

        let key = api_key("graph", "users");
        let entry = stats.apis.get(&key).expect("entry should exist");
        let unexpected_by_status = &entry.value().unexpected_responses_by_status;

        let count_403 = unexpected_by_status
            .get(&403)
            .map(|v| v.load(Ordering::Relaxed))
            .unwrap_or(0);
        let count_404 = unexpected_by_status
            .get(&404)
            .map(|v| v.load(Ordering::Relaxed))
            .unwrap_or(0);

        assert_eq!(count_403, 2, "unexpected 403s should be tracked");
        assert_eq!(
            count_404, 0,
            "expected 404 must not appear in unexpected_by_status"
        );
    }

    #[test]
    fn test_dominant_unexpected_status_returns_most_frequent() {
        let stats = make_stats();
        stats.record_response("graph", "groups", 403, false);
        stats.record_response("graph", "groups", 403, false);
        stats.record_response("graph", "groups", 500, false);

        let dominant = stats.dominant_unexpected_status("graph", "groups");
        assert_eq!(dominant, Some(403));
    }

    #[test]
    fn test_dominant_unexpected_status_none_when_only_expected() {
        let stats = make_stats();
        stats.record_response("graph", "policies", 404, true);
        stats.record_response("graph", "policies", 404, true);

        let dominant = stats.dominant_unexpected_status("graph", "policies");
        assert_eq!(dominant, None);
    }

    #[test]
    fn test_dominant_unexpected_status_none_for_unknown_api() {
        let stats = make_stats();
        assert_eq!(
            stats.dominant_unexpected_status("graph", "nonexistent"),
            None
        );
    }

    #[test]
    fn test_unexpected_errors_counter_unchanged_for_expected() {
        let stats = make_stats();
        stats.record_response("resources", "roleAssignments", 403, true);
        stats.record_response("resources", "roleAssignments", 403, false);

        let key = api_key("resources", "roleAssignments");
        let entry = stats.apis.get(&key).unwrap();
        assert_eq!(entry.expected_errors.load(Ordering::Relaxed), 1);
        assert_eq!(entry.unexpected_errors.load(Ordering::Relaxed), 1);
    }
}
