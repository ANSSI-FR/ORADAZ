use crate::utils::errors::Error;

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

/// Represents a URL to be collected, including its service context,
/// API endpoint, and associated metadata for the collection process.
///
/// The schema-static fields shared by every `Url` of the same API
/// (`service_scopes`, `relationships`, `api_behavior`, `expected_error_codes`) are
/// wrapped in `Arc` so cloning a child `Url` — of which there can be millions on a
/// large tenant — is a pointer bump rather than a deep copy. `Arc` is
/// transparent to serde, so the serialised wire form is unchanged.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Url {
    pub service_name: String,
    pub service_scopes: Arc<Vec<String>>,
    pub service_mandatory_auth: bool,
    pub api: String,
    pub url: String,
    pub conditions: Option<Vec<String>>,
    pub relationships: Arc<Vec<RelationshipUrl>>,
    pub api_behavior: Arc<HashMap<String, String>>,
    pub expected_error_codes: Option<Arc<Vec<ExpectedErrorCode>>>,
    pub parent: Option<HashMap<String, String>>,
    pub retry_number: usize,
    /// Retries triggered by HTTP 429 responses; tracked separately from
    /// `retry_number` so that throttling does not consume the per-URL retry
    /// budget reserved for real errors.
    #[serde(default)]
    pub rate_limit_retry_number: usize,
    /// Total seconds accumulated from 429 Retry-After headers for this URL.
    /// Combined with `rate_limit_retry_number`, a metric of cumulative throttling
    /// for this URL. These 429 counters do not abandon the URL on a fixed budget
    /// — the per-bucket liveness ceiling (`Stats`) is the only transient bound —
    /// so they are observability only.
    #[serde(default)]
    pub rate_limit_total_wait_secs: u64,
    /// Retries triggered by transport-level failures (timeout, dropped
    /// connection, DNS) — tracked separately from both `retry_number` (real
    /// 4xx/5xx errors) and the 429 counters, so a network blip neither consumes
    /// the real-error budget nor is mistaken for throttling. Drives the
    /// exponential backoff in `finalize_retry`; like the 429 counters it does
    /// not abandon the URL on a fixed budget — the per-bucket liveness ceiling
    /// bounds it.
    #[serde(default)]
    pub network_retry_number: usize,
    /// JSON body sent as a POST instead of a GET. Set for Azure Resource Graph
    /// (and any future POST-style endpoint); skipped from the serialised form
    /// when absent so GET-only URLs remain wire-compatible with prior versions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_body: Option<serde_json::Value>,
    /// Forces this URL to be dispatched as a single request: it must never be
    /// packed into a batch envelope again. Set when the URL's batch envelope
    /// failed at the transport layer repeatedly, or was rejected with a 5xx
    /// once the URL had already been retried, so re-batching would rebuild the
    /// same failing request. Omitted from the serialised form when `false`,
    /// keeping the wire shape unchanged for the common case; archives written
    /// before the field existed deserialize to `false`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub force_single: bool,
    /// Outcome tracker created at the batch→single transition and shared by
    /// every clone/retry of this URL (and by the terminal `DumpError`s built
    /// from it), so the transition is closed at most once, as a success or a
    /// loss. A transition ended by an error that is not lost data (an
    /// unexpected HTTP status, an expected error code) records no outcome.
    /// Never serialized — no tracking state enters the archive.
    #[serde(skip, default)]
    pub forced_single_tracker: Option<Arc<ForcedSingleTracker>>,
    /// Number of times this URL timed out as a *single* request. Each strike
    /// doubles the timeout of its next single attempt
    /// (`escalated_timeout_secs`), up to `httpTimeoutMaxSeconds`. A batch
    /// envelope timeout never counts: it does not say which sub-request is
    /// slow. Inherited by the next page of a paginated response. Omitted from
    /// the serialised form when zero.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub timeout_strikes: usize,
    /// Number of network failures of this URL that occurred at a stable
    /// concurrency (no congestion-driven window decrease since the call was
    /// sent). Bounded by `networkRetryLimit`. Not inherited by the next page of
    /// a paginated response. Omitted from the serialised form when zero.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub stable_network_failures: usize,
}

/// Terminal outcome of a batch→single fallback transition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForcedSingleOutcome {
    /// The original URL obtained its first written 2xx as a single request.
    Success,
    /// The original URL was abandoned as lost data before any written 2xx.
    Lost,
}

/// Private tracker states (`Pending` → `Success` | `Lost`).
const FORCED_SINGLE_PENDING: u8 = 0;
const FORCED_SINGLE_SUCCESS: u8 = 1;
const FORCED_SINGLE_LOST: u8 = 2;

/// One-shot outcome latch for a forced-single transition. Shared (`Arc`)
/// between the URL's clones/retries and the `DumpError`s built from it; the
/// compare-and-swap in [`ForcedSingleTracker::try_finish`] guarantees at most
/// one terminal outcome is ever recorded, never both.
#[derive(Debug, Default)]
pub struct ForcedSingleTracker(AtomicU8);

impl ForcedSingleTracker {
    pub fn new() -> Self {
        Self(AtomicU8::new(FORCED_SINGLE_PENDING))
    }

    /// Latches `outcome` if the tracker is still pending. Returns `true` iff
    /// this call performed the transition (the caller then owns the single
    /// counter increment); an already-terminal tracker is a no-op.
    pub fn try_finish(&self, outcome: ForcedSingleOutcome) -> bool {
        let terminal = match outcome {
            ForcedSingleOutcome::Success => FORCED_SINGLE_SUCCESS,
            ForcedSingleOutcome::Lost => FORCED_SINGLE_LOST,
        };
        self.0
            .compare_exchange(
                FORCED_SINGLE_PENDING,
                terminal,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }
}

/// Describes a relationship between a collected object and another URL
/// that should be explored.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RelationshipUrl {
    pub service: String,
    pub url_scheme: String,
    pub default_api_behavior: HashMap<String, String>,
    pub default_parameters: Option<Vec<Parameter>>,
    pub api: String,
    pub name: String,
    pub uri: String,
    pub conditions: Option<Vec<String>>,
    pub api_behavior: Option<HashMap<String, String>>,
    pub expected_error_codes: Option<Vec<ExpectedErrorCode>>,
    pub parameters: Option<Vec<Parameter>>,
    pub keys: Option<Vec<Parameter>>,
    pub relationships: Option<Vec<Relationship>>,
}

/// Defines a relationship between two objects in the collected data.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Relationship {
    pub name: String,
    pub uri: String,
    pub conditions: Option<Vec<String>>,
    pub api_behavior: Option<HashMap<String, String>>,
    pub parameters: Option<Vec<Parameter>>,
    pub keys: Option<Vec<Parameter>>,
    pub relationships: Option<Vec<Relationship>>,
    pub expected_error_codes: Option<Vec<ExpectedErrorCode>>,
}

/// Specifies an expected HTTP error status and optional error code
/// that should be handled during collection.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ExpectedErrorCode {
    pub status: u16,
    pub code: Option<String>,
    /// Opt-in to the expected-error breaker: when `true`, this declared error is
    /// a **tenant-wide all-or-nothing** signal — every URL of the endpoint
    /// returns it (e.g. a feature/permission disabled for the whole tenant), so
    /// once `expectedErrorBreakerThreshold` of them land consecutively on a
    /// bucket that never wrote a page, the bucket's remaining URLs are wasted
    /// and the coordinator skips them. Leave `false` (the default) for
    /// per-object errors (a resource gone, an account type lacking a feature):
    /// those say nothing about the endpoint's other URLs and must never trip an
    /// API-wide skip. Absent in the schema ⇒ `false`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub breaker_eligible: bool,
}

/// Value of the API's `http_timeout_seconds` behavior key when it is a valid
/// extended per-API timeout: an integer greater than zero once trimmed.
/// Non-numeric, empty or zero values yield `None`.
pub fn declared_http_timeout_secs(behavior: &HashMap<String, String>) -> Option<u64> {
    behavior
        .get("http_timeout_seconds")
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|v| *v > 0)
}

impl Url {
    /// Whether this URL must go out as a single request, never inside a batch
    /// envelope: it was forced single after a batch failure, or its API
    /// declares an extended per-API timeout (a slow endpoint must not hold its
    /// batch neighbours). Unlike `force_single`, it carries no fallback
    /// telemetry.
    pub fn dispatch_single(&self) -> bool {
        self.force_single || declared_http_timeout_secs(&self.api_behavior).is_some()
    }
}

/// `skip_serializing_if` predicate so a `false` flag (`breaker_eligible`,
/// `Url::force_single`) is omitted from the serialised form, keeping the wire
/// shape unchanged for the common case.
fn is_false(b: &bool) -> bool {
    !*b
}

/// `skip_serializing_if` predicate so a zero `timeout_strikes` or
/// `stable_network_failures` is omitted, keeping the wire shape unchanged for
/// the common case.
fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// Represents a parameter to be passed to an API call, potentially
/// requiring a transformation before transmission.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Parameter {
    pub name: String,
    pub value: String,
    pub transform: Option<String>,
    pub conditions: Option<Vec<String>>,
}

/// A simplified representation of an API endpoint used for internal mapping.
#[derive(Clone, Deserialize)]
pub struct Api {
    pub name: String,
    pub uri: String,
    pub conditions: Option<Vec<String>>,
    pub api_behavior: Option<HashMap<String, String>>,
    pub parameters: Option<Vec<Parameter>>,
    pub relationships: Option<Vec<Relationship>>,
    pub expected_error_codes: Option<Vec<ExpectedErrorCode>>,
    /// HTTP verb for this endpoint; defaults to GET. The only current use is
    /// the Exchange `InvokeCommand` cmdlet proxy (an undocumented POST surface).
    #[serde(default)]
    pub http_method: Option<String>,
    /// JSON body that turns the request into a POST carrying it (same mechanism
    /// as Azure Resource Graph's `post_body`). Absent ⇒ GET as before.
    #[serde(default)]
    pub post_body: Option<serde_json::Value>,
}

/// Data structure for a Microsoft Graph batch request item.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct GraphPostData {
    pub id: String,
    pub method: String,
    pub url: String,
    /// Per-sub-request headers (e.g. `ConsistencyLevel: eventual` when `$count=true` is used).
    /// Omitted from the serialised JSON when absent so the wire format is unchanged for other requests.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub headers: Option<HashMap<String, String>>,
}

/// Data structure for an Azure Resource Manager batch request item.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ResourcesPostData {
    pub name: String,
    #[serde(rename = "httpMethod")]
    pub http_method: String,
    pub url: String,
}

/// A tagged union representing batch data for either Resources or Graph APIs.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
pub enum PostBatchData {
    ResourcesPostData(ResourcesPostData),
    GraphPostData(GraphPostData),
}

/// Configuration for executing API calls in batch mode, including
/// request mapping and response field identifiers.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct BatchData {
    pub post_data: HashMap<String, Vec<PostBatchData>>,
    pub initial_data: HashMap<String, ApiCall>,
    pub id_field: String,
    pub body_field: String,
    pub status_field: String,
    pub retry_after_field: String,
}

/// Represents a specific API call to be executed, linking a `Url`
/// to its expected response format and behavior.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ApiCall {
    pub id: u32,
    pub url: Url,
    pub success_code: u16,
    pub value_pointer: String,
    pub is_batch: bool,
    pub batch_data: Option<BatchData>,
}

/// Retry budgets applied when a URL is about to be dispatched.
///
/// `retry` counts real errors (5xx, 401, 403 prereq and other unexpected
/// non-429 statuses) and is the **only** circuit breaker enforced at dispatch
/// (`check_retry_exhaustion`). Transient causes
/// (429 throttling, transport failures) are not abandoned on a fixed budget at
/// dispatch — they are bounded by the per-bucket liveness ceiling (`Stats`) and,
/// for single-request timeouts at a stable concurrency, by `networkRetryLimit`
/// (applied at re-queue) — so `check_retry_exhaustion` reads only `retry`. The `rate_limit_retry` /
/// `rate_limit_max_wait_secs` fields are **not read** here; they are kept on the
/// struct so the many `RetryLimits { … }` construction sites need not change, and
/// remain available should a future per-bucket budget want them. The underlying
/// config (`rateLimitRetryLimit` / `rateLimitMaxWaitSecs`) is still live elsewhere
/// — it clamps the 429 cooldown in `RateLimitManager`.
#[derive(Debug, Clone, Copy)]
pub struct RetryLimits {
    pub retry: usize,
    pub rate_limit_retry: usize,
    pub rate_limit_max_wait_secs: u64,
}

/// An item in the API call queue, which can either be a successful
/// `ApiCall` configuration or an `Error` encountered during its creation.
pub enum ApiCallItem {
    ApiCall(Box<ApiCall>),
    ApiCallError(Error),
}
