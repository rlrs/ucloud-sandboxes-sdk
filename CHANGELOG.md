# Changelog

## 0.5.2 - 2026-12-12

- Allow durable managed jobs (`managed_process=True`, `start_agent()`) on non-parkable sandboxes, including `resource_class="dedicated"`:
  - `SandboxSpec.to_dict()` no longer requires `parkable=True` when `managed_process=True`.
  - `SandboxHandle.start_agent()` and `AsyncSandboxHandle.start_agent()` validate `managed_process=True` without requiring `parkable=True`, while checkpoint-aware relay park/wake in `relay.py` continues requiring both `parkable=True` and `managed_process=True`.

## 0.5.1 - 2026-12-08

- Binary-safe interactive exec stdio (`write_stdin`, `write_exec_stdin`, `AsyncSandboxProcess`):
  - `ExecHandle.write_stdin()`, `AsyncExecHandle.write_stdin()`, and `write_exec_stdin()` send non-UTF-8 `bytes`/`bytearray`/`memoryview` payloads as raw `Content-Type: application/octet-stream` (with `?eof=1` when `eof=True`) instead of raising `UnicodeDecodeError` in `data.decode("utf-8")`. Valid UTF-8 `bytes` and `str` continue using JSON `{"data": ..., "eof": ...}` for backward compatibility with older workers.
  - `AsyncSandboxProcess._pump()` decodes `"data_base64"` on exec stdout/stderr events when present so non-UTF-8 output round-trips losslessly.

## 0.5.0 - 2026-12-07

- Dedicated sandbox resources (`resource_class="dedicated"`):
  - `SandboxSpec` and `SandboxSpec.benchmark()` accept `resource_class: SandboxResourceClass = "shared"` (`"shared"` or `"dedicated"`). Shared specs omit `resource_class` on the wire so requests to older gateways stay identical. Dedicated specs validate positive integer `cpus`, explicit positive `memory_mb`, and `parkable=False`.
  - New `SandboxDedicatedAllocation(cpus, cpuset, memory_mb)` exposed on `SandboxHandle.dedicated`, `AsyncSandboxHandle.dedicated`, and `SandboxGroupMember.dedicated` when the gateway returns `sandbox.dedicated`.
  - Inspect AI integration reads `UCLOUD_SANDBOX_RESOURCE_CLASS` (`"shared"` or `"dedicated"`).

## 0.4.39 - 2026-10-11

- Follow managed jobs with held reads instead of polling (gateway 0.9.72
  serves job reads from the node without entering the guest):
  - `get_job(sandbox_id, job_id, *, wait_seconds=None, after=None)` waits (at
    most 25 s) until the record's cursor differs from `after` or the job ends
    (`?wait_ms=&after=`).
  - `read_job_logs(..., wait_seconds=None)` waits until the stream has bytes
    beyond `offset` or the job ends (`&wait_ms=`). `SandboxJobLogChunk.job` is
    the job's record as of the read (None from older gateways).
  - `SandboxJobRecord.cursor`: `"<sequence>.<stdout_bytes>.<stderr_bytes>"`,
    the server's value or computed locally; `cursor_from_server` says which.
  - `SandboxJobRecord.retry_after` and `SandboxJobLogChunk.retry_after`: the
    answer's `Retry-After` in seconds (a parked sandbox), else None. Neither
    these nor `cursor_from_server` take part in equality.
  - New `job_read_delay(read, *, requested_seconds, elapsed_seconds,
    poll_seconds=1.0, after=None, record=None) -> float | None` paces a custom
    follower (for example one driving stdout and stderr together): None when
    the job is terminal and the stream read, `Retry-After` when set,
    `poll_seconds` after an early answer without progress (or a status answer
    without a server cursor), else 0. Raises `JobOutputTruncatedError` for a
    log read whose record shows truncation. `wait()` and `follow()` use it.
  - `JobHandle.wait()` / `AsyncJobHandle.wait()` long-poll the status with
    `after=<cursor>`, paced by `job_read_delay`.
  - New `JobHandle.follow(stream="stdout", offset=0, *, limit=1 MiB,
    poll_seconds=1.0)` (a generator; an async iterator on `AsyncJobHandle`)
    yields output through log long-polls. It ends when the carried record is
    terminal and the offset equals the stream's byte count, and raises the new
    `JobOutputTruncatedError` (a `SandboxApiError`) when either stream was
    truncated.
  - A waiting read's request timeout is the client timeout plus the wait.
  Older gateways ignore `wait_ms` and are polled every `poll_seconds`, as
  before.

## 0.4.38 - 2026-10-10

- Add the gateway's image index (the training image names it serves) to both
  clients, readable with the SDK key:
  - `image_index_summary()`: names and tasks per environment, by state
    (`GET /v1/image-index`).
  - `image_index_names(environment=None, state=None, page_size=500)`: each name
    (`{name, environment, kind, state}`), paged through
    `GET /v1/image-index/names` (an async iterator on the async client).
  - `image_index_name(name)`: one name in full, or None when it is not
    registered (`GET /v1/image-index/name`).
  - `image_index_task_ids(environment)`: `{environment, task_ids, excluded}`,
    where `task_ids` is the taskset `task_ids_file` a trainer samples from
    (`GET /v1/image-index/task-ids`).

## 0.4.37 - 2026-10-08

- Add image recipes: names a trainer asks for, with the Dockerfile builds that
  make them. `ImageRecipe(name, context_path, dockerfile="Dockerfile",
  build_args={}, retention="cached")` and, on both clients:
  - `register_image_recipes(recipes)` uploads each context once (as
    `build_image` does) and registers the names in batches of 1,000
    (`POST /v1/image-recipes`). Re-registering an unchanged recipe is a no-op.
  - `ensure_images(names)` returns each name's state: `ready` (with
    `reference`), `building`, `queued`, `failed` (with `error`) or `unknown`.
    Missing images are submitted for building; calling again only polls
    (`POST /v1/images/ensure`).
  - `wait_for_images(names)` polls until every name is ready, failed or
    unknown, through transient errors.
  A sandbox created with `image=Image.from_name(name)` of a registered recipe
  waits for its build (the gateway's retryable `503 image_building`) and fails
  with `409 image_build_failed` when the recipe cannot build.
- Add `SandboxSpec.toolkits`: up to 4 read-only toolkits (`"name:tag"` or
  `"name@sha256:<root>"`) the gateway stacks on the image under
  `/opt/ucloud/toolkits/<name>`. Sent only when set, so every existing request
  is unchanged.

## 0.4.36 - 2026-10-05

- Add `upload_files(sandbox_id, files, *, base_dir="/", mode=0o600)` to both
  synchronous and asynchronous clients and `upload_files(files, ...)` to both
  sandbox handles. One `PUT /v1/sandboxes/<id>/archive` request carries every
  file as a gzip-compressed tar, which the sandbox extracts with one exec,
  instead of one request and one exec per file: an agent harness of 40 small
  files is one request. Keys are absolute paths under `base_dir` or paths
  relative to it; every file gets `mode`.
- Paths are checked before anything is sent: `..`, control characters,
  duplicates, a file that is another file's parent, and more than 10,000 files
  or 256 MiB raise `ValueError`. An empty mapping sends nothing.
- The archive request retries retryable `503` answers as a file upload does.
  When the gateway, worker or sandbox cannot extract archives (`403`, `404`,
  `405` or `501` `archive_upload_unsupported`), each call falls back to one
  `upload_file` per file, which writes 0600 files whatever `mode` is, and
  reports `"fallback": "per_file"`.

- Add `create_sandbox_group(group_id, spec, count=...)`,
  `get_sandbox_group(group_id)` and `delete_sandbox_group(group_id)` to both
  synchronous and asynchronous clients, for the gateway's
  `/v1/sandboxes:batch` group create. One request creates `count` (at most
  512) sandboxes `<group_id>-<i:04d>` of one spec; members are ordinary
  sandboxes with ordinary handles.
- A group create is retried as a stable-id create is: a retryable answer
  repeats the identical request, which places only the members still
  unplaced, within one deadline (10 minutes by default) and at the gateway's
  `Retry-After` cadence. `on_progress` receives every answer, so placed members
  are usable while the rest wait for capacity.
- `SandboxGroupUnavailableError` (501 `sandbox_group_create_unavailable` from a
  gateway in ranked placement, or 404/405 from one without the route) means
  nothing was created and the caller should create singly.
  `SandboxGroupError` carries the last member list for other failures.
- Retry a group delete that answers a retryable 503; deletes are idempotent.

## 0.4.34 - 2026-09-29

- Move asynchronous image-build context archiving, compression and hashing off
  the event loop. Two shared packaging threads and two submitted preparations
  per event loop bound this work while other sandbox requests remain responsive.
- Include packaging admission in the submission deadline. Canceled queued work
  does not start; a running packager closes its temporary archive when finished,
  even if the caller's event loop has closed. Admission retries reuse the same
  archive. Archive bytes and the synchronous build protocol are unchanged.
- Reinitialize packaging workers after a POSIX fork, so child processes can
  submit builds after the parent has already prepared a context.

## 0.4.33 - 2026-09-28

- Add `list_sandbox_statuses(sandbox_ids=...)` and
  `get_sandbox_status(sandbox_id)` to both synchronous and asynchronous clients.
  They request the compact `view=status` inventory endpoint, with exact ID
  filtering, for polling that does not need full sandbox specifications.
- Preserve existing `list_sandboxes()` and `get_sandbox()` full-record behavior.
  Compact methods require a gateway that supports and identifies the status
  view; unsupported responses raise an error. An explicit empty ID filter
  returns an empty list without fetching the fleet.

## 0.4.32 - 2026-09-27

- Retry capacity waits that the gateway reports before dispatching anything,
  until the operation's deadline: `wake_destination_unavailable` (a parked
  sandbox found no wake capacity, for example on a CPU-saturated node) and
  `migration_destination_unavailable`. Before, an exec that woke a parked
  sandbox gave up after 6 attempts; in a 500-sandbox load test 12 sandboxes
  failed a turn this way.
- Retry `DELETE /v1/sandboxes/<id>` while the node reports
  `memory_publication_draining` (a just-parked sandbox is still uploading its
  memory). Deletes are idempotent.

## 0.4.31 - 2026-09-26

- The synchronous client keeps HTTP/1.1 connections for reuse instead of
  opening a TCP and TLS connection per request, and builds its TLS context
  once. A connection returns to the pool only after its response body is fully
  read. Idle connections retire after 5 seconds, as in the async client, and a
  connection the peer has closed is discarded before reuse. Only GET and HEAD
  are resent after a reused connection fails. Proxied requests still use
  urllib. On Hetzner, a sequential exec from a laptop took 81 ms instead of
  196 ms, and client CPU for 50 concurrent execs fell from 17 s to 0.6 s.

## 0.4.30 - 2026-09-25

- Retry transient connection-establishment failures up to five times within the
  original request deadline. Async connector failures and synchronous DNS,
  connection-refused and unreachable-host errors qualify; ambiguous post-dispatch
  failures, certificate errors and cancellation do not. Streaming bodies rewind
  before retry. Exhaustion reports attempts and the underlying exception type.

## 0.4.28 - 2026-09-24

- Retry transient image-build status polling failures in both clients without
  resubmitting the build. Read timeouts, disconnects, and transient HTTP errors
  use jittered backoff within the original build deadline. Authentication,
  missing-build, protocol errors, and cancellation still propagate. Waiting
  without a deadline permits six consecutive poll retries.

## 0.4.27

Sync and async exec(input=...) send stdin and consume output concurrently, avoiding deadlocks with bounded server output. Failures and cancellation stop the command and clean up peer I/O while preserving the original error.

## 0.4.25 - 2026-09-23

Short noninteractive execs request up to 50 ms of initial output in their start response. Completed output avoids a follow-up HTTP poll; partial output retains sequence and final-watermark checks. Older servers continue through the existing event endpoint.

## 0.4.24 - 2026-09-23

- Finish exec waits and event iteration at the server-proven final output
  sequence, avoiding an extra confirmation request while preserving paginated
  stdout/stderr. Older servers retain the existing polling behavior.

## 0.4.21 - 2026-09-19

- Let explicit exec-event admission rejections retry within the caller deadline,
  matching sandbox operations instead of stopping after sixteen attempts.
- Keep relay workers running when lease renewal races with a successfully
  committed reply; only the specific already-completed renewal response is
  ignored after a successful commit, preserving other lease failures.
- Give async relay polling, upstream forwarding, and control requests separate
  bounded connection pools so many long polls cannot starve reply commits or
  lease renewals. The polling pool supports 512 concurrent polls.
- Retire async clients' idle HTTP connections after five seconds, before the
  public proxy's ten-second idle close, to avoid stale-connection POST failures.
  Caller-supplied sessions retain their own connection settings.
- Retry idempotent relay response commits after transport failures and transient
  HTTP errors, retaining the same request/lease identity and response bytes.
- Preserve attempt bounds, Retry-After, explicit non-retryable responses, and
  terminal registration/lease/caller failures. Ordinary ambiguous upload or
  execution failures are still not automatically replayed.

## 0.4.20 - 2026-09-18

- Retry explicit gateway/node startup and restore admission rejections for
  sync and async operations, including file uploads, with jitter and Retry-After.
- Let safe pre-dispatch retries use the caller deadline instead of a separate
  sixteen-attempt cutoff; retain conservative handling of ambiguous timeouts.
- Bound backoff exponent computation for long-lived startup queues.

## 0.4.17 - 2026-09-11

- Separate upstream forwarding timeouts from gateway control-call timeouts in
  sync and async relay clients. Forwarding defaults to 7,200 seconds and accepts
  `forward_timeout_seconds` or `UCLOUD_RELAY_FORWARD_TIMEOUT_SECONDS`; explicit
  per-request deadlines override injected HTTP session defaults.
- Report upstream timeouts as HTTP 504 with a descriptive error and the
  configured forwarding budget, including synchronous response-body timeouts.
- Preserve the original async worker or forwarding exception while cancelling
  and draining sibling requests and lease-renewal tasks.
- Document client-side rollout supervision that surfaces worker failures before
  cancellation cleanup.

## 0.4.16 - 2026-09-03

- Retry the service's explicit `http_request_capacity_exhausted` pre-dispatch
  fence for synchronous and asynchronous requests, including exec starts and
  cleanup. Generic retryable 503 responses remain non-replayable for mutating
  methods because they do not prove the request was rejected before dispatch.

- Preserved explicit gateway image-name versus registry-reference intent across
  sandbox creation, capacity preparation, and image pulls in both sync and
  async clients, including safe retries for transient pre-dispatch image
  resolution fences.
- Made exec event polling adapt to the client's HTTP timeout and use bounded
  long polls, reducing quiet polling load without delaying output or process
  completion notifications.

## 0.4.15 - 2026-08-29

- Added typed `container`/`linux_host` profiles, `SandboxLinuxHostSpec`, and a
  `SandboxSpec.benchmark()` factory.
- Added sync and async `from_env()` constructors for sandbox and relay clients.
- Added managed relay rollout sessions and worker loops with bounded
  concurrency, cancellation, lease renewal, retry classification, deterministic
  unregistration, and explicit rejection of unsupported streaming model calls.
- Added `RelayApiError.retryable` and `retry_after_seconds`.
- Added an asyncio subprocess-like sandbox process handle with stdin, separate
  stdout/stderr streams, wait, terminate, and kill.
- Removed the Inspect integration's outer create retry loop so the canonical
  SDK retry and `Retry-After` policy remains authoritative.

## 0.4.14 - 2026-08-28

- Required sandbox-bound relay registrations to use the managed-agent contract
  emitted by `register_agent_rollout()`, so a generic attached-exec rollout
  fails during setup instead of failing its first park attempt.
- Retry the exact `node_active_exec_deferred` pre-dispatch fence for sync and
  async exec starts. Generic or post-dispatch failures remain non-retryable.

## 0.4.13 - 2026-08-28

- Keep stable sandbox creation requests retrying through the extended cold-node
  scale-up window instead of applying the shorter generic transient-error cap.

## 0.4.12 - 2026-08-28

- Validate successful file-upload acknowledgements against the requested
  sandbox, path, and exact byte count for both synchronous and asynchronous
  clients, preventing an empty or misrouted upload from failing later at exec.

## 0.4.11 - 2026-08-27

- Unified synchronous and asynchronous managed-agent validation behind one
  shared lifecycle contract used by both sandbox and relay clients.
- Removed the unsupported public snapshot-publication method, whose server
  endpoint never existed, so the SDK exposes only end-to-end capabilities.
- Clarified that the SDK and relay coordinate managed-agent parking while
  attached exec sessions deliberately remain non-parkable.

## 0.4.10 - 2026-08-27

- Transparently retry the exact `snapshot_publication_pending` pre-dispatch
  fence for synchronous and asynchronous sandbox operations.
- Preserve at-most-once behavior for non-idempotent operations by refusing to
  replay generic structured-capacity or UCloud ingress HTML failures.
- Document the brief asynchronous publication window for parkable sandboxes
  and the SDK/backend retry contract.

## 0.4.9 - 2026-08-27

- Added synchronous and asynchronous `start_agent()` APIs for launching a
  checkpoint-owned primary process in sandboxes created with both
  `parkable=True` and `managed_process=True`.
- Added `register_agent_rollout()` to bind relay registrations to the sandbox
  ID and positive generation from a managed sandbox handle, rejecting missing
  or conflicting lifecycle metadata before making the relay request.
- Exposed relay expiry, idempotency, acceptance, reattachment, and parked
  transport-epoch state, and strictly validated those fields across lease
  renewal.
- Documented that managed agent processes and their bounded logs survive
  park/wake and migration, while attached exec sessions are for tools and short
  commands and intentionally block parking.
- Hardened the minimal installation and release checks with deterministic
  request construction, bounded transport behavior, property coverage,
  linting, and wheel smoke tests on Python 3.10 and 3.13.

The release also includes the previously accumulated unreleased changes:

- Defaulted SDK-created sandboxes to the production isolated bridge network;
  no-network execution remains available as an explicit opt-in.
- Defined one strict SDK contract for sandbox lifecycle, capacity, image builds,
  relay registration, HTTP tunnels, and SSH access.
- Made local image contexts deterministic and content-addressed.
- Unified sync and async request construction, response decoding, and relay
  token state.
- Made rollout the sole relay-registration vocabulary while retaining arbitrary
  HTTP tunnels as a separate transport.
- Removed fork APIs, constructor and payload aliases, inline build contexts,
  resource mapping alternatives, and response-key fallbacks.
- Made interrupted Inspect cleanup close the original async client while
  preserving the inspected sandbox.
- Bounded request and response bodies, disabled redirects, enforced contiguous
  exec event sequences, and carried one deadline across retries.
- Streamed and deduplicated deterministic build contexts, fenced relay response
  identities, and made Inspect cleanup and ambiguous build recovery explicit.
