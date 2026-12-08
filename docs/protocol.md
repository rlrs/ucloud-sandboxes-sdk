# Gateway Protocol Notes

The SDK wraps the public gateway/node-agent HTTP API. Keep this document aligned
with `src/ucloud_sandboxes_sdk/client.py` when endpoints are added.

## Core Endpoints

- `GET /healthz`
- `GET /v1/sandboxes`
- `POST /v1/sandboxes`
- `DELETE /v1/sandboxes/<sandbox-id>`
- `POST /v1/sandboxes:batch`
- `GET /v1/sandboxes:batch/<group-id>`
- `DELETE /v1/sandboxes:batch/<group-id>`
- `PUT /v1/sandboxes/<sandbox-id>/files?path=<absolute-container-path>`
- `PUT /v1/sandboxes/<sandbox-id>/archive?path=<absolute-container-directory>`
- `GET /v1/sandboxes/<sandbox-id>/files?path=<absolute-container-path>`
- `GET /v1/sandboxes/<sandbox-id>/ssh`
- `POST /v1/sandboxes/<sandbox-id>/exec`
- `GET /v1/exec/<session-id>`
- `GET /v1/exec/<session-id>/events?after=<n>&limit=<n>&wait_seconds=<s>`
- `POST /v1/exec/<session-id>/stdin`
- `POST /v1/exec/<session-id>/close-stdin`
- `POST /v1/sandboxes/<sandbox-id>/jobs`
- `GET /v1/sandboxes/<sandbox-id>/jobs/<job-id>?wait_ms=<ms>&after=<cursor>`
- `GET /v1/sandboxes/<sandbox-id>/jobs/<job-id>/logs/<stdout|stderr>?offset=<n>&limit=<n>&wait_ms=<ms>`
- `POST /v1/sandboxes/<sandbox-id>/jobs/<job-id>/signal`
- `GET /v1/images`
- `POST /v1/images/build`
- `GET /v1/image-contexts/<sha256-digest>`
- `PUT /v1/image-contexts/<sha256-digest>`
- `POST /v1/images/pull`
- `GET /v1/capacity/prepare`
- `POST /v1/capacity/prepare`
- `DELETE /v1/capacity/prepare/<prepare-id>`
- `GET /v1/builders/prepare`
- `POST /v1/builders/prepare`
- `DELETE /v1/builders/prepare/<prepare-id>`

Protected sandbox gateways expect the sandbox API key in
`X-UCloud-Sandbox-Token`. The Python clients set this when constructed with
`api_token=...`. Avoid standard `Authorization` for UCloud public-link sandbox
gateway calls because that header can be consumed before the request reaches
the gateway service. The same client and header work with a Hetzner gateway's
public HTTPS IPv4 URL; no domain is required.

The public key is route-scoped by the gateway. It covers the SDK endpoints in
this document but not node inventory, metrics, registry state, or explicit
park, wake, detach, and migration operations. Those use a separate operator
credential that SDK users must not receive.

The endpoint list above is the public sandbox contract. There is no separate
snapshot-to-image endpoint: persistent park/wake state belongs to the sandbox
lifecycle, while image creation belongs to the image build/pull API.

## Sandbox Resources

Sandbox create requests are individually resource-shaped:

```json
{
  "id": "sample-1",
  "image": "python:3.12-slim",
  "cpus": 1,
  "memory_mb": 2048,
  "disk_mb": 10240,
  "network": "bridge"
}
```

The SDK defaults `network` to `bridge`, matching production sandbox workers.
Use `none` explicitly only with a deployment whose node-wide runtime is also
configured without sandbox networking.

The SDK requires `image` to be an `Image` helper. `Image.from_registry(...)`
sends a registry tag, `Image.from_name(...)` sends a gateway image id, and
`Image.from_dockerfile(...)` carries build metadata for `build_image()`.
For sandbox creation, prepared capacity, and explicit image pulls, the SDK also
sends `X-UCloud-Image-Reference-Kind: registry` or `name`. This preserves the
distinction for bare values such as `busybox`, which can otherwise be either a
valid registry tag or an image id. The header is backward compatible: older
gateways ignore it, and an omitted header (or explicit `auto`) retains legacy
best-effort resolution. A `name` request fails clearly when a complete inventory
does not contain the id and returns a retryable error while inventory is partial;
a `registry` request never probes image ids.
The gateway owns placement and may return `503` while nodes are scaling up.

The Inspect AI provider reads `UCLOUD_SANDBOX_SECURITY` as a JSON object and
passes it as `security` on `POST /v1/sandboxes`.

## Sandbox Groups

`POST /v1/sandboxes:batch` creates `count` (1 to 512) sandboxes of one spec:

```json
{
  "group_id": "rollouts-7",
  "count": 8,
  "spec": {"image": "python:3.12-slim", "cpus": 1, "memory_mb": 2048},
  "placement": "pack"
}
```

`spec` is a create request without `id`. Members are `<group-id>-0000`,
`<group-id>-0001`, and so on; a group id is 1 to 59 characters of
`[A-Za-z0-9_.-]`, starting alphanumeric. `pack` places members on few workers,
so each worker attaches the image once; `spread` caps each worker at an even
share. Members are ordinary sandboxes: exec, files, park, wake and
`DELETE /v1/sandboxes/<member-id>` work per member.

Every answer lists the members in order as `sandboxes`, each with `id` and
`status`; `generation` and `node_id` once it has a route, and the `sandbox`
record in the answer that created it. `201` means every member is placed
(`200` for a repeat that placed none). `503` with `retryable: true` means some
members are `pending` or `creating`: repeating the identical request is the
retry, and places only those. `502` is a worker failure and `409` a member or
group id held by another request; neither is retryable. A gateway in ranked
placement answers `501` with `sandbox_group_create_unavailable`; create the
sandboxes singly instead.

`GET /v1/sandboxes:batch/<group-id>` lists the members and their states.
`DELETE /v1/sandboxes:batch/<group-id>` refuses the group further members and
deletes each member; a `503` repeat deletes the rest.

`create_sandbox_group()` repeats the request while the gateway asks, within one
deadline (10 minutes by default), and calls `on_progress` with each answer, so
placed members are usable before the rest. It raises
`SandboxGroupUnavailableError` on `501`, `404` or `405` (nothing was created)
and `SandboxGroupError` otherwise; `error.group` holds the last member list.

## Images

`POST /v1/images/build` accepts:

```json
{
  "id": "python-base",
  "tag": "ucloud-sandbox-registry:5000/ucloud/python-base:latest",
  "context_path": ".",
  "context_archive_digest": "sha256:<hex-digest>",
  "context_archive_size": 12345,
  "context_archive_format": "tar.gz",
  "dockerfile": "Dockerfile",
  "push": true,
  "build_args": {},
  "labels": {}
}
```

The SDK creates a deterministic tar.gz archive from the local context, hashes
it, probes `GET /v1/image-contexts/<sha256-digest>`, and streams a `PUT` only
when the gateway does not already hold the exact digest and size. The build
request contains only the digest, size, and format.
`build_image()` submits with `wait: false`, then polls
`GET /v1/images/builds/{build_id}` until the tracked build reaches
`succeeded` or `failed`. SDK callers can use `on_status` to receive each status
change and rolling `log_tail`. Large builds should pass `timeout_seconds` as
the overall wait deadline and context-upload request timeout.

The Inspect integration generates deterministic image ids for Dockerfile and
single-service Compose builds. The id is derived from the Dockerfile, build
context contents, build args, explicit Compose image tag if any, and the
build-cache schema. Before uploading a local context, the provider
checks `GET /v1/images` for a matching pushed image and `GET /v1/images/builds`
for a matching active build. This keeps repeated Harbor/Inspect samples from
rebuilding the same environment after a previous pushed build is available or
while another client is already building it.

Tracked build status is exposed through:

```text
POST /v1/images/build       # body includes wait: false
GET  /v1/images/builds
GET  /v1/images/builds/{build_id_or_image_id}
```

Builds intended for sandbox nodes should set `push: true` and use a registry
tag. The gateway records the pushed tag under the image id, so a later sandbox
create can use either `Image.from_registry("host:5000/repo/name:tag")` or
`Image.from_name("python-base")`. Unpushed builds are local to the
builder/control-plane Docker daemon and should not be treated as portable.

`POST /v1/images/pull` accepts:

```json
{
  "image": "ucloud-sandbox-registry:5000/ucloud/python-base:latest",
  "id": "python-base"
}
```

### Image recipes

```text
POST /v1/image-recipes   {"recipes": [{name, context_archive_digest, context_archive_size,
                                      dockerfile, build_args, retention}]}   # at most 1,000
POST /v1/images/ensure   {"names": [...]}                                    # at most 1,000
```

Contexts are uploaded first (`PUT /v1/image-contexts/<digest>`). Ensure answers
each name's `state`: `ready` with `reference`, `building` with `build_id`,
`queued`, `failed` with `error` and `attempts`, or `unknown`; it submits missing
builds. A create naming an unbuilt recipe answers `503 image_building` with
`Retry-After`, or `409 image_build_failed`.

### Image index

```text
GET /v1/image-index                                        # {environments, totals}
GET /v1/image-index/names?environment=&state=&after=&limit=  # {names, next}; limit <= 5,000
GET /v1/image-index/name?name=                             # one name; 404 image_name_unknown
GET /v1/image-index/task-ids?environment=                  # {environment, task_ids, excluded}
```

## Exec Events

Exec is session based. `POST /v1/sandboxes/<id>/exec` starts a session and
returns a session object. The SDK then polls `GET /v1/exec/<session>/events`.
High-level clients use an adaptive long-poll duration capped at 20 seconds and
80% of the configured HTTP timeout. The server wakes the request as soon as an
event or terminal state is available, so this reduces idle request volume
without delaying output.
Events are ordered by integer `sequence`; clients pass `after` to avoid
re-reading events. A missing, repeated, or out-of-order sequence raises
`ExecEventHistoryLostError`; the SDK never returns partial output as complete.

Terminal statuses are:

- `exited`
- `failed`

`SandboxExecResult.stdout` and `.stderr` are assembled from events whose
`stream` fields are `stdout` and `stderr`.

Interactive exec sessions additionally support stdin and signals:

- `POST /v1/exec/<session>/stdin` with JSON `{"data": "<utf-8>", "eof": false}` or raw `Content-Type: application/octet-stream` (optional `?eof=1`) for arbitrary/non-UTF-8 bytes
- `POST /v1/exec/<session>/close-stdin`
- `POST /v1/exec/<session>/signal` with `{"signal": 15}`

When stdout or stderr contains non-UTF-8 bytes, exec events carry `"data_base64"` with the exact raw bytes alongside replacement-decoded `"data"`; `AsyncSandboxProcess` decodes `"data_base64"` when present.

The signal endpoint is idempotent after the exec session becomes terminal.

## Managed Jobs

A managed-process sandbox runs one primary job (`start_agent()`), whose
record and bounded stdout/stderr logs survive park, wake and migration.

The job record carries `cursor`, `"<sequence>.<stdout_bytes>.<stderr_bytes>"`
(gateway 0.9.72). `SandboxJobRecord.cursor` is that value, or the same computed
locally from an older gateway's record.

Both reads can wait for a change (gateway 0.9.72). The server clamps `wait_ms`
to 0..25000:

- `GET .../jobs/<job>?wait_ms=W&after=C` answers when the record's cursor
  differs from `C`, the job is terminal, or `W` passes (then with the current,
  unchanged record).
- `GET .../jobs/<job>/logs/<stream>?offset=O&limit=L&wait_ms=W` answers when
  the stream has bytes beyond `O`, the job is terminal, or `W` passes (then
  with no data). The response carries the job's record as `job`
  (`SandboxJobLogChunk.job`; None from older gateways). `limit` is capped at
  1 MiB; an `O` beyond the retained log is a 400.
- A parked sandbox's reads are answered at once from the gateway's cache, with
  `Retry-After: 1`.

The SDK gives a waiting read a request timeout of the client's timeout plus
the wait, and exposes `Retry-After` as `retry_after` on the record
(`get_job`) and the chunk (`read_job_logs`). `JobHandle.wait()` long-polls the
status with `after=<cursor>`, and `JobHandle.follow()` long-polls the logs.
Both pace with the public `job_read_delay()`:

- None: the job is terminal and, for a log read, the stream is read to the
  record's byte count;
- `Retry-After`, when the answer has one;
- `poll_seconds` when the answer came back in less than half the requested
  wait without progress: a status read whose cursor equals `after` or that
  carries no server cursor (`cursor_from_server` false, an older gateway); a
  log read with no data or, from an older gateway, data up to the end of the
  log (`eof`) of a running job;
- otherwise 0.

It raises `JobOutputTruncatedError` for a log read whose record shows either
stream truncated. An older gateway's log reads carry no record, so `follow()`
reads the status once a read reaches the end of the log.

## File Transfer

`PUT /v1/sandboxes/<sandbox-id>/files?path=/absolute/container/path` uploads the
raw request body to a file in the sandbox.

`GET /v1/sandboxes/<sandbox-id>/files?path=/absolute/container/path` downloads
the raw file bytes.

`PUT /v1/sandboxes/<sandbox-id>/archive?path=/absolute/destination/directory`
extracts a tar archive, plain (`application/x-tar`) or gzip-compressed
(`application/gzip`, detected by its magic bytes), with one exec in the sandbox.
Members are regular files and directories with relative names (a leading `./`
is tolerated) and no `..` or control characters; links, devices, FIFOs, sparse
files, duplicate paths and a file that is another member's parent answer `400`.
The body, and the extracted bytes, are bounded like a file upload (256 MiB),
with at most 10,000 members. Each file is created or replaced under the
destination with its member mode & 0777, owned by the sandbox's exec identity,
with the extraction time as mtime; missing parents are created and existing
directories are left unchanged. Extraction is not atomic, and repeating a
request is safe. The answer is
`{"ok": true, "sandbox_id": ..., "path": ..., "files": ..., "directories": ..., "bytes": ..., "size": ...}`
(`bytes` sums the file sizes, `size` is the request body length). A worker or
sandbox that cannot extract archives answers `501` with `archive_upload_unsupported`;
a gateway without the route answers `404` (`403` to a sandbox API key, or `405`).
Retryable `503` answers are the same as for a file upload.

The SDK exposes these as:

- `upload_file(...)`
- `upload_files(...)`, which sends a deterministic gzip-compressed PAX tar of
  regular files only and, on `403`, `404`, `405` or `501`, uploads each file
  with `upload_file` instead (`"fallback": "per_file"` in its result)
- `upload_file_from_path(...)`
- `download_file(...)`

The sandbox handle methods use the same operations with the handle's sandbox id.
Inspect `read_file()` and `write_file()` call these endpoints.

## Prepared Capacity

`POST /v1/capacity/prepare` accepts:

```json
{
  "id": "run-id",
  "count": 16,
  "cpus": 1,
  "memory_mb": 2048,
  "disk_mb": 10240,
  "image": "ucloud-sandbox-registry:5000/ucloud/python-base:latest",
  "ttl_seconds": 900
}
```

Semantics:

- The signal contributes `count * resources` to autoscaler demand.
- The executing autoscaler consumes the signal after reacting to it.
- It expires automatically at `ttl_seconds` if no cycle consumes it.
- Deleting it removes the demand signal.
- If `image` is set, the gateway opportunistically pulls that image onto
  already-ready sandbox nodes that can fit the requested resources.
- Future sandbox creation still uses the normal gateway placement path.

SDK changes in this area should expose the gateway operation, return the
gateway JSON, and keep scheduler state in the gateway.

## Prepared Builder Capacity

`POST /v1/builders/prepare` accepts:

```json
{
  "id": "build-run-id",
  "count": 1,
  "ttl_seconds": 900
}
```

Semantics:

- The signal asks the autoscaler to bring `count` builder-only VMs online.
- The executing autoscaler consumes the signal after reacting to it.
- It expires automatically at `ttl_seconds` if no cycle consumes it.
- Deleting it removes the demand signal.
- Future image builds still use `POST /v1/images/build` and normal gateway
  routing.

Builder nodes are for Docker build and registry push work. They should
advertise `image-build` and should not advertise `sandbox`. The durable handoff
from builders to sandbox nodes is a registry tag: build requests that should be
used by sandboxes should set `push: true` and use a registry tag. Sandbox nodes
pull and cache registry tags before starting containers; the gateway does not
copy builder-local Docker images between VMs.

When the gateway records a pushed image, sandbox creation may use either the
registry tag or the image id. In the SDK that means
`Image.from_registry("host:5000/repo/name:tag")` or
`Image.from_name("name")`. Image-id creation resolves to the recorded tag.
Unpushed image ids must be rejected or surfaced as unavailable because the image
only exists on the builder/control-plane Docker daemon that built it.

## Error Handling

Sync and async clients raise `SandboxApiError` for non-2xx HTTP responses and
malformed JSON/object payloads. `status_code` is set for HTTP errors, and
`body` contains the decoded JSON error body when possible.

The clients reject redirects and bound JSON, file, build-context, and relay
bodies. A call-level timeout is one deadline shared by all retries rather than
a fresh timeout for each attempt.

Inspect integration retries transient scale-up and gateway errors. Normal SDK
methods make one gateway request per method call.

### Initial exec output

`POST /v1/sandboxes/{id}/exec?initial_wait_seconds=0.05` optionally includes
`events` alongside `session` in the response. The worker waits at most 50 ms
after process startup for the final output watermark, or until 100 events are
available. Interactive/TTY commands never wait. The response is an atomic
snapshot and does not consume server event history. Continue with `after` equal
to the last returned sequence. A terminal status alone never proves output
complete; `final_sequence` must be drained. Older servers ignore the query and
return only the session, so clients fall back to the existing event endpoint.
