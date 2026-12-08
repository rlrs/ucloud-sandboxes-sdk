from __future__ import annotations

import asyncio
import errno
import socket
import base64
from contextlib import ExitStack, asynccontextmanager, contextmanager
from concurrent.futures import FIRST_EXCEPTION, ThreadPoolExecutor, wait
import hashlib
import io
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import gzip
import json
import os
from pathlib import Path
import random
import re
import tarfile
import tempfile
from threading import Lock
import time
import unicodedata
from typing import (
    Any,
    AsyncIterator,
    BinaryIO,
    Callable,
    Iterable,
    Iterator,
    Literal,
    Mapping,
    Sequence,
)
from urllib import error, parse, request
import uuid
import weakref

from .network_policy import SandboxNetworkPolicy
from ._http import (
    ASYNC_KEEPALIVE_TIMEOUT_SECONDS,
    ResponseTooLargeError,
    # Node requests reuse connections; tests patch this module-level name.
    open_reusing as open_no_redirect,
    read_async_response,
    read_sync_response,
    response_headers,
)
from ._agent_contract import require_agent_sandbox_record


JsonObject = dict[str, Any]
TERMINAL_EXEC_STATUSES = {"exited", "failed"}
TERMINAL_JOB_STATES = {"exited", "signaled", "failed"}
SANDBOX_TOKEN_HEADER = "X-UCloud-Sandbox-Token"
IMAGE_REFERENCE_KIND_HEADER = "X-UCloud-Image-Reference-Kind"
IMAGE_RESOLUTION_PRE_DISPATCH_ERROR_CODES = frozenset(
    {
        "image_inventory_incomplete",
        "managed_registry_digest_protection_unavailable",
    }
)
IMAGE_RESOLUTION_PRE_DISPATCH_PATHS = frozenset(
    {"/v1/capacity/prepare", "/v1/images/pull"}
)
UCLOUD_UNAVAILABLE_STATUS = 503
UCLOUD_UNAVAILABLE_RETRY_ATTEMPTS = 6
# Safe pre-dispatch rejections wait within the caller deadline, even when a
# cold burst needs more than sixteen polling rounds. Other errors retain the
# small transport attempt limit below.
UCLOUD_SANDBOX_OPERATION_RETRY_ATTEMPTS: None = None
# Stable-id sandbox creation is bounded by its request deadline, not an
# independent attempt count. This permits frequent control-plane polling
# throughout a slow provider scale-up without weakening the total time bound.
UCLOUD_CREATE_RETRY_ATTEMPTS: None = None
UCLOUD_UNAVAILABLE_RETRY_BASE_DELAY_SECONDS = 0.25
UCLOUD_UNAVAILABLE_RETRY_MAX_DELAY_SECONDS = 4.0
UCLOUD_CREATE_RETRY_MAX_DELAY_SECONDS = 30.0
UCLOUD_RETRY_AFTER_JITTER_RATIO = 0.25
DEFAULT_CREATE_TIMEOUT_SECONDS = 10 * 60.0
DEFAULT_BUILD_SUBMISSION_TIMEOUT_SECONDS = 10 * 60.0
DEFAULT_EXEC_EVENT_WAIT_SECONDS = 20.0
# Job status and log reads can wait for a change (wait_ms). The server clamps a
# wait to 25 s; JobHandle.wait() and follow() ask for 20 s, and every waiting
# request's timeout is the client timeout plus its wait.
MAX_JOB_READ_WAIT_SECONDS = 25.0
DEFAULT_JOB_READ_WAIT_SECONDS = 20.0
# Group create (C3.2): one request places count sandboxes <group_id>-<i:04d>
# of one spec. The gateway bounds a group id so its member ids stay sandbox ids.
SANDBOX_GROUP_PATH = "/v1/sandboxes:batch"
MAX_SANDBOX_GROUP_SIZE = 512
SANDBOX_GROUP_PLACEMENTS = frozenset({"pack", "spread"})
_SANDBOX_GROUP_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,58}$")
# Member states that are not (yet) a usable sandbox, as the gateway reports them.
SANDBOX_GROUP_UNPLACED_STATES = frozenset(
    {"pending", "creating", "failed", "conflict", "deleted"}
)
MAX_JSON_BODY_BYTES = 16 * 1024 * 1024
MAX_FILE_BODY_BYTES = 256 * 1024 * 1024
MAX_JSON_RESPONSE_BYTES = 16 * 1024 * 1024
MAX_FILE_RESPONSE_BYTES = 256 * 1024 * 1024
# upload_files writes many files with one archive request, which the sandbox
# extracts with one exec. The gateway bounds an archive's members as well as its
# compressed and extracted bytes (MAX_FILE_BODY_BYTES).
MAX_ARCHIVE_FILES = 10_000
# A gateway or worker without the archive route answers 404 (403 to a sandbox
# API key, or 405); a worker or sandbox that cannot extract archives answers 501
# archive_upload_unsupported. upload_files then uploads each file singly.
ARCHIVE_UPLOAD_FALLBACK_STATUSES = frozenset({403, 404, 405, 501})
# The async client archives larger file sets off the event loop.
_INLINE_ARCHIVE_BYTES = 1024 * 1024
BUILD_CONTEXT_SPOOL_MEMORY_BYTES = 8 * 1024 * 1024
BUILD_CONTEXT_STREAM_CHUNK_BYTES = 1024 * 1024
# Context packaging must not stall unrelated async sandbox/relay requests. The
# executor is shared by clients; loop-local admission bounds submitted work
# without binding an asyncio semaphore to a previously closed event loop.
_BUILD_CONTEXT_WORKERS = 2
_BUILD_CONTEXT_EXECUTOR = ThreadPoolExecutor(
    max_workers=_BUILD_CONTEXT_WORKERS, thread_name_prefix="ucloud-build-context"
)
_BUILD_CONTEXT_LIMITERS: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()
_BUILD_CONTEXT_LIMITERS_LOCK = Lock()


def _reset_build_context_after_fork() -> None:
    # Only the forking thread survives. Never acquire inherited locks or shut
    # down an inherited executor whose workers cannot complete in this child.
    global _BUILD_CONTEXT_EXECUTOR, _BUILD_CONTEXT_LIMITERS, _BUILD_CONTEXT_LIMITERS_LOCK
    _BUILD_CONTEXT_EXECUTOR = ThreadPoolExecutor(
        max_workers=_BUILD_CONTEXT_WORKERS, thread_name_prefix="ucloud-build-context"
    )
    _BUILD_CONTEXT_LIMITERS = weakref.WeakKeyDictionary()
    _BUILD_CONTEXT_LIMITERS_LOCK = Lock()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_reset_build_context_after_fork)


SANDBOX_PROFILES = {"container", "linux_host"}
SANDBOX_RESOURCE_CLASSES = {"shared", "dedicated"}
DEFAULT_LINUX_HOST_WRITABLE_PATHS = (
    "/run",
    "/run/lock",
    "/run/sshd",
    "/tmp",
    "/var/tmp",
    "/var/run",
    "/var/lock",
    "/var/spool/cron",
    "/var/spool/cron/crontabs",
    "/etc/cron.d",
    "/logs",
    "/logs/agent",
    "/logs/verifier",
    "/tests",
    "/task",
    "/oracle",
    "/workspace",
)
SandboxProfile = Literal["container", "linux_host"]
SandboxResourceClass = Literal["shared", "dedicated"]


def _exec_event_wait_seconds(client: object, requested: float | None) -> float:
    if requested is not None:
        return max(0.0, float(requested))
    timeout = float(getattr(client, "timeout_seconds", 30.0))
    # Keep margin for connection setup, ingress and response decoding. The
    # server wakes long polls immediately when output or completion arrives,
    # so a longer quiet wait reduces request volume without adding latency.
    return max(0.0, min(DEFAULT_EXEC_EVENT_WAIT_SECONDS, timeout * 0.8))


class SandboxApiError(RuntimeError):
    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        body: object | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.body = body
        self.headers = dict(headers or {})

    @property
    def retryable(self) -> bool | None:
        if not isinstance(self.body, dict) or not isinstance(
            self.body.get("retryable"), bool
        ):
            return None
        return self.body["retryable"]

    @property
    def retry_after_seconds(self) -> float | None:
        return _retry_after_seconds(self.headers)


class ExecEventHistoryLostError(SandboxApiError):
    def __init__(
        self,
        session_id: str,
        *,
        expected_sequence: int,
        received_sequence: int,
    ) -> None:
        super().__init__(
            f"exec event history was truncated for {session_id}: expected sequence "
            f"{expected_sequence}, received {received_sequence}",
            body={
                "session_id": session_id,
                "expected_sequence": expected_sequence,
                "received_sequence": received_sequence,
            },
        )
        self.session_id = session_id
        self.expected_sequence = expected_sequence
        self.received_sequence = received_sequence


class JobOutputTruncatedError(SandboxApiError):
    """A managed job's bounded log dropped output (its record reports
    ``stdout_truncated`` or ``stderr_truncated``), so following the job cannot
    return its whole output."""

    def __init__(self, record: "SandboxJobRecord") -> None:
        streams = [
            stream
            for stream, truncated in (
                ("stdout", record.stdout_truncated),
                ("stderr", record.stderr_truncated),
            )
            if truncated
        ]
        super().__init__(
            f"managed job output truncated: {record.job_id} ({', '.join(streams)})",
            body={"job_id": record.job_id, "truncated": streams},
        )
        self.record = record


class SandboxGroupError(SandboxApiError):
    """A group create that did not place every member.

    ``group`` holds the gateway's last per-member answer when it sent one:
    members it already placed are ordinary sandboxes the caller owns.
    """

    def __init__(
        self,
        message: str,
        *,
        group: "SandboxGroupStatus | None" = None,
        status_code: int | None = None,
        body: object | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> None:
        super().__init__(
            message, status_code=status_code, body=body, headers=headers,
        )
        self.group = group


class SandboxGroupUnavailableError(SandboxGroupError):
    """The gateway does not create groups; create the sandboxes one by one.

    A gateway in ranked placement answers 501
    ``sandbox_group_create_unavailable``; a gateway without the route answers
    404 or 405. Nothing was created.
    """


def sandbox_auth_headers(api_token: str | None) -> dict[str, str]:
    token = (api_token or "").strip()
    return {SANDBOX_TOKEN_HEADER: token} if token else {}


class _DataclassPayload:
    def to_dict(self) -> JsonObject:
        return {
            key: list(value) if isinstance(value, tuple) else value
            for key, value in asdict(self).items()
        }


@dataclass(frozen=True)
class SandboxSecuritySpec(_DataclassPayload):
    user: str | None = "1000:1000"
    cap_drop: tuple[str, ...] = ("ALL",)
    cap_add: tuple[str, ...] = ()
    no_new_privileges: bool = True
    pids_limit: int | None = 256
    read_only_rootfs: bool = False
    init: bool = True


@dataclass(frozen=True)
class SandboxFilesystemSpec(_DataclassPayload):
    enforce_disk_quota: bool = False
    workspace_path: str = "/workspace"
    tmpfs_mb: int = 64
    run_tmpfs_mb: int = 16


@dataclass(frozen=True)
class SandboxLinuxHostSpec(_DataclassPayload):
    enable_cron: bool = False
    enable_sshd: bool = False
    keep_alive: bool = True
    writable_paths: tuple[str, ...] = DEFAULT_LINUX_HOST_WRITABLE_PATHS


@dataclass(frozen=True)
class SandboxSshSpec(_DataclassPayload):
    enabled: bool = False
    user: str = "root"
    host: str = "127.0.0.1"
    host_port: int | None = None
    container_port: int = 22
    authorized_keys: tuple[str, ...] = ()


@dataclass(frozen=True)
class SandboxSshTarget:
    sandbox_id: str
    user: str
    host: str
    port: int
    command: str

    @classmethod
    def from_payload(cls, sandbox_id: str, payload: JsonObject) -> "SandboxSshTarget":
        ssh = payload.get("ssh")
        response_sandbox_id = payload.get("sandbox_id")
        if not isinstance(ssh, dict) or response_sandbox_id != sandbox_id:
            raise SandboxApiError(
                "gateway returned an invalid SSH payload", body=payload
            )
        host = ssh.get("host")
        port = ssh.get("port")
        user = ssh.get("user") or "root"
        if not isinstance(host, str) or not isinstance(port, int):
            raise SandboxApiError(
                "gateway SSH payload is missing host/port", body=payload
            )
        return cls(
            sandbox_id=sandbox_id,
            user=str(user),
            host=host,
            port=port,
            command=str(ssh.get("command") or f"ssh -p {port} {user}@{host}"),
        )


@dataclass(frozen=True)
class SandboxDedicatedAllocation:
    """Dedicated CPU and memory reservation assigned by the worker."""

    cpus: tuple[int, ...]
    cpuset: str
    memory_mb: int

    @classmethod
    def from_payload(cls, raw: object) -> "SandboxDedicatedAllocation | None":
        if not isinstance(raw, dict):
            return None
        cpus_raw = raw.get("cpus")
        cpuset = raw.get("cpuset")
        memory_mb = raw.get("memory_mb")
        if (
            not isinstance(cpus_raw, list)
            or not cpus_raw
            or not all(type(cpu) is int and cpu >= 0 for cpu in cpus_raw)
            or not isinstance(cpuset, str)
            or not cpuset
            or type(memory_mb) is not int
            or memory_mb <= 0
        ):
            return None
        return cls(cpus=tuple(cpus_raw), cpuset=cpuset, memory_mb=memory_mb)


@dataclass(frozen=True)
class SandboxSpec:
    id: str
    image: "Image"
    command: Sequence[str] = ()
    env: Mapping[str, str] = field(default_factory=dict)
    working_dir: str | None = None
    memory_mb: int | None = None
    cpus: float | None = None
    disk_mb: int | None = None
    # Production sandbox nodes use the isolated bridge/NAT runtime. Default
    # SDK-created sandboxes to that usable path; callers that intentionally
    # target a no-network node can still request "none" explicitly.
    network: str = "bridge"
    network_policy: SandboxNetworkPolicy = field(
        default_factory=SandboxNetworkPolicy, kw_only=True
    )
    ttl_seconds: int | None = None
    ssh: SandboxSshSpec = SandboxSshSpec()
    security: SandboxSecuritySpec | None = SandboxSecuritySpec()
    filesystem: SandboxFilesystemSpec | None = SandboxFilesystemSpec()
    labels: Mapping[str, str] = field(default_factory=dict)
    parkable: bool = False
    managed_process: bool = False
    profile: SandboxProfile = "container"
    linux_host: SandboxLinuxHostSpec = SandboxLinuxHostSpec()
    # Read-only toolkits under /opt/ucloud/toolkits/<name>, stacked on the image
    # by the gateway: "name:tag" or "name@sha256:<root>" (at most 4).
    toolkits: Sequence[str] = ()
    resource_class: SandboxResourceClass = "shared"

    def __post_init__(self) -> None:
        if isinstance(self.toolkits, str):
            raise TypeError("toolkits must be a sequence of toolkit references")
        if self.resource_class not in SANDBOX_RESOURCE_CLASSES:
            raise ValueError(
                "resource_class must be one of: "
                + ", ".join(sorted(SANDBOX_RESOURCE_CLASSES))
            )
        if not isinstance(self.network_policy, SandboxNetworkPolicy):
            raise TypeError("network_policy must be a SandboxNetworkPolicy")
        if self.profile not in SANDBOX_PROFILES:
            raise ValueError(
                "profile must be one of: " + ", ".join(sorted(SANDBOX_PROFILES))
            )
        if not isinstance(self.ssh, SandboxSshSpec):
            raise TypeError("ssh must be a SandboxSshSpec")
        if self.network_policy.egress == "relay" and (
            self.network != "bridge" or self.ssh.enabled
        ):
            raise ValueError(
                "relay egress requires bridge networking without inbound SSH"
            )
        if not isinstance(self.linux_host, SandboxLinuxHostSpec):
            raise TypeError("linux_host must be a SandboxLinuxHostSpec")
        for name, value, expected in (
            ("security", self.security, SandboxSecuritySpec),
            ("filesystem", self.filesystem, SandboxFilesystemSpec),
        ):
            if value is not None and not isinstance(value, expected):
                raise TypeError(f"{name} must be a {expected.__name__} or None")

    def to_dict(self) -> JsonObject:
        if self.managed_process and not self.parkable:
            raise ValueError("managed_process requires parkable=True")
        if self.managed_process and self.command:
            raise ValueError("managed_process sandboxes are started with start_job()")
        if self.managed_process and self.profile != "container":
            raise ValueError("managed_process currently requires profile='container'")
        if self.resource_class == "dedicated":
            if (
                self.cpus is None
                or isinstance(self.cpus, bool)
                or self.cpus < 1
                or not float(self.cpus).is_integer()
            ):
                raise ValueError(
                    "dedicated sandboxes require cpus to be a positive whole number"
                )
            if (
                self.memory_mb is None
                or isinstance(self.memory_mb, bool)
                or self.memory_mb <= 0
            ):
                raise ValueError("dedicated sandboxes require explicit positive memory_mb")
            if self.parkable:
                raise ValueError("dedicated sandboxes cannot be parkable")
        payload = dict(vars(self))
        payload.update(
            image=_image_reference(self.image),
            command=[str(item) for item in self.command],
            env=dict(self.env),
            ssh=self.ssh.to_dict(),
            security=self.security.to_dict() if self.security is not None else None,
            filesystem=(
                self.filesystem.to_dict() if self.filesystem is not None else None
            ),
            linux_host=self.linux_host.to_dict(),
            labels=dict(self.labels),
        )
        if self.network_policy.egress == "direct":
            payload.pop("network_policy")
        else:
            payload["network_policy"] = self.network_policy.to_dict()
        if not self.parkable:
            payload.pop("parkable")
        if not self.managed_process:
            payload.pop("managed_process")
        if self.toolkits:
            payload["toolkits"] = [str(item) for item in self.toolkits]
        else:
            payload.pop("toolkits")  # Requests without toolkits are unchanged.
        if self.resource_class == "shared":
            payload.pop("resource_class")  # Shared requests keep their exact wire shape.
        return payload

    @classmethod
    def benchmark(
        cls,
        *,
        id: str,
        image: "Image",
        command: Sequence[str] = (),
        env: Mapping[str, str] | None = None,
        working_dir: str | None = None,
        memory_mb: int | None = None,
        cpus: float | None = None,
        disk_mb: int | None = None,
        network: str = "bridge",
        network_policy: SandboxNetworkPolicy = SandboxNetworkPolicy(),
        ttl_seconds: int | None = None,
        ssh: SandboxSshSpec | None = None,
        linux_host: SandboxLinuxHostSpec | None = None,
        labels: Mapping[str, str] | None = None,
        resource_class: SandboxResourceClass = "shared",
    ) -> "SandboxSpec":
        """Build a VM-like benchmark sandbox with the gateway's host defaults."""

        return cls(
            id=id,
            image=image,
            profile="linux_host",
            command=command,
            env=dict(env or {}),
            working_dir=working_dir,
            memory_mb=memory_mb,
            cpus=cpus,
            disk_mb=disk_mb,
            network=network,
            network_policy=network_policy,
            ttl_seconds=ttl_seconds,
            ssh=ssh or SandboxSshSpec(),
            security=None,
            filesystem=None,
            linux_host=linux_host or SandboxLinuxHostSpec(),
            labels=dict(labels or {}),
            resource_class=resource_class,
        )


@dataclass(frozen=True)
class _ImageBuildSpec:
    id: str
    context_path: str
    tag: str | None = None
    dockerfile: str = "Dockerfile"
    push: bool = False
    build_args: Mapping[str, str] = field(default_factory=dict)
    labels: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class Image:
    reference: str
    name: str | None = None
    tag: str | None = None
    build_spec: _ImageBuildSpec | None = None

    @classmethod
    def from_registry(cls, tag: str) -> "Image":
        tag = _non_empty_string("tag", tag)
        return cls(reference=tag, tag=tag)

    @classmethod
    def from_name(cls, name: str) -> "Image":
        name = _non_empty_string("name", name)
        return cls(reference=name, name=name)

    @classmethod
    def from_dockerfile(
        cls,
        *,
        name: str,
        tag: str | None = None,
        context_path: str | Path,
        dockerfile: str = "Dockerfile",
        push: bool = True,
        build_args: Mapping[str, str] | None = None,
        labels: Mapping[str, str] | None = None,
    ) -> "Image":
        name = _non_empty_string("name", name)
        if tag is not None:
            tag = _non_empty_string("tag", tag)
        build_spec = _ImageBuildSpec(
            id=name,
            context_path=str(context_path),
            tag=tag,
            dockerfile=dockerfile,
            push=push,
            build_args=dict(build_args or {}),
            labels=dict(labels or {}),
        )
        return cls(reference=name, name=name, tag=tag, build_spec=build_spec)

    def to_build_spec(self) -> _ImageBuildSpec:
        if self.build_spec is None:
            raise TypeError(
                "image does not include build metadata; use Image.from_dockerfile() "
                "before calling build_image()"
            )
        return self.build_spec


IMAGE_RECIPE_RETENTIONS = ("pinned", "cached")
IMAGE_RECIPE_BATCH = 1000  # The gateway's limit per registration or ensure request.
IMAGE_STATES_SETTLED = frozenset({"ready", "failed", "unknown"})


@dataclass(frozen=True)
class ImageRecipe:
    """A name a trainer will ask for, and the Dockerfile build that makes it.

    Registered with ``register_image_recipes``; ``ensure_images`` then builds
    the missing ones, and a sandbox created with ``image=name`` waits for (or
    starts) its build. ``retention``: ``"pinned"`` keeps the built image (a
    corpus built ahead); ``"cached"`` lets it age out and be rebuilt on demand.
    """

    name: str
    context_path: str | Path
    dockerfile: str = "Dockerfile"
    build_args: Mapping[str, str] = field(default_factory=dict)
    retention: str = "cached"

    def __post_init__(self) -> None:
        _non_empty_string("name", self.name)
        if self.retention not in IMAGE_RECIPE_RETENTIONS:
            raise ValueError(f"retention must be one of {IMAGE_RECIPE_RETENTIONS}")

    def _image(self) -> Image:
        return Image.from_dockerfile(name=self.name, context_path=self.context_path, dockerfile=self.dockerfile,
                                     build_args=self.build_args)

    def _registration(self, payload: JsonObject) -> JsonObject:
        return {"name": self.name, "context_archive_digest": payload["context_archive_digest"],
                "context_archive_size": payload["context_archive_size"], "dockerfile": self.dockerfile,
                "build_args": dict(self.build_args), "retention": self.retention}


@dataclass(frozen=True)
class SandboxExecResult:
    session_id: str
    status: str
    exit_code: int | None
    stdout: str
    stderr: str
    events: tuple[JsonObject, ...]
    session: JsonObject

    @property
    def success(self) -> bool:
        return self.exit_code == 0 and self.status == "exited"


@dataclass(frozen=True)
class SandboxJobRecord:
    sandbox_id: str
    sandbox_generation: int
    job_id: str
    spec_sha256: str
    state: str
    pid: int = 0
    started_at: str = ""
    completed_at: str = ""
    exit_code: int | None = None
    signal: int = 0
    stdout_bytes: int = 0
    stderr_bytes: int = 0
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    sequence: int = 0
    updated_at: str = ""
    # "<sequence>.<stdout_bytes>.<stderr_bytes>": the server's value, or the
    # same computed locally when an older gateway does not send one. Pass it as
    # get_job(after=...) to wait for the record to change.
    cursor: str = ""
    # Whether the server sent the cursor. Gateways that do (0.9.72 and later)
    # hold reads that ask to wait; older ones answer at once.
    cursor_from_server: bool = field(default=False, compare=False)
    # Seconds from the answer's Retry-After (a parked sandbox), else None.
    retry_after: float | None = field(default=None, compare=False)

    def __post_init__(self) -> None:
        if not self.cursor:
            object.__setattr__(
                self,
                "cursor",
                f"{self.sequence}.{self.stdout_bytes}.{self.stderr_bytes}",
            )

    @classmethod
    def from_payload(cls, payload: object) -> "SandboxJobRecord":
        if not isinstance(payload, dict):
            raise SandboxApiError(
                "gateway returned an invalid job payload", body=payload
            )
        try:
            record = cls(
                sandbox_id=str(payload["sandbox_id"]),
                sandbox_generation=int(payload["sandbox_generation"]),
                job_id=str(payload["job_id"]),
                spec_sha256=str(payload["spec_sha256"]),
                state=str(payload["state"]),
                pid=max(0, int(payload.get("pid") or 0)),
                started_at=str(payload.get("started_at") or ""),
                completed_at=str(payload.get("completed_at") or ""),
                exit_code=(
                    int(payload["exit_code"])
                    if payload.get("exit_code") is not None
                    else None
                ),
                signal=max(0, int(payload.get("signal") or 0)),
                stdout_bytes=max(0, int(payload.get("stdout_bytes") or 0)),
                stderr_bytes=max(0, int(payload.get("stderr_bytes") or 0)),
                stdout_truncated=bool(payload.get("stdout_truncated", False)),
                stderr_truncated=bool(payload.get("stderr_truncated", False)),
                sequence=max(0, int(payload.get("sequence") or 0)),
                updated_at=str(payload.get("updated_at") or ""),
                cursor=_server_job_cursor(payload),
                cursor_from_server=bool(_server_job_cursor(payload)),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise SandboxApiError(
                "gateway returned an invalid job payload",
                body=payload,
            ) from exc
        if (
            not record.sandbox_id
            or record.sandbox_generation < 1
            or not record.job_id
            or record.state not in {"starting", "running", *TERMINAL_JOB_STATES}
        ):
            raise SandboxApiError(
                "gateway returned an invalid job payload", body=payload
            )
        return record

    @property
    def terminal(self) -> bool:
        return self.state in TERMINAL_JOB_STATES

    @property
    def success(self) -> bool:
        return self.state == "exited" and self.exit_code == 0



@dataclass(frozen=True)
class SandboxJobLogChunk:
    stream: str
    offset: int
    next_offset: int
    data: bytes
    eof: bool
    # The job's record as of this read; None from gateways older than 0.9.72.
    job: SandboxJobRecord | None = None
    # Seconds from the answer's Retry-After (a parked sandbox), else None.
    retry_after: float | None = field(default=None, compare=False)

    @classmethod
    def from_payload(cls, payload: object) -> "SandboxJobLogChunk":
        if not isinstance(payload, dict):
            raise SandboxApiError(
                "gateway returned an invalid job log payload", body=payload
            )
        try:
            stream = str(payload["stream"])
            offset = int(payload["offset"])
            next_offset = int(payload["next_offset"])
            data = base64.b64decode(str(payload.get("data") or ""), validate=True)
        except (KeyError, TypeError, ValueError) as exc:
            raise SandboxApiError(
                "gateway returned an invalid job log payload",
                body=payload,
            ) from exc
        if (
            stream not in {"stdout", "stderr"}
            or offset < 0
            or next_offset != offset + len(data)
        ):
            raise SandboxApiError(
                "gateway returned an invalid job log payload", body=payload
            )
        job = payload.get("job")
        return cls(
            stream=stream,
            offset=offset,
            next_offset=next_offset,
            data=data,
            eof=bool(payload.get("eof", False)),
            job=None if job is None else SandboxJobRecord.from_payload(job),
        )


@dataclass(frozen=True)
class SandboxGroupMember:
    id: str
    status: str
    generation: int | None = None
    node_id: str | None = None
    error_code: str | None = None
    # The sandbox record, only in the answer that created the member.
    record: JsonObject = field(default_factory=dict)
    payload: JsonObject = field(default_factory=dict)

    @property
    def placed(self) -> bool:
        return self.status not in SANDBOX_GROUP_UNPLACED_STATES

    @property
    def dedicated(self) -> SandboxDedicatedAllocation | None:
        return SandboxDedicatedAllocation.from_payload(self.record.get("dedicated"))


@dataclass(frozen=True)
class SandboxGroupStatus:
    id: str
    count: int
    state: str
    members: tuple[SandboxGroupMember, ...]
    payload: JsonObject = field(default_factory=dict)

    @property
    def counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for member in self.members:
            counts[member.status] = counts.get(member.status, 0) + 1
        return counts

    @property
    def complete(self) -> bool:
        return all(
            member.placed or member.status == "deleted" for member in self.members
        )

    @classmethod
    def from_payload(cls, payload: object) -> "SandboxGroupStatus":
        group = payload.get("group") if isinstance(payload, dict) else None
        members = payload.get("sandboxes") if isinstance(payload, dict) else None
        if not isinstance(group, dict) or not isinstance(members, list):
            raise SandboxApiError(
                "gateway returned an invalid sandbox group payload", body=payload
            )
        parsed = []
        for item in members:
            if (
                not isinstance(item, dict)
                or not isinstance(item.get("id"), str)
                or not item["id"]
                or not isinstance(item.get("status"), str)
            ):
                raise SandboxApiError(
                    "gateway returned an invalid sandbox group member", body=payload
                )
            generation = item.get("generation")
            record = item.get("sandbox")
            parsed.append(
                SandboxGroupMember(
                    id=item["id"],
                    status=item["status"],
                    generation=(
                        generation
                        if isinstance(generation, int)
                        and not isinstance(generation, bool)
                        else None
                    ),
                    node_id=(
                        item["node_id"]
                        if isinstance(item.get("node_id"), str)
                        else None
                    ),
                    error_code=(
                        item["error_code"]
                        if isinstance(item.get("error_code"), str)
                        and item["error_code"]
                        else None
                    ),
                    record=record if isinstance(record, dict) else {},
                    payload=item,
                )
            )
        count = group.get("count")
        return cls(
            id=str(group.get("id") or ""),
            count=count if isinstance(count, int) else len(parsed),
            state=str(group.get("state") or ""),
            members=tuple(parsed),
            payload=payload,
        )


class _SandboxGroupCreate:
    """One group create: the identical request repeated until every member is
    placed, as the gateway asks, within one deadline."""

    def __init__(
        self,
        group_id: str,
        spec: SandboxSpec,
        count: int,
        placement: str,
        timeout_seconds: float,
        on_progress: Callable[[SandboxGroupStatus], object] | None,
    ) -> None:
        self.payload = _sandbox_group_payload(group_id, spec, count, placement)
        self.headers = _image_reference_headers(spec.image)
        self.timeout = timeout_seconds
        self.deadline = _deadline(timeout_seconds)
        self.on_progress = on_progress
        self.attempt = 0
        # A member's record arrives only in the answer that created it.
        self.records: dict[str, JsonObject] = {}
        self.last: SandboxGroupStatus | None = None

    def request_timeout(self) -> float:
        return _request_timeout_seconds(
            _required_remaining_seconds(self.deadline), self.timeout
        )

    def accept(self, payload: object) -> SandboxGroupStatus:
        status = SandboxGroupStatus.from_payload(payload)
        for member in status.members:
            if member.record:
                self.records[member.id] = member.record
        self.last = status
        if self.on_progress is not None:
            self.on_progress(status)
        return status

    def retry_delay(self, exc: SandboxApiError) -> float | None:
        """Raise unless the identical request may be repeated; else the delay.

        A repeat places only unplaced members, so a group is retried exactly
        as a stable-id single create is.
        """
        if exc.status_code in {404, 405, 501}:
            raise SandboxGroupUnavailableError(
                str(exc), status_code=exc.status_code, body=exc.body,
                headers=exc.headers,
            ) from exc
        group = None
        if isinstance(exc.body, dict) and "sandboxes" in exc.body:
            group = self.accept(exc.body)
        if exc.status_code is None or not _should_retry_ucloud_unavailable(
            exc.status_code, exc.body, self.attempt, method="POST",
            path="/v1/sandboxes", max_attempts=UCLOUD_CREATE_RETRY_ATTEMPTS,
        ):
            raise self.error(exc, group=group) from exc
        delay = _ucloud_unavailable_retry_delay(
            self.attempt, exc.headers, method="POST", path="/v1/sandboxes",
        )
        remaining = _remaining_seconds(self.deadline)
        if remaining is not None and remaining <= delay:
            raise self.error(
                _retry_budget_exhausted(exc, self.attempt + 1), group=group,
            ) from exc
        self.attempt += 1
        return delay

    def error(
        self, exc: SandboxApiError, *, group: SandboxGroupStatus | None,
    ) -> SandboxGroupError:
        return SandboxGroupError(
            str(exc), group=group or self.last, status_code=exc.status_code,
            body=exc.body, headers=exc.headers,
        )

    def handles(self, status: SandboxGroupStatus, make: Callable[..., Any]) -> list:
        if not status.complete:
            raise SandboxGroupError(
                "gateway answered a group create with unplaced members",
                group=status, body=status.payload,
            )
        return [
            make(member.id, self.records.get(member.id, {}), status.payload)
            for member in status.members
            if member.status != "deleted"
        ]


class _DirectSandboxOperations:
    def health(self) -> JsonObject:
        return self._request_json("GET", "/healthz")

    def heartbeat(self) -> JsonObject:
        return self._request_json("GET", "/v1/heartbeat")

    def list_prepared_capacity(self) -> JsonObject:
        return self._request_json("GET", "/v1/capacity/prepare")

    def prepare_capacity(
        self,
        *,
        count: int,
        cpus: float | None = None,
        memory_mb: int | None = None,
        disk_mb: int | None = None,
        image: Image | None = None,
        parkable: bool = False,
        ttl_seconds: int = 900,
        prepare_id: str | None = None,
    ) -> JsonObject:
        return self._request_json(
            "POST",
            "/v1/capacity/prepare",
            payload=_prepare_capacity_payload(
                count=count,
                cpus=cpus,
                memory_mb=memory_mb,
                disk_mb=disk_mb,
                image=image,
                parkable=parkable,
                ttl_seconds=ttl_seconds,
                prepare_id=prepare_id,
            ),
            extra_headers=_image_reference_headers(
                image,
                pull_reference=True,
            ),
        )

    def delete_prepared_capacity(self, prepare_id: str) -> JsonObject:
        return self._request_json(
            "DELETE",
            f"/v1/capacity/prepare/{_quote_segment(prepare_id)}",
        )

    def list_prepared_builders(self) -> JsonObject:
        return self._request_json("GET", "/v1/builders/prepare")

    def prepare_builder(
        self,
        *,
        count: int = 1,
        ttl_seconds: int = 900,
        prepare_id: str | None = None,
    ) -> JsonObject:
        return self._request_json(
            "POST",
            "/v1/builders/prepare",
            payload=_prepare_builder_payload(
                count=count,
                ttl_seconds=ttl_seconds,
                prepare_id=prepare_id,
            ),
        )

    def delete_prepared_builder(self, prepare_id: str) -> JsonObject:
        return self._request_json(
            "DELETE",
            f"/v1/builders/prepare/{_quote_segment(prepare_id)}",
        )

    def delete_sandbox(self, sandbox_id: str) -> JsonObject:
        return self._request_json(
            "DELETE", f"/v1/sandboxes/{_quote_segment(sandbox_id)}"
        )

    def delete_sandbox_group(
        self,
        group_id: str,
        *,
        request_timeout_seconds: float | None = None,
    ) -> JsonObject:
        """Refuse the group new members, then delete each of its members."""
        return self._request_json(
            "DELETE",
            _sandbox_group_path(group_id),
            timeout_seconds=request_timeout_seconds,
        )

    def upload_file(
        self,
        sandbox_id: str,
        container_path: str,
        content: bytes | str,
    ) -> JsonObject:
        body = _bytes_payload(content)
        return self._finish_file_upload(
            self._request_json(
                "PUT",
                _file_path(sandbox_id, container_path),
                body=body,
                content_type="application/octet-stream",
            ),
            sandbox_id=sandbox_id,
            container_path=container_path,
            expected_size=len(body),
        )

    def upload_file_from_path(
        self,
        sandbox_id: str,
        local_path: str | Path,
        container_path: str,
    ) -> JsonObject:
        return self.upload_file(
            sandbox_id,
            container_path,
            _read_file_bytes(Path(local_path), limit=MAX_FILE_BODY_BYTES),
        )

    def download_file(self, sandbox_id: str, container_path: str) -> bytes:
        return self._request_bytes("GET", _file_path(sandbox_id, container_path))

    def get_exec_session(self, session_id: str) -> JsonObject:
        return self._request_json("GET", f"/v1/exec/{_quote_segment(session_id)}")

    def read_exec_events(
        self,
        session_id: str,
        *,
        after: int = 0,
        limit: int = 100,
        wait_seconds: float = 0.0,
    ) -> JsonObject:
        return self._request_json(
            "GET",
            _exec_events_path(session_id, after, limit, wait_seconds),
        )

    def write_exec_stdin(
        self,
        session_id: str,
        data: str | bytes | bytearray | memoryview,
        *,
        eof: bool = False,
    ) -> JsonObject:
        path = f"/v1/exec/{_quote_segment(session_id)}/stdin"
        text, raw = _stdin_content(data)
        if text is not None:
            return self._request_json(
                "POST",
                path,
                payload={"data": text, "eof": eof},
            )
        if eof:
            path += "?eof=1"
        return self._request_json(
            "POST",
            path,
            body=raw,
            content_type="application/octet-stream",
        )

    def close_exec_stdin(self, session_id: str) -> JsonObject:
        return self._request_json(
            "POST", f"/v1/exec/{_quote_segment(session_id)}/close-stdin"
        )

    def signal_exec(self, session_id: str, signal: int) -> JsonObject:
        return self._request_json(
            "POST",
            f"/v1/exec/{_quote_segment(session_id)}/signal",
            payload={"signal": _process_signal(signal)},
        )

    def pull_image(
        self,
        image: Image,
        *,
        image_id: str | None = None,
        count: int = 1,
        cpus: float | None = None,
        memory_mb: int | None = None,
        disk_mb: int | None = None,
        sandbox_nodes_only: bool = True,
    ) -> JsonObject:
        payload = _image_pull_payload(
            image,
            image_id=image_id,
            count=count,
            cpus=cpus,
            memory_mb=memory_mb,
            disk_mb=disk_mb,
            sandbox_nodes_only=sandbox_nodes_only,
        )
        return self._request_json(
            "POST",
            "/v1/images/pull",
            payload=payload,
            extra_headers=_image_reference_headers(image, pull_reference=True),
        )


@dataclass
class SandboxHandle:
    client: "SandboxClient"
    id: str
    record: JsonObject = field(default_factory=dict)
    create_response: JsonObject = field(default_factory=dict)

    @property
    def dedicated(self) -> SandboxDedicatedAllocation | None:
        return SandboxDedicatedAllocation.from_payload(self.record.get("dedicated"))

    def delete(self) -> JsonObject:
        return self.client.delete_sandbox(self.id)

    def start_exec(
        self,
        command: str | Sequence[str],
        *,
        env: Mapping[str, str] | None = None,
        working_dir: str | None = None,
        stdin: bool = False,
        tty: bool = False,
    ) -> "ExecHandle":
        return self.client.start_exec(
            self.id,
            command,
            env=env,
            working_dir=working_dir,
            stdin=stdin,
            tty=tty,
        )

    def start_job(
        self,
        command: str | Sequence[str],
        *,
        job_id: str | None = None,
        env: Mapping[str, str] | None = None,
        working_dir: str | None = None,
        max_stdout_bytes: int | None = None,
        max_stderr_bytes: int | None = None,
    ) -> "JobHandle":
        return self.client.start_job(
            self.id,
            command,
            job_id=job_id,
            env=env,
            working_dir=working_dir,
            max_stdout_bytes=max_stdout_bytes,
            max_stderr_bytes=max_stderr_bytes,
        )

    def start_agent(
        self,
        command: str | Sequence[str],
        *,
        job_id: str | None = None,
        env: Mapping[str, str] | None = None,
        working_dir: str | None = None,
        max_stdout_bytes: int | None = None,
        max_stderr_bytes: int | None = None,
    ) -> "JobHandle":
        require_agent_sandbox_record(self.record)
        return self.client.start_agent(
            self.id,
            command,
            job_id=job_id,
            env=env,
            working_dir=working_dir,
            max_stdout_bytes=max_stdout_bytes,
            max_stderr_bytes=max_stderr_bytes,
        )

    def exec(
        self,
        command: str | Sequence[str],
        *,
        input: str | bytes | None = None,
        env: Mapping[str, str] | None = None,
        working_dir: str | None = None,
        timeout_seconds: float | None = None,
        tty: bool = False,
    ) -> SandboxExecResult:
        return self.client.exec(
            self.id,
            command,
            input=input,
            env=env,
            working_dir=working_dir,
            timeout_seconds=timeout_seconds,
            tty=tty,
        )

    def ssh(self) -> SandboxSshTarget:
        return SandboxSshTarget.from_payload(
            self.id,
            self.client._request_json(
                "GET", f"/v1/sandboxes/{_quote_segment(self.id)}/ssh"
            ),
        )

    def upload_file(self, container_path: str, content: bytes | str) -> JsonObject:
        return self.client.upload_file(self.id, container_path, content)

    def upload_files(
        self,
        files: Mapping[str, bytes | str],
        *,
        base_dir: str = "/",
        mode: int = 0o600,
    ) -> JsonObject:
        """Write many files with one archive request; see SandboxClient.upload_files."""
        return self.client.upload_files(self.id, files, base_dir=base_dir, mode=mode)

    def upload_file_from_path(
        self,
        local_path: str | Path,
        container_path: str,
    ) -> JsonObject:
        return self.client.upload_file_from_path(self.id, local_path, container_path)

    def download_file(self, container_path: str) -> bytes:
        return self.client.download_file(self.id, container_path)


class _ExecState:
    session_id: str
    session: JsonObject
    last_sequence: int
    _initial_payload: JsonObject | None

    def _take_initial_payload(self) -> JsonObject | None:
        payload = self._initial_payload
        self._initial_payload = None
        return payload

    def _accept_session(self, payload: JsonObject) -> None:
        session = payload.get("session")
        if isinstance(session, dict):
            self.session = session

    def _accept_events(self, payload: JsonObject) -> list[JsonObject]:
        events = _exec_event_payloads(self.session_id, payload.get("events"))
        for event in events:
            self.last_sequence = _next_exec_sequence(
                self.session_id,
                self.last_sequence,
                event,
            )
        self._accept_session(payload)
        return events

    def _result(self, events: list[JsonObject]) -> SandboxExecResult:
        return _exec_result(self.session_id, self.session, events)

    def _events_drained(self, events: list[JsonObject]) -> bool:
        if self.session.get("status") not in TERMINAL_EXEC_STATUSES:
            return False
        final = self.session.get("final_sequence")
        if type(final) is int and final >= 0:
            return self.last_sequence >= final
        # Older servers, or streams still held by a descendant, require the
        # existing empty-read confirmation. A terminal status alone does not
        # establish that paginated output has all arrived.
        return not events


@dataclass
class _ImageBuildWait:
    build_id: str
    deadline: float | None
    build: JsonObject | None = None
    last_seen: tuple[object, object, object] | None = None
    consecutive_poll_failures: int = 0

    def request_timeout(self, default_timeout: float) -> float:
        remaining = self._remaining()
        return _request_timeout_seconds(remaining, default_timeout)

    def accept(
        self,
        build: JsonObject,
        on_status: Callable[[JsonObject], object] | None,
    ) -> bool:
        self.build = build
        self.consecutive_poll_failures = 0
        seen = (
            build.get("status"),
            build.get("updated_at"),
            len(str(build.get("log_tail") or "")),
        )
        if on_status is not None and seen != self.last_seen:
            on_status(build)
        self.last_seen = seen
        return build.get("status") in {"succeeded", "failed"}

    def retry_delay(self, exc: BaseException) -> float | None:
        # Only the read-only status observation is replayed, never submission.
        if isinstance(exc, SandboxApiError):
            transient = exc.status_code in {408, 429, 500, 502, 503, 504} or (
                exc.status_code is None and isinstance(exc.__cause__, OSError)
            )
            if not transient or exc.retryable is False:
                return None
        self.consecutive_poll_failures += 1
        if self.deadline is None and self.consecutive_poll_failures > 6:
            return None
        remaining = self._remaining()
        delay = min(5.0, 0.5 * 2 ** min(self.consecutive_poll_failures - 1, 4))
        if isinstance(exc, SandboxApiError) and exc.retry_after_seconds is not None:
            delay = max(delay, exc.retry_after_seconds)
        delay *= 1.0 + random.random() * 0.2
        return delay if remaining is None else min(delay, remaining)

    def delay(self, poll_interval: float) -> float:
        remaining = self._remaining()
        return (
            max(0.1, poll_interval)
            if remaining is None
            else min(max(0.1, poll_interval), remaining)
        )

    def _remaining(self) -> float | None:
        remaining = _remaining_seconds(self.deadline)
        if remaining is not None and remaining <= 0:
            raise TimeoutError(_image_build_timeout_message(self.build_id, self.build))
        return remaining


@dataclass
class ExecHandle(_ExecState):
    client: "SandboxClient"
    session_id: str
    sandbox_id: str
    session: JsonObject = field(default_factory=dict)
    last_sequence: int = 0
    _initial_payload: JsonObject | None = field(default=None, repr=False)

    def get(self) -> JsonObject:
        payload = self.client.get_exec_session(self.session_id)
        self._accept_session(payload)
        return payload

    def write_stdin(
        self,
        data: str | bytes | bytearray | memoryview,
        *,
        eof: bool = False,
    ) -> JsonObject:
        return self.client.write_exec_stdin(self.session_id, data, eof=eof)

    def close_stdin(self) -> JsonObject:
        return self.client.close_exec_stdin(self.session_id)

    def signal(self, signal: int) -> JsonObject:
        return self.client.signal_exec(self.session_id, signal)

    def terminate(self) -> JsonObject:
        return self.signal(15)

    def kill(self) -> JsonObject:
        return self.signal(9)

    def events(
        self,
        *,
        wait_seconds: float | None = None,
        limit: int = 100,
    ) -> Iterator[JsonObject]:
        resolved_wait_seconds = _exec_event_wait_seconds(self.client, wait_seconds)
        while True:
            payload = self._take_initial_payload()
            if payload is None:
                payload = self.client.read_exec_events(
                    self.session_id,
                    after=self.last_sequence,
                    limit=limit,
                    wait_seconds=resolved_wait_seconds,
                )
            events = self._accept_events(payload)
            for event in events:
                yield event
            if self._events_drained(events):
                return

    def wait(
        self,
        *,
        timeout_seconds: float | None = None,
        poll_wait_seconds: float | None = None,
        settle_seconds: float = 0.2,
    ) -> SandboxExecResult:
        events: list[JsonObject] = []
        deadline = _deadline(timeout_seconds)
        terminal_seen = False
        resolved_poll_wait = _exec_event_wait_seconds(
            self.client,
            poll_wait_seconds,
        )
        while True:
            if deadline is not None and time.monotonic() >= deadline:
                raise TimeoutError(f"exec session timed out: {self.session_id}")
            wait_seconds = settle_seconds if terminal_seen else resolved_poll_wait
            if deadline is not None:
                wait_seconds = min(wait_seconds, max(0.0, deadline - time.monotonic()))
            payload = self._take_initial_payload()
            if payload is None:
                payload = self.client.read_exec_events(
                    self.session_id,
                    after=self.last_sequence,
                    limit=100,
                    wait_seconds=wait_seconds,
                )
            new_events = self._accept_events(payload)
            events.extend(new_events)
            if self.session.get("status") in TERMINAL_EXEC_STATUSES:
                terminal_seen = True
                if self._events_drained(new_events):
                    return self._result(events)


@dataclass
class JobHandle:
    client: "SandboxClient"
    sandbox_id: str
    job_id: str
    record: SandboxJobRecord

    def refresh(self) -> SandboxJobRecord:
        self.record = self.client.get_job(self.sandbox_id, self.job_id)
        return self.record

    def wait(
        self,
        *,
        timeout_seconds: float | None = None,
        poll_seconds: float = 1.0,
    ) -> SandboxJobRecord:
        """Wait for the job to end. Each status read is held by the server
        until the record changes; a parked sandbox's ``Retry-After`` is
        followed, and gateways that answer at once are polled every
        ``poll_seconds``."""
        deadline = _deadline(timeout_seconds)
        after = self.record.cursor
        while True:
            requested = _job_wait_request_seconds(deadline)
            started = time.monotonic()
            record = self.client.get_job(
                self.sandbox_id, self.job_id, wait_seconds=requested, after=after
            )
            elapsed = time.monotonic() - started
            self.record = record
            if record.terminal:
                return record
            if deadline is not None and time.monotonic() >= deadline:
                raise TimeoutError(f"sandbox job timed out: {self.job_id}")
            delay = job_read_delay(
                record,
                requested_seconds=requested,
                elapsed_seconds=elapsed,
                poll_seconds=poll_seconds,
                after=after,
            ) or 0.0
            after = record.cursor
            if deadline is not None:
                delay = min(delay, max(0.0, deadline - time.monotonic()))
            if delay > 0:
                time.sleep(delay)

    def logs(
        self,
        stream: str = "stdout",
        *,
        offset: int = 0,
        limit: int = 1024 * 1024,
    ) -> SandboxJobLogChunk:
        return self.client.read_job_logs(
            self.sandbox_id,
            self.job_id,
            stream=stream,
            offset=offset,
            limit=limit,
        )

    def follow(
        self,
        stream: str = "stdout",
        offset: int = 0,
        *,
        limit: int = 1024 * 1024,
        poll_seconds: float = 1.0,
    ) -> Iterator[bytes]:
        """Yield the stream's bytes from ``offset`` as the job writes them,
        through log reads the server holds until there is output. Ends once the
        job is terminal and its output is read; raises JobOutputTruncatedError
        if the job's log dropped output. Gateways that answer at once are
        polled every ``poll_seconds``."""
        if stream not in {"stdout", "stderr"}:
            raise ValueError("job log stream must be stdout or stderr")
        return self._follow(
            stream, max(0, int(offset)), max(1, int(limit)), poll_seconds
        )

    def _follow(
        self, stream: str, offset: int, limit: int, poll_seconds: float
    ) -> Iterator[bytes]:
        while True:
            requested = DEFAULT_JOB_READ_WAIT_SECONDS
            started = time.monotonic()
            chunk = self.client.read_job_logs(
                self.sandbox_id,
                self.job_id,
                stream=stream,
                offset=offset,
                limit=limit,
                wait_seconds=requested,
            )
            elapsed = time.monotonic() - started
            offset = chunk.next_offset
            record = chunk.job
            if _job_log_needs_status(chunk):
                record = self.client.get_job(self.sandbox_id, self.job_id)
            if record is not None:
                self.record = record
            delay = job_read_delay(
                chunk,
                requested_seconds=requested,
                elapsed_seconds=elapsed,
                poll_seconds=poll_seconds,
                record=record,
            )
            if chunk.data:
                yield chunk.data
            if delay is None:
                return
            if delay > 0:
                time.sleep(delay)

    def signal(self, signal: int = 15) -> SandboxJobRecord:
        self.record = self.client.signal_job(
            self.sandbox_id,
            self.job_id,
            signal=signal,
        )
        return self.record


class SandboxClient(_DirectSandboxOperations):
    def __init__(
        self,
        base_url: str,
        *,
        timeout_seconds: float = 30.0,
        api_token: str | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout_seconds = timeout_seconds
        self.headers = sandbox_auth_headers(api_token)
        self.headers.update(dict(headers or {}))

    @classmethod
    def from_env(
        cls,
        *,
        env: Mapping[str, str] | None = None,
        timeout_seconds: float | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> "SandboxClient":
        values = os.environ if env is None else env
        return cls(
            _required_env(values, "UCLOUD_SANDBOX_URL"),
            api_token=values.get("UCLOUD_SANDBOX_API_TOKEN"),
            timeout_seconds=(
                _positive_env_float(
                    values,
                    "UCLOUD_SANDBOX_TIMEOUT_SECONDS",
                    default=30.0,
                )
                if timeout_seconds is None
                else timeout_seconds
            ),
            headers=headers,
        )

    def list_sandboxes(self) -> list[JsonObject]:
        return _records(self._request_json("GET", "/v1/sandboxes"), "sandboxes")

    def list_sandbox_statuses(
        self, *, sandbox_ids: Sequence[str] | None = None,
    ) -> list[JsonObject]:
        """Read compact current state; None selects all and an empty list none.

        Requires a gateway supporting view=status. Full specifications, labels,
        resource requirements and snapshot descriptors are omitted.
        """
        ids = _sandbox_status_ids(sandbox_ids)
        if ids == ():
            return []
        return _sandbox_status_records(
            self._request_json("GET", _sandbox_status_path(ids)), ids,
        )

    def get_sandbox_status(self, sandbox_id: str) -> JsonObject | None:
        """Read compact state for one exact ID, or None when it is absent."""
        records = self.list_sandbox_statuses(sandbox_ids=[sandbox_id])
        return records[0] if records else None

    def get_sandbox(self, sandbox_id: str) -> JsonObject | None:
        for record in self.list_sandboxes():
            spec = record.get("spec")
            if isinstance(spec, dict) and spec.get("id") == sandbox_id:
                return record
        return None

    def create_sandbox(
        self,
        spec: SandboxSpec,
        *,
        request_timeout_seconds: float | None = None,
    ) -> SandboxHandle:
        response = self._request_json(
            "POST",
            "/v1/sandboxes",
            payload=spec.to_dict(),
            extra_headers=_image_reference_headers(spec.image),
            timeout_seconds=(
                DEFAULT_CREATE_TIMEOUT_SECONDS
                if request_timeout_seconds is None
                else request_timeout_seconds
            ),
        )
        sandbox_id, record = _sandbox_record(response)
        return SandboxHandle(self, sandbox_id, record=record, create_response=response)

    def create_sandbox_group(
        self,
        group_id: str,
        spec: SandboxSpec,
        *,
        count: int,
        placement: str = "pack",
        request_timeout_seconds: float | None = None,
        on_progress: Callable[[SandboxGroupStatus], object] | None = None,
    ) -> list[SandboxHandle]:
        """Create ``count`` sandboxes ``<group_id>-<i:04d>`` of ``spec`` at once.

        ``spec.id`` is not sent. Members are ordinary sandboxes; each is deleted
        with ``delete_sandbox``. The request is repeated, as the gateway asks,
        until every member is placed or the deadline passes; ``on_progress``
        sees each answer, so placed members can be used before the rest.
        Returns a handle per member that has not been deleted, in member order.
        Raises ``SandboxGroupUnavailableError`` when the gateway does not create
        groups (nothing was created), and ``SandboxGroupError`` otherwise.
        """
        state = _SandboxGroupCreate(
            group_id, spec, count, placement,
            DEFAULT_CREATE_TIMEOUT_SECONDS
            if request_timeout_seconds is None else request_timeout_seconds,
            on_progress,
        )
        while True:
            try:
                response = self._request_json(
                    "POST",
                    SANDBOX_GROUP_PATH,
                    payload=state.payload,
                    extra_headers=state.headers,
                    timeout_seconds=state.request_timeout(),
                )
            except SandboxApiError as exc:
                time.sleep(state.retry_delay(exc))
                continue
            return state.handles(
                state.accept(response),
                lambda sid, record, payload: SandboxHandle(
                    self, sid, record=record, create_response=payload,
                ),
            )

    def get_sandbox_group(self, group_id: str) -> SandboxGroupStatus | None:
        """Each member's state, or None when the group does not exist."""
        try:
            payload = self._request_json("GET", _sandbox_group_path(group_id))
        except SandboxApiError as exc:
            if exc.status_code == 404:
                return None
            raise
        return SandboxGroupStatus.from_payload(payload)

    def _finish_file_upload(
        self,
        response: JsonObject,
        *,
        sandbox_id: str,
        container_path: str,
        expected_size: int,
    ) -> JsonObject:
        return _validate_file_upload_response(
            response,
            sandbox_id=sandbox_id,
            container_path=container_path,
            expected_size=expected_size,
        )

    def upload_files(
        self,
        sandbox_id: str,
        files: Mapping[str, bytes | str],
        *,
        base_dir: str = "/",
        mode: int = 0o600,
    ) -> JsonObject:
        """Write many files with one request, which the sandbox extracts with one exec.

        Keys are container paths: absolute ones must lie under ``base_dir``,
        relative ones are relative to it. Every file is created or replaced with
        ``mode`` (default 0o600, as ``upload_file`` writes); missing parent
        directories are created and existing directories are left unchanged.
        A failed request can leave some files written; repeating it is safe.

        Returns the gateway's acknowledgement: ``ok``, ``sandbox_id``, ``path``
        (the normalized ``base_dir``), ``files``, ``directories``, ``bytes`` (file
        content bytes) and ``size`` (the compressed request body). An empty
        ``files`` sends nothing and returns ``ok``, ``sandbox_id``, ``path``,
        ``files`` (0) and ``bytes`` (0).

        A gateway, worker or sandbox without archive extraction (403, 404, 405
        or 501) is not an error: each file is then uploaded with ``upload_file``
        in path order, as a private 0600 file whatever ``mode`` is, and the
        result has ``ok``, ``sandbox_id``, ``path``, ``files``, ``bytes`` and
        ``"fallback": "per_file"``. Each call tries the archive first.
        """
        archive = _file_archive(files, base_dir=base_dir, mode=mode)
        if not archive.members:
            return archive.summary(sandbox_id)
        body = archive.body()
        try:
            response = self._request_json(
                "PUT",
                _archive_path(sandbox_id, archive.base_dir),
                body=body,
                content_type="application/gzip",
            )
        except SandboxApiError as exc:
            if exc.status_code not in ARCHIVE_UPLOAD_FALLBACK_STATUSES:
                raise
            for name, content in archive.members:
                self.upload_file(sandbox_id, archive.container_path(name), content)
            return archive.summary(sandbox_id, fallback="per_file")
        return _validate_archive_upload_response(
            response, sandbox_id=sandbox_id, archive=archive, size=len(body),
        )

    def start_exec(
        self,
        sandbox_id: str,
        command: str | Sequence[str],
        *,
        env: Mapping[str, str] | None = None,
        working_dir: str | None = None,
        stdin: bool = False,
        tty: bool = False,
    ) -> ExecHandle:
        payload = _exec_payload(
            command,
            env=env,
            working_dir=working_dir,
            stdin=stdin,
            tty=tty,
        )
        response = self._request_json(
            "POST",
            f"/v1/sandboxes/{_quote_segment(sandbox_id)}/exec"
            + ("?initial_wait_seconds=0.05" if not stdin and not tty else ""),
            payload=payload,
        )
        session = _exec_session(response)
        return ExecHandle(
            self, session["id"], sandbox_id, session=session,
            _initial_payload=response if "events" in response else None,
        )

    def exec(
        self,
        sandbox_id: str,
        command: str | Sequence[str],
        *,
        input: str | bytes | None = None,
        env: Mapping[str, str] | None = None,
        working_dir: str | None = None,
        timeout_seconds: float | None = None,
        tty: bool = False,
    ) -> SandboxExecResult:
        handle = self.start_exec(
            sandbox_id,
            command,
            env=env,
            working_dir=working_dir,
            stdin=input is not None,
            tty=tty,
        )
        if input is None:
            return handle.wait(timeout_seconds=timeout_seconds)
        # Drain output while feeding stdin, as with subprocess.communicate().
        # Otherwise bounded server output can deadlock a bidirectional command.
        pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="exec-io")
        try:
            writing = pool.submit(handle.write_stdin, input, eof=True)
            reading = pool.submit(handle.wait, timeout_seconds=timeout_seconds)
            done, _ = wait((writing, reading), return_when=FIRST_EXCEPTION)
            for future in done:
                future.result()
            return reading.result()
        except BaseException:
            try:
                handle.kill()
            except Exception:
                pass  # Preserve the original transport/input/timeout failure.
            raise
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

    def start_job(
        self,
        sandbox_id: str,
        command: str | Sequence[str],
        *,
        job_id: str | None = None,
        env: Mapping[str, str] | None = None,
        working_dir: str | None = None,
        max_stdout_bytes: int | None = None,
        max_stderr_bytes: int | None = None,
    ) -> JobHandle:
        resolved_job_id = _job_id(job_id)
        response = self._request_json(
            "POST",
            f"/v1/sandboxes/{_quote_segment(sandbox_id)}/jobs",
            payload=_job_payload(
                command,
                job_id=resolved_job_id,
                env=env,
                working_dir=working_dir,
                max_stdout_bytes=max_stdout_bytes,
                max_stderr_bytes=max_stderr_bytes,
            ),
        )
        record = _checked_job(response, sandbox_id, resolved_job_id)
        return JobHandle(self, sandbox_id, resolved_job_id, record)

    def start_agent(
        self,
        sandbox_id: str,
        command: str | Sequence[str],
        *,
        job_id: str | None = None,
        env: Mapping[str, str] | None = None,
        working_dir: str | None = None,
        max_stdout_bytes: int | None = None,
        max_stderr_bytes: int | None = None,
    ) -> JobHandle:
        """Launch a checkpoint-owned primary agent process."""

        return self.start_job(
            sandbox_id,
            command,
            job_id=job_id,
            env=env,
            working_dir=working_dir,
            max_stdout_bytes=max_stdout_bytes,
            max_stderr_bytes=max_stderr_bytes,
        )

    def get_job(
        self,
        sandbox_id: str,
        job_id: str,
        *,
        wait_seconds: float | None = None,
        after: str | None = None,
    ) -> SandboxJobRecord:
        """The job's record. With ``wait_seconds`` (at most 25 s), the server
        answers once the record's cursor differs from ``after``, the job is
        terminal, or the wait passes. Gateways before 0.9.72 answer at once.
        ``record.retry_after`` is the answer's Retry-After (a parked sandbox);
        ``job_read_delay`` paces a caller that waits in a loop."""
        wait_seconds = _job_read_wait_seconds(wait_seconds)
        response, headers = self._request_json_response(
            "GET",
            _job_status_path(sandbox_id, job_id, wait_seconds, after),
            timeout_seconds=_job_read_timeout(self, wait_seconds),
        )
        return _job_status_answer(response, headers, sandbox_id, job_id)

    def read_job_logs(
        self,
        sandbox_id: str,
        job_id: str,
        *,
        stream: str = "stdout",
        offset: int = 0,
        limit: int = 1024 * 1024,
        wait_seconds: float | None = None,
    ) -> SandboxJobLogChunk:
        """Up to ``limit`` bytes of the stream from ``offset``. With
        ``wait_seconds`` (at most 25 s), the server answers once the stream has
        bytes beyond ``offset``, the job is terminal, or the wait passes (with
        no data). ``chunk.job`` is the job's record as of the read, or None from
        gateways before 0.9.72, which also answer at once. ``chunk.retry_after``
        is the answer's Retry-After; ``job_read_delay`` paces a follower."""
        wait_seconds = _job_read_wait_seconds(wait_seconds)
        response, headers = self._request_json_response(
            "GET",
            _job_logs_path(sandbox_id, job_id, stream, offset, limit, wait_seconds),
            timeout_seconds=_job_read_timeout(self, wait_seconds),
        )
        return _job_log_answer(response, headers, sandbox_id, job_id)

    def signal_job(
        self,
        sandbox_id: str,
        job_id: str,
        *,
        signal: int = 15,
    ) -> SandboxJobRecord:
        response = self._request_json(
            "POST",
            f"/v1/sandboxes/{_quote_segment(sandbox_id)}/jobs/"
            f"{_quote_segment(job_id)}/signal",
            payload={"signal": int(signal)},
        )
        return _checked_job(response, sandbox_id, job_id)

    def list_images(self) -> list[JsonObject]:
        return _records(self._request_json("GET", "/v1/images"), "images")

    def list_image_builds(self) -> list[JsonObject]:
        return _records(self._request_json("GET", "/v1/images/builds"), "builds")

    def get_image_build(
        self,
        build_id_or_image_id: str,
        *,
        timeout_seconds: float | None = None,
    ) -> JsonObject:
        payload = self._request_json(
            "GET",
            f"/v1/images/builds/{_quote_segment(build_id_or_image_id)}",
            timeout_seconds=timeout_seconds,
        )
        return _image_build_response(payload)

    def submit_image_build(
        self,
        image: Image,
        *,
        timeout_seconds: float | None = None,
    ) -> JsonObject:
        deadline = _deadline(
            DEFAULT_BUILD_SUBMISSION_TIMEOUT_SECONDS if timeout_seconds is None else timeout_seconds
        )
        with _image_build_request(image) as (payload, archive):
            self._upload_build_context(payload, archive, deadline)
            payload["wait"] = False
            submitted = self._request_json(
                "POST",
                "/v1/images/build",
                payload=payload,
                timeout_seconds=_remaining_seconds(deadline),
            )
        return _image_build_response(submitted)

    def wait_for_image_build(
        self,
        build_id_or_image_id: str,
        *,
        timeout_seconds: float | None = None,
        poll_interval_seconds: float = 5.0,
        on_status: Callable[[JsonObject], object] | None = None,
    ) -> JsonObject:
        state = _ImageBuildWait(build_id_or_image_id, _deadline(timeout_seconds))
        while True:
            request_timeout = state.request_timeout(self.timeout_seconds)
            try:
                build = self.get_image_build(
                    build_id_or_image_id,
                    timeout_seconds=request_timeout,
                )
            except (SandboxApiError, OSError) as exc:
                delay = state.retry_delay(exc)
                if delay is None:
                    raise
                time.sleep(delay)
                continue
            if state.accept(build, on_status):
                return build
            time.sleep(state.delay(poll_interval_seconds))

    def _upload_build_context(self, payload: JsonObject, archive: BinaryIO, deadline: float | None) -> None:
        """Upload a build context unless the gateway already holds it."""
        digest = str(payload["context_archive_digest"])
        size = int(payload["context_archive_size"])
        context_path = f"/v1/image-contexts/{_quote_segment(digest)}"
        try:
            existing = self._request_json("GET", context_path, timeout_seconds=_remaining_seconds(deadline))
        except SandboxApiError as exc:
            if exc.status_code != 404:
                raise
            existing = None
        if not _build_context_reference_matches(existing, digest=digest, size=size):
            self._request_json("PUT", context_path, body=archive, body_size=size, content_type="application/gzip",
                               timeout_seconds=_remaining_seconds(deadline))

    def register_image_recipes(
        self,
        recipes: Iterable[ImageRecipe],
        *,
        timeout_seconds: float | None = None,
    ) -> JsonObject:
        """Upload each recipe's context and register its name with the gateway.
        Returns ``{"registered", "changed", "recipes": [{name, image_id, changed}]}``.
        Re-registering an unchanged recipe is a no-op."""
        recipes = _image_recipes(recipes)
        deadline = _deadline(DEFAULT_BUILD_SUBMISSION_TIMEOUT_SECONDS if timeout_seconds is None
                             else timeout_seconds)
        rows = []
        for recipe in recipes:
            with _image_build_request(recipe._image()) as (payload, archive):
                self._upload_build_context(payload, archive, deadline)
                rows.append(recipe._registration(payload))
        registered: list[JsonObject] = []
        for start in range(0, len(rows), IMAGE_RECIPE_BATCH):
            result = self._request_json("POST", "/v1/image-recipes", payload={"recipes": rows[start:start + IMAGE_RECIPE_BATCH]},
                                        timeout_seconds=_remaining_seconds(deadline))
            registered.extend(result.get("recipes") or [])
        return _image_recipe_registration(registered)

    def ensure_images(
        self,
        names: Iterable[str],
        *,
        timeout_seconds: float | None = None,
    ) -> dict[str, JsonObject]:
        """Each registered name's state: ``ready`` (with ``reference``),
        ``building``, ``queued``, ``failed`` (with ``error``) or ``unknown``.
        Missing images are submitted for building; calling again only polls."""
        names = _image_names(names)
        deadline = _deadline(timeout_seconds)
        statuses: dict[str, JsonObject] = {}
        for start in range(0, len(names), IMAGE_RECIPE_BATCH):
            result = self._request_json("POST", "/v1/images/ensure",
                                        payload={"names": names[start:start + IMAGE_RECIPE_BATCH]},
                                        timeout_seconds=_remaining_seconds(deadline))
            statuses.update(_image_statuses(result))
        return statuses

    def wait_for_images(
        self,
        names: Iterable[str],
        *,
        timeout_seconds: float | None = None,
        poll_interval_seconds: float = 10.0,
        on_status: Callable[[dict[str, JsonObject]], object] | None = None,
    ) -> dict[str, JsonObject]:
        """Ensure and poll until every name is ready, failed or unknown; returns
        the final statuses (check ``state``). Raises TimeoutError at the deadline."""
        names = _image_names(names)
        deadline = _deadline(timeout_seconds)
        settled: dict[str, JsonObject] = {}
        while True:
            pending = [name for name in names if name not in settled]
            try:
                current = self.ensure_images(pending, timeout_seconds=_remaining_seconds(deadline))
            except SandboxApiError as exc:
                if not _transient_image_poll_error(exc):
                    raise
                current = {}
            settled.update({name: status for name, status in current.items()
                            if status.get("state") in IMAGE_STATES_SETTLED})
            if on_status is not None:
                on_status({**current, **settled})
            if len(settled) == len(names):
                return {name: settled[name] for name in names}
            remaining = _remaining_seconds(deadline)
            if remaining is not None and remaining <= 0:
                raise TimeoutError(f"{len(names) - len(settled)} of {len(names)} images are not built yet")
            time.sleep(poll_interval_seconds if remaining is None else min(poll_interval_seconds, remaining))

    def build_image(
        self,
        image: Image,
        *,
        timeout_seconds: float | None = None,
        poll_interval_seconds: float = 5.0,
        on_status: Callable[[JsonObject], object] | None = None,
    ) -> JsonObject:
        deadline = _deadline(timeout_seconds)
        submitted = self.submit_image_build(
            image,
            timeout_seconds=timeout_seconds,
        )
        build = self.wait_for_image_build(
            submitted["build_id"],
            timeout_seconds=_remaining_seconds(deadline),
            poll_interval_seconds=poll_interval_seconds,
            on_status=on_status,
        )
        return _successful_image_build(build)

    def image_index_summary(self) -> JsonObject:
        """The gateway's image index: the training image names it serves, counted
        per environment and state (``{"environments": {...}, "totals": {...}}``)."""
        return self._request_json("GET", "/v1/image-index")

    def image_index_names(
        self,
        *,
        environment: str | None = None,
        state: str | None = None,
        page_size: int = 500,
    ) -> Iterator[JsonObject]:
        """Each indexed name (``{name, environment, kind, state}``), optionally of
        one environment or one state, fetched a page at a time."""
        after = ""
        while True:
            page = self._request_json("GET", _image_index_path(
                "/v1/image-index/names", environment=environment, state=state, after=after,
                limit=_image_index_page_size(page_size)))
            yield from page.get("names") or []
            after = page.get("next")
            if not after:
                return

    def image_index_name(self, name: str) -> JsonObject | None:
        """One indexed name in full (environment, tasks, source, image, state), or
        None when the name is not registered."""
        try:
            return self._request_json("GET", _image_index_path("/v1/image-index/name", name=name))
        except SandboxApiError as exc:
            if exc.status_code == 404:
                return None
            raise

    def image_index_task_ids(self, environment: str) -> JsonObject:
        """The tasks a trainer may sample in ``environment``: ``{"environment",
        "task_ids", "excluded"}``, where ``task_ids`` is a taskset's
        ``task_ids_file`` (tasks whose image name has not failed) and ``excluded``
        counts the tasks left out, by state."""
        return _image_index_task_ids(self._request_json(
            "GET", _image_index_path("/v1/image-index/task-ids", environment=_non_empty_string(
                "environment", environment))), environment)

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        payload: JsonObject | None = None,
        body: bytes | BinaryIO | None = None,
        body_size: int | None = None,
        content_type: str | None = None,
        timeout_seconds: float | None = None,
        extra_headers: Mapping[str, str] | None = None,
    ) -> JsonObject:
        return self._request_json_response(
            method,
            path,
            payload=payload,
            body=body,
            body_size=body_size,
            content_type=content_type,
            timeout_seconds=timeout_seconds,
            extra_headers=extra_headers,
        )[0]

    def _request_json_response(
        self,
        method: str,
        path: str,
        *,
        payload: JsonObject | None = None,
        body: bytes | BinaryIO | None = None,
        body_size: int | None = None,
        content_type: str | None = None,
        timeout_seconds: float | None = None,
        extra_headers: Mapping[str, str] | None = None,
    ) -> tuple[JsonObject, dict[str, str]]:
        """The decoded JSON answer and the response's headers."""
        raw_body, headers, streamed_body = _node_request_content(
            self.headers,
            payload,
            body,
            body_size,
            content_type,
            extra_headers,
        )
        timeout = self.timeout_seconds if timeout_seconds is None else timeout_seconds
        deadline = _deadline(timeout)
        retry_attempts = _ucloud_unavailable_retry_attempts(method, path)
        for attempt in _retry_attempt_numbers(retry_attempts):
            request_timeout = _request_timeout_seconds(
                _required_remaining_seconds(deadline),
                timeout,
            )
            if streamed_body:
                raw_body.seek(0)
            req = request.Request(
                self.base_url + path,
                data=raw_body,
                method=method,
                headers=headers,
            )
            try:
                with open_no_redirect(req, timeout=request_timeout) as response:
                    raw = read_sync_response(
                        response,
                        limit=MAX_JSON_RESPONSE_BYTES,
                    ).decode("utf-8")
                    received_headers = response_headers(response)
                    return _decode_node_json(
                        raw,
                        status=int(getattr(response, "status", 200)),
                        headers=received_headers,
                    ), received_headers
            except error.HTTPError as exc:
                api_error = _sync_node_error(exc)
                delay = _retry_error(
                    api_error,
                    attempt,
                    method=method,
                    path=path,
                    max_attempts=retry_attempts,
                )
                if delay is not None:
                    if _sleep_for_retry(delay, deadline):
                        continue
                    raise _retry_budget_exhausted(api_error, attempt + 1) from exc
                raise api_error from exc
            except ResponseTooLargeError as exc:
                raise SandboxApiError(str(exc)) from exc
            except OSError as exc:
                if _sync_connect_failure(exc):
                    api_error = _connection_error(exc, attempt + 1)
                    delay = _connection_retry_delay(attempt, retry_attempts)
                    if delay is not None and _sleep_for_retry(delay, deadline):
                        continue
                    raise api_error from exc
                raise SandboxApiError(f"node-agent request failed: {exc}") from exc
        raise AssertionError("unreachable UCloud unavailable retry state")

    def _request_bytes(self, method: str, path: str) -> bytes:
        deadline = _deadline(self.timeout_seconds)
        retry_attempts = _ucloud_unavailable_retry_attempts(method, path)
        for attempt in _retry_attempt_numbers(retry_attempts):
            req = request.Request(
                self.base_url + path,
                method=method,
                headers=dict(self.headers),
            )
            try:
                with open_no_redirect(
                    req,
                    timeout=_request_timeout_seconds(
                        _required_remaining_seconds(deadline),
                        self.timeout_seconds,
                    ),
                ) as response:
                    return read_sync_response(
                        response,
                        limit=MAX_FILE_RESPONSE_BYTES,
                    )
            except error.HTTPError as exc:
                api_error = _sync_node_error(exc)
                delay = _retry_error(
                    api_error,
                    attempt,
                    method=method,
                    path=path,
                    max_attempts=retry_attempts,
                )
                if delay is not None:
                    if _sleep_for_retry(delay, deadline):
                        continue
                    raise _retry_budget_exhausted(api_error, attempt + 1) from exc
                raise api_error from exc
            except ResponseTooLargeError as exc:
                raise SandboxApiError(str(exc)) from exc
            except OSError as exc:
                if _sync_connect_failure(exc):
                    api_error = _connection_error(exc, attempt + 1)
                    delay = _connection_retry_delay(attempt, retry_attempts)
                    if delay is not None and _sleep_for_retry(delay, deadline):
                        continue
                    raise api_error from exc
                raise SandboxApiError(f"node-agent request failed: {exc}") from exc
        raise AssertionError("unreachable UCloud unavailable retry state")


@dataclass
class AsyncSandboxHandle:
    client: "AsyncSandboxClient"
    id: str
    record: JsonObject = field(default_factory=dict)
    create_response: JsonObject = field(default_factory=dict)

    @property
    def dedicated(self) -> SandboxDedicatedAllocation | None:
        return SandboxDedicatedAllocation.from_payload(self.record.get("dedicated"))

    async def delete(self) -> JsonObject:
        return await self.client.delete_sandbox(self.id)

    async def start_exec(
        self,
        command: str | Sequence[str],
        *,
        env: Mapping[str, str] | None = None,
        working_dir: str | None = None,
        stdin: bool = False,
        tty: bool = False,
    ) -> "AsyncExecHandle":
        return await self.client.start_exec(
            self.id,
            command,
            env=env,
            working_dir=working_dir,
            stdin=stdin,
            tty=tty,
        )

    async def open_process(
        self,
        command: str | Sequence[str],
        *,
        env: Mapping[str, str] | None = None,
        working_dir: str | None = None,
    ) -> "AsyncSandboxProcess":
        return await self.client.open_process(
            self.id,
            command,
            env=env,
            working_dir=working_dir,
        )

    async def start_job(
        self,
        command: str | Sequence[str],
        *,
        job_id: str | None = None,
        env: Mapping[str, str] | None = None,
        working_dir: str | None = None,
        max_stdout_bytes: int | None = None,
        max_stderr_bytes: int | None = None,
    ) -> "AsyncJobHandle":
        return await self.client.start_job(
            self.id,
            command,
            job_id=job_id,
            env=env,
            working_dir=working_dir,
            max_stdout_bytes=max_stdout_bytes,
            max_stderr_bytes=max_stderr_bytes,
        )

    async def start_agent(
        self,
        command: str | Sequence[str],
        *,
        job_id: str | None = None,
        env: Mapping[str, str] | None = None,
        working_dir: str | None = None,
        max_stdout_bytes: int | None = None,
        max_stderr_bytes: int | None = None,
    ) -> "AsyncJobHandle":
        require_agent_sandbox_record(self.record)
        return await self.client.start_agent(
            self.id,
            command,
            job_id=job_id,
            env=env,
            working_dir=working_dir,
            max_stdout_bytes=max_stdout_bytes,
            max_stderr_bytes=max_stderr_bytes,
        )

    async def exec(
        self,
        command: str | Sequence[str],
        *,
        input: str | bytes | None = None,
        env: Mapping[str, str] | None = None,
        working_dir: str | None = None,
        timeout_seconds: float | None = None,
        tty: bool = False,
    ) -> SandboxExecResult:
        return await self.client.exec(
            self.id,
            command,
            input=input,
            env=env,
            working_dir=working_dir,
            timeout_seconds=timeout_seconds,
            tty=tty,
        )

    async def ssh(self) -> SandboxSshTarget:
        return SandboxSshTarget.from_payload(
            self.id,
            await self.client._request_json(
                "GET", f"/v1/sandboxes/{_quote_segment(self.id)}/ssh"
            ),
        )

    async def upload_file(
        self, container_path: str, content: bytes | str
    ) -> JsonObject:
        return await self.client.upload_file(self.id, container_path, content)

    async def upload_files(
        self,
        files: Mapping[str, bytes | str],
        *,
        base_dir: str = "/",
        mode: int = 0o600,
    ) -> JsonObject:
        """Write many files with one archive request; see SandboxClient.upload_files."""
        return await self.client.upload_files(
            self.id, files, base_dir=base_dir, mode=mode
        )

    async def upload_file_from_path(
        self,
        local_path: str | Path,
        container_path: str,
    ) -> JsonObject:
        return await self.client.upload_file_from_path(
            self.id, local_path, container_path
        )

    async def download_file(self, container_path: str) -> bytes:
        return await self.client.download_file(self.id, container_path)


@dataclass
class AsyncExecHandle(_ExecState):
    client: "AsyncSandboxClient"
    session_id: str
    sandbox_id: str
    session: JsonObject = field(default_factory=dict)
    last_sequence: int = 0
    _initial_payload: JsonObject | None = field(default=None, repr=False)

    async def get(self) -> JsonObject:
        payload = await self.client.get_exec_session(self.session_id)
        self._accept_session(payload)
        return payload

    async def write_stdin(
        self,
        data: str | bytes | bytearray | memoryview,
        *,
        eof: bool = False,
    ) -> JsonObject:
        return await self.client.write_exec_stdin(self.session_id, data, eof=eof)

    async def close_stdin(self) -> JsonObject:
        return await self.client.close_exec_stdin(self.session_id)

    async def signal(self, signal: int) -> JsonObject:
        return await self.client.signal_exec(self.session_id, signal)

    async def terminate(self) -> JsonObject:
        return await self.signal(15)

    async def kill(self) -> JsonObject:
        return await self.signal(9)

    async def events(
        self,
        *,
        wait_seconds: float | None = None,
        limit: int = 100,
    ) -> AsyncIterator[JsonObject]:
        resolved_wait_seconds = _exec_event_wait_seconds(self.client, wait_seconds)
        while True:
            payload = self._take_initial_payload()
            if payload is None:
                payload = await self.client.read_exec_events(
                    self.session_id,
                    after=self.last_sequence,
                    limit=limit,
                    wait_seconds=resolved_wait_seconds,
                )
            events = self._accept_events(payload)
            for event in events:
                yield event
            if self._events_drained(events):
                return

    async def wait(
        self,
        *,
        timeout_seconds: float | None = None,
        poll_wait_seconds: float | None = None,
        settle_seconds: float = 0.2,
    ) -> SandboxExecResult:
        events: list[JsonObject] = []
        deadline = _deadline(timeout_seconds)
        terminal_seen = False
        resolved_poll_wait = _exec_event_wait_seconds(
            self.client,
            poll_wait_seconds,
        )
        while True:
            if deadline is not None and time.monotonic() >= deadline:
                raise TimeoutError(f"exec session timed out: {self.session_id}")
            wait_seconds = settle_seconds if terminal_seen else resolved_poll_wait
            if deadline is not None:
                wait_seconds = min(wait_seconds, max(0.0, deadline - time.monotonic()))
            payload = self._take_initial_payload()
            if payload is None:
                payload = await self.client.read_exec_events(
                    self.session_id,
                    after=self.last_sequence,
                    limit=100,
                    wait_seconds=wait_seconds,
                )
            new_events = self._accept_events(payload)
            events.extend(new_events)
            if self.session.get("status") in TERMINAL_EXEC_STATUSES:
                terminal_seen = True
                if self._events_drained(new_events):
                    return self._result(events)


class AsyncProcessStdin:
    """Small StreamWriter-compatible adapter for a sandbox exec session."""

    def __init__(self, handle: AsyncExecHandle) -> None:
        self._handle = handle
        self._buffer = bytearray()
        self._lock = asyncio.Lock()
        self._closing = False
        self._close_task: asyncio.Task[None] | None = None

    def write(self, data: bytes | bytearray | memoryview | str) -> None:
        if self._closing:
            raise RuntimeError("stdin is closing")
        if isinstance(data, str):
            encoded = data.encode("utf-8")
        elif isinstance(data, (bytes, bytearray, memoryview)):
            encoded = bytes(data)
        else:
            raise TypeError("stdin.write() requires bytes or str")
        self._buffer.extend(encoded)

    async def drain(self) -> None:
        async with self._lock:
            if not self._buffer:
                return
            data = bytes(self._buffer)
            self._buffer.clear()
            try:
                await self._handle.write_stdin(data)
            except Exception:
                self._buffer[:0] = data
                raise

    def close(self) -> None:
        if self._close_task is not None:
            return
        self._closing = True
        self._close_task = asyncio.create_task(self._close())

    async def wait_closed(self) -> None:
        if self._close_task is None:
            self.close()
        assert self._close_task is not None
        await self._close_task

    def is_closing(self) -> bool:
        return self._closing

    async def _close(self) -> None:
        await self.drain()
        await self._handle.close_stdin()


class AsyncSandboxProcess:
    """An asyncio subprocess-like handle backed by sandbox exec events."""

    def __init__(self, handle: AsyncExecHandle) -> None:
        self.handle = handle
        self.stdin = AsyncProcessStdin(handle)
        self.stdout = asyncio.StreamReader()
        self.stderr = asyncio.StreamReader()
        self.returncode: int | None = None
        self._loop = asyncio.get_running_loop()
        self._exit_waiter: asyncio.Future[int] = self._loop.create_future()
        self._pump_task = asyncio.create_task(self._pump())
        self._signal_tasks: set[asyncio.Task[None]] = set()

    @property
    def session_id(self) -> str:
        return self.handle.session_id

    @property
    def sandbox_id(self) -> str:
        return self.handle.sandbox_id

    async def wait(self) -> int:
        return await asyncio.shield(self._exit_waiter)

    def terminate(self) -> None:
        self._schedule_signal(15)

    def kill(self) -> None:
        self._schedule_signal(9)

    async def communicate(
        self,
        input: bytes | str | None = None,
    ) -> tuple[bytes, bytes]:
        if input is not None:
            self.stdin.write(input)
        self.stdin.close()
        stdout, stderr, _ = await asyncio.gather(
            self.stdout.read(),
            self.stderr.read(),
            self.wait(),
        )
        await self.stdin.wait_closed()
        return stdout, stderr

    def _schedule_signal(self, signal: int) -> None:
        if self.returncode is not None:
            return
        task = asyncio.create_task(self._signal(signal))
        self._signal_tasks.add(task)
        task.add_done_callback(self._signal_tasks.discard)

    async def _signal(self, signal: int) -> None:
        try:
            await self.handle.signal(signal)
        except Exception as exc:
            self._fail(exc)

    async def _pump(self) -> None:
        try:
            async for event in self.handle.events():
                stream = event.get("stream")
                data_base64 = event.get("data_base64")
                if isinstance(data_base64, str) and data_base64:
                    encoded = base64.b64decode(data_base64, validate=True)
                else:
                    data = event.get("data")
                    encoded = data.encode("utf-8") if isinstance(data, str) and data else b""
                if encoded:
                    if stream == "stdout":
                        self.stdout.feed_data(encoded)
                    elif stream == "stderr":
                        self.stderr.feed_data(encoded)
            exit_code = self.handle.session.get("exit_code")
            self.returncode = int(exit_code) if exit_code is not None else 1
            if not self._exit_waiter.done():
                self._exit_waiter.set_result(self.returncode)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._fail(exc)
        finally:
            self.stdout.feed_eof()
            self.stderr.feed_eof()

    def _fail(self, exc: BaseException) -> None:
        if not self._exit_waiter.done():
            self._exit_waiter.set_exception(exc)
        self.stdout.set_exception(exc)
        self.stderr.set_exception(exc)


@dataclass
class AsyncJobHandle:
    client: "AsyncSandboxClient"
    sandbox_id: str
    job_id: str
    record: SandboxJobRecord

    async def refresh(self) -> SandboxJobRecord:
        self.record = await self.client.get_job(self.sandbox_id, self.job_id)
        return self.record

    async def wait(
        self,
        *,
        timeout_seconds: float | None = None,
        poll_seconds: float = 1.0,
    ) -> SandboxJobRecord:
        """Wait for the job to end. Each status read is held by the server
        until the record changes; a parked sandbox's ``Retry-After`` is
        followed, and gateways that answer at once are polled every
        ``poll_seconds``."""
        deadline = _deadline(timeout_seconds)
        after = self.record.cursor
        while True:
            requested = _job_wait_request_seconds(deadline)
            started = time.monotonic()
            record = await self.client.get_job(
                self.sandbox_id, self.job_id, wait_seconds=requested, after=after
            )
            elapsed = time.monotonic() - started
            self.record = record
            if record.terminal:
                return record
            if deadline is not None and time.monotonic() >= deadline:
                raise TimeoutError(f"sandbox job timed out: {self.job_id}")
            delay = job_read_delay(
                record,
                requested_seconds=requested,
                elapsed_seconds=elapsed,
                poll_seconds=poll_seconds,
                after=after,
            ) or 0.0
            after = record.cursor
            if deadline is not None:
                delay = min(delay, max(0.0, deadline - time.monotonic()))
            if delay > 0:
                await asyncio.sleep(delay)

    async def logs(
        self,
        stream: str = "stdout",
        *,
        offset: int = 0,
        limit: int = 1024 * 1024,
    ) -> SandboxJobLogChunk:
        return await self.client.read_job_logs(
            self.sandbox_id,
            self.job_id,
            stream=stream,
            offset=offset,
            limit=limit,
        )

    def follow(
        self,
        stream: str = "stdout",
        offset: int = 0,
        *,
        limit: int = 1024 * 1024,
        poll_seconds: float = 1.0,
    ) -> AsyncIterator[bytes]:
        """Yield the stream's bytes from ``offset`` as the job writes them,
        through log reads the server holds until there is output. Ends once the
        job is terminal and its output is read; raises JobOutputTruncatedError
        if the job's log dropped output. Gateways that answer at once are
        polled every ``poll_seconds``."""
        if stream not in {"stdout", "stderr"}:
            raise ValueError("job log stream must be stdout or stderr")
        return self._follow(
            stream, max(0, int(offset)), max(1, int(limit)), poll_seconds
        )

    async def _follow(
        self, stream: str, offset: int, limit: int, poll_seconds: float
    ) -> AsyncIterator[bytes]:
        while True:
            requested = DEFAULT_JOB_READ_WAIT_SECONDS
            started = time.monotonic()
            chunk = await self.client.read_job_logs(
                self.sandbox_id,
                self.job_id,
                stream=stream,
                offset=offset,
                limit=limit,
                wait_seconds=requested,
            )
            elapsed = time.monotonic() - started
            offset = chunk.next_offset
            record = chunk.job
            if _job_log_needs_status(chunk):
                record = await self.client.get_job(self.sandbox_id, self.job_id)
            if record is not None:
                self.record = record
            delay = job_read_delay(
                chunk,
                requested_seconds=requested,
                elapsed_seconds=elapsed,
                poll_seconds=poll_seconds,
                record=record,
            )
            if chunk.data:
                yield chunk.data
            if delay is None:
                return
            if delay > 0:
                await asyncio.sleep(delay)

    async def signal(self, signal: int = 15) -> SandboxJobRecord:
        self.record = await self.client.signal_job(
            self.sandbox_id,
            self.job_id,
            signal=signal,
        )
        return self.record


class AsyncSandboxClient(_DirectSandboxOperations):
    def __init__(
        self,
        base_url: str,
        *,
        timeout_seconds: float = 30.0,
        session: Any | None = None,
        api_token: str | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout_seconds = timeout_seconds
        self._session = session
        self._owned_session: Any | None = None
        self.headers = sandbox_auth_headers(api_token)
        self.headers.update(dict(headers or {}))

    @classmethod
    def from_env(
        cls,
        *,
        env: Mapping[str, str] | None = None,
        timeout_seconds: float | None = None,
        headers: Mapping[str, str] | None = None,
        session: Any | None = None,
    ) -> "AsyncSandboxClient":
        values = os.environ if env is None else env
        return cls(
            _required_env(values, "UCLOUD_SANDBOX_URL"),
            api_token=values.get("UCLOUD_SANDBOX_API_TOKEN"),
            timeout_seconds=(
                _positive_env_float(
                    values,
                    "UCLOUD_SANDBOX_TIMEOUT_SECONDS",
                    default=30.0,
                )
                if timeout_seconds is None
                else timeout_seconds
            ),
            headers=headers,
            session=session,
        )

    async def __aenter__(self) -> "AsyncSandboxClient":
        await self._client()
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.close()

    async def close(self) -> None:
        if self._owned_session is not None:
            await self._owned_session.close()
            self._owned_session = None

    async def health(self) -> JsonObject:
        return await super().health()

    async def heartbeat(self) -> JsonObject:
        return await super().heartbeat()

    async def list_sandboxes(self) -> list[JsonObject]:
        return _records(
            await self._request_json("GET", "/v1/sandboxes"),
            "sandboxes",
        )

    async def list_sandbox_statuses(
        self, *, sandbox_ids: Sequence[str] | None = None,
    ) -> list[JsonObject]:
        """Read compact current state; None selects all and an empty list none.

        Requires a gateway supporting view=status. Full specifications, labels,
        resource requirements and snapshot descriptors are omitted.
        """
        ids = _sandbox_status_ids(sandbox_ids)
        if ids == ():
            return []
        return _sandbox_status_records(
            await self._request_json("GET", _sandbox_status_path(ids)), ids,
        )

    async def get_sandbox_status(self, sandbox_id: str) -> JsonObject | None:
        """Read compact state for one exact ID, or None when it is absent."""
        records = await self.list_sandbox_statuses(sandbox_ids=[sandbox_id])
        return records[0] if records else None

    async def list_prepared_capacity(self) -> JsonObject:
        return await super().list_prepared_capacity()

    async def prepare_capacity(
        self,
        *,
        count: int,
        cpus: float | None = None,
        memory_mb: int | None = None,
        disk_mb: int | None = None,
        image: Image | None = None,
        parkable: bool = False,
        ttl_seconds: int = 900,
        prepare_id: str | None = None,
    ) -> JsonObject:
        return await super().prepare_capacity(
            count=count,
            cpus=cpus,
            memory_mb=memory_mb,
            disk_mb=disk_mb,
            image=image,
            parkable=parkable,
            ttl_seconds=ttl_seconds,
            prepare_id=prepare_id,
        )

    async def delete_prepared_capacity(self, prepare_id: str) -> JsonObject:
        return await super().delete_prepared_capacity(prepare_id)

    async def list_prepared_builders(self) -> JsonObject:
        return await super().list_prepared_builders()

    async def prepare_builder(
        self,
        *,
        count: int = 1,
        ttl_seconds: int = 900,
        prepare_id: str | None = None,
    ) -> JsonObject:
        return await super().prepare_builder(
            count=count, ttl_seconds=ttl_seconds, prepare_id=prepare_id
        )

    async def delete_prepared_builder(self, prepare_id: str) -> JsonObject:
        return await super().delete_prepared_builder(prepare_id)

    async def get_sandbox(self, sandbox_id: str) -> JsonObject | None:
        for record in await self.list_sandboxes():
            spec = record.get("spec")
            if isinstance(spec, dict) and spec.get("id") == sandbox_id:
                return record
        return None

    async def create_sandbox(
        self,
        spec: SandboxSpec,
        *,
        request_timeout_seconds: float | None = None,
    ) -> AsyncSandboxHandle:
        response = await self._request_json(
            "POST",
            "/v1/sandboxes",
            payload=spec.to_dict(),
            extra_headers=_image_reference_headers(spec.image),
            timeout_seconds=(
                DEFAULT_CREATE_TIMEOUT_SECONDS
                if request_timeout_seconds is None
                else request_timeout_seconds
            ),
        )
        sandbox_id, record = _sandbox_record(response)
        return AsyncSandboxHandle(
            self, sandbox_id, record=record, create_response=response
        )

    async def create_sandbox_group(
        self,
        group_id: str,
        spec: SandboxSpec,
        *,
        count: int,
        placement: str = "pack",
        request_timeout_seconds: float | None = None,
        on_progress: Callable[[SandboxGroupStatus], object] | None = None,
    ) -> list[AsyncSandboxHandle]:
        """Create ``count`` sandboxes ``<group_id>-<i:04d>`` of ``spec`` at once.

        As ``SandboxClient.create_sandbox_group``.
        """
        state = _SandboxGroupCreate(
            group_id, spec, count, placement,
            DEFAULT_CREATE_TIMEOUT_SECONDS
            if request_timeout_seconds is None else request_timeout_seconds,
            on_progress,
        )
        while True:
            try:
                response = await self._request_json(
                    "POST",
                    SANDBOX_GROUP_PATH,
                    payload=state.payload,
                    extra_headers=state.headers,
                    timeout_seconds=state.request_timeout(),
                )
            except SandboxApiError as exc:
                await asyncio.sleep(state.retry_delay(exc))
                continue
            return state.handles(
                state.accept(response),
                lambda sid, record, payload: AsyncSandboxHandle(
                    self, sid, record=record, create_response=payload,
                ),
            )

    async def get_sandbox_group(self, group_id: str) -> SandboxGroupStatus | None:
        """Each member's state, or None when the group does not exist."""
        try:
            payload = await self._request_json("GET", _sandbox_group_path(group_id))
        except SandboxApiError as exc:
            if exc.status_code == 404:
                return None
            raise
        return SandboxGroupStatus.from_payload(payload)

    async def delete_sandbox(self, sandbox_id: str) -> JsonObject:
        return await super().delete_sandbox(sandbox_id)

    async def delete_sandbox_group(
        self,
        group_id: str,
        *,
        request_timeout_seconds: float | None = None,
    ) -> JsonObject:
        return await super().delete_sandbox_group(
            group_id, request_timeout_seconds=request_timeout_seconds
        )

    async def upload_file(
        self,
        sandbox_id: str,
        container_path: str,
        content: bytes | str,
    ) -> JsonObject:
        return await super().upload_file(sandbox_id, container_path, content)

    async def _finish_file_upload(
        self,
        response: Any,
        *,
        sandbox_id: str,
        container_path: str,
        expected_size: int,
    ) -> JsonObject:
        return _validate_file_upload_response(
            await response,
            sandbox_id=sandbox_id,
            container_path=container_path,
            expected_size=expected_size,
        )

    async def upload_files(
        self,
        sandbox_id: str,
        files: Mapping[str, bytes | str],
        *,
        base_dir: str = "/",
        mode: int = 0o600,
    ) -> JsonObject:
        """Write many files with one request; see SandboxClient.upload_files.

        Archives of more than 1 MiB of file content are built off the event loop.
        """
        archive = _file_archive(files, base_dir=base_dir, mode=mode)
        if not archive.members:
            return archive.summary(sandbox_id)
        if archive.total_bytes <= _INLINE_ARCHIVE_BYTES:
            body = archive.body()
        else:
            body = await asyncio.to_thread(archive.body)
        try:
            response = await self._request_json(
                "PUT",
                _archive_path(sandbox_id, archive.base_dir),
                body=body,
                content_type="application/gzip",
            )
        except SandboxApiError as exc:
            if exc.status_code not in ARCHIVE_UPLOAD_FALLBACK_STATUSES:
                raise
            for name, content in archive.members:
                await self.upload_file(
                    sandbox_id, archive.container_path(name), content
                )
            return archive.summary(sandbox_id, fallback="per_file")
        return _validate_archive_upload_response(
            response, sandbox_id=sandbox_id, archive=archive, size=len(body),
        )

    async def upload_file_from_path(
        self,
        sandbox_id: str,
        local_path: str | Path,
        container_path: str,
    ) -> JsonObject:
        return await super().upload_file_from_path(
            sandbox_id, local_path, container_path
        )

    async def download_file(self, sandbox_id: str, container_path: str) -> bytes:
        return await super().download_file(sandbox_id, container_path)

    async def start_exec(
        self,
        sandbox_id: str,
        command: str | Sequence[str],
        *,
        env: Mapping[str, str] | None = None,
        working_dir: str | None = None,
        stdin: bool = False,
        tty: bool = False,
    ) -> AsyncExecHandle:
        payload = _exec_payload(
            command,
            env=env,
            working_dir=working_dir,
            stdin=stdin,
            tty=tty,
        )
        response = await self._request_json(
            "POST",
            f"/v1/sandboxes/{_quote_segment(sandbox_id)}/exec"
            + ("?initial_wait_seconds=0.05" if not stdin and not tty else ""),
            payload=payload,
        )
        session = _exec_session(response)
        return AsyncExecHandle(
            self, session["id"], sandbox_id, session=session,
            _initial_payload=response if "events" in response else None,
        )

    async def open_process(
        self,
        sandbox_id: str,
        command: str | Sequence[str],
        *,
        env: Mapping[str, str] | None = None,
        working_dir: str | None = None,
    ) -> AsyncSandboxProcess:
        handle = await self.start_exec(
            sandbox_id,
            command,
            env=env,
            working_dir=working_dir,
            stdin=True,
            tty=False,
        )
        return AsyncSandboxProcess(handle)

    async def exec(
        self,
        sandbox_id: str,
        command: str | Sequence[str],
        *,
        input: str | bytes | None = None,
        env: Mapping[str, str] | None = None,
        working_dir: str | None = None,
        timeout_seconds: float | None = None,
        tty: bool = False,
    ) -> SandboxExecResult:
        handle = await self.start_exec(
            sandbox_id,
            command,
            env=env,
            working_dir=working_dir,
            stdin=input is not None,
            tty=tty,
        )
        if input is None:
            return await handle.wait(timeout_seconds=timeout_seconds)
        writing = asyncio.create_task(handle.write_stdin(input, eof=True))
        reading = asyncio.create_task(handle.wait(timeout_seconds=timeout_seconds))
        try:
            _, result = await asyncio.gather(writing, reading)
            return result
        except BaseException:
            try:
                await handle.kill()
            except Exception:
                pass
            raise
        finally:
            writing.cancel()
            reading.cancel()
            await asyncio.gather(writing, reading, return_exceptions=True)

    async def start_job(
        self,
        sandbox_id: str,
        command: str | Sequence[str],
        *,
        job_id: str | None = None,
        env: Mapping[str, str] | None = None,
        working_dir: str | None = None,
        max_stdout_bytes: int | None = None,
        max_stderr_bytes: int | None = None,
    ) -> AsyncJobHandle:
        resolved_job_id = _job_id(job_id)
        response = await self._request_json(
            "POST",
            f"/v1/sandboxes/{_quote_segment(sandbox_id)}/jobs",
            payload=_job_payload(
                command,
                job_id=resolved_job_id,
                env=env,
                working_dir=working_dir,
                max_stdout_bytes=max_stdout_bytes,
                max_stderr_bytes=max_stderr_bytes,
            ),
        )
        record = _checked_job(response, sandbox_id, resolved_job_id)
        return AsyncJobHandle(self, sandbox_id, resolved_job_id, record)

    async def start_agent(
        self,
        sandbox_id: str,
        command: str | Sequence[str],
        *,
        job_id: str | None = None,
        env: Mapping[str, str] | None = None,
        working_dir: str | None = None,
        max_stdout_bytes: int | None = None,
        max_stderr_bytes: int | None = None,
    ) -> AsyncJobHandle:
        """Launch a checkpoint-owned primary agent process."""

        return await self.start_job(
            sandbox_id,
            command,
            job_id=job_id,
            env=env,
            working_dir=working_dir,
            max_stdout_bytes=max_stdout_bytes,
            max_stderr_bytes=max_stderr_bytes,
        )

    async def get_job(
        self,
        sandbox_id: str,
        job_id: str,
        *,
        wait_seconds: float | None = None,
        after: str | None = None,
    ) -> SandboxJobRecord:
        """The job's record. With ``wait_seconds`` (at most 25 s), the server
        answers once the record's cursor differs from ``after``, the job is
        terminal, or the wait passes. Gateways before 0.9.72 answer at once.
        ``record.retry_after`` is the answer's Retry-After (a parked sandbox);
        ``job_read_delay`` paces a caller that waits in a loop."""
        wait_seconds = _job_read_wait_seconds(wait_seconds)
        response, headers = await self._request_json_response(
            "GET",
            _job_status_path(sandbox_id, job_id, wait_seconds, after),
            timeout_seconds=_job_read_timeout(self, wait_seconds),
        )
        return _job_status_answer(response, headers, sandbox_id, job_id)

    async def read_job_logs(
        self,
        sandbox_id: str,
        job_id: str,
        *,
        stream: str = "stdout",
        offset: int = 0,
        limit: int = 1024 * 1024,
        wait_seconds: float | None = None,
    ) -> SandboxJobLogChunk:
        """Up to ``limit`` bytes of the stream from ``offset``. With
        ``wait_seconds`` (at most 25 s), the server answers once the stream has
        bytes beyond ``offset``, the job is terminal, or the wait passes (with
        no data). ``chunk.job`` is the job's record as of the read, or None from
        gateways before 0.9.72, which also answer at once. ``chunk.retry_after``
        is the answer's Retry-After; ``job_read_delay`` paces a follower."""
        wait_seconds = _job_read_wait_seconds(wait_seconds)
        response, headers = await self._request_json_response(
            "GET",
            _job_logs_path(sandbox_id, job_id, stream, offset, limit, wait_seconds),
            timeout_seconds=_job_read_timeout(self, wait_seconds),
        )
        return _job_log_answer(response, headers, sandbox_id, job_id)

    async def signal_job(
        self,
        sandbox_id: str,
        job_id: str,
        *,
        signal: int = 15,
    ) -> SandboxJobRecord:
        response = await self._request_json(
            "POST",
            f"/v1/sandboxes/{_quote_segment(sandbox_id)}/jobs/"
            f"{_quote_segment(job_id)}/signal",
            payload={"signal": int(signal)},
        )
        return _checked_job(response, sandbox_id, job_id)

    async def get_exec_session(self, session_id: str) -> JsonObject:
        return await super().get_exec_session(session_id)

    async def read_exec_events(
        self,
        session_id: str,
        *,
        after: int = 0,
        limit: int = 100,
        wait_seconds: float = 0.0,
    ) -> JsonObject:
        return await super().read_exec_events(
            session_id, after=after, limit=limit, wait_seconds=wait_seconds
        )

    async def write_exec_stdin(
        self,
        session_id: str,
        data: str | bytes | bytearray | memoryview,
        *,
        eof: bool = False,
    ) -> JsonObject:
        return await super().write_exec_stdin(session_id, data, eof=eof)

    async def close_exec_stdin(self, session_id: str) -> JsonObject:
        return await super().close_exec_stdin(session_id)

    async def signal_exec(self, session_id: str, signal: int) -> JsonObject:
        return await super().signal_exec(session_id, signal)

    async def list_images(self) -> list[JsonObject]:
        return _records(await self._request_json("GET", "/v1/images"), "images")

    async def list_image_builds(self) -> list[JsonObject]:
        return _records(
            await self._request_json("GET", "/v1/images/builds"),
            "builds",
        )

    async def get_image_build(
        self,
        build_id_or_image_id: str,
        *,
        timeout_seconds: float | None = None,
    ) -> JsonObject:
        payload = await self._request_json(
            "GET",
            f"/v1/images/builds/{_quote_segment(build_id_or_image_id)}",
            timeout_seconds=timeout_seconds,
        )
        return _image_build_response(payload)

    async def submit_image_build(
        self,
        image: Image,
        *,
        timeout_seconds: float | None = None,
    ) -> JsonObject:
        deadline = _deadline(
            DEFAULT_BUILD_SUBMISSION_TIMEOUT_SECONDS if timeout_seconds is None else timeout_seconds
        )
        async with _async_image_build_request(image, deadline=deadline) as (payload, archive):
            await self._upload_build_context(payload, archive, deadline)
            payload["wait"] = False
            submitted = await self._request_json(
                "POST",
                "/v1/images/build",
                payload=payload,
                timeout_seconds=_remaining_seconds(deadline),
            )
        return _image_build_response(submitted)

    async def wait_for_image_build(
        self,
        build_id_or_image_id: str,
        *,
        timeout_seconds: float | None = None,
        poll_interval_seconds: float = 5.0,
        on_status: Callable[[JsonObject], object] | None = None,
    ) -> JsonObject:
        from aiohttp import ClientConnectionError, ClientPayloadError

        state = _ImageBuildWait(build_id_or_image_id, _deadline(timeout_seconds))
        while True:
            request_timeout = state.request_timeout(self.timeout_seconds)
            try:
                build = await self.get_image_build(
                    build_id_or_image_id,
                    timeout_seconds=request_timeout,
                )
            except (
                SandboxApiError, OSError, asyncio.TimeoutError,
                ClientConnectionError, ClientPayloadError,
            ) as exc:
                delay = state.retry_delay(exc)
                if delay is None:
                    raise
                await asyncio.sleep(delay)
                continue
            if state.accept(build, on_status):
                return build
            await asyncio.sleep(state.delay(poll_interval_seconds))

    async def _upload_build_context(self, payload: JsonObject, archive: BinaryIO, deadline: float | None) -> None:
        """Upload a build context unless the gateway already holds it."""
        digest = str(payload["context_archive_digest"])
        size = int(payload["context_archive_size"])
        context_path = f"/v1/image-contexts/{_quote_segment(digest)}"
        try:
            existing = await self._request_json("GET", context_path, timeout_seconds=_remaining_seconds(deadline))
        except SandboxApiError as exc:
            if exc.status_code != 404:
                raise
            existing = None
        if not _build_context_reference_matches(existing, digest=digest, size=size):
            await self._request_json("PUT", context_path, body=archive, body_size=size,
                                     content_type="application/gzip", timeout_seconds=_remaining_seconds(deadline))

    async def register_image_recipes(
        self,
        recipes: Iterable[ImageRecipe],
        *,
        timeout_seconds: float | None = None,
    ) -> JsonObject:
        """See SandboxClient.register_image_recipes."""
        recipes = _image_recipes(recipes)
        deadline = _deadline(DEFAULT_BUILD_SUBMISSION_TIMEOUT_SECONDS if timeout_seconds is None
                             else timeout_seconds)
        rows = []
        for recipe in recipes:
            async with _async_image_build_request(recipe._image(), deadline=deadline) as (payload, archive):
                await self._upload_build_context(payload, archive, deadline)
                rows.append(recipe._registration(payload))
        registered: list[JsonObject] = []
        for start in range(0, len(rows), IMAGE_RECIPE_BATCH):
            result = await self._request_json("POST", "/v1/image-recipes",
                                              payload={"recipes": rows[start:start + IMAGE_RECIPE_BATCH]},
                                              timeout_seconds=_remaining_seconds(deadline))
            registered.extend(result.get("recipes") or [])
        return _image_recipe_registration(registered)

    async def ensure_images(
        self,
        names: Iterable[str],
        *,
        timeout_seconds: float | None = None,
    ) -> dict[str, JsonObject]:
        """See SandboxClient.ensure_images."""
        names = _image_names(names)
        deadline = _deadline(timeout_seconds)
        statuses: dict[str, JsonObject] = {}
        for start in range(0, len(names), IMAGE_RECIPE_BATCH):
            result = await self._request_json("POST", "/v1/images/ensure",
                                              payload={"names": names[start:start + IMAGE_RECIPE_BATCH]},
                                              timeout_seconds=_remaining_seconds(deadline))
            statuses.update(_image_statuses(result))
        return statuses

    async def wait_for_images(
        self,
        names: Iterable[str],
        *,
        timeout_seconds: float | None = None,
        poll_interval_seconds: float = 10.0,
        on_status: Callable[[dict[str, JsonObject]], object] | None = None,
    ) -> dict[str, JsonObject]:
        """See SandboxClient.wait_for_images."""
        names = _image_names(names)
        deadline = _deadline(timeout_seconds)
        settled: dict[str, JsonObject] = {}
        while True:
            pending = [name for name in names if name not in settled]
            try:
                current = await self.ensure_images(pending, timeout_seconds=_remaining_seconds(deadline))
            except SandboxApiError as exc:
                if not _transient_image_poll_error(exc):
                    raise
                current = {}
            settled.update({name: status for name, status in current.items()
                            if status.get("state") in IMAGE_STATES_SETTLED})
            if on_status is not None:
                on_status({**current, **settled})
            if len(settled) == len(names):
                return {name: settled[name] for name in names}
            remaining = _remaining_seconds(deadline)
            if remaining is not None and remaining <= 0:
                raise TimeoutError(f"{len(names) - len(settled)} of {len(names)} images are not built yet")
            await asyncio.sleep(poll_interval_seconds if remaining is None else min(poll_interval_seconds, remaining))

    async def build_image(
        self,
        image: Image,
        *,
        timeout_seconds: float | None = None,
        poll_interval_seconds: float = 5.0,
        on_status: Callable[[JsonObject], object] | None = None,
    ) -> JsonObject:
        deadline = _deadline(timeout_seconds)
        submitted = await self.submit_image_build(
            image,
            timeout_seconds=timeout_seconds,
        )
        build = await self.wait_for_image_build(
            submitted["build_id"],
            timeout_seconds=_remaining_seconds(deadline),
            poll_interval_seconds=poll_interval_seconds,
            on_status=on_status,
        )
        return _successful_image_build(build)

    async def pull_image(
        self,
        image: Image,
        *,
        image_id: str | None = None,
        count: int = 1,
        cpus: float | None = None,
        memory_mb: int | None = None,
        disk_mb: int | None = None,
        sandbox_nodes_only: bool = True,
    ) -> JsonObject:
        return await super().pull_image(
            image,
            image_id=image_id,
            count=count,
            cpus=cpus,
            memory_mb=memory_mb,
            disk_mb=disk_mb,
            sandbox_nodes_only=sandbox_nodes_only,
        )

    async def _client(self) -> Any:
        if self._session is not None:
            return self._session
        if self._owned_session is None:
            try:
                from aiohttp import ClientSession, TCPConnector
            except ImportError as exc:
                raise RuntimeError(
                    "AsyncSandboxClient requires aiohttp. Install "
                    "ucloud-sandboxes-sdk[async] or ucloud-sandboxes-sdk[inspect]."
                ) from exc
            self._owned_session = ClientSession(
                connector=TCPConnector(keepalive_timeout=ASYNC_KEEPALIVE_TIMEOUT_SECONDS)
            )
        return self._owned_session

    async def image_index_summary(self) -> JsonObject:
        """See SandboxClient.image_index_summary."""
        return await self._request_json("GET", "/v1/image-index")

    async def image_index_names(
        self,
        *,
        environment: str | None = None,
        state: str | None = None,
        page_size: int = 500,
    ) -> AsyncIterator[JsonObject]:
        """See SandboxClient.image_index_names."""
        after = ""
        while True:
            page = await self._request_json("GET", _image_index_path(
                "/v1/image-index/names", environment=environment, state=state, after=after,
                limit=_image_index_page_size(page_size)))
            for row in page.get("names") or []:
                yield row
            after = page.get("next")
            if not after:
                return

    async def image_index_name(self, name: str) -> JsonObject | None:
        """See SandboxClient.image_index_name."""
        try:
            return await self._request_json("GET", _image_index_path("/v1/image-index/name", name=name))
        except SandboxApiError as exc:
            if exc.status_code == 404:
                return None
            raise

    async def image_index_task_ids(self, environment: str) -> JsonObject:
        """See SandboxClient.image_index_task_ids."""
        return _image_index_task_ids(await self._request_json(
            "GET", _image_index_path("/v1/image-index/task-ids", environment=_non_empty_string(
                "environment", environment))), environment)

    async def _request_json(
        self,
        method: str,
        path: str,
        *,
        payload: JsonObject | None = None,
        body: bytes | BinaryIO | None = None,
        body_size: int | None = None,
        content_type: str | None = None,
        timeout_seconds: float | None = None,
        extra_headers: Mapping[str, str] | None = None,
    ) -> JsonObject:
        return (
            await self._request_json_response(
                method,
                path,
                payload=payload,
                body=body,
                body_size=body_size,
                content_type=content_type,
                timeout_seconds=timeout_seconds,
                extra_headers=extra_headers,
            )
        )[0]

    async def _request_json_response(
        self,
        method: str,
        path: str,
        *,
        payload: JsonObject | None = None,
        body: bytes | BinaryIO | None = None,
        body_size: int | None = None,
        content_type: str | None = None,
        timeout_seconds: float | None = None,
        extra_headers: Mapping[str, str] | None = None,
    ) -> tuple[JsonObject, dict[str, str]]:
        """The decoded JSON answer and the response's headers."""
        _, headers, streamed_body = _node_request_content(
            self.headers,
            payload,
            body,
            body_size,
            content_type,
            extra_headers,
        )
        timeout = self.timeout_seconds if timeout_seconds is None else timeout_seconds
        raw, status, received_headers = await self._send(
            method,
            path,
            payload=payload,
            body=body,
            headers=headers,
            timeout=timeout,
            streamed=streamed_body,
            success_limit=MAX_JSON_RESPONSE_BYTES,
        )
        return _decode_node_json(
            raw.decode("utf-8", errors="replace"),
            status=status,
            headers=received_headers,
        ), received_headers

    async def _request_bytes(self, method: str, path: str) -> bytes:
        raw, _, _ = await self._send(
            method,
            path,
            payload=None,
            body=None,
            headers=dict(self.headers),
            timeout=self.timeout_seconds,
            streamed=False,
            success_limit=MAX_FILE_RESPONSE_BYTES,
        )
        return raw

    async def _send(
        self,
        method: str,
        path: str,
        *,
        payload: JsonObject | None,
        body: bytes | BinaryIO | None,
        headers: Mapping[str, str],
        timeout: float,
        streamed: bool,
        success_limit: int,
    ) -> tuple[bytes, int, dict[str, str]]:
        from aiohttp import (
            ClientConnectorError, ClientConnectorCertificateError, ClientConnectorSSLError,
        )

        client = await self._client()
        deadline = _deadline(timeout)
        retry_attempts = _ucloud_unavailable_retry_attempts(method, path)
        for attempt in _retry_attempt_numbers(retry_attempts):
            if streamed:
                body.seek(0)
            try:
                async with client.request(
                    method,
                    self.base_url + path,
                    json=payload,
                    data=_async_file_chunks(body) if streamed else body,
                    headers=headers,
                    timeout=_aiohttp_timeout(
                        _request_timeout_seconds(
                            _required_remaining_seconds(deadline),
                            timeout,
                        )
                    ),
                    allow_redirects=False,
                ) as response:
                    try:
                        raw = await read_async_response(
                            response,
                            limit=(
                                MAX_JSON_RESPONSE_BYTES
                                if not 200 <= response.status < 300
                                else success_limit
                            ),
                        )
                    except ResponseTooLargeError as exc:
                        raise SandboxApiError(
                            str(exc),
                            status_code=response.status,
                            headers=response_headers(response),
                        ) from exc
                    if not 200 <= response.status < 300:
                        api_error = _node_error(
                            raw.decode("utf-8", errors="replace"),
                            status=response.status,
                            headers=response_headers(response),
                        )
                        delay = _retry_error(
                            api_error,
                            attempt,
                            method=method,
                            path=path,
                            max_attempts=retry_attempts,
                        )
                        if delay is not None:
                            if await _async_sleep_for_retry(delay, deadline):
                                continue
                            raise _retry_budget_exhausted(api_error, attempt + 1) from api_error
                        raise api_error
                    return raw, response.status, response_headers(response)
            except ClientConnectorError as exc:
                # Connector failures precede HTTP dispatch, including TLS setup.
                # Certificate/configuration errors are not transient failures.
                if isinstance(exc, (ClientConnectorCertificateError, ClientConnectorSSLError)):
                    raise
                api_error = _connection_error(exc, attempt + 1)
                delay = _connection_retry_delay(attempt, retry_attempts)
                if delay is not None and await _async_sleep_for_retry(delay, deadline):
                    continue
                raise api_error from exc
        raise AssertionError("unreachable UCloud unavailable retry state")


def _sandbox_status_ids(values: Sequence[str] | None) -> tuple[str, ...] | None:
    if values is None:
        return None
    if (
        isinstance(values, (str, bytes)) or not isinstance(values, Sequence)
        or len(values) > 256
        or any(not isinstance(value, str) or not value or len(value) > 512
               or "\0" in value for value in values)
    ):
        raise ValueError("sandbox_ids must be a sequence of at most 256 nonempty IDs, each at most 512 characters without NUL")
    ids = tuple(sorted(set(values)))
    # Match the gateway's bounded worker command, including Unicode escaping.
    if len(b"status:" + json.dumps(ids).encode("utf-8")) > 256 * 1024:
        raise ValueError("sandbox_ids exceed the compact status filter size limit")
    return ids


def _sandbox_status_path(ids: tuple[str, ...] | None) -> str:
    return "/v1/sandboxes?" + parse.urlencode(
        [("view", "status"), *(("id", value) for value in ids or ())],
    )


def _sandbox_status_records(
    payload: JsonObject, ids: tuple[str, ...] | None,
) -> list[JsonObject]:
    # Older gateways can ignore unknown query parameters. Never mistake a
    # full, unfiltered inventory for successful compact/filter support.
    if payload.get("view") != "status":
        raise SandboxApiError(
            "gateway did not return compact sandbox status; view=status support is required",
            body=payload,
        )
    records = payload.get("sandboxes")
    if not isinstance(records, list):
        raise SandboxApiError("gateway returned invalid compact sandbox statuses", body=payload)
    requested = set(ids) if ids is not None else None
    seen: set[str] = set()
    for record in records:
        sid = record.get("id") if isinstance(record, dict) else None
        spec = record.get("spec") if isinstance(record, dict) else None
        if (
            not isinstance(sid, str) or not sid
            or not isinstance(spec, dict) or spec.get("id") != sid
            or type(record.get("generation")) is not int or record["generation"] < 1
            or not isinstance(record.get("state"), str) or not record["state"]
            or not isinstance(record.get("cached_state"), str) or not record["cached_state"]
            or not isinstance(record.get("node"), dict)
            or sid in seen or (requested is not None and sid not in requested)
        ):
            raise SandboxApiError("gateway returned invalid or unrequested compact sandbox status", body=payload)
        seen.add(sid)
    return records


def _records(payload: JsonObject, field: str) -> list[JsonObject]:
    value = payload.get(field)
    return (
        [item for item in value if isinstance(item, dict)]
        if isinstance(value, list)
        else []
    )


def _sandbox_record(response: JsonObject) -> tuple[str, JsonObject]:
    record = response.get("sandbox")
    spec = record.get("spec") if isinstance(record, dict) else None
    sandbox_id = spec.get("id") if isinstance(spec, dict) else None
    if not isinstance(record, dict):
        raise SandboxApiError(
            "node-agent returned an invalid sandbox payload",
            body=response,
        )
    if not isinstance(sandbox_id, str) or not sandbox_id:
        raise SandboxApiError(
            "node-agent sandbox payload is missing spec.id",
            body=response,
        )
    return sandbox_id, record


def _sandbox_group_path(group_id: str) -> str:
    return f"{SANDBOX_GROUP_PATH}/{_quote_segment(_sandbox_group_id(group_id))}"


def _sandbox_group_id(group_id: str) -> str:
    if not isinstance(group_id, str) or not _SANDBOX_GROUP_ID_RE.match(group_id):
        raise ValueError(
            "group_id must be 1-59 characters of [A-Za-z0-9_.-], starting alphanumeric"
        )
    return group_id


def _sandbox_group_payload(
    group_id: str, spec: SandboxSpec, count: int, placement: str,
) -> JsonObject:
    if isinstance(count, bool) or not isinstance(count, int) or not (
        1 <= count <= MAX_SANDBOX_GROUP_SIZE
    ):
        raise ValueError(f"count must be an integer from 1 to {MAX_SANDBOX_GROUP_SIZE}")
    if placement not in SANDBOX_GROUP_PLACEMENTS:
        raise ValueError("placement must be pack or spread")
    template = spec.to_dict()
    # Members take their ids from the group; the spec's own id is not sent.
    template.pop("id")
    return {
        "group_id": _sandbox_group_id(group_id),
        "count": count,
        "spec": template,
        "placement": placement,
    }


def _exec_session(response: JsonObject) -> JsonObject:
    session = response.get("session")
    if not isinstance(session, dict) or not isinstance(session.get("id"), str):
        raise SandboxApiError(
            "node-agent returned an invalid exec session payload",
            body=response,
        )
    return session


def _checked_job(
    response: JsonObject,
    sandbox_id: str,
    job_id: str,
) -> SandboxJobRecord:
    record = _job_record(response)
    if record.sandbox_id != sandbox_id or record.job_id != job_id:
        raise SandboxApiError("gateway returned another sandbox job", body=response)
    return record


def _server_job_cursor(payload: Mapping[str, Any]) -> str:
    cursor = payload.get("cursor")
    return cursor if isinstance(cursor, str) else ""


def _job_stream_bytes(record: SandboxJobRecord, stream: str) -> int:
    return record.stdout_bytes if stream == "stdout" else record.stderr_bytes


def _job_read_wait_seconds(wait_seconds: float | None) -> float | None:
    if wait_seconds is None:
        return None
    return min(MAX_JOB_READ_WAIT_SECONDS, max(0.0, float(wait_seconds)))


def _job_read_timeout(client: object, wait_seconds: float | None) -> float | None:
    """A held read's request timeout: the client's timeout plus the wait."""
    if wait_seconds is None:
        return None
    return float(getattr(client, "timeout_seconds", 30.0)) + wait_seconds


def _job_wait_ms(wait_seconds: float) -> int:
    return int(round(wait_seconds * 1000))


def _job_status_path(
    sandbox_id: str,
    job_id: str,
    wait_seconds: float | None,
    after: str | None,
) -> str:
    path = f"/v1/sandboxes/{_quote_segment(sandbox_id)}/jobs/{_quote_segment(job_id)}"
    query: dict[str, object] = {}
    if wait_seconds is not None:
        query["wait_ms"] = _job_wait_ms(wait_seconds)
    if after is not None:
        query["after"] = str(after)
    return f"{path}?{parse.urlencode(query)}" if query else path


def _job_logs_path(
    sandbox_id: str,
    job_id: str,
    stream: str,
    offset: int,
    limit: int,
    wait_seconds: float | None,
) -> str:
    if stream not in {"stdout", "stderr"}:
        raise ValueError("job log stream must be stdout or stderr")
    query: dict[str, object] = {
        "offset": max(0, int(offset)),
        "limit": max(1, int(limit)),
    }
    if wait_seconds is not None:
        query["wait_ms"] = _job_wait_ms(wait_seconds)
    return (
        f"/v1/sandboxes/{_quote_segment(sandbox_id)}/jobs/"
        f"{_quote_segment(job_id)}/logs/{stream}?{parse.urlencode(query)}"
    )


def _job_status_answer(
    response: JsonObject,
    headers: Mapping[str, str],
    sandbox_id: str,
    job_id: str,
) -> SandboxJobRecord:
    return replace(
        _checked_job(response, sandbox_id, job_id),
        retry_after=_retry_after_seconds(headers),
    )


def _job_log_answer(
    response: JsonObject,
    headers: Mapping[str, str],
    sandbox_id: str,
    job_id: str,
) -> SandboxJobLogChunk:
    chunk = SandboxJobLogChunk.from_payload(response)
    if chunk.job is not None and (
        chunk.job.sandbox_id != sandbox_id or chunk.job.job_id != job_id
    ):
        raise SandboxApiError("gateway returned another sandbox job", body=response)
    retry_after = _retry_after_seconds(headers)
    return replace(
        chunk,
        retry_after=retry_after,
        job=None if chunk.job is None else replace(chunk.job, retry_after=retry_after),
    )


def _job_wait_request_seconds(deadline: float | None) -> float:
    remaining = _remaining_seconds(deadline)
    if remaining is None:
        return DEFAULT_JOB_READ_WAIT_SECONDS
    return min(DEFAULT_JOB_READ_WAIT_SECONDS, remaining)


def _job_log_needs_status(chunk: SandboxJobLogChunk) -> bool:
    """An older gateway's log chunk carries no record: once a read reaches the
    end of the log, a follower reads the status to learn whether the job
    ended."""
    return chunk.job is None and (not chunk.data or chunk.eof)


def job_read_delay(
    read: SandboxJobLogChunk | SandboxJobRecord,
    *,
    requested_seconds: float,
    elapsed_seconds: float,
    poll_seconds: float = 1.0,
    after: str | None = None,
    record: SandboxJobRecord | None = None,
) -> float | None:
    """How long to pause before the next job read, or None when there is none.

    ``read`` is the answer to a status read (``get_job``) or a log read
    (``read_job_logs``) that asked to wait ``requested_seconds`` and took
    ``elapsed_seconds``. For a status read, ``after`` is the cursor it sent. For
    a log read from an older gateway (``chunk.job`` is None), ``record`` is the
    job's record from a status read made after it, if any.

    - None: the job is terminal and, for a log read, its stream is read to the
      end (``chunk.next_offset`` reached the record's byte count).
    - Raises ``JobOutputTruncatedError`` when a log read's record shows that
      either stream dropped output.
    - ``Retry-After`` (``read.retry_after``; a parked sandbox): that long.
    - An answer that came back in less than half the requested wait without
      progress pauses ``poll_seconds`` (at least 0.05 s): such a server does
      not hold reads. For a status read, no progress means the cursor equals
      ``after``, or the server sent no cursor (``cursor_from_server`` is false:
      a gateway before 0.9.72, whose answers come at once even while output
      grows). For a log read, it means no data or, from an older gateway, data
      that ended at the end of the log (``eof``) of a job still running.
    - Otherwise 0: the server held the read until something changed.
    """
    early = elapsed_seconds < requested_seconds / 2
    poll = max(0.05, poll_seconds)
    if isinstance(read, SandboxJobRecord):
        if record is not None:
            raise TypeError("record is only for log reads")
        if read.terminal:
            return None
        if read.retry_after is not None:
            return read.retry_after
        unchanged = read.cursor == after or not read.cursor_from_server
        return poll if early and unchanged else 0.0
    if not isinstance(read, SandboxJobLogChunk):
        raise TypeError("read must be a SandboxJobRecord or SandboxJobLogChunk")
    if after is not None:
        raise TypeError("after is only for status reads")
    current = read.job if read.job is not None else record
    if current is not None:
        if current.stdout_truncated or current.stderr_truncated:
            raise JobOutputTruncatedError(current)
        if current.terminal and read.next_offset >= _job_stream_bytes(
            current, read.stream
        ):
            return None
    if read.retry_after is not None:
        return read.retry_after
    if read.job is not None:
        progressed = bool(read.data)
    else:
        progressed = bool(read.data) and (
            not read.eof or (current is not None and current.terminal)
        )
    return poll if early and not progressed else 0.0


def _build_context_limiter() -> asyncio.Semaphore:
    loop = asyncio.get_running_loop()
    with _BUILD_CONTEXT_LIMITERS_LOCK:
        reference = _BUILD_CONTEXT_LIMITERS.get(loop)
        limiter = reference() if reference is not None else None
        if limiter is None:
            limiter = asyncio.Semaphore(_BUILD_CONTEXT_WORKERS)
            # A contended semaphore retains its loop. Weak values prevent the
            # weak-key mapping from indirectly keeping that same loop alive.
            _BUILD_CONTEXT_LIMITERS[loop] = weakref.ref(limiter)
        return limiter


def _prepare_image_build_request(image: Image):
    with ExitStack() as stack:
        payload, archive = stack.enter_context(_image_build_request(image))
        return payload, archive, stack.pop_all()


def _discard_image_build_request(future) -> None:
    # A concurrent-future callback runs even after the async caller's loop has
    # closed. The worker owns its files until it finishes, including on cancel.
    if future.cancelled():
        return
    try:
        _payload, _archive, owner = future.result()
    except BaseException:
        return
    owner.close()


async def _await_build_context_step(future, deadline):
    # Unlike wait_for on supported Python 3.10, wait does not swallow caller
    # cancellation when the inner future completes in the same loop turn.
    done, _pending = await asyncio.wait((future,), timeout=_required_remaining_seconds(deadline))
    if not done:
        raise TimeoutError("image build context preparation deadline expired")
    return future.result()


@asynccontextmanager
async def _async_image_build_request(
    image: Image, *, deadline: float | None,
) -> AsyncIterator[tuple[JsonObject, BinaryIO]]:
    limiter = _build_context_limiter()
    admission = asyncio.create_task(limiter.acquire())
    try:
        await _await_build_context_step(admission, deadline)
    except BaseException:
        if admission.done() and not admission.cancelled() and admission.exception() is None:
            limiter.release()
        else:
            admission.cancel()
        raise
    loop = asyncio.get_running_loop()
    try:
        _required_remaining_seconds(deadline)
        future = _BUILD_CONTEXT_EXECUTOR.submit(_prepare_image_build_request, image)
    except BaseException:
        limiter.release()
        raise

    def finished(_future):
        try:
            loop.call_soon_threadsafe(limiter.release)
        except RuntimeError:
            pass  # A closed loop has no remaining admission waiters.

    future.add_done_callback(finished)
    wrapped = asyncio.wrap_future(future)
    # Retrieve late errors if cancellation means nobody can await this wrapper.
    wrapped.add_done_callback(lambda value: None if value.cancelled() else value.exception())
    try:
        payload, archive, owner = await _await_build_context_step(wrapped, deadline)
    except BaseException:
        future.add_done_callback(_discard_image_build_request)
        future.cancel()  # Queued work can be canceled; running work owns cleanup.
        raise
    try:
        yield payload, archive
    finally:
        owner.close()


@contextmanager
def _image_build_request(
    image: Image,
) -> Iterator[tuple[JsonObject, BinaryIO]]:
    if not isinstance(image, Image):
        raise TypeError("build_image() requires an Image from Image.from_dockerfile()")
    spec = image.to_build_spec()
    payload = dict(vars(spec))
    payload["build_args"] = dict(spec.build_args)
    payload["labels"] = dict(spec.labels)
    if payload["tag"] is None:
        payload.pop("tag")
    context_path = Path(str(payload["context_path"]))
    if not context_path.is_dir():
        raise ValueError(f"image build context is not a directory: {context_path}")
    with _tar_gz_directory(context_path) as archive:
        digest, size = _build_context_archive_identity(archive)
        if size > MAX_FILE_BODY_BYTES:
            raise SandboxApiError(
                f"build context exceeds the {MAX_FILE_BODY_BYTES} byte upload limit"
            )
        payload.update(
            {
                "context_path": ".",
                "context_archive_digest": digest,
                "context_archive_size": size,
                "context_archive_format": "tar.gz",
            }
        )
        yield payload, archive


def _image_recipes(recipes: Iterable[ImageRecipe]) -> list[ImageRecipe]:
    recipes = list(recipes)
    if not recipes or not all(isinstance(recipe, ImageRecipe) for recipe in recipes):
        raise ValueError("register_image_recipes() needs one or more ImageRecipe values")
    if len({recipe.name for recipe in recipes}) != len(recipes):
        raise ValueError("image recipe names must be unique")
    return recipes


def _image_names(names: Iterable[str]) -> list[str]:
    if isinstance(names, str):
        raise TypeError("pass an iterable of image names, not one string")
    names = list(dict.fromkeys(names))
    if not names or not all(isinstance(name, str) and name for name in names):
        raise ValueError("image names must be non-empty strings")
    return names



def _image_index_path(path: str, **query: object) -> str:
    query = {key: value for key, value in query.items() if value not in (None, "")}
    return path + ("?" + parse.urlencode(query) if query else "")


def _image_index_page_size(page_size: int) -> int:
    if isinstance(page_size, bool) or not isinstance(page_size, int) or not 1 <= page_size <= 5000:
        raise ValueError("page_size must be an integer from 1 to 5000")
    return page_size


def _image_index_task_ids(payload: JsonObject, environment: str) -> JsonObject:
    task_ids = payload.get("task_ids")
    if not isinstance(task_ids, list) or not all(isinstance(task, str) for task in task_ids):
        raise SandboxApiError("gateway returned an invalid task id list", body=payload)
    return {"environment": payload.get("environment", environment), "task_ids": task_ids,
            "excluded": dict(payload.get("excluded") or {})}


def _image_recipe_registration(registered: list[JsonObject]) -> JsonObject:
    return {"registered": len(registered), "changed": sum(1 for row in registered if row.get("changed")),
            "recipes": registered}


def _image_statuses(result: object) -> dict[str, JsonObject]:
    images = result.get("images") if isinstance(result, dict) else None
    if not isinstance(images, dict):
        raise SandboxApiError("gateway returned an invalid image ensure payload", body=result)
    return images


def _transient_image_poll_error(exc: SandboxApiError) -> bool:
    return exc.status_code in {408, 429, 500, 502, 503, 504} or (
        exc.status_code is None and isinstance(exc.__cause__, OSError))


def _image_build_response(payload: JsonObject) -> JsonObject:
    build = payload.get("build")
    if (
        not isinstance(build, dict)
        or not isinstance(build.get("build_id"), str)
        or not build["build_id"]
    ):
        raise SandboxApiError(
            "gateway returned an invalid image build payload",
            body=payload,
        )
    return build


def _successful_image_build(build: JsonObject) -> JsonObject:
    if build.get("status") != "succeeded":
        raise SandboxApiError(
            f"image build failed: {build.get('error') or build.get('status')}",
            body={"build": build},
        )
    return build


def _image_reference(image: object) -> str:
    if not isinstance(image, Image):
        raise TypeError("sandbox image must be an Image")
    return image.reference


def _image_reference_headers(
    image: Image | None,
    *,
    pull_reference: bool = False,
) -> dict[str, str]:
    if image is None:
        return {}
    if not isinstance(image, Image):
        raise TypeError("sandbox image must be an Image")
    if pull_reference and image.tag is not None:
        kind = "registry"
    elif image.name is not None:
        kind = "name"
    elif image.tag is not None:
        kind = "registry"
    else:
        return {}
    return {IMAGE_REFERENCE_KIND_HEADER: kind}


def _image_pull_reference(image: Image) -> str:
    if not isinstance(image, Image):
        raise TypeError("image must be an Image")
    return image.tag or image.reference


def _non_empty_string(name: str, value: object) -> str:
    text = str(value).strip()
    if not text:
        raise ValueError(f"{name} cannot be empty")
    return text


def _required_env(env: Mapping[str, str], name: str) -> str:
    value = str(env.get(name) or "").strip()
    if not value:
        raise ValueError(f"{name} is required")
    return value


def _positive_env_float(
    env: Mapping[str, str],
    name: str,
    *,
    default: float,
) -> float:
    raw = str(env.get(name) or "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be a number") from exc
    if value <= 0:
        raise ValueError(f"{name} must be positive")
    return value


def _aiohttp_timeout(timeout_seconds: float | None) -> object:
    if timeout_seconds is None:
        return None
    try:
        from aiohttp import ClientTimeout
    except ImportError:
        return timeout_seconds
    return ClientTimeout(total=timeout_seconds)


def _deadline(timeout_seconds: float | None) -> float | None:
    if timeout_seconds is None:
        return None
    return time.monotonic() + max(0.0, float(timeout_seconds))


def _remaining_seconds(deadline: float | None) -> float | None:
    if deadline is None:
        return None
    return max(0.0, deadline - time.monotonic())


def _required_remaining_seconds(deadline: float | None) -> float | None:
    remaining = _remaining_seconds(deadline)
    if remaining is not None and remaining <= 0:
        raise TimeoutError("node-agent request deadline expired")
    return remaining


def _request_timeout_seconds(
    remaining_seconds: float | None,
    default_timeout_seconds: float,
) -> float:
    default_timeout_seconds = max(0.001, float(default_timeout_seconds))
    if remaining_seconds is None:
        return default_timeout_seconds
    return max(0.001, min(default_timeout_seconds, remaining_seconds))


def _image_build_timeout_message(
    build_id_or_image_id: str,
    build: JsonObject | None,
) -> str:
    if not isinstance(build, dict):
        return f"image build did not finish: {build_id_or_image_id}"
    details = [
        f"status={build.get('status')}",
        f"updated_at={build.get('updated_at')}",
    ]
    error = build.get("error")
    if error:
        details.append(f"error={error}")
    log_tail = str(build.get("log_tail") or "").strip()
    if log_tail:
        details.append(f"log_tail={log_tail[-500:]}")
    return f"image build did not finish: {build_id_or_image_id} ({', '.join(details)})"


@contextmanager
def _tar_gz_directory(path: Path) -> Iterator[BinaryIO]:
    with tempfile.SpooledTemporaryFile(
        max_size=BUILD_CONTEXT_SPOOL_MEMORY_BYTES,
        mode="w+b",
    ) as buffer:
        with gzip.GzipFile(
            filename="",
            mode="wb",
            fileobj=buffer,
            mtime=0,
        ) as compressed:
            with tarfile.open(
                fileobj=compressed,
                mode="w|",
                format=tarfile.PAX_FORMAT,
            ) as archive:
                for item in sorted(
                    path.rglob("*"),
                    key=lambda candidate: candidate.relative_to(path).as_posix(),
                ):
                    info = archive.gettarinfo(
                        str(item),
                        arcname=item.relative_to(path).as_posix(),
                    )
                    _normalize_build_context_tar_info(info)
                    if info.isfile():
                        with item.open("rb") as source:
                            archive.addfile(info, source)
                    else:
                        archive.addfile(info)
        buffer.seek(0)
        yield buffer


def _normalize_build_context_tar_info(info: tarfile.TarInfo) -> None:
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    info.mtime = 0
    info.pax_headers = {}


def _build_context_archive_identity(source: BinaryIO) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    source.seek(0)
    while chunk := source.read(BUILD_CONTEXT_STREAM_CHUNK_BYTES):
        digest.update(chunk)
        size += len(chunk)
    source.seek(0)
    return f"sha256:{digest.hexdigest()}", size


def _build_context_reference_matches(
    value: object,
    *,
    digest: str,
    size: int,
) -> bool:
    if not isinstance(value, dict):
        return False
    stored_size = value.get("size")
    return (
        value.get("digest") == digest
        and isinstance(stored_size, int)
        and not isinstance(stored_size, bool)
        and stored_size == size
    )


async def _async_file_chunks(source: BinaryIO) -> AsyncIterator[bytes]:
    while chunk := await asyncio.to_thread(
        source.read,
        BUILD_CONTEXT_STREAM_CHUNK_BYTES,
    ):
        yield chunk


def _exec_payload(
    command: str | Sequence[str],
    *,
    env: Mapping[str, str] | None,
    working_dir: str | None,
    stdin: bool,
    tty: bool,
) -> JsonObject:
    return {
        "command": _command_list(command),
        "env": dict(env or {}),
        "working_dir": working_dir,
        "stdin": stdin,
        "tty": tty,
    }


def _job_id(value: str | None) -> str:
    result = (value or f"job-{uuid.uuid4().hex}").strip()
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", result) is None:
        raise ValueError("job_id must match [A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")
    return result


def _process_signal(value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 64:
        raise ValueError("signal must be an integer in [1, 64]")
    return value


def _job_payload(
    command: str | Sequence[str],
    *,
    job_id: str,
    env: Mapping[str, str] | None,
    working_dir: str | None,
    max_stdout_bytes: int | None,
    max_stderr_bytes: int | None,
) -> JsonObject:
    return _present(
        {
            "job_id": job_id,
            "argv": _command_list(command),
            "env": dict(env or {}),
            "cwd": working_dir or "/workspace",
            "max_stdout_bytes": (
                int(max_stdout_bytes) if max_stdout_bytes is not None else None
            ),
            "max_stderr_bytes": (
                int(max_stderr_bytes) if max_stderr_bytes is not None else None
            ),
        }
    )


def _job_record(response: object) -> SandboxJobRecord:
    if not isinstance(response, dict):
        raise SandboxApiError("gateway returned an invalid job response", body=response)
    return SandboxJobRecord.from_payload(response.get("job"))


def _prepare_capacity_payload(
    *,
    count: int,
    cpus: float | None,
    memory_mb: int | None,
    disk_mb: int | None,
    image: Image | None,
    parkable: bool,
    ttl_seconds: int,
    prepare_id: str | None,
) -> JsonObject:
    return _present(
        {
            "count": count,
            "ttl_seconds": ttl_seconds,
            "id": prepare_id,
            "cpus": cpus,
            "memory_mb": memory_mb,
            "disk_mb": disk_mb,
            "image": _image_pull_reference(image) if image is not None else None,
            "parkable": True if parkable else None,
        }
    )


def _image_pull_payload(
    image: Image,
    *,
    image_id: str | None,
    count: int,
    cpus: float | None,
    memory_mb: int | None,
    disk_mb: int | None,
    sandbox_nodes_only: bool,
) -> JsonObject:
    return _present(
        {
            "image": _image_pull_reference(image),
            "count": count,
            "sandbox_nodes_only": sandbox_nodes_only,
            "id": image_id,
            "cpus": cpus,
            "memory_mb": memory_mb,
            "disk_mb": disk_mb,
        }
    )


def _prepare_builder_payload(
    *,
    count: int,
    ttl_seconds: int,
    prepare_id: str | None,
) -> JsonObject:
    return _present({"count": count, "ttl_seconds": ttl_seconds, "id": prepare_id})


def _present(values: JsonObject) -> JsonObject:
    return {key: value for key, value in values.items() if value is not None}


def _command_list(command: str | Sequence[str]) -> list[str]:
    if isinstance(command, str):
        return [command]
    return [str(item) for item in command]


def _quote_segment(value: str) -> str:
    return parse.quote(value, safe="")


def _file_path(sandbox_id: str, container_path: str) -> str:
    return (
        f"/v1/sandboxes/{_quote_segment(sandbox_id)}/files?"
        f"{parse.urlencode({'path': container_path})}"
    )


def _validate_file_upload_response(
    response: JsonObject,
    *,
    sandbox_id: str,
    container_path: str,
    expected_size: int,
) -> JsonObject:
    if (
        response.get("ok") is not True
        or response.get("sandbox_id") != sandbox_id
        or response.get("path") != container_path
        or response.get("size") != expected_size
    ):
        raise SandboxApiError(
            "gateway returned an invalid file upload acknowledgement",
            body=response,
        )
    return response


@dataclass(frozen=True)
class _FileArchive:
    """Validated upload_files input: sorted member names relative to base_dir."""

    base_dir: str
    members: tuple[tuple[str, bytes], ...]
    mode: int
    total_bytes: int

    def container_path(self, name: str) -> str:
        return f"{self.base_dir.rstrip('/')}/{name}"

    def body(self) -> bytes:
        """A deterministic gzip-compressed PAX tar of the regular files."""
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
            for name, content in self.members:
                info = tarfile.TarInfo(name)
                info.size = len(content)
                info.mode = self.mode
                # The sandbox sets owner and mtime at extraction.
                info.mtime = 0
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                tar.addfile(info, io.BytesIO(content))
        body = gzip.compress(raw.getvalue(), compresslevel=6, mtime=0)
        if len(body) > MAX_FILE_BODY_BYTES:
            raise ValueError(
                f"compressed archive exceeds the {MAX_FILE_BODY_BYTES} byte upload limit"
            )
        return body

    def summary(self, sandbox_id: str, **extra: Any) -> JsonObject:
        return {
            "ok": True,
            "sandbox_id": sandbox_id,
            "path": self.base_dir,
            "files": len(self.members),
            "bytes": self.total_bytes,
            **extra,
        }


def _file_archive(
    files: Mapping[str, bytes | str],
    *,
    base_dir: str,
    mode: int,
) -> _FileArchive:
    if not isinstance(base_dir, str) or not base_dir.startswith("/"):
        raise ValueError(f"base_dir must be an absolute container path: {base_dir!r}")
    base_parts = _container_path_parts(base_dir, "base_dir")
    if isinstance(mode, bool) or not isinstance(mode, int) or not 0 <= mode <= 0o777:
        raise ValueError(f"mode must be a permission mode from 0 to 0o777: {mode!r}")
    if len(files) > MAX_ARCHIVE_FILES:
        raise ValueError(f"upload_files accepts at most {MAX_ARCHIVE_FILES} files")
    named: dict[str, tuple[str, bytes]] = {}
    total = 0
    for path, content in files.items():
        if not isinstance(path, str):
            raise TypeError(f"file paths must be strings: {path!r}")
        if not isinstance(content, (bytes, str)):
            raise TypeError(f"file content must be bytes or str: {path!r}")
        if not path:
            raise ValueError("file path is empty")
        if path.endswith("/"):
            raise ValueError(f"file path ends with '/': {path!r}")
        parts = _container_path_parts(path, "file path")
        if path.startswith("/"):
            if parts[: len(base_parts)] != base_parts:
                raise ValueError(f"file path {path!r} is not under base_dir {base_dir!r}")
            parts = parts[len(base_parts):]
        if not parts:
            raise ValueError(f"file path {path!r} names base_dir itself")
        name = "/".join(parts)
        if name in named:
            raise ValueError(
                f"file paths {named[name][0]!r} and {path!r} name the same file"
            )
        data = _bytes_payload(content)
        total += len(data)
        named[name] = (path, data)
    if total > MAX_FILE_BODY_BYTES:
        raise ValueError(f"files exceed the {MAX_FILE_BODY_BYTES} byte upload limit")
    for name in named:
        parts = name.split("/")
        for depth in range(1, len(parts)):
            parent = "/".join(parts[:depth])
            if parent in named:
                raise ValueError(
                    f"file path {named[parent][0]!r} is a parent directory of "
                    f"{named[name][0]!r}"
                )
    return _FileArchive(
        base_dir="/" + "/".join(base_parts),
        members=tuple((name, named[name][1]) for name in sorted(named)),
        mode=mode,
        total_bytes=total,
    )


def _container_path_parts(path: str, what: str) -> list[str]:
    if any(unicodedata.category(char) == "Cc" for char in path):
        raise ValueError(f"{what} contains a control character: {path!r}")
    parts = [part for part in path.split("/") if part not in ("", ".")]
    if ".." in parts:
        raise ValueError(f"{what} has a '..' component: {path!r}")
    return parts


def _archive_path(sandbox_id: str, base_dir: str) -> str:
    return (
        f"/v1/sandboxes/{_quote_segment(sandbox_id)}/archive?"
        f"{parse.urlencode({'path': base_dir})}"
    )


def _validate_archive_upload_response(
    response: JsonObject,
    *,
    sandbox_id: str,
    archive: _FileArchive,
    size: int,
) -> JsonObject:
    if (
        response.get("ok") is not True
        or response.get("sandbox_id") != sandbox_id
        or response.get("path") != archive.base_dir
        or response.get("files") != len(archive.members)
        or response.get("bytes") != archive.total_bytes
        or response.get("size") != size
    ):
        raise SandboxApiError(
            "gateway returned an invalid archive upload acknowledgement",
            body=response,
        )
    return response


def _exec_events_path(
    session_id: str,
    after: int,
    limit: int,
    wait_seconds: float,
) -> str:
    query = parse.urlencode(
        {
            "after": max(0, after),
            "limit": max(1, limit),
            "wait_seconds": max(0.0, wait_seconds),
        }
    )
    return f"/v1/exec/{_quote_segment(session_id)}/events?{query}"


def _stdin_content(
    data: str | bytes | bytearray | memoryview,
) -> tuple[str | None, bytes | None]:
    if isinstance(data, str):
        return data, None
    if isinstance(data, (bytes, bytearray, memoryview)):
        raw = bytes(data)
        try:
            return raw.decode("utf-8"), None
        except UnicodeDecodeError:
            return None, raw
    raise TypeError("stdin data must be str or bytes")


def _bytes_payload(data: str | bytes) -> bytes:
    if isinstance(data, bytes):
        return data
    return data.encode("utf-8")


def _read_file_bytes(path: Path, *, limit: int) -> bytes:
    size = path.stat().st_size
    if size > limit:
        raise SandboxApiError(f"file exceeds the {limit} byte upload limit")
    data = path.read_bytes()
    if len(data) > limit:
        raise SandboxApiError(f"file exceeds the {limit} byte upload limit")
    return data


def _node_request_content(
    default_headers: Mapping[str, str],
    payload: JsonObject | None,
    body: bytes | BinaryIO | None,
    body_size: int | None,
    content_type: str | None,
    extra_headers: Mapping[str, str] | None,
) -> tuple[bytes | BinaryIO | None, dict[str, str], bool]:
    serialized = json.dumps(payload).encode("utf-8") if payload is not None else None
    request_body = serialized if serialized is not None else body
    known_size = len(request_body) if isinstance(request_body, bytes) else body_size
    if request_body is not None and known_size is None:
        raise TypeError("body_size is required for streamed request bodies")
    body_limit = MAX_JSON_BODY_BYTES if payload is not None else MAX_FILE_BODY_BYTES
    if known_size is not None and known_size > body_limit:
        raise SandboxApiError(f"request body exceeds the {body_limit} byte limit")
    headers = dict(default_headers)
    headers.update(dict(extra_headers or {}))
    if payload is not None:
        headers["Content-Type"] = "application/json"
    elif content_type is not None:
        headers["Content-Type"] = content_type
    streamed = request_body is not None and not isinstance(request_body, bytes)
    if streamed:
        headers["Content-Length"] = str(known_size)
    return request_body, headers, streamed


def _decode_node_json(
    raw: str,
    *,
    status: int,
    headers: Mapping[str, str],
) -> JsonObject:
    try:
        decoded = json.loads(raw) if raw else {}
    except json.JSONDecodeError as exc:
        if 200 <= status < 300:
            raise SandboxApiError(
                f"node-agent returned invalid JSON: {exc}",
                status_code=status,
                body={"error": raw},
                headers=headers,
            ) from exc
        decoded = {"error": raw}
    if not 200 <= status < 300:
        raise SandboxApiError(
            f"node-agent request failed ({status}): {decoded}",
            status_code=status,
            body=decoded,
            headers=headers,
        )
    if not isinstance(decoded, dict):
        raise SandboxApiError(
            "node-agent returned a non-object JSON payload",
            body=decoded,
        )
    return decoded


def _sync_node_error(exc: error.HTTPError) -> SandboxApiError:
    headers = response_headers(exc)
    try:
        raw = read_sync_response(exc, limit=MAX_JSON_RESPONSE_BYTES).decode(
            "utf-8",
            errors="replace",
        )
    except ResponseTooLargeError as size_exc:
        raise SandboxApiError(
            str(size_exc),
            status_code=exc.code,
            headers=headers,
        ) from size_exc
    finally:
        exc.close()
    return _node_error(raw, status=exc.code, headers=headers)


def _node_error(
    raw: str,
    *,
    status: int,
    headers: Mapping[str, str],
) -> SandboxApiError:
    try:
        _decode_node_json(raw, status=status, headers=headers)
    except SandboxApiError as api_error:
        return api_error
    raise AssertionError("HTTP error decoded as success")


def _sync_connect_failure(exc: OSError) -> bool:
    # urllib wraps connection setup errors. A reset/read timeout after dispatch
    # is ambiguous and must not cause arbitrary mutations to be replayed.
    reason = exc.reason if isinstance(exc, error.URLError) else None
    return isinstance(reason, socket.gaierror) or (
        isinstance(reason, OSError)
        and reason.errno in {errno.ECONNREFUSED, errno.ENETUNREACH, errno.EHOSTUNREACH}
    )


def _connection_retry_delay(attempt: int, max_attempts: int | None) -> float | None:
    if attempt + 1 >= min(max_attempts or 5, 5):
        return None
    return min(2.0, 0.25 * 2 ** attempt)


def _connection_error(exc: Exception, attempts: int) -> SandboxApiError:
    cause = getattr(exc, "os_error", getattr(exc, "reason", exc))
    detail = f"{type(cause).__name__}: {cause!s} (errno={getattr(cause, 'errno', None)})"
    return SandboxApiError(
        f"node-agent connection failed after {attempts} attempts: {detail}",
        body={"error_code": "client_connection_failed", "attempts": attempts},
    )


def _retry_error(
    api_error: SandboxApiError,
    attempt: int,
    *,
    method: str,
    path: str,
    max_attempts: int | None,
) -> float | None:
    status = api_error.status_code
    if status is None or not _should_retry_ucloud_unavailable(
        status,
        api_error.body,
        attempt,
        method=method,
        path=path,
        max_attempts=max_attempts,
    ):
        return None
    return _ucloud_unavailable_retry_delay(
        attempt,
        api_error.headers,
        method=method,
        path=path,
    )


def _should_retry_ucloud_unavailable(
    status_code: int,
    body: object,
    attempt: int,
    *,
    method: str = "GET",
    path: str = "",
    max_attempts: int | None = UCLOUD_UNAVAILABLE_RETRY_ATTEMPTS,
) -> bool:
    normalized_method = method.upper()
    if normalized_method == "POST" and path == SANDBOX_GROUP_PATH:
        # create_sandbox_group repeats the request itself, so that every
        # answer's placed members reach the caller.
        return False
    error_code = body.get("error_code") if isinstance(body, dict) else None
    image_resolution_fence = (
        normalized_method == "POST"
        and path in IMAGE_RESOLUTION_PRE_DISPATCH_PATHS
        and error_code in IMAGE_RESOLUTION_PRE_DISPATCH_ERROR_CODES
    )
    # Deleting a sandbox is idempotent (the gateway reuses the route's delete
    # operation id), so a node still draining a memory publication is replayed.
    delete_drain = (
        normalized_method == "DELETE"
        and path.startswith("/v1/sandboxes/")
        and "/" not in path[len("/v1/sandboxes/"):].split("?", 1)[0]
        and error_code == "memory_publication_draining"
    )
    # A group delete is idempotent too: a repeat deletes the members left.
    group_delete = (
        normalized_method == "DELETE" and path.startswith(SANDBOX_GROUP_PATH + "/")
    )
    builder_admission_fence = (
        normalized_method == "POST"
        and path == "/v1/images/build"
        and error_code in {"builder_not_ready", "builder_busy", "node_admission_closed"}
    )
    pre_dispatch_fence = (
        status_code in {408, 425, 429, 500, 502, 503, 504}
        and isinstance(body, dict)
        and body.get("retryable") is True
        and (
            error_code
            in {
                "http_request_capacity_exhausted",
                "snapshot_publication_pending",
                "node_active_exec_deferred",
                "node_restore_busy",
                "node_startup_busy",
                "gateway_startup_busy",
                # A parked sandbox found no wake capacity (for example a
                # CPU-saturated node); the gateway refused before dispatching.
                "wake_destination_unavailable",
                "migration_destination_unavailable",
            }
            or image_resolution_fence
            or builder_admission_fence
            or delete_drain
            or group_delete
        )
    )
    stable_create = normalized_method == "POST" and path == "/v1/sandboxes"
    attempt_limit = (
        max_attempts
        if pre_dispatch_fence or stable_create
        else min(
            max_attempts or UCLOUD_UNAVAILABLE_RETRY_ATTEMPTS,
            UCLOUD_UNAVAILABLE_RETRY_ATTEMPTS,
        )
    )
    if attempt_limit is not None and attempt >= attempt_limit - 1:
        return False
    if pre_dispatch_fence:
        # The gateway returns these exact fences before downstream work is
        # dispatched. Replaying them is therefore safe even for methods that
        # are not generally idempotent.
        return True
    if (
        status_code in {408, 425, 429, 500, 502, 503, 504}
        and isinstance(body, dict)
        and body.get("retryable") is True
        and (
            normalized_method in {"GET", "HEAD", "OPTIONS"}
            or (normalized_method == "POST" and path == "/v1/sandboxes")
        )
    ):
        return True
    if status_code != UCLOUD_UNAVAILABLE_STATUS:
        return False
    if not (
        normalized_method in {"GET", "HEAD", "OPTIONS"}
        or (normalized_method == "POST" and path == "/v1/sandboxes")
    ):
        return False
    text = _ucloud_unavailable_error_text(body).lower()
    return "job is unavailable" in text and "ucloud" in text


def _ucloud_unavailable_retry_attempts(method: str, path: str) -> int | None:
    if method.upper() == "POST" and path == "/v1/images/build":
        # Only explicit pre-dispatch fences qualify for this deadline-bound
        # budget. Ambiguous build failures must never be blindly resubmitted.
        return None
    if method.upper() == "POST" and path in {"/v1/sandboxes", SANDBOX_GROUP_PATH}:
        return UCLOUD_CREATE_RETRY_ATTEMPTS
    if path.startswith(("/v1/sandboxes/", "/v1/exec/")):
        return UCLOUD_SANDBOX_OPERATION_RETRY_ATTEMPTS
    return UCLOUD_UNAVAILABLE_RETRY_ATTEMPTS


def _retry_attempt_numbers(max_attempts: int | None) -> Iterator[int]:
    attempt = 0
    while max_attempts is None or attempt < max_attempts:
        yield attempt
        attempt += 1


def _ucloud_unavailable_error_text(body: object) -> str:
    if isinstance(body, str):
        return body
    if isinstance(body, dict):
        values = []
        for key in ("error", "message", "detail", "upstream_body_preview"):
            value = body.get(key)
            if isinstance(value, str):
                values.append(value)
        return "\n".join(values)
    return ""


def _ucloud_unavailable_retry_delay(
    attempt: int,
    headers: object | None = None,
    *,
    method: str = "GET",
    path: str = "",
) -> float:
    max_delay = (
        UCLOUD_CREATE_RETRY_MAX_DELAY_SECONDS
        if method.upper() == "POST" and path == "/v1/sandboxes"
        else UCLOUD_UNAVAILABLE_RETRY_MAX_DELAY_SECONDS
    )
    client_backoff = min(
        max_delay,
        UCLOUD_UNAVAILABLE_RETRY_BASE_DELAY_SECONDS * (2 ** min(attempt, 16)),
    )
    retry_after = _retry_after_seconds(headers)
    if retry_after is not None:
        # A structured gateway retry response describes live control-plane
        # state (for example, a node scaling up), so Retry-After is the polling
        # cadence rather than merely a floor beneath transport backoff.  Taking
        # max(..., client_backoff) made a two-second poll grow to 30 seconds and
        # left newly ready nodes idle for most of a cold create.
        return min(
            60.0,
            retry_after * (1.0 + random.random() * UCLOUD_RETRY_AFTER_JITTER_RATIO),
        )
    return client_backoff


def _retry_after_seconds(headers: object | None) -> float | None:
    items = getattr(headers, "items", None)
    if not callable(items):
        return None
    raw = next(
        (value for key, value in items() if str(key).lower() == "retry-after"),
        None,
    )
    if raw is None:
        return None
    try:
        return max(0.0, min(60.0, float(raw)))
    except (TypeError, ValueError):
        pass
    try:
        retry_at = parsedate_to_datetime(str(raw))
    except (TypeError, ValueError, OverflowError):
        return None
    if retry_at.tzinfo is None:
        retry_at = retry_at.replace(tzinfo=timezone.utc)
    now = datetime.now(timezone.utc)
    return max(0.0, min(60.0, (retry_at - now).total_seconds()))


def _retry_budget_exhausted(error: SandboxApiError, attempts: int) -> SandboxApiError:
    # Preserve the server response for programmatic callers, but distinguish
    # exhausted retry time from an immediately propagated HTTP failure.
    return SandboxApiError(
        f"{error}; retry budget exhausted after {attempts} HTTP attempt(s): "
        "insufficient time remaining for the next retry",
        status_code=error.status_code,
        body=error.body,
        headers=error.headers,
    )


def _sleep_for_retry(delay_seconds: float, deadline: float | None) -> bool:
    remaining = _remaining_seconds(deadline)
    if remaining is not None and remaining <= delay_seconds:
        return False
    time.sleep(delay_seconds)
    return True


async def _async_sleep_for_retry(
    delay_seconds: float,
    deadline: float | None,
) -> bool:
    remaining = _remaining_seconds(deadline)
    if remaining is not None and remaining <= delay_seconds:
        return False
    await asyncio.sleep(delay_seconds)
    return True


def _exec_event_payloads(session_id: str, value: object) -> list[JsonObject]:
    if not isinstance(value, list):
        raise SandboxApiError(
            "gateway returned an invalid exec event payload",
            body={"session_id": session_id, "events": value},
        )
    if not all(isinstance(item, dict) for item in value):
        raise SandboxApiError(
            "gateway returned a malformed exec event",
            body={"session_id": session_id, "events": value},
        )
    return [dict(item) for item in value]


def _next_exec_sequence(
    session_id: str,
    previous_sequence: int,
    event: Mapping[str, Any],
) -> int:
    received = event.get("sequence")
    if isinstance(received, bool) or not isinstance(received, int):
        raise SandboxApiError(
            "gateway returned an exec event with an invalid sequence",
            body={"session_id": session_id, "event": dict(event)},
        )
    expected = previous_sequence + 1
    if received != expected:
        raise ExecEventHistoryLostError(
            session_id,
            expected_sequence=expected,
            received_sequence=received,
        )
    return received


def _exec_result(
    session_id: str,
    session: JsonObject,
    events: list[JsonObject],
) -> SandboxExecResult:
    stdout = "".join(
        str(event.get("data") or "")
        for event in events
        if event.get("stream") == "stdout"
    )
    stderr = "".join(
        str(event.get("data") or "")
        for event in events
        if event.get("stream") == "stderr"
    )
    return SandboxExecResult(
        session_id=session_id,
        status=str(session.get("status") or ""),
        exit_code=session.get("exit_code")
        if isinstance(session.get("exit_code"), int)
        else None,
        stdout=stdout,
        stderr=stderr,
        events=tuple(events),
        session=dict(session),
    )
