"""Tests for dedicated sandbox resource_class and allocation metadata."""

from __future__ import annotations

from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
import unittest

from ucloud_sandboxes_sdk import (
    AsyncSandboxClient,
    Image,
    SandboxClient,
    SandboxDedicatedAllocation,
    SandboxGroupMember,
    SandboxSpec,
)


class _FakeDedicatedGateway:
    def __init__(self) -> None:
        self.received_payloads: list[dict] = []
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                parent.received_payloads.append(body)
                if self.path == "/v1/sandboxes":
                    record = {
                        "id": body["id"],
                        "state": "running",
                        "spec": body,
                    }
                    if body.get("resource_class") == "dedicated":
                        record["dedicated"] = {
                            "cpus": [2, 3],
                            "cpuset": "2-3",
                            "memory_mb": body["memory_mb"],
                        }
                    payload = json.dumps({"sandbox": record}).encode("utf-8")
                    self.send_response(HTTPStatus.CREATED)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return
                self.send_response(HTTPStatus.NOT_FOUND)
                self.end_headers()

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        host, port = self._server.server_address
        self.url = f"http://{host}:{port}"

    def close(self) -> None:
        self._server.shutdown()
        self._thread.join(timeout=5)
        self._server.server_close()


class DedicatedSdkTests(unittest.TestCase):
    def test_shared_spec_omits_resource_class_and_dedicated_validates(self) -> None:
        image = Image.from_name("bench:v1")
        shared = SandboxSpec(id="sb-1", image=image, cpus=1, memory_mb=1024, disk_mb=2048)
        self.assertNotIn("resource_class", shared.to_dict())

        dedicated = SandboxSpec(
            id="ded-1",
            image=image,
            cpus=2,
            memory_mb=4096,
            disk_mb=8192,
            resource_class="dedicated",
        )
        self.assertEqual(dedicated.to_dict()["resource_class"], "dedicated")

        benchmark = SandboxSpec.benchmark(
            id="bench-1",
            image=image,
            cpus=4,
            memory_mb=8192,
            disk_mb=16384,
            resource_class="dedicated",
        )
        self.assertEqual(benchmark.profile, "linux_host")
        self.assertEqual(benchmark.to_dict()["resource_class"], "dedicated")

        with self.assertRaises(ValueError):
            SandboxSpec(
                id="bad-class",
                image=image,
                cpus=2,
                memory_mb=4096,
                resource_class="exclusive",  # type: ignore[arg-type]
            )

        with self.assertRaises(ValueError):
            SandboxSpec(
                id="bad-cpu",
                image=image,
                cpus=1.5,
                memory_mb=4096,
                resource_class="dedicated",
            ).to_dict()

        with self.assertRaises(ValueError):
            SandboxSpec(
                id="bad-mem",
                image=image,
                cpus=2,
                resource_class="dedicated",
            ).to_dict()

        ded_managed_payload = SandboxSpec(
            id="ded-managed",
            image=image,
            cpus=2,
            memory_mb=4096,
            disk_mb=8192,
            parkable=False,
            managed_process=True,
            resource_class="dedicated",
        ).to_dict()
        self.assertEqual(ded_managed_payload["resource_class"], "dedicated")
        self.assertTrue(ded_managed_payload["managed_process"])
        self.assertNotIn("parkable", ded_managed_payload)

        with self.assertRaises(ValueError):
            SandboxSpec(
                id="bad-park",
                image=image,
                cpus=2,
                memory_mb=4096,
                parkable=True,
                resource_class="dedicated",
            ).to_dict()

    def test_sync_and_async_handles_expose_dedicated_allocation(self) -> None:
        import asyncio

        gateway = _FakeDedicatedGateway()
        self.addCleanup(gateway.close)
        image = Image.from_name("bench:v1")

        client = SandboxClient(gateway.url, api_token="tok")
        shared_handle = client.create_sandbox(
            SandboxSpec(id="sh-1", image=image, cpus=1, memory_mb=1024, disk_mb=2048)
        )
        self.assertIsNone(shared_handle.dedicated)
        self.assertNotIn("resource_class", gateway.received_payloads[-1])

        ded_handle = client.create_sandbox(
            SandboxSpec(
                id="ded-1",
                image=image,
                cpus=2,
                memory_mb=4096,
                disk_mb=2048,
                resource_class="dedicated",
            )
        )
        self.assertEqual(gateway.received_payloads[-1]["resource_class"], "dedicated")
        self.assertEqual(
            ded_handle.dedicated,
            SandboxDedicatedAllocation(cpus=(2, 3), cpuset="2-3", memory_mb=4096),
        )

        async def run_async() -> SandboxDedicatedAllocation | None:
            async with AsyncSandboxClient(gateway.url, api_token="tok") as aclient:
                handle = await aclient.create_sandbox(
                    SandboxSpec(
                        id="ded-2",
                        image=image,
                        cpus=2,
                        memory_mb=4096,
                        disk_mb=2048,
                        resource_class="dedicated",
                    )
                )
                return handle.dedicated

        self.assertEqual(
            asyncio.run(run_async()),
            SandboxDedicatedAllocation(cpus=(2, 3), cpuset="2-3", memory_mb=4096),
        )

        member = SandboxGroupMember(
            id="grp-0000",
            status="running",
            record={"dedicated": {"cpus": [4, 5], "cpuset": "4-5", "memory_mb": 4096}},
        )
        self.assertEqual(
            member.dedicated,
            SandboxDedicatedAllocation(cpus=(4, 5), cpuset="4-5", memory_mb=4096),
        )


if __name__ == "__main__":
    unittest.main()
