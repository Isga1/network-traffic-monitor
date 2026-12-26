"""Persistence across two real server processes with an owned, graceful shutdown."""
import asyncio
import multiprocessing
import socket
import time

import httpx
import uvicorn

from backend.main import create_app


def serve(settings, port, stop):
    server = uvicorn.Server(uvicorn.Config(create_app(settings), host="127.0.0.1", port=port, log_level="error"))

    async def run():
        async def watch_stop():
            while not stop.is_set():
                await asyncio.sleep(.05)
            server.should_exit = True

        watcher = asyncio.create_task(watch_stop())
        try:
            await server.serve()
        finally:
            watcher.cancel()
            try:
                await watcher
            except asyncio.CancelledError:
                pass

    asyncio.run(run())


def wait_ready(client, process):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        assert process.is_alive(), "Server exited before becoming ready"
        try:
            if client.get("/api/v1/health").status_code == 200:
                return
        except httpx.TransportError:
            pass
        time.sleep(.05)
    raise AssertionError("Server startup timed out")


def test_persistence_across_real_server_processes(settings, baseline):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    context = multiprocessing.get_context("spawn")
    before, capture_id = None, None
    for generation in range(2):
        stop = context.Event()
        process = context.Process(target=serve, args=(settings, port, stop), daemon=True)
        process.start()
        try:
            with httpx.Client(base_url=f"http://127.0.0.1:{port}", timeout=10, trust_env=False) as client:
                wait_ready(client, process)
                if generation == 0:
                    response = client.post("/api/v1/imports", files={"file": (baseline.name, baseline.read_bytes())})
                    assert response.status_code == 202
                    import_id = response.json()["import_id"]
                    deadline = time.monotonic() + 20
                    while time.monotonic() < deadline:
                        job = client.get(f"/api/v1/imports/{import_id}").json()
                        if job["status"] == "completed":
                            capture_id = job["capture_id"]
                            break
                        assert job["status"] != "failed", job
                        time.sleep(.05)
                    assert capture_id
                    before = client.get(f"/api/v1/captures/{capture_id}").json()
                else:
                    root = f"/api/v1/captures/{capture_id}"
                    assert client.get(root).json() == before
                    assert before["total_packet_count"] == 1379
                    assert client.get(root + "/flows").json()["total"] == 36
                    points = client.get(root + "/traffic").json()["items"]
                    assert sum(point["packet_count"] for point in points) == 1379
                    assert sum(point["byte_count"] for point in points) == 597372
                    assert client.get(root).json()["packet_index_status"] == "ready"
                    assert client.get(root + "/packets").json()["total"] == 1379
                    assert len(client.get(root + "/packets/1/bytes").content) == 1570
        finally:
            stop.set()
            process.join(timeout=15)
            assert not process.is_alive(), "Owned server did not finish graceful shutdown"
        assert process.exitcode == 0
