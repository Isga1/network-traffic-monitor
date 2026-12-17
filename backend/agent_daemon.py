"""Outbound Agent runtime; WSS mode opens no listening socket."""

import asyncio
import json
import logging
import os
import socket
from pathlib import Path
import random
import signal
import ssl

import httpx
from websockets.asyncio.client import connect
from websockets.exceptions import InvalidStatus

from . import BUILD_ID, VERSION
from .client_http import challenge_message, tls_context, user_agent
from .config import Settings
from .http_utils import APIError
from .nodes.link import RPCPeer, allowed, MAX_BODY


logger = logging.getLogger(__name__)


def link_failure(error):
    if isinstance(error, InvalidStatus):
        return challenge_message(error.response.headers) or f"WebSocket handshake HTTP {error.response.status_code}"
    if isinstance(error, ssl.SSLError):
        return "TLS certificate verification failed"
    if isinstance(error, FileNotFoundError):
        return "TLS CA bundle could not be opened"
    if isinstance(error, socket.gaierror):
        return "DNS lookup failed"
    if isinstance(error, TimeoutError):
        return "connection or heartbeat timed out"
    if isinstance(error, OSError):
        return "TCP connection failed"
    return "WebSocket or heartbeat failed"


async def run_link(app, settings, stop):
    delay = 1
    runtime = os.environ.get("MONITOR_READY_DIR")
    linked = Path(runtime) / "linked" if runtime else None
    last_failure = None
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://127.0.0.1",
        trust_env=False,
    ) as client:
        while not stop.is_set():
            peer = None
            try:
                with app.state.database.connect() as c:
                    token = c.execute(
                        "SELECT token FROM agent_credentials WHERE id=1"
                    ).fetchone()[0]
                address = (
                    settings.agent_panel_url.rstrip("/")
                    + "/api/v1/link/agents/"
                    + settings.agent_node_id
                )
                tls = (
                    tls_context(settings.node_ca_bundle)
                    if address.startswith("wss:")
                    else None
                )
                async with connect(
                    address,
                    additional_headers={"Authorization": "Bearer " + token},
                    user_agent_header=user_agent("Agent"),
                    ssl=tls,
                    proxy=None,
                    max_size=MAX_BODY + 16384,
                    max_queue=8,
                    compression=None,
                    ping_interval=15,
                    ping_timeout=20,
                    open_timeout=15,
                    close_timeout=5,
                ) as ws:

                    async def handler(item):
                        method, path = item.get("method"), item.get("path")
                        if not allowed(method, path):
                            raise APIError(
                                403, "RPC_PATH_DENIED", "不允许执行该通道接口"
                            )
                        with app.state.database.connect() as c:
                            current = c.execute(
                                "SELECT token FROM agent_credentials WHERE id=1"
                            ).fetchone()[0]
                        response = await client.request(
                            method,
                            "/api/v1" + path,
                            params=item.get("params") or [],
                            json=item.get("body"),
                            headers={"Authorization": "Bearer " + current},
                        )
                        return response

                    peer = RPCPeer(ws.send, ws.send, handler)
                    delay = 1

                    async def heartbeat():
                        nonlocal last_failure
                        while True:
                            response = await peer.request(
                                "GET",
                                "/link/status",
                                body={"version": VERSION, "build": BUILD_ID, "cancel_queries": True},
                                timeout=15,
                            )
                            if response.status_code != 200:
                                raise RuntimeError("Panel heartbeat rejected")
                            if linked and not linked.exists():
                                linked.write_text(str(os.environ.get("MONITOR_BOOT_PID", os.getpid())), encoding="ascii")
                            last_failure = None
                            await asyncio.sleep(10)

                    async def receiver():
                        async for data in ws:
                            await peer.incoming(data)

                    heart = asyncio.create_task(heartbeat())
                    reader = asyncio.create_task(receiver())
                    ending = asyncio.create_task(stop.wait())
                    done, _ = await asyncio.wait(
                        [heart, reader, ending], return_when=asyncio.FIRST_COMPLETED
                    )
                    failures = [task.exception() for task in done if not task.cancelled() and task.exception()]
                    for task in (heart, reader, ending):
                        task.cancel()
                    await asyncio.gather(heart, reader, ending, return_exceptions=True)
                    if failures:
                        raise failures[0]
            except asyncio.CancelledError:
                raise
            except Exception as error:
                failure = link_failure(error)
                if failure != last_failure:
                    logger.warning("Agent connection /api/v1/link/agents: %s", failure)
                    last_failure = failure
            finally:
                if linked:
                    linked.unlink(missing_ok=True)
                if peer:
                    await peer.close()
            try:
                await asyncio.wait_for(stop.wait(), delay + random.random())
            except asyncio.TimeoutError:
                pass
            delay = min(30, delay * 2)


async def run(settings):
    from .main import create_app

    app = create_app(settings)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for number in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(number, stop.set)
        except NotImplementedError:
            pass
    async with app.router.lifespan_context(app):
        await run_link(app, settings, stop)


if __name__ == "__main__":
    settings = Settings()
    if settings.agent_panel_url and settings.agent_node_id:
        asyncio.run(run(settings))
    else:
        import uvicorn

        uvicorn.run("backend.main:app", host="127.0.0.1", port=8766, workers=1)
