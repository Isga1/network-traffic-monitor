"""Outbound Agent runtime; WSS mode opens no listening socket."""

import asyncio
import json
import random
import signal
import ssl

import httpx
from websockets.asyncio.client import connect

from . import VERSION
from .config import Settings
from .http_utils import APIError
from .link import RPCPeer, allowed, MAX_BODY


async def run_link(app, settings, stop):
    delay = 1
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
                    ssl.create_default_context(cafile=settings.node_ca_bundle)
                    if address.startswith("wss:")
                    else None
                )
                if not address.startswith(
                    ("wss://", "ws://127.0.0.1:", "ws://localhost:")
                ):
                    raise ValueError("TLS is required")
                async with connect(
                    address,
                    additional_headers={"Authorization": "Bearer " + token},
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
                        while True:
                            await peer.request(
                                "GET",
                                "/link/status",
                                body={"version": VERSION, "cancel_queries": True},
                                timeout=15,
                            )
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
                    for task in (heart, reader, ending):
                        task.cancel()
                    await asyncio.gather(heart, reader, ending, return_exceptions=True)
            except asyncio.CancelledError:
                raise
            except Exception:
                # Never log handshake headers, credentials, request bodies or URLs.
                pass
            finally:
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
