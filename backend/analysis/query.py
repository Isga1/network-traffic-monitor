"""Timing, cancellation, and bounded reuse for monitor window queries."""

import asyncio
import time
from collections import OrderedDict
from contextlib import contextmanager, suppress
from sys import getsizeof
from threading import Event, Lock

from fastapi.responses import JSONResponse

from ..http_utils import APIError


def monitor_query(method, path):
    if not isinstance(path, str) or not path.startswith("/analysis/monitors/"):
        return False
    if method == "POST":
        return path.endswith("/ips/query")
    return method == "GET" and (path.count("/") == 3 or path.endswith(("/packets", "/flows", "/insights", "/traffic", "/coverage")))


class AnalysisTiming:
    def __init__(self):
        self.durations = {}
        self.cache_hits = 0

    @contextmanager
    def measure(self, phase):
        start = time.perf_counter()
        try:
            yield
        finally:
            self.durations[phase] = self.durations.get(phase, 0) + (time.perf_counter() - start) * 1000

    def response(self, result, status=200):
        with self.measure("serialize"):
            response = JSONResponse(result, status_code=status)
        metrics = [f"{name};dur={ms:.3f}" for name, ms in self.durations.items()]
        if self.cache_hits:
            metrics.append(f'cache;desc="{self.cache_hits} hits"')
        response.headers["Server-Timing"] = ", ".join(metrics)
        return response


async def client_disconnect(request):
    while (await request.receive())["type"] != "http.disconnect":
        pass


async def relay_analysis(request, operation):
    watcher = asyncio.create_task(client_disconnect(request))
    rpc = asyncio.create_task(operation)
    try:
        done, _ = await asyncio.wait((watcher, rpc), return_when=asyncio.FIRST_COMPLETED)
        if rpc in done:
            return rpc.result()
        raise APIError(499, "QUERY_CANCELLED", "查询已取消")
    finally:
        rpc.cancel()
        watcher.cancel()
        await asyncio.gather(rpc, watcher, return_exceptions=True)


async def run_analysis(request, query):
    cancelled = Event()
    timing = AnalysisTiming()

    async def cancel_query():
        await client_disconnect(request)
        cancelled.set()

    watcher = asyncio.create_task(cancel_query())
    try:
        return await asyncio.to_thread(query, cancelled, timing)
    except APIError as error:
        return timing.response({"error": {"code": error.code, "message": error.message}}, error.status)
    finally:
        cancelled.set()
        watcher.cancel()
        with suppress(asyncio.CancelledError):
            await watcher


def entry_size(value):
    size = getsizeof(value)
    if isinstance(value, dict):
        return size + sum(getsizeof(key) + entry_size(child) for key, child in value.items())
    if isinstance(value, (tuple, list)):
        return size + sum(entry_size(child) for child in value)
    return size


class AnalysisCache:
    """Process-local LRU. Callers treat cached rows as immutable."""

    def __init__(self, max_bytes=24 * 1024**2, max_entries=128):
        self.max_bytes, self.max_entries = max_bytes, max_entries
        self.bytes = 0
        self.items = OrderedDict()
        self.lock = Lock()

    def get(self, key, timing):
        with self.lock:
            entry = self.items.get(key)
            if entry is not None:
                self.items.move_to_end(key)
                timing.cache_hits += 1
                return entry[0]
        return None

    def put(self, key, value):
        size = entry_size(key) + entry_size(value)
        if size > self.max_bytes // 8:
            return value
        with self.lock:
            if key in self.items:
                self.bytes -= self.items.pop(key)[1]
            while self.items and (self.bytes + size > self.max_bytes or len(self.items) >= self.max_entries):
                self.bytes -= self.items.popitem(last=False)[1][1]
            self.items[key] = (value, size)
            self.bytes += size
        return value
