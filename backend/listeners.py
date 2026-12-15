"""Bind the native Panel to one address or to an explicit IPv4/IPv6 pair."""

import ipaddress
import socket
from contextlib import ExitStack, contextmanager

DUAL_STACK = {"dual": ("127.0.0.1", "::1"), "dual-any": ("0.0.0.0", "::")}


def listen_host(value):
    return value if value in DUAL_STACK else str(ipaddress.ip_address(value))


@contextmanager
def listeners(host, port):
    with ExitStack() as stack:
        sockets = []
        for address in DUAL_STACK.get(host, (host,)):
            family = socket.AF_INET6 if ":" in address else socket.AF_INET
            listener = stack.enter_context(socket.socket(family))
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if family == socket.AF_INET6:
                listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            listener.bind((address, port))
            listener.listen(2048)
            listener.setblocking(False)
            sockets.append(listener)
        yield sockets
