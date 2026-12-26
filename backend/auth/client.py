"""Trust and identification for outbound Monitor clients."""
import os
import re
import ssl
import sys
from pathlib import Path

from .. import VERSION

LINUX_CA_FILES = (
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/ssl/cert.pem",
)


def tls_context(cafile=None):
    if cafile:
        return ssl.create_default_context(cafile=cafile)
    if sys.platform.startswith("linux"):
        # Embedded OpenSSL can carry the build host's default path.
        defaults = ssl.get_default_verify_paths()
        if override := os.environ.get(defaults.openssl_cafile_env):
            return ssl.create_default_context(cafile=override, capath=defaults.capath)
        if os.environ.get(defaults.openssl_capath_env):
            return ssl.create_default_context()
        for path in LINUX_CA_FILES:
            if Path(path).is_file():
                return ssl.create_default_context(cafile=path)
    return ssl.create_default_context()


def user_agent(role):
    return f"NetworkTrafficMonitor/{VERSION} ({role})"


def challenge_message(headers):
    if headers.get("cf-mitigated", "").strip().lower() != "challenge":
        return None
    ray = headers.get("cf-ray", "")
    suffix = f" (CF-Ray {ray})" if re.fullmatch(r"[A-Fa-f0-9]{8,40}(?:-[A-Za-z0-9]{2,12})?", ray) else ""
    return f"Cloudflare challenge{suffix}. Use an HTTPS endpoint approved for Agent traffic."
