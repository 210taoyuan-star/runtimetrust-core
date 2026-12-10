"""Strict HTTP test client: loopback only, proxy-free, and no redirects."""
from __future__ import annotations

from urllib.parse import urlsplit
from urllib.request import (
    HTTPRedirectHandler,
    ProxyHandler,
    Request,
    build_opener,
)


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def loopback_open(request, *, timeout):
    url = request.full_url if isinstance(request, Request) else str(request)
    parsed = urlsplit(url)
    if (parsed.scheme != "http" or parsed.hostname != "127.0.0.1"
            or parsed.port is None or not 1 <= parsed.port <= 65535
            or parsed.username is not None or parsed.password is not None):
        raise ValueError("LOOPBACK_HTTP_URL_REQUIRED")
    opener = build_opener(ProxyHandler({}), _NoRedirect())
    return opener.open(request, timeout=timeout)  # nosec B310 -- scheme/host/port validated; proxies and redirects disabled
