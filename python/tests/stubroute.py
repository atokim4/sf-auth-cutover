"""Test-only: send https://*.salesforce.com traffic to the local stub, keeping the Host header."""
from urllib.parse import urlsplit, urlunsplit

import requests
from requests.adapters import HTTPAdapter


class StubRoute(HTTPAdapter):
    def __init__(self, stub_base: str):
        super().__init__()
        self._base = urlsplit(stub_base)

    def send(self, request, **kw):
        u = urlsplit(request.url)
        request.headers["Host"] = u.netloc
        request.url = urlunsplit((self._base.scheme, self._base.netloc, u.path, u.query, u.fragment))
        return super().send(request, **kw)


def routed_session(stub_base: str) -> requests.Session:
    s = requests.Session()
    s.mount("https://", StubRoute(stub_base))
    return s
