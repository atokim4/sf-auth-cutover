"""Test-only: run a module with every https://*.salesforce.com request routed to the stub, then
query, expire all sessions, query again. Prints JSON. Usage: run_with_stub.py <module.py> <var>"""
import json
import os
import runpy
import sys

sys.path.insert(0, os.path.dirname(__file__))
from requests.adapters import HTTPAdapter  # noqa: E402

from stubroute import StubRoute, routed_session  # noqa: E402

BASE = os.environ["STUB_BASE"]
_route = StubRoute(BASE)
_orig_send = HTTPAdapter.send


def send(self, request, **kw):
    if request.url.startswith("https://"):
        return _route.send(request, **kw)
    return _orig_send(self, request, **kw)


HTTPAdapter.send = send
ctl = routed_session(BASE)
out = {"ok": False}
try:
    g = runpy.run_path(sys.argv[1])
    sf = g[sys.argv[2]]
    out["first"] = sf.query("SELECT Id FROM Account")["totalSize"]
    ctl.post(BASE + "/__stub/expire").raise_for_status()
    out["after_expiry"] = sf.query("SELECT Id FROM Account")["totalSize"]
    out["ok"] = True
except Exception as e:  # noqa: BLE001
    out["error"] = f"{type(e).__name__}: {e}"[:300]
print(json.dumps(out))
