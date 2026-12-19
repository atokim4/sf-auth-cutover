"""Client credentials / JWT bearer for simple-salesforce with a shared, single-flight token cache.

simple-salesforce 1.12.x picks its login flow from which keyword arguments are present, in this order:
security_token -> SOAP login() (retires Summer '27); username+password+consumer_key+consumer_secret
-> OAuth username-password (retires 2027-02-20); username+consumer_key+private key -> JWT bearer;
consumer_key+consumer_secret+domain -> client credentials. Leaving an old argument in place keeps you
on the old flow, so this module builds the session itself and hands simple-salesforce only
instance_url + session_id.
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Optional, TypeVar
from urllib.parse import urlsplit

import requests

GENERIC_LOGIN_HOSTS = {"login.salesforce.com", "test.salesforce.com"}
JWT_GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer"
T = TypeVar("T")


class SalesforceAuthError(Exception):
    def __init__(self, status: int, error: str, description: str):
        super().__init__(f"{error}: {description} (HTTP {status})")
        self.status, self.error, self.description = status, error, description

    @property
    def is_username_password_retired(self) -> bool:
        return self.error == "invalid_grant" and self.description == "authentication failure"


@dataclass(frozen=True)
class Token:
    access_token: str
    instance_url: str
    obtained_at: float


def _post_token(session: requests.Session, base: str, data: dict, headers: Optional[dict] = None) -> Token:
    resp = session.post(base.rstrip("/") + "/services/oauth2/token", data=data, headers=headers or {}, timeout=30)
    if resp.status_code != 200:
        try:
            j = resp.json()
            raise SalesforceAuthError(resp.status_code, j.get("error", "unknown_error"), j.get("error_description", resp.text))
        except ValueError:
            raise SalesforceAuthError(resp.status_code, "unknown_error", resp.text[:300]) from None
    j = resp.json()
    if not j.get("access_token") or not j.get("instance_url"):
        raise ValueError("token response missing access_token or instance_url")
    return Token(j["access_token"], j["instance_url"], time.time())


def client_credentials(my_domain_url: str, client_id: str, client_secret: str,
                       session: Optional[requests.Session] = None) -> Callable[[], Token]:
    host = urlsplit(my_domain_url).hostname or ""
    if host in GENERIC_LOGIN_HOSTS:
        raise ValueError(f"client credentials needs your My Domain URL (https://<domain>.my.salesforce.com), not {host}")
    if not client_id or not client_secret:
        raise ValueError("client_id and client_secret are required")
    s = session or requests.Session()
    return lambda: _post_token(s, my_domain_url, {
        "grant_type": "client_credentials", "client_id": client_id, "client_secret": client_secret})


def jwt_bearer(token_url: str, client_id: str, username: str, private_key_pem: str,
               audience: str = "https://login.salesforce.com", lifetime_seconds: int = 180,
               session: Optional[requests.Session] = None) -> Callable[[], Token]:
    import jwt  # PyJWT, already a simple-salesforce dependency

    s = session or requests.Session()

    def fetch() -> Token:
        claims = {"iss": client_id, "sub": username, "aud": audience, "exp": int(time.time()) + lifetime_seconds}
        assertion = jwt.encode(claims, private_key_pem, algorithm="RS256")
        return _post_token(s, token_url, {"grant_type": JWT_GRANT, "assertion": assertion})

    return fetch


class TokenCache:
    """Thread-safe single-flight cache: N threads that hit an expired session share one re-auth."""

    def __init__(self, fetch: Callable[[], Token]):
        self._fetch = fetch
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._current: Optional[Token] = None
        self._busy = False
        self.fetch_count = 0

    def get(self) -> Token:
        with self._lock:
            if self._current is not None and not self._busy:
                return self._current
        return self._refresh(stale=None)

    def invalidate(self, stale_access_token: str) -> Token:
        return self._refresh(stale=stale_access_token)

    def _refresh(self, stale: Optional[str]) -> Token:
        with self._cond:
            while self._busy:
                self._cond.wait()
            cur = self._current
            if cur is not None and (stale is None or cur.access_token != stale):
                return cur
            self._busy = True
            self.fetch_count += 1
        try:
            tok = self._fetch()
        except BaseException:
            with self._cond:
                self._current = None
                self._busy = False
                self._cond.notify_all()
            raise
        with self._cond:
            self._current = tok
            self._busy = False
            self._cond.notify_all()
        return tok


class CachedSalesforce:
    """simple-salesforce with re-auth through a shared TokenCache.

    sf = CachedSalesforce(TokenCache(client_credentials(...)))
    sf.query("SELECT Id FROM Account")
    sf.run(lambda s: s.Account.create({"Name": "x"}))
    """

    def __init__(self, cache: TokenCache, version: str = "62.0", session: Optional[requests.Session] = None):
        self._cache, self._version, self._session = cache, version, session
        self._local = threading.local()

    def _client(self, tok: Token):
        from simple_salesforce import Salesforce

        sf = getattr(self._local, "sf", None)
        if sf is None or getattr(self._local, "token", None) != tok.access_token:
            sf = Salesforce(instance_url=tok.instance_url, session_id=tok.access_token,
                            version=self._version, session=self._session)
            self._local.sf, self._local.token = sf, tok.access_token
        return sf

    def run(self, fn: Callable[[Any], T]) -> T:
        from simple_salesforce.exceptions import SalesforceExpiredSession

        tok = self._cache.get()
        try:
            return fn(self._client(tok))
        except SalesforceExpiredSession:
            tok = self._cache.invalidate(tok.access_token)
            return fn(self._client(tok))

    def query(self, soql: str, **kw: Any) -> dict:
        return self.run(lambda s: s.query(soql, **kw))

    def query_all(self, soql: str, **kw: Any) -> dict:
        return self.run(lambda s: s.query_all(soql, **kw))

    def restful(self, path: str, **kw: Any) -> Any:
        return self.run(lambda s: s.restful(path, **kw))
