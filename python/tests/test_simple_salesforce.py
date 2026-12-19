"""simple-salesforce 1.12.11 against the stub. Run by test/python.test.ts (STUB_BASE, CLIENT_* env)."""
import json
import os
import sys
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

from simple_salesforce import Salesforce, SalesforceLogin  # noqa: E402
from simple_salesforce.exceptions import SalesforceAuthenticationFailed  # noqa: E402

from sf_auth_cutover import CachedSalesforce, SalesforceAuthError, TokenCache, client_credentials  # noqa: E402
from stubroute import routed_session  # noqa: E402

BASE = os.environ["STUB_BASE"]
CID, SECRET = os.environ["CLIENT_ID"], os.environ["CLIENT_SECRET"]
USER, PW, TOK = os.environ["SF_USER"], os.environ["SF_PW"], os.environ["SF_TOKEN"]
MY_DOMAIN = "acme.my"  # simple-salesforce builds https://{domain}.salesforce.com
SOQL = "SELECT Id, Name FROM Account"
RESULTS: dict = {}

ctl = routed_session(BASE)


def control(path, body=None):
    url = BASE + "/__stub/" + path
    r = ctl.post(url, json=body or {}) if path != "state" else ctl.get(url)
    r.raise_for_status()
    return r.json()


def counts():
    return control("state")["tokenRequests"]


class Base(unittest.TestCase):
    def setUp(self):
        control("mode", {"passwordFlow": "allowed", "soapLogin": "allowed"})
        control("reset")
        self.s = routed_session(BASE)


class OldFlows(Base):
    def test_security_token_is_soap_login(self):
        Salesforce(username=USER, password=PW, security_token=TOK, session=self.s)
        self.assertEqual(counts()["soap_login"], 1)
        control("mode", {"soapLogin": "retired"})
        with self.assertRaises(SalesforceAuthenticationFailed):
            Salesforce(username=USER, password=PW, security_token=TOK, session=self.s)

    def test_consumer_key_plus_password_is_password_grant(self):
        Salesforce(username=USER, password=PW + TOK, consumer_key=CID, consumer_secret=SECRET, session=self.s)
        self.assertEqual(counts()["password"], 1)
        control("mode", {"passwordFlow": "blocked"})
        with self.assertRaises(SalesforceAuthenticationFailed) as cm:
            Salesforce(username=USER, password=PW + TOK, consumer_key=CID, consumer_secret=SECRET, session=self.s)
        self.assertIn("authentication failure", str(cm.exception))


class HalfMigrations(Base):
    """Migrations that look done but still use a retiring flow."""

    def test_added_consumer_key_but_kept_security_token_still_soap(self):
        Salesforce(username=USER, password=PW, security_token=TOK, consumer_key=CID,
                   consumer_secret=SECRET, domain=MY_DOMAIN, session=self.s)
        c = counts()
        self.assertEqual((c["soap_login"], c["client_credentials"]), (1, 0))

    def test_kept_username_with_consumer_secret_is_password_grant(self):
        # SalesforceLogin: username + consumer_key + consumer_secret (no password) -> grant_type=password
        with self.assertRaises(SalesforceAuthenticationFailed):
            SalesforceLogin(username=USER, consumer_key=CID, consumer_secret=SECRET, domain=MY_DOMAIN, session=self.s)
        c = counts()
        self.assertEqual((c["password"], c["client_credentials"]), (1, 0))

    def test_client_credentials_with_login_domain_fails_with_misleading_message(self):
        with self.assertRaises(SalesforceAuthenticationFailed) as cm:
            Salesforce(consumer_key=CID, consumer_secret=SECRET, domain="login", session=self.s)
        self.assertIn("security token or organizationId", str(cm.exception))
        self.assertEqual(sum(counts().values()), 0)

    def test_client_credentials_with_my_domain_works(self):
        sf = Salesforce(consumer_key=CID, consumer_secret=SECRET, domain=MY_DOMAIN, session=self.s)
        self.assertEqual(sf.query(SOQL)["totalSize"], 1)
        self.assertEqual(counts()["client_credentials"], 1)


class Adapter(Base):
    def test_refuses_generic_login_host(self):
        with self.assertRaises(ValueError):
            client_credentials("https://login.salesforce.com", CID, SECRET)

    def test_auth_error_shape(self):
        f = client_credentials("https://acme.my.salesforce.com", CID, "wrong", session=self.s)
        with self.assertRaises(SalesforceAuthError) as cm:
            f()
        self.assertEqual(cm.exception.error, "invalid_client")

    def test_survives_session_timeout(self):
        sf = CachedSalesforce(TokenCache(client_credentials("https://acme.my.salesforce.com", CID, SECRET, session=self.s)), session=self.s)
        self.assertEqual(sf.query(SOQL)["totalSize"], 1)
        control("expire")
        self.assertEqual(sf.query(SOQL)["totalSize"], 1)
        self.assertEqual(counts()["client_credentials"], 2)

    def _threads(self, n, work):
        barrier = threading.Barrier(n)
        errors = []

        def run(i):
            try:
                barrier.wait()
                work(i)
            except Exception as e:  # noqa: BLE001
                errors.append(e)

        ts = [threading.Thread(target=run, args=(i,)) for i in range(n)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        self.assertEqual(errors, [])

    def test_stampede(self):
        rows = []
        for n in (2, 4, 8, 16):
            # naive: one simple-salesforce client-credentials object per worker (each refreshes itself on 401)
            naive = [Salesforce(consumer_key=CID, consumer_secret=SECRET, domain=MY_DOMAIN, session=routed_session(BASE)) for _ in range(n)]
            control("expire")
            control("reset")
            self._threads(n, lambda i: naive[i].query(SOQL))
            naive_count = counts()["client_credentials"]

            cache = TokenCache(client_credentials("https://acme.my.salesforce.com", CID, SECRET, session=self.s))
            shared = CachedSalesforce(cache, session=self.s)
            shared.query(SOQL)
            control("expire")
            control("reset")
            self._threads(n, lambda i: shared.query(SOQL))
            cached_count = counts()["client_credentials"]
            self.assertEqual(naive_count, n)
            self.assertEqual(cached_count, 1)
            rows.append({"n": n, "naive": naive_count, "cached": cached_count})
        RESULTS["python_stampede"] = rows


if __name__ == "__main__":
    prog = unittest.main(exit=False, verbosity=1)
    out = os.environ.get("RESULTS_OUT")
    if out:
        with open(out, "w") as fh:
            json.dump(RESULTS, fh)
    sys.exit(0 if prog.result.wasSuccessful() else 1)
