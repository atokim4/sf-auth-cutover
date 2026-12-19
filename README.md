# sf-auth-cutover

Salesforce is switching off two ways of logging in with a username and password:

- the OAuth 2.0 username-password flow (`grant_type=password`) stops working for connected apps on **February 20, 2027**
  (orgs created in Summer '26 or later already block it), and
- SOAP API `login()` retires with **Summer '27**.

After the cutoff the token request comes back `400 {"error":"invalid_grant","error_description":"authentication failure"}`
and Login History shows `OAuth Username-Password Flow Disabled`. The integration code doesn't change, so a cron job
or a webhook worker that has worked for five years starts failing one night.

`sf-auth-cutover` finds that code, shows the break against a local stub of the Salesforce token endpoint, and
gives you tested client credentials / JWT bearer replacements for jsforce, simple-salesforce and plain HTTP.

```
npx github:atokim4/sf-auth-cutover scan ./my-service
```

(Not on npm yet. Node 22+. The first run builds it, which takes a minute.)

![scan output](docs-scan.png)

## What it finds

| Code | Flow | Breaks |
|---|---|---|
| jsforce `conn.login(u, p)` with an `oauth2` client, `loginByOAuth2`, `OAuth2#authenticate` | OAuth username-password | 2027-02-20 |
| jsforce `conn.login(u, p)` without an `oauth2` client, `loginBySoap` | SOAP login() | Summer '27 |
| simple-salesforce `Salesforce(username, password, security_token)`, `organizationId=...`, `SalesforceLogin(...)` | SOAP login() | Summer '27 |
| simple-salesforce `Salesforce(username, password, consumer_key, consumer_secret)` | OAuth username-password | 2027-02-20 |
| `grant_type=password` sent to `/services/oauth2/token` from fetch/axios/requests/Guzzle/OkHttp/RestTemplate/... | OAuth username-password | 2027-02-20 |
| hand-built SOAP `<login>` envelopes, PHP Force.com Toolkit, Java WSC `Connector.newConnection`, .NET `SforceService.login`, Go `simpleforce`, `go-force`, Ruby `restforce`, Laravel `omniphx/forrest`, nforce | either | either |
| `SF_PASSWORD` / `SALESFORCE_SECURITY_TOKEN` keys in `.env`, YAML, properties | hint | |

JS/TS is parsed with ts-morph and Python with the standard `ast` module (run as `python3 -I`, nothing is
imported from the scanned project). Other languages and config files use regex rules that only count a
`grant_type` literal as Salesforce when the token URL or the word Salesforce is near it, and not when another
identity provider (Supabase/GoTrue, Entra, Okta, Auth0, Keycloak, Cognito, Google) is closer. Each finding has
a file, a line and a confidence.

It also flags three simple-salesforce traps that look migrated but aren't:

- keeping `security_token=` while adding `consumer_key`/`consumer_secret`/`domain` still logs in over SOAP,
- `SalesforceLogin(username, consumer_key, consumer_secret)` without a password is still `grant_type=password`,
- client credentials with `domain='login'` never reaches the token endpoint and fails with a misleading
  "security token or organizationId" error. Use your My Domain: `domain='acme.my'`.

```
sf-auth-cutover scan <path> [--json | --sarif] [--min-confidence low|medium|high] [--no-fail]
sf-auth-cutover fix <path> [--dry-run | --write]
sf-auth-cutover stub [--port 8787]
```

`scan` exits 1 when it finds a retiring flow at or above `--min-confidence` (default `medium`), so it works as a CI
gate. `--sarif` output goes straight into GitHub code scanning.

## Fix: `fix --dry-run`

`fix` prints a unified diff for what it can rewrite mechanically and a one-line recipe for everything else.
Nothing is written without `--write`.

- jsforce `conn.login(user, pass)` becomes `conn.authorize({ grant_type: 'client_credentials' })` on your My Domain
  URL, **with a `refreshFn`** (see below).
- simple-salesforce password / security token calls become `consumer_key`, `consumer_secret`, `domain`.
- raw `grant_type: 'password'` bodies (JS objects, Python dicts) become client credentials without the
  username/password fields.

Each rewrite is tested end to end: the original fixture fails against the stub after the cutoff, the patched code
works and survives a session timeout, and the patched TypeScript type-checks against jsforce 3's types.

You still have to do the org side: create an External Client App (or keep the connected app), enable the client
credentials flow, set a Run As user with only the permissions the integration needs, and use
`https://<yourdomain>.my.salesforce.com`. `login.salesforce.com` and `test.salesforce.com` don't take this flow.

## The bug the obvious migration ships

Client credentials and JWT bearer don't return a refresh token. With jsforce 3.13.4:

```ts
const conn = new jsforce.Connection({ oauth2: { clientId, clientSecret, loginUrl: myDomainUrl } });
await conn.authorize({ grant_type: 'client_credentials' }); // works
// ...the session times out two hours later...
await conn.query('SELECT Id FROM Account');
// Error: Unable to refresh session due to: No refresh token found in the connection
```

The fix is your own `refreshFn`. If you run several workers, also make them share one token request: when the
session times out, every worker gets `INVALID_SESSION_ID` at the same moment and, written naively, each one asks for
a new token.

Measured against the stub after a forced session timeout (`test/jsforce.test.ts`, `test/token-cache.test.ts`,
`python/tests/test_simple_salesforce.py`):

| concurrent callers | token requests, per-caller re-auth | token requests, shared cache |
|---|---|---|
| 2 | 2 | 1 |
| 4 | 4 | 1 |
| 8 | 8 | 1 |
| 16 | 16 | 1 |

Same numbers for jsforce connections, plain `fetch`, and simple-salesforce threads. Remove the single-flight
in the cache and 9 TypeScript tests fail; break the Python one and the Python stampede test fails (2 != 1).

### Node (jsforce)

```ts
import jsforce from 'jsforce';
import { TokenCache, clientCredentials, connectJsforce } from 'sf-auth-cutover/adapters';

const cache = new TokenCache(clientCredentials({
  myDomainUrl: process.env.SF_MY_DOMAIN_URL!, // https://acme.my.salesforce.com
  clientId: process.env.SF_CLIENT_ID!,
  clientSecret: process.env.SF_CLIENT_SECRET!,
}));

const conn = await connectJsforce(jsforce.Connection, cache); // one per worker is fine, they share the token
await conn.query('SELECT Id, Name FROM Account');
```

`jwtBearer({ tokenUrl, clientId, username, privateKeyPem })` works the same way. For plain HTTP there is
`createSfFetch(cache)`, which adds the bearer header and re-auths once on 401.

### Python (simple-salesforce)

`python/sf_auth_cutover.py` is one file with no dependencies beyond `requests` (and simple-salesforce itself).

```python
from sf_auth_cutover import TokenCache, client_credentials, CachedSalesforce

sf = CachedSalesforce(TokenCache(client_credentials(
    "https://acme.my.salesforce.com", os.environ["SF_CLIENT_ID"], os.environ["SF_CLIENT_SECRET"])))
sf.query("SELECT Id FROM Account")
sf.run(lambda s: s.Contact.create({"LastName": "Doe"}))
```

The cache is thread-safe: one token request after a timeout, however many threads hit it.

## Try it without an org: `stub`

```
npx github:atokim4/sf-auth-cutover stub
```

starts a local fake org: `POST /services/oauth2/token` (password grant allowed or blocked, client credentials with
the My Domain host check and a Run As user, JWT bearer with RS256 signature, `aud` and `exp` checks), SOAP
`login()` (allowed or retired), and a small REST API that answers `401 INVALID_SESSION_ID` once a session expires.
`POST /__stub/mode {"passwordFlow":"blocked"}` flips it to post-cutoff behaviour, `POST /__stub/expire` times out
every session, `GET /__stub/state` shows request counters. Point your service at it and watch what breaks.

What the stub returns is taken from Salesforce's own pages where they exist. Two things aren't published:
the SOAP fault after `login()` retires (the stub uses `INVALID_OPERATION` and says so) and the exact message for
client credentials on `login.salesforce.com` (the stub uses the one people report).

## How common is this? A census of public repos

I scanned public GitHub repos pushed since August 2026 that GitHub search or the jsforce / simple-salesforce
dependents pages tie to Salesforce: 1,300 repos, each pinned to a commit, plus 103 control repos that use other
providers' password grants. 356 of the 1,300 actually log in to Salesforce in non-test code:

| readiness | repos | share |
|---|---|---|
| at-risk: username-password OAuth, blocked 2027-02-20 | 57 | 16% |
| soap-only: SOAP `login()`, retired Summer '27 | 95 | 27% |
| ready: only client credentials / JWT bearer | 204 | 57% |

- simple-salesforce users are the worst off: 70 of 91 log in over SOAP, mostly `Salesforce(username, password, security_token)`.
- 22 of the at-risk repos already have a client credentials or JWT path next to the password login, so the fix there is
  mostly deleting the old branch and changing config.
- Control group: 0 of 103 repos got a Salesforce finding.
- Hand check: 10 random positives re-read against the pinned source, all 10 correct; 26 repos the scanner called
  clean were grepped by hand, 2 misses found (one fixed, one still missed, see `census/RESULTS.md`).

Everything is in `census/`: `collect.mjs` and `dependents.mjs` build the candidate list, `run.mjs` downloads each repo
at its pinned commit, scans it and deletes it, `summarize.mjs` writes `RESULTS.md` from `results.jsonl`.
`node census/run.mjs --pinned` re-runs the published census at the same commits.

## Limits

- It reads code. It can't see your org's settings, so a `conn.login()` whose oauth2 config comes from somewhere
  dynamic is reported as "username-password, OAuth or SOAP depending on config".
- The JS/TS rules read strings and identifiers, not comments. A token helper that names Salesforce only in a comment
  is missed (nforce8's own `lib/auth.js` is the known case).
- Salesforce context is judged within 40 lines. A token helper split far away from anything that says Salesforce is
  reported at low confidence, below the default threshold.
- Not covered: Apex, MuleSoft (see green-dolphin-software/mule-salesforce-auth-check for Mule 4), Salesforce CLI
  auth, Heroku Connect. Files over 2 MiB are skipped and listed in `errors`.
- The stub is a stub. It doesn't replace a test in a sandbox before you flip production.

## Development

```
npm ci
npm test            # vitest: stub, adapters, detector fixtures, codemod, jsforce + simple-salesforce traps
npm run typecheck
npm run build
```

Python tests need a venv (`python3 -m venv .venv && .venv/bin/pip install simple-salesforce==1.12.11 requests`) and run through vitest
(`test/python.test.ts`). Fixtures in `fixtures/` are hand-labelled with `@expect <flow>` comments: positives,
ready code, and look-alikes that must stay silent (password reset APIs, Keycloak/Auth0/Okta/Entra/Supabase
password grants, a jsforce password reset, Django logins).

MIT licensed. Not affiliated with Salesforce.
