# Nexus SSO

Single sign-on for the Nexus suite. Authenticates a person once, then signs
short-lived assertions that other apps exchange for their own ordinary
sessions.

Built for the [Nexus Dashboard](https://github.com/brainchillz/NexusDashboard-Modular),
[Nexus IPAM](https://github.com/brainchillz/NexusIPAM) and
[DNSMAQ-MGR](https://github.com/brainchillz/nexus-dnsmasq-mgr), which ship the
matching verifier. Nothing about the protocol is specific to them.

Deliberately small. It answers exactly one question — *who is this?* — and
leaves every other question where it already has an answer:

- **No roles, groups or policy.** An assertion carries a subject and nothing
  else. Each application keeps its own user list and decides the role from it,
  exactly as it does after a password login. Their role models genuinely
  differ, and centralising them would mean imposing one app's ideas on the
  others.
- **No provisioning.** A subject must already have an account on the target.
  SSO grants access to accounts that exist; it never creates them. So the
  worst a compromised issuer can do is sign in as an existing user — it cannot
  invent an admin on a host that has none.
- **No machine credentials.** Every app already has API tokens and keeps using
  them. This is a browser feature.

## Opting in

**Participation is a per-installation decision, made by whoever installs the
app** — not a per-account setting, and not something the running app can turn
on for itself. An application with no issuer configured registers no route,
evaluates no branch, and behaves exactly as one built before SSO existed.

Each application supports two tiers, and the **environment wins**:

| Source | Behaviour |
|---|---|
| Env file (e.g. `/etc/nexus-dashboard.env`) | Wins. The UI shows it read-only. |
| App state (`sso.json` beside the app's data) | Used when no env var is set. Enrollable from the UI. |

The second tier is what makes this workable for a container: the config lands
in the data volume, so it survives a rebuild without editing `.env` or
recreating.

## Running it

```bash
python3 -m venv venv && ./venv/bin/pip install -r requirements.txt
NEXUSSSO_ADMIN_PASSWORD=... ./venv/bin/python app.py
```

Serves HTTPS on **:8450** with a self-signed certificate generated on first
run. Replace it with a real one — the sign-in flow bounces a browser through
this origin, so a certificate warning here is a warning on every sign-in.

Docker:

```bash
cp .env.example .env && chmod 600 .env      # set NEXUSSSO_ADMIN_PASSWORD
docker compose up -d --build
```

Bridge networking, runs as uid/gid 1000, and **state lives in a named volume**
(`nexus-sso-data` → `/data`), never a bind mount. That volume is the only
non-reproducible thing in the deployment — it holds the **signing seed**, so
losing it means every relying party's configured public key stops matching and
each one has to be re-enrolled. Back it up.

## Enrolling an application

Two ways, both requiring admin on **both** sides — neither can enroll the
other unilaterally.

**One-time code (easier, and the only sane route for a container).** In this
UI, *Enroll an application*, set the id, and copy the code. In the
application's own settings, paste the issuer URL and the code. It registers
itself, learns the key, and starts working without a restart.

**By hand.** Register the application here with its callback URL, then run:

```bash
./venv/bin/python app.py show-key      # prints what to put in the app's env file
```

```
<PREFIX>_SSO_ISSUER=https://sso.example.com
<PREFIX>_SSO_PUBKEY=<base64url ed25519 public key>
<PREFIX>_SSO_KID=<key id>
<PREFIX>_SSO_AUDIENCE=<the id registered here>
```

## Adding people

Anyone in *People* can sign in once and reach every application they already
have an account on. **Adding someone here creates no account anywhere** — each
application still owns its own users and decides what they may do, so a name
added here reaches only the applications where that same username exists.

## How a sign-in goes

```
browser ──▶ app        /api/summary                    401 + sso hint
        ◀──            login screen offers SSO
browser ──▶ issuer     /sso/authorize?aud=node1&next=/…
                       already signed in here — no prompt
        ◀──            302 → app/sso/callback?a=<assertion>
browser ──▶ app        /sso/callback → verify → session
        ◀──            302 → /…          Set-Cookie: session=…
```

Past the callback the application cannot tell an SSO session from a password
one, which is the point: no route, RBAC rule, audit path or API token behaves
differently.

## The assertion

JWT-shaped, Ed25519-signed, single-use, ≤120s:

```
header  {"alg":"EdDSA","typ":"nxa","kid":"<16 hex>"}
payload {"iss","sub","aud","iat","exp","jti"}
```

`alg` is compared against the literal `EdDSA` and nothing else, so `alg: none`
and HMAC key-confusion are unreachable. `kid` is compared to the one key the
relying party trusts — it never directs a key lookup. `aud` is mandatory and
exact, so an assertion minted for one app is inert at another.

**Signing is asymmetric on purpose.** A fleet may run the same app on many
hosts, some more exposed than others; a shared symmetric secret would let any
of them mint credentials for all the rest. With Ed25519 a compromised host
holds only a public key.

`/sso/authorize` resolves its destination from the server-side registry and
never from the query string, and `next` is reduced to a same-site path — so it
cannot be turned into an open redirect.

## The crypto split

The issuer signs with `cryptography`. The relying parties verify with
`core/ed25519.py` — a pure-stdlib, verify-only implementation of RFC 8032,
copied verbatim into each app.

That asymmetry is deliberate. Verification needs no library and handles only
public values — a public key, a message and a signature an attacker already
holds — so the timing-channel objection that rules out hand-rolled *signing*
does not apply. Signing, which touches secret key material, uses the real
library and lives only here. The result is that adding SSO to an application
adds **no dependency** to it.

Correctness is pinned by the RFC 8032 §7.1 vectors including the negative
cases (`tests/test_ed25519.py`), and cross-checked against `cryptography`
wherever it happens to be importable.

## Tests

```bash
./venv/bin/python -m pytest tests/ -q      # 54 tests
```

Covers the vectors, the claim checks, single-use enforcement, `alg: none` and
HMAC-confusion rejection, enrollment-code lifecycle, and the open-redirect
surface.

`tools/gen_rp_fixtures.py` mints fixture assertions for the relying parties'
test suites. They cannot mint (no crypto dependency), so without real issuer
output both sides could drift into agreeing on a format neither implements.

## Licence

MIT.
