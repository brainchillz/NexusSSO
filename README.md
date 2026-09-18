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

### Roles

Two, and only two.

| | `admin` | `user` |
|---|---|---|
| Sign in, reach relying parties | yes | yes |
| Manage own password and passkeys | yes | yes |
| Register / remove relying parties | yes | — |
| Add / remove accounts, mint codes | yes | — |

**A record with no `role` is an administrator.** Every account predates the
distinction and could already do everything, so absence has to keep meaning
what it meant — an upgrade must not quietly demote the person holding the only
account.

New accounts default to `user`, and an unrecognised value becomes `user` too:
a typo should under-privilege, never over-privilege. The check is an allowlist
of what an ordinary account may reach, so a route added later is
administrator-only until someone decides otherwise.

The last administrator cannot be deleted or demoted — ordinary accounts cannot
promote anyone, so that would strand the issuer with no way back except
editing `auth.json` on the host. `app.py list-users` and `app.py set-role` are
the recovery path.

### Invitations

The companion to enrollment codes, and deliberately their mirror: those
register an *application* without hand-copying config, these let a *person*
set up an account without an administrator in the loop.

An administrator mints an invitation naming the username and the role. The
invitee opens the link, **chooses their own password**, and may add a passkey
on the device they are holding. **They choose neither their name nor their
privileges** — the same rule enrollment codes follow for audience ids.

The password is what makes this admin-less rather than a concession. A passkey
lives only on the device that created it, and not every desktop has a syncing
keychain — so without a password, signing in from a second machine would need
an administrator every time. The property worth keeping was never *no
password*; it was **the operator never chooses or transmits one**, and that
still holds: it is set by the invitee, over TLS, and nobody else ever sees it.

The passkey at join is optional, and declining the platform prompt falls
through to password-only rather than failing.

Single use, an hour by default, stored only as SHA-256, capped at 32
outstanding. Nothing is consumed until everything that can fail has succeeded,
so a dismissed prompt or a mistyped password does not cost the invitee their
one-time code.

Requires passkeys to be enabled.

## Passkeys

Off by default. Set `NEXUSSSO_PASSKEYS=1` and the issuer grows a second way
in: `navigator.credentials` instead of a password, on the one origin every
browser sign-in already funnels through.

Passkeys are origin-bound, so doing them per application would mean a separate
credential — and a separate implementation — for every relying party.
`/sso/authorize` already put all of that behind one origin, so passkey support
lands entirely here. **No relying party changes.** The assertion format does
not move, the verifier does not grow a branch, and nothing downstream can tell
which method was used.

Three properties the code is arranged to protect:

- **Off means absent.** No route, no `webauthn` import, no change to
  `auth.json`. The login screen renders exactly as it did.
- **Off is reversible.** Turning it off hides the routes; credentials stay in
  `auth.json` and work again when it comes back. Destroying one is an explicit
  act (`app.py remove-passkey`).
- **Passwords stay.** A passkey is added alongside, never instead. This issuer
  is the single front door, so an authenticator in a drawer must never lock
  anyone out. `app.py list-passkeys` / `remove-passkey` are the recovery path.

The relying-party ID comes from `NEXUSSSO_RP_ID`, or the host of `ISSUER_URL`.
It is never derived from the request — taking an expected origin from an
attacker-supplied `Host` header would defeat the origin binding that makes any
of this worth doing. With passkeys on and neither set, the app refuses to
start.

Credentials are bound to that name permanently: rename the issuer and every
one of them dies, regardless of backups. It also needs a genuinely trusted
certificate — browsers refuse WebAuthn on an origin with certificate errors
even when the visitor accepted the warning.

Sign-in uses discoverable credentials and takes no username, which is also why
the login options endpoint cannot be used to probe whether an account exists.

One thing you cannot get: there is no way to tell a relying party that a
session was passkey-backed. The assertion has no `amr`-style claim, so "this
application requires a passkey but that one accepts a password" is not
expressible. Adding such a claim would be additive here but would need every
relying party to grow code to consume it — which is exactly the boundary this
design draws.

## The launcher

The page after sign-in is a launcher: every registered application is a tile,
and a tile is an ordinary `/sso/authorize` link, so the application opens
already signed in. Two pages: **Applications** (the tools you run the lab
with, grouped Control · Addressing & DNS · Compute · AI) and **Fleet** (each
machine's own dashboard). Group, icon and page are inferred from the
application's id, name and hostname and can be pinned per tile from its edit
control (administrators), with a tagline, a hidden flag and the path to open
at. The registry is the only list of tiles: enroll an application and it
appears.

Status is optional and read-only: the Nexus Controller's public wallboard
(`NEXUSSSO_CONTROLLER_URL`), Nexus IPAM's overview with a read-only token
(`NEXUSSSO_IPAM_URL` / `NEXUSSSO_IPAM_TOKEN`), and each DNSMAQ-MGR node's
public `/api/health`. A feed that is down shows as *no status*, never as an
error — the launcher must open on the day everything else is down.

## OpenID Connect (vCenter, Proxmox, anything standard)

Applications that speak standard OpenID Connect and nothing else get a second
door into the **same** session: the issuer is also an OIDC provider
(authorization-code flow, PKCE accepted, RS256 ID tokens signed with an RSA
key generated on first use and kept in `auth.json`). A passkey touch here
opens vCenter exactly as it opens a dashboard.

- `/.well-known/openid-configuration`, `/oidc/authorize`, `/oidc/token`,
  `/oidc/userinfo`, `/oidc/jwks`.
- A client is an application in the registry with OIDC enabled in its edit
  dialog: the application id is the `client_id`, redirect URIs are matched
  exactly (never taken from the request), the secret is shown once.
- Claims: `sub` and `preferred_username` are the issuer username, `groups`
  is one of two role groups, `email` only when `NEXUSSSO_OIDC_EMAIL_DOMAIN`
  is set.

**Provisioning (SCIM 2.0).** vCenter only grants roles to users it has been
told about and expects the identity provider to push them. Set the SCIM base
URL and bearer token (from vCenter's federation wizard) on the application and
*Sync people now*; afterwards every account created or removed here is pushed
automatically. Users are keyed by `externalId` = username, which is also the
OIDC `sub`; the two role groups are pushed as groups.

**vCenter 8.0 U3** lists only AD FS, Okta, Entra ID and PingFederate as
providers; choose *Okta* and point it at this issuer's discovery URL, client
id and secret — the option is plain OIDC underneath. The redirect URI to
register is `https://<vcenter>/federation/t/CUSTOMER/auth/response/oauth2`.
`administrator@vsphere.local` keeps working locally (the small *Sign in with
local account* link under the SSO button).

**Proxmox** takes the same provider natively: Datacenter → Permissions →
Realms → Add → OpenID Connect, issuer URL = this issuer, client id and secret
from the dialog, username claim `preferred_username`. Register both the bare
origin and the slashed form (`https://pve:8006` and `https://pve:8006/`) as
redirect URIs — the Proxmox UI sends the bare origin.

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

## High availability

An issuer outage never locks anyone out — relying parties keep their local
passwords reachable — but it does take single sign-on down. Two early design
decisions make a two-node active-passive pair almost free:

* **Sessions are client-side.** The signed cookie *is* the session; there is
  no server-side store, and even an in-flight WebAuthn challenge lives in the
  cookie. Two instances sharing the same `auth.json` (same `secret_key`)
  honour each other's cookies — a failover mid-sign-in completes on the
  other node.
* **Relying parties never call the issuer.** Assertions verify offline
  against a pinned public key, so the issuer's only client is a browser, and
  a shared signing seed makes both instances indistinguishable.

What remains is the small server-side state (`auth.json`, `audiences.json`,
`enroll-codes.json`, `invites.json`), which changes only on rare events. The
`ha/` directory ships the rest:

```bash
# on each node, from the checkout, as root:
ha/install-ha.sh --role primary --vip 203.0.113.50/24 --interface eth0 \
    --peer <other-node-ip> --sso-host sso.example.net \
    --ssh-key <key> --expect-kid <kid from /sso/jwks>
# ... on the other node the same, with --role standby and the peers swapped
```

The shape it builds:

* **One writer.** `keepalived` holds a virtual IP on the active node; the
  issuer hostname points at the VIP and never changes — so the WebAuthn
  relying-party ID never changes, and **passkeys survive failover**. Both
  nodes run `state BACKUP` with `nopreempt`: the VIP moves on failure in
  seconds and then stays put. Failback is an operator restarting keepalived
  on the current holder, never an automatic bounce onto a node whose state
  may be minutes stale.
* **Health is checked end to end.** The tracked check fetches
  `https://<issuer-host>/sso/jwks` through the node's own front proxy and,
  given `--expect-kid`, insists on the right signing key — so a mis-seeded
  instance that minted its own key can answer 200 forever and still never
  hold the VIP.
* **State flows toward the standby.** A one-minute timer on every node pulls
  the four state files *from the VIP* — always the current active — and does
  nothing when the node itself holds the VIP or the instance behind it is
  unhealthy. Direction reverses after a failover with no reconfiguration.
  rsync's write-then-rename matches the app's own atomic writes, and state
  is re-read from disk per request, so synced files apply with no restart.

Three things the installer cannot do for you:

1. **Seed the standby before its first start** — the volume must carry the
   active node's `auth.json` before the app ever runs, or bootstrap mints a
   fresh signing key (`docker compose up --no-start`, run
   `nexus-sso-ha-sync` once, then `up -d`). The kid check catches exactly
   this mistake.
2. **A TLS front proxy on both nodes**, serving the issuer hostname on 443
   on all addresses (VIP included), with the same certificate.
3. **The sync channel** — SSH to the VIP as a user that can read the state
   directory (`sudo rsync` by default); the installer pins both peers' host
   keys under the VIP's name so the alternation never trips host-key
   checking.

Honest limits, accepted by design: replication is asynchronous, so anything
minted in the last sync interval before a failover (an invitation, an
enrollment code, a sign-counter bump) is lost with it — re-mint and move on.
A stale standby is safe for passkeys: the sign-counter check only rejects
counters that go backwards, and a lagging copy is behind, not ahead. The
login throttle is per-node memory, so an attacker gets one extra window; and
both nodes must keep NTP time, since assertions live for two minutes.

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
