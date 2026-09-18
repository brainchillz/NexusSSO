"""The launcher: the page you land on after signing in.

Every application registered here is a tile, grouped by what it is for, and
clicking a tile is an ordinary /sso/authorize bounce — so the far side opens
already signed in. The registry is the only list of tiles there is: enroll an
application and it appears; nothing is configured twice.

Status comes from what already knows it, read-only and cached:
  * the Nexus Controller's PUBLIC /api/status wallboard (names + colours, no
    secrets, no token) — matched to tiles by host name, overridable per tile;
  * each DNSMAQ-MGR node's public /api/health;
  * Nexus IPAM's /api/overview counts, with a READ-ONLY token.
A feed that is down or unconfigured yields "unknown", never an error on the
page — the launcher must open when everything else is broken, because that is
when you need it.

Classification (group + icon) is inferred from the id, name and callback and
can be pinned per application from the registry editor. The rules are plain
and local on purpose: they only have to be right for a homelab's worth of
names, and anything they get wrong is one click to fix.
"""
import os
import re
import ssl
import json
import time
import socket
import threading
import urllib.parse
import urllib.request
from urllib.parse import urlsplit

from flask import Blueprint, jsonify

from .core import audiences
from .core.auth import current_user, is_admin

bp = Blueprint('launcher', __name__)

GROUPS = ('control', 'network', 'compute', 'ai', 'other', 'fleet', 'storage')
GROUP_LABELS = {'control': 'Control', 'network': 'Addressing & DNS', 'compute': 'Compute',
                'ai': 'AI', 'other': 'Other', 'fleet': 'Dashboards', 'storage': 'Storage'}
# Two views. The launcher proper is the applications you operate the lab
# WITH; the per-node dashboards are the lab itself, one tile per machine,
# and there are a lot of them — so they get their own page.
VIEWS = {'apps': 'Applications', 'fleet': 'Fleet'}
ICONS = ('app', 'server', 'controller', 'fleet', 'ipam', 'dns', 'network', 'gateway',
         'compute', 'vmware', 'proxmox', 'ai', 'spark', 'storage', 'shield', 'chart')
RE_TAGLINE = re.compile(r'^[^\r\n]{0,80}\Z')
RE_NODE = re.compile(r'^[^\r\n]{0,64}\Z')

CONTROLLER_URL = os.environ.get('NEXUSSSO_CONTROLLER_URL', '').rstrip('/')
IPAM_URL = os.environ.get('NEXUSSSO_IPAM_URL', '').rstrip('/')
IPAM_TOKEN = os.environ.get('NEXUSSSO_IPAM_TOKEN', '')
# Self-signed and private-CA certificates are the norm on a LAN; the feeds
# are read-only and carry at most a read token, so verification is opt-in.
FEEDS_VERIFY = os.environ.get('NEXUSSSO_FEEDS_VERIFY', '0').lower() in ('1', 'true', 'yes', 'on')
FEED_TIMEOUT = 3.0
CACHE_SECONDS = 15

# id/name/callback fragments → (group, icon). First match wins, most specific
# first. Deliberately a short list of ordinary words.
_RULES = [
    (('sso', 'auth'), 'control', 'shield'),
    (('controller',), 'control', 'controller'),
    (('ipam',), 'network', 'ipam'),
    (('dnsmaq', 'dnsmasq', 'dns', 'ns1', 'ns2', 'ns3'), 'network', 'dns'),
    (('unifi', 'gateway', 'ucg', 'udm'), 'network', 'gateway'),
    (('pihole', 'technitium', 'dhcp'), 'network', 'dns'),
    (('sparkdash', 'spark', 'dgx'), 'ai', 'spark'),
    (('llama', 'ollama', 'vllm', 'ai', 'gpu', 'inference'), 'ai', 'ai'),
    (('proxmox',), 'compute', 'proxmox'),
    (('vcenter', 'vsphere', 'esxi', 'vmdeploy', 'vmware'), 'compute', 'vmware'),
    (('deploy', 'deployer', 'provision'), 'compute', 'compute'),
    (('nas', 'truenas', 'unraid', 'synology', 'storage', 'omv', 'zfs'), 'storage', 'storage'),
    (('grafana', 'prometheus', 'metrics'), 'other', 'chart'),
    (('dashboard', 'nexus'), 'fleet', 'server'),
]


def _words(*parts):
    out = set()
    for p in parts:
        for w in re.split(r'[^a-z0-9]+', (p or '').lower()):
            if w:
                out.add(w)
    return out


def classify(aud):
    """(group, icon) for an audience: pinned values win, else inferred."""
    host = urlsplit(aud.get('callback') or '').hostname or ''
    words = _words(aud.get('id'), aud.get('name'), host.split('.')[0])
    joined = ' '.join(sorted(words))
    group, icon = 'fleet', 'server'
    for keys, g, i in _RULES:
        if any(k in words or (('-' in k or len(k) > 4) and k in joined) for k in keys):
            group, icon = g, i
            break
    g = aud.get('group') if aud.get('group') in GROUPS else group
    i = aud.get('icon') if aud.get('icon') in ICONS else icon
    return g, i


def is_node(aud, group, icon):
    """A per-machine dashboard rather than an application: named like one,
    drawn like one, or filed under the node groups. Pinnable via `view`."""
    if aud.get('view') in VIEWS:
        return aud['view'] == 'fleet'
    if group in ('fleet', 'storage') or icon == 'server':
        return True
    return 'dashboard' in (aud.get('name') or '').lower()


def launch_url(aud):
    """Where a tile goes: an explicit override, else the callback's origin
    (scheme://host[:port]/), reached THROUGH /sso/authorize so the far side
    opens signed in. The authorize step needs a relative `next`, so the
    override is only honoured for the root path of the same origin."""
    parts = urlsplit(aud.get('callback') or '')
    origin = '%s://%s' % (parts.scheme, parts.netloc)
    nxt = '/'
    override = aud.get('launch_url') or ''
    if override:
        o = urlsplit(override)
        if o.scheme == parts.scheme and o.netloc == parts.netloc and o.path.startswith('/'):
            nxt = o.path + (('?' + o.query) if o.query else '')
    # An OIDC-only application (vCenter, Proxmox) has no assertion callback:
    # its "callback" is just its front door. Open it directly; the app's own
    # sign-in bounces through /oidc/authorize and finds the session there.
    oidc_only = bool((aud.get('oidc') or {}).get('enabled')) and parts.path.rstrip('/') == ''
    if oidc_only:
        return {'origin': origin, 'next': nxt, 'href': origin + nxt, 'oidc': True}
    return {'origin': origin, 'next': nxt,
            'href': '/sso/authorize?aud=%s&next=%s' % (aud['id'], urllib.parse.quote(nxt, safe='/?=&'))}


def tiles():
    """Every enabled, non-hidden application as a launcher tile, grouped."""
    out = []
    for a in audiences.load():
        if a.get('enabled', True) is False or a.get('hidden'):
            continue
        g, i = classify(a)
        out.append({'id': a['id'], 'name': a.get('name') or a['id'],
                    'group': g, 'icon': i, 'view': 'fleet' if is_node(a, g, i) else 'apps',
                    'tagline': a.get('tagline') or '',
                    'node': a.get('node') or '', 'host': urlsplit(a.get('callback') or '').hostname or '',
                    **launch_url(a)})
    order = {g: n for n, g in enumerate(GROUPS)}
    out.sort(key=lambda t: (order[t['group']], t['name'].lower()))
    return out


# ─── Feeds ────────────────────────────────────────────────────────────

_cache = {'ts': 0, 'status': None}
_cache_lock = threading.Lock()


def _ctx():
    if FEEDS_VERIFY:
        return ssl.create_default_context()
    return ssl._create_unverified_context()


def _get_json(url, token=None, timeout=FEED_TIMEOUT):
    req = urllib.request.Request(url, headers={'User-Agent': 'NexusSSO-launcher'})
    if token:
        req.add_header('Authorization', 'Bearer ' + token)
    with urllib.request.urlopen(req, timeout=timeout, context=_ctx()) as r:
        return json.loads(r.read().decode('utf-8', errors='replace') or '{}')


def _norm(s):
    return _words(s)


def match_host(tile, hosts):
    """The controller host a tile describes, by explicit `node` first, then by
    any word of the tile's id/name/hostname appearing in the host's name.
    Returns the host dict or None. Pure — tested without a network."""
    if tile.get('node'):
        want = tile['node'].strip().lower()
        for h in hosts:
            if (h.get('name') or '').strip().lower() == want:
                return h
        return None
    stop = {'dashboard', 'nexus', 'primary', 'mirror', 'dns', 'the', 'a', 'of',
            'nexuscontroller', 'controller', 'station'}
    mine = _words(tile.get('id'), tile.get('name'), tile.get('host', '').split('.')[0]) - stop
    best, best_n = None, 0
    for h in hosts:
        theirs = _words(h.get('name')) - stop
        # Whole words in common, or a host word inside a compound tile word
        # ("spark" in "sparkdash") — four letters or more so "ns" never
        # matches "nas".
        n = sum(1 for w in mine for t in theirs
                if w == t or (len(t) >= 4 and t in w) or (len(w) >= 4 and w in t))
        if n > best_n:
            best, best_n = h, n
    return best


def _controller_status():
    if not CONTROLLER_URL:
        return None, None
    d = _get_json(CONTROLLER_URL + '/api/status')
    hosts = d.get('hosts') or []
    summary = {'total': len(hosts),
               'green': sum(1 for h in hosts if h.get('state') == 'green'),
               'yellow': sum(1 for h in hosts if h.get('state') == 'yellow'),
               'red': sum(1 for h in hosts if h.get('state') not in ('green', 'yellow')),
               'warming': bool(d.get('warming'))}
    return hosts, summary


def _ipam_summary():
    if not IPAM_URL or not IPAM_TOKEN:
        return None
    d = _get_json(IPAM_URL + '/api/overview', IPAM_TOKEN)
    c = d.get('counts') or {}
    s = d.get('space') or {}
    return {'addresses': c.get('addresses'), 'assigned': c.get('assigned'),
            'networks': c.get('networks'), 'vms': c.get('vms'), 'devices': c.get('devices'),
            'space_pct': s.get('pct')}


def _dns_health(tile_list):
    """DNSMAQ-MGR nodes publish /api/health without a token."""
    out = {}
    for t in tile_list:
        if t['icon'] != 'dns':
            continue
        try:
            d = _get_json(t['origin'] + '/api/health', timeout=2.0)
            out[t['id']] = 'ok' if d.get('status') == 'ok' else 'degraded'
        except Exception:
            out[t['id']] = 'down'
    return out


def compute_status(tile_list, hosts=None, ipam=None, dns=None):
    """Per-tile state + the summary strip, from already-fetched feeds. Pure."""
    states = {}
    for t in tile_list:
        st = {'state': 'unknown', 'detail': ''}
        if hosts is not None and t.get('icon') == 'controller':
            # The controller is not one of its own hosts; the wallboard
            # answering IS its health.
            st.update({'state': 'ok', 'detail': 'wallboard live'})
        elif hosts:
            h = match_host(t, hosts)
            if h:
                colour = h.get('state')
                st['state'] = {'green': 'ok', 'yellow': 'warn'}.get(colour, 'down' if colour else 'unknown')
                issues = h.get('issues') or []
                st['detail'] = '; '.join(str(x) for x in issues[:2]) or 'healthy'
                st['host'] = h.get('name', '')
        if dns and t['id'] in dns:
            d = dns[t['id']]
            if d != 'ok':
                st['state'] = 'down' if d == 'down' else 'warn'
                st['detail'] = 'health endpoint reports %s' % d
            elif st['state'] == 'unknown':
                st['state'] = 'ok'
                st['detail'] = 'resolver up'
        states[t['id']] = st
    return states


def status():
    """Cached feeds → {tiles: {id: {state, detail}}, summary: {...}}."""
    with _cache_lock:
        if _cache['status'] and time.time() - _cache['ts'] < CACHE_SECONDS:
            return _cache['status']
    tile_list = tiles()
    hosts = fleet = ipam = None
    errors = {}
    try:
        hosts, fleet = _controller_status()
    except Exception as e:
        errors['controller'] = str(e)
    try:
        ipam = _ipam_summary()
    except Exception as e:
        errors['ipam'] = str(e)
    dns = _dns_health(tile_list)
    result = {'tiles': compute_status(tile_list, hosts, ipam, dns),
              'summary': {'fleet': fleet, 'ipam': ipam,
                          'dns': {'ok': sum(1 for v in dns.values() if v == 'ok'),
                                  'total': len(dns)} if dns else None,
                          'apps': len(tile_list)},
              'errors': errors, 'ts': int(time.time()),
              'configured': {'controller': bool(CONTROLLER_URL),
                             'ipam': bool(IPAM_URL and IPAM_TOKEN)}}
    with _cache_lock:
        _cache.update({'ts': time.time(), 'status': result})
    return result


# ─── Routes (session-gated by require_login; any role) ────────────────

@bp.route('/api/launcher')
def launcher_get():
    return jsonify({'success': True, 'tiles': tiles(),
                    'views': [{'id': v, 'label': l} for v, l in VIEWS.items()],
                    'groups': [{'id': g, 'label': GROUP_LABELS[g]} for g in GROUPS],
                    'icons': list(ICONS), 'is_admin': is_admin(current_user())})


@bp.route('/api/launcher/status')
def launcher_status():
    return jsonify({'success': True, **status()})


def validate_tile_fields(data):
    """Launcher fields an admin may pin on an audience. Returns (delta, error)."""
    delta = {}
    if 'group' in data:
        g = (data.get('group') or '').strip()
        if g and g not in GROUPS:
            return None, 'Unknown group'
        delta['group'] = g
    if 'icon' in data:
        i = (data.get('icon') or '').strip()
        if i and i not in ICONS:
            return None, 'Unknown icon'
        delta['icon'] = i
    if 'tagline' in data:
        t = str(data.get('tagline') or '').strip()
        if not RE_TAGLINE.match(t):
            return None, 'Tagline must be one line of at most 80 characters'
        delta['tagline'] = t
    if 'node' in data:
        n = str(data.get('node') or '').strip()
        if not RE_NODE.match(n):
            return None, 'Controller host name must be one line'
        delta['node'] = n
    if 'hidden' in data:
        delta['hidden'] = bool(data.get('hidden'))
    if 'view' in data:
        v = (data.get('view') or '').strip()
        if v and v not in VIEWS:
            return None, 'Unknown view'
        delta['view'] = v
    if 'launch_url' in data:
        u = str(data.get('launch_url') or '').strip()
        if u:
            p = urlsplit(u)
            if p.scheme not in ('http', 'https') or not p.netloc:
                return None, 'Launch URL must be an absolute http(s) URL on the application\'s own origin'
        delta['launch_url'] = u
    return delta, None
