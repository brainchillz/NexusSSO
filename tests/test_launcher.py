"""The launcher: tiles from the registry, classification, host matching,
status assembly from feeds, and the per-tile editor fields."""
from nexussso import launcher
from nexussso.core import audiences


def _reg(*items):
    audiences.save([{'enabled': True, **i} for i in items])


def test_classification_from_names_and_callbacks():
    cases = [
        ({'id': 'ipam', 'name': 'Nexus IPAM', 'callback': 'https://docker.example:8444/sso/callback'}, ('network', 'ipam')),
        ({'id': 'ns1', 'name': 'DNSMAQ-MGR — ns1 (primary)', 'callback': 'https://dns1.example:8443/sso/callback'}, ('network', 'dns')),
        ({'id': 'controller', 'name': 'NexusController', 'callback': 'https://c.example:9443/sso/callback'}, ('control', 'controller')),
        ({'id': 'sparkdash-alpha', 'name': 'sparkdash-alpha', 'callback': 'https://alpha.example:7862/sso/callback'}, ('ai', 'spark')),
        ({'id': 'gpu-01', 'name': 'gpu-01', 'callback': 'https://10.0.0.80:8443/sso/callback'}, ('ai', 'ai')),
        ({'id': 'proxmox-deploy', 'name': 'Proxmox Deployer', 'callback': 'https://d.example:8001/sso/callback'}, ('compute', 'proxmox')),
        ({'id': 'vmdeploy', 'name': 'VC-Deployer', 'callback': 'https://d.example:8000/sso/callback'}, ('compute', 'vmware')),
        ({'id': 'esxi-deploy', 'name': 'ESXi deployer', 'callback': 'https://d.example:8002/sso/callback'}, ('compute', 'vmware')),
        ({'id': 'unifidash', 'name': 'UnifiDash', 'callback': 'https://u.example/api/auth/sso/callback'}, ('network', 'gateway')),
        ({'id': 'node1', 'name': 'Dashboard — node1', 'callback': 'https://node1.example:8443/sso/callback'}, ('fleet', 'server')),
        ({'id': 'storage1', 'name': 'Dashboard — storage1', 'callback': 'https://storage1.example:8443/sso/callback'}, ('storage', 'storage')),
    ]
    for aud, want in cases:
        assert launcher.classify(aud) == want, (aud['id'], launcher.classify(aud))
    # pinned values win over inference
    assert launcher.classify({'id': 'ipam', 'name': 'x', 'callback': 'https://a/b',
                              'group': 'other', 'icon': 'chart'}) == ('other', 'chart')
    # an invalid pin falls back to inference rather than breaking the page
    assert launcher.classify({'id': 'ipam', 'name': 'x', 'callback': 'https://a/b',
                              'group': 'nope', 'icon': 'nope'}) == ('network', 'ipam')


def test_tiles_come_from_the_registry_and_open_through_authorize(signed_in):
    _reg({'id': 'ipam', 'name': 'Nexus IPAM', 'callback': 'https://docker.example:8444/sso/callback'},
         {'id': 'old', 'name': 'Old', 'callback': 'https://old.example/sso/callback', 'enabled': False},
         {'id': 'secret', 'name': 'Hidden', 'callback': 'https://h.example/sso/callback', 'hidden': True},
         {'id': 'node1', 'name': 'Dashboard — node1', 'callback': 'https://node1.example:8443/sso/callback',
          'launch_url': 'https://node1.example:8443/storage?tab=pools', 'tagline': 'the NAS'})
    r = signed_in.get('/api/launcher')
    assert r.status_code == 200
    ids = [t['id'] for t in r.json['tiles']]
    assert ids == ['ipam', 'node1']                    # applications first; disabled/hidden gone
    views = {t['id']: t['view'] for t in r.json['tiles']}
    assert views == {'ipam': 'apps', 'node1': 'fleet'}
    assert [v['id'] for v in r.json['views']] == ['apps', 'fleet']
    node1 = r.json['tiles'][1]
    assert node1['origin'] == 'https://node1.example:8443'
    assert node1['href'] == '/sso/authorize?aud=node1&next=/storage?tab=pools'
    assert node1['tagline'] == 'the NAS'
    ipam = r.json['tiles'][0]
    assert ipam['href'] == '/sso/authorize?aud=ipam&next=/'
    assert r.json['is_admin'] is True
    assert [g['id'] for g in r.json['groups']] == list(launcher.GROUPS)


def test_launch_url_override_must_stay_on_the_same_origin():
    aud = {'id': 'x', 'callback': 'https://x.example:8443/sso/callback',
           'launch_url': 'https://evil.example/'}
    assert launcher.launch_url(aud)['next'] == '/'


def test_launcher_requires_a_session(client):
    assert client.get('/api/launcher').status_code == 401
    assert client.get('/api/launcher/status').status_code == 401


HOSTS = [
    {'name': 'Node One (mini PC)', 'state': 'green', 'issues': [], 'category': 'Mixed'},
    {'name': 'NS1 (DNS primary)', 'state': 'yellow', 'issues': ['cert expires in 9 days'], 'category': 'dnsmaq'},
    {'name': 'DGX Spark Cluster', 'state': 'green', 'issues': [], 'category': 'AI'},
    {'name': 'TrueNas (VMSTOR)', 'state': 'red', 'issues': ['unreachable'], 'category': 'Storage'},
]


def test_host_matching_by_words_and_by_override():
    t = {'id': 'node1', 'name': 'Dashboard — node1', 'host': 'node1.example'}
    assert launcher.match_host(t, HOSTS)['name'].startswith('Node One')
    t = {'id': 'ns1', 'name': 'DNSMAQ-MGR — ns1 (primary)', 'host': 'dns1.example'}
    assert launcher.match_host(t, HOSTS)['name'] == 'NS1 (DNS primary)'
    t = {'id': 'sparkdash-alpha', 'name': 'sparkdash-alpha', 'host': 'alpha.example'}
    assert launcher.match_host(t, HOSTS)['name'] == 'DGX Spark Cluster'
    # nothing in common → no match, never a wrong one
    t = {'id': 'ipam', 'name': 'Nexus IPAM', 'host': 'docker.example'}
    assert launcher.match_host(t, HOSTS) is None
    # "nexus" is in every name — the controller must not land on Nexus Station
    t = {'id': 'controller', 'name': 'NexusController', 'host': 'nexus-controller.example'}
    assert launcher.match_host(t, HOSTS + [{'name': 'Nexus Station', 'state': 'green'}]) is None
    # an explicit controller host name wins, and must match exactly
    t = {'id': 'ipam', 'name': 'Nexus IPAM', 'host': 'docker.example', 'node': 'TrueNas (VMSTOR)'}
    assert launcher.match_host(t, HOSTS)['state'] == 'red'
    t['node'] = 'nope'
    assert launcher.match_host(t, HOSTS) is None


def test_status_assembly_is_pure_and_degrades_to_unknown():
    tiles = [
        {'id': 'node1', 'name': 'Dashboard — node1', 'host': 'node1.example', 'icon': 'server', 'origin': 'https://node1.example:8443'},
        {'id': 'ns1', 'name': 'ns1', 'host': 'dns1.example', 'icon': 'dns', 'origin': 'https://l.example:8443'},
        {'id': 'ipam', 'name': 'Nexus IPAM', 'host': 'docker.example', 'icon': 'ipam', 'origin': 'https://d.example:8444'},
    ]
    st = launcher.compute_status(tiles, HOSTS, None, {'ns1': 'ok'})
    assert st['node1']['state'] == 'ok' and st['node1']['detail'] == 'healthy'
    ctl = launcher.compute_status([{'id': 'c', 'name': 'NexusController', 'host': 'c', 'icon': 'controller',
                                    'origin': 'https://c'}], HOSTS, None, {})
    assert ctl['c'] == {'state': 'ok', 'detail': 'wallboard live'}
    assert st['ns1']['state'] == 'warn' and 'cert' in st['ns1']['detail']   # wallboard beats a bare health OK
    assert st['ipam']['state'] == 'unknown'
    # a dead resolver overrides a stale green wallboard
    st = launcher.compute_status(tiles, HOSTS, None, {'ns1': 'down'})
    assert st['ns1']['state'] == 'down'
    # no feeds at all: everything unknown, nothing raised
    st = launcher.compute_status(tiles, None, None, {})
    assert all(v['state'] == 'unknown' for v in st.values())


def test_status_route_survives_dead_feeds(signed_in, monkeypatch):
    _reg({'id': 'ipam', 'name': 'Nexus IPAM', 'callback': 'https://docker.example:8444/sso/callback'})
    monkeypatch.setattr(launcher, 'CONTROLLER_URL', 'https://controller.invalid')
    monkeypatch.setattr(launcher, 'IPAM_URL', 'https://ipam.invalid')
    monkeypatch.setattr(launcher, 'IPAM_TOKEN', 'dm_x')
    monkeypatch.setattr(launcher, '_cache', {'ts': 0, 'status': None})
    def boom(url, token=None, timeout=0):
        raise OSError('no route')
    monkeypatch.setattr(launcher, '_get_json', boom)
    r = signed_in.get('/api/launcher/status')
    assert r.status_code == 200
    assert r.json['tiles']['ipam']['state'] == 'unknown'
    assert 'controller' in r.json['errors'] and 'ipam' in r.json['errors']
    assert r.json['summary']['apps'] == 1


def test_status_route_uses_the_feeds(signed_in, monkeypatch):
    _reg({'id': 'node1', 'name': 'Dashboard — node1', 'callback': 'https://node1.example:8443/sso/callback'},
         {'id': 'ns1', 'name': 'ns1', 'callback': 'https://l.example:8443/sso/callback'})
    monkeypatch.setattr(launcher, 'CONTROLLER_URL', 'https://c.example')
    monkeypatch.setattr(launcher, 'IPAM_URL', 'https://i.example')
    monkeypatch.setattr(launcher, 'IPAM_TOKEN', 'dm_x')
    monkeypatch.setattr(launcher, '_cache', {'ts': 0, 'status': None})
    def fake(url, token=None, timeout=0):
        if url.endswith('/api/status'):
            return {'hosts': HOSTS, 'warming': False}
        if url.endswith('/api/overview'):
            assert token == 'dm_x'
            return {'counts': {'addresses': 103, 'assigned': 65, 'networks': 9, 'vms': 56, 'devices': 25},
                    'space': {'pct': 58.6}}
        if url.endswith('/api/health'):
            return {'status': 'ok'}
        raise AssertionError(url)
    monkeypatch.setattr(launcher, '_get_json', fake)
    r = signed_in.get('/api/launcher/status').json
    assert r['summary']['fleet'] == {'total': 4, 'green': 2, 'yellow': 1, 'red': 1, 'warming': False}
    assert r['summary']['ipam']['addresses'] == 103
    assert r['summary']['dns'] == {'ok': 1, 'total': 1}
    assert r['tiles']['node1']['state'] == 'ok' and r['tiles']['ns1']['state'] == 'warn'
    # cached: a second call does not re-fetch
    monkeypatch.setattr(launcher, '_get_json', lambda *a, **k: (_ for _ in ()).throw(AssertionError('refetched')))
    assert signed_in.get('/api/launcher/status').json['summary']['ipam']['addresses'] == 103


def test_tile_fields_are_validated_and_clearable(signed_in):
    _reg({'id': 'ipam', 'name': 'Nexus IPAM', 'callback': 'https://docker.example:8444/sso/callback'})
    ok = signed_in.post('/api/audiences/ipam', json={'group': 'other', 'icon': 'chart', 'tagline': 'addresses',
                                                     'node': 'docker', 'hidden': False,
                                                     'launch_url': 'https://docker.example:8444/networks'})
    assert ok.status_code == 200
    a = audiences.load()[0]
    assert a['group'] == 'other' and a['icon'] == 'chart' and a['node'] == 'docker' and 'hidden' not in a
    t = signed_in.get('/api/launcher').json['tiles'][0]
    assert t['group'] == 'other' and t['href'].endswith('next=/networks')
    assert signed_in.post('/api/audiences/ipam', json={'group': 'bogus'}).status_code == 400
    assert signed_in.post('/api/audiences/ipam', json={'icon': 'bogus'}).status_code == 400
    assert signed_in.post('/api/audiences/ipam', json={'tagline': 'x' * 81}).status_code == 400
    assert signed_in.post('/api/audiences/ipam', json={'launch_url': 'ftp://x'}).status_code == 400
    # empty clears a pin; hidden hides
    signed_in.post('/api/audiences/ipam', json={'group': '', 'icon': '', 'hidden': True})
    a = audiences.load()[0]
    assert 'group' not in a and 'icon' not in a and a['hidden'] is True
    assert signed_in.get('/api/launcher').json['tiles'] == []


def test_a_person_sees_tiles_but_cannot_edit_them(client, signed_in):
    _reg({'id': 'ipam', 'name': 'Nexus IPAM', 'callback': 'https://docker.example:8444/sso/callback'})
    signed_in.post('/api/users', json={'username': 'daver', 'password': 'passw0rd-long', 'role': 'user'})
    c = client
    c.post('/api/logout')
    assert c.post('/api/login', json={'username': 'daver', 'password': 'passw0rd-long'}).status_code == 200
    r = c.get('/api/launcher')
    assert r.status_code == 200 and r.json['is_admin'] is False and len(r.json['tiles']) == 1
    assert c.post('/api/audiences/ipam', json={'tagline': 'nope'}).status_code == 403


def test_nodes_go_to_the_fleet_page_and_apps_stay(signed_in):
    _reg({'id': 'gpu-01', 'name': 'Dashboard — gpu-01', 'callback': 'https://gpu-01.example:8443/sso/callback'},
         {'id': 'storage1', 'name': 'Dashboard — storage1', 'callback': 'https://u.example:8443/sso/callback'},
         {'id': 'sparkdash-alpha', 'name': 'sparkdash-alpha', 'callback': 'https://alpha.example:7862/sso/callback'},
         {'id': 'controller', 'name': 'NexusController', 'callback': 'https://c.example:9443/sso/callback'},
         {'id': 'vmdeploy', 'name': 'VC-Deployer', 'callback': 'https://d.example:8000/sso/callback'},
         {'id': 'odd', 'name': 'Something', 'callback': 'https://o.example/sso/callback', 'view': 'fleet'})
    tiles = {t['id']: t for t in signed_in.get('/api/launcher').json['tiles']}
    assert tiles['gpu-01']['view'] == 'fleet' and tiles['gpu-01']['group'] == 'ai'
    assert tiles['storage1']['view'] == 'fleet'
    assert tiles['sparkdash-alpha']['view'] == 'apps'
    assert tiles['controller']['view'] == 'apps' and tiles['controller']['group'] == 'control'
    assert tiles['vmdeploy']['view'] == 'apps'
    assert tiles['odd']['view'] == 'fleet'                       # pinned
    assert signed_in.post('/api/audiences/odd', json={'view': 'apps'}).status_code == 200
    assert signed_in.post('/api/audiences/odd', json={'view': 'nope'}).status_code == 400
    tiles = {t['id']: t for t in signed_in.get('/api/launcher').json['tiles']}
    assert tiles['odd']['view'] == 'apps'


def test_oidc_only_application_opens_its_own_front_door(signed_in):
    _reg({'id': 'proxmox', 'name': 'Proxmox VE', 'callback': 'https://pve.example:8006/',
          'oidc': {'enabled': True, 'secret_hash': 'x', 'redirect_uris': ['https://pve.example:8006/']}},
         {'id': 'ipam', 'name': 'Nexus IPAM', 'callback': 'https://docker.example:8444/sso/callback',
          'oidc': {'enabled': True, 'secret_hash': 'x', 'redirect_uris': ['https://docker.example:8444/oidc/cb']}})
    tiles = {t['id']: t for t in signed_in.get('/api/launcher').json['tiles']}
    assert tiles['proxmox']['href'] == 'https://pve.example:8006/' and tiles['proxmox']['oidc'] is True
    # an app that ALSO has an assertion callback keeps the signed-in bounce
    assert tiles['ipam']['href'] == '/sso/authorize?aud=ipam&next=/'
