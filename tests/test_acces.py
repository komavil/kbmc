"""Accès administrateur de kbmc : propriétés OVF, enrôlement par code, double authentification recopiée dans la configuration, écrans communs."""
import importlib.util
import os
import re
import xml.etree.ElementTree as ET

from conftest import administrer

from kbmc import crypto

RACINE = os.path.join(os.path.dirname(__file__), '..')
MDP = 'motdepasse-essai-12'
NS = {'o': 'http://schemas.dmtf.org/ovf/envelope/1'}
O = '{http://schemas.dmtf.org/ovf/envelope/1}'


# ------------------------------------------------------------------------------------------------ OVF
def test_proprietes_ovf_communes(tmp_path):
    spec = importlib.util.spec_from_file_location('ovf', os.path.join(RACINE, 'appliance', 'ovf.py'))
    ovf = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ovf)
    disque = tmp_path / 'd.vmdk'
    disque.write_bytes(b'x')
    x = ET.fromstring(ovf.ovf('9.9.9', str(disque), 1, 1024, (str(disque), 1, 2048)))
    assert len(x.findall('.//o:Disk', NS)) == 2
    assert x.get('{http://www.w3.org/XML/1998/namespace}lang') == 'fr-FR'
    ps = x.find('.//o:ProductSection', NS)
    ordre = [p.get(f'{O}key') for p in ps.findall('o:Property', NS)]
    assert ordre == ['kbmc.hostname', 'kbmc.ntp', 'kbmc.syslog', 'kbmc.language', 'kbmc.ip', 'kbmc.gateway', 'kbmc.dns', 'kbmc.domain',
                     'kbmc.admin_user', 'kbmc.admin_password', 'kbmc.admin_totp', 'kbmc.root_password',
                     'kbmc.config', 'kbmc.config_url', 'kbmc.passphrase']
    cats = [c.text for c in ps.findall('o:Category', NS)]
    assert cats == ['Système', 'Réseau', 'Compte administrateur', 'Fichier de configuration']
    p = {e.get(f'{O}key'): e for e in ps.findall('o:Property', NS)}
    assert p['kbmc.admin_user'].get(f'{O}value') == 'kbmc-admin'
    assert p['kbmc.admin_user'].get(f'{O}qualifiers') == 'MinLen(3),MaxLen(32)'
    assert p['kbmc.admin_totp'].get(f'{O}type') == 'boolean' and p['kbmc.admin_totp'].get(f'{O}value') == 'false'
    mdp = p['kbmc.admin_password']
    assert mdp.get(f'{O}type') == 'string' and mdp.get(f'{O}password') == 'true' and mdp.get(f'{O}value') == ''
    assert 'MinLen' not in (mdp.get(f'{O}qualifiers') or '')          # vide admis : code de premier accès
    # seules valeurs préremplies : les défauts de la règle commune
    assert {k for k, e in p.items() if e.get(f'{O}value')} == {'kbmc.admin_user', 'kbmc.admin_totp', 'kbmc.language'}
    # traduction anglaise : un Msg par libellé, description et catégorie
    en = {m.get(f'{O}msgid'): m.text for m in x.findall('o:Strings/o:Msg', NS)}
    assert x.find('o:Strings', NS).get('{http://www.w3.org/XML/1998/namespace}lang') == 'en-US'
    assert en['kbmc.admin_totp.label'] == 'Enable two-factor authentication (TOTP)'
    for e in ps.iter():
        if e.get(f'{O}msgid'):
            assert e.get(f'{O}msgid') in en
    assert sorted(v for k, v in en.items() if k.startswith('cat.')) == \
        sorted(['System', 'Network', 'Administrator account', 'Configuration file'])


def test_enrolement(app):
    """Assistant du socle : code de la console, compte de son choix, puis la sauvegarde ; la machine se règle à la console ou page Système immuable."""
    c = administrer(app, mdp=None)
    assert c.get('/api/public').json()['installation'] is True
    assert c.get('/api/v1/setup/status').json()['steps'] == ['code', 'account', 'totp', 'sauvegarde', 'access', 'done']
    assert c.post('/api/v1/setup/start', json={'code': '0000-0000-0000-0000'}).status_code == 401
    code = app.socle.acces.code_enrolement()
    s = c.post('/api/v1/setup/start', json={'code': code.lower()}).json()['session']
    r = c.post('/api/v1/setup/account', json={'session': s, 'username': 'ops-admin', 'password': MDP, 'totp': False})
    assert r.status_code == 200, r.text
    assert app.config.admin.username == 'ops-admin' and crypto.check_password(MDP, app.config.admin.password_hash)
    assert not os.path.exists(os.path.join(app.dossier, 'secrets', 'enroll-code'))
    assert c.post('/api/v1/setup/start', json={'code': code}).status_code in (401, 409)
    assert c.post('/api/v1/auth/login', json={'username': 'ops-admin', 'password': MDP}).json()['role'] == 'admin'


def test_totp_demande_au_deploiement(app):
    c = administrer(app)
    app.socle.stock.ecrire("UPDATE socle_comptes SET totp_etat='pending'")
    d = c.post('/api/v1/auth/login', json={'username': 'kbmc-admin', 'password': MDP}).json()
    assert d['etape'] == 'totp_enrolement' and '<svg' in d['qr_svg'] and not c.cookies
    assert app.secrets.admin_totp is None
    r = c.post('/api/v1/auth/totp', json={'ticket': d['ticket'], 'code': crypto.totp_code(d['totp_secret'])})
    assert r.status_code == 200, r.text
    assert app.secrets.admin_totp == d['totp_secret']                 # recopié dans la configuration avant la réponse


def test_ecrans_communs(adm):
    """Accès & sécurité (onglets), journaux, alertes, audit, À propos, menu d'aide : écrans du socle, jamais recopiés."""
    st = os.path.join(RACINE, 'kbmc', 'static', 'admin')
    js = open(os.path.join(st, 'app.js'), encoding='utf-8').read()
    index = open(os.path.join(st, 'index.html'), encoding='utf-8').read()
    ordre = ['prefs.js', 'langue.js', 'noyau.js', 'socle/i18n.js', 'aide.js', 'setup.js', 'socle.js', 'coquille.js', '/ksocle/appliance/immuable.js', '/static/app.js']
    places = [index.index(x) for x in ordre]
    assert places == sorted(places), places
    for f in re.findall(r'(?:src|href)="/static/([^"]+)"', index):
        assert adm.get(f'/static/{f}').status_code == 200, f
    assert 'ecranImmuable' in adm.get('/ksocle/appliance/immuable.js').text and adm.get('/api/v1/immuable').json()['actif'] is False
    assert 'coquille({' in js and "nom: 'kbmc'" in js
    for reste in ('P.access', 'P.alerts', 'P.logs', 'P.audit', 'P.security', 'P.system', 'P.updates', 'P.immuable', '/api/v1/system', '/api/v1/socle', '/api/connexion', '/api/moi', '/api/installation', 'csrf',
                  'htmlOnglets(', 'KAide.monter('):
        assert reste not in js, reste
    m = adm.get('/api/v1/auth/methods').json()
    assert set(m['pages']) >= {'access', 'setup', 'security', 'alerts', 'logs', 'audit', 'about', 'ports'} and m['aide']
