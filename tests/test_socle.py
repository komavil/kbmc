"""Administration commune (ksocle.admin) branchée sur kbmc : rôles, jetons d'API, OIDC et AD recopiés dans la
configuration, audit chaîné, révisions, Alertes (SMTP de test), Journaux (syslog UDP de test, paquet
de support). Les échanges OIDC, AD, TOTP et l'assistant eux-mêmes sont testés dans ksocle."""
import io
import json
import re
import socket
import socketserver
import tarfile
import threading
import time

from fastapi.testclient import TestClient

from conftest import ENTETES, etat_service, journal

from kbmc import admin, store

MDP = 'motdepasse-essai-12'


def ouvrir(app, nom='kbmc-admin', mdp=MDP, etat=None):
    c = TestClient(admin.creer(app, etat or etat_service()), base_url='https://testserver', headers=ENTETES)
    r = c.post('/api/v1/auth/login', json={'username': nom, 'password': mdp})
    assert r.status_code == 200, r.text
    return c


def ajouter_compte(adm, nom, role):
    r = adm.post('/api/v1/access/local', json={'reauth_password': MDP, 'username': nom, 'role': role, 'password': MDP})
    assert r.status_code == 200, r.text


# ------------------------------------------------------------------------------------------------ rôles
def test_roles(adm, app):
    ajouter_compte(adm, 'lecteur', 'reader')
    ajouter_compte(adm, 'operateur', 'operator')
    lec, op = ouvrir(app, 'lecteur'), ouvrir(app, 'operateur')
    assert lec.get('/api/etat').status_code == 200
    assert lec.get('/api/v1/audit').status_code == 200
    r = lec.delete('/api/bmcs/srv-02')
    assert r.status_code == 403 and r.json()['detail'] == 'réservé aux opérateurs et administrateurs'
    assert op.get('/api/v1/access').status_code == 403                     # Accès & sécurité : admin
    assert op.delete('/api/bmcs/srv-02').status_code == 200                 # BMC simulées : opérateur
    assert lec.get('/api/v1/me').json()['role'] == 'reader'


def test_langue_des_refus(adm):
    """`detail` reste en français pour les clients de l'API ; l'interface (X-Langue) le reçoit dans sa langue."""
    r = adm.get('/api/bmcs/proposition?solution=cmc')
    assert r.status_code == 400 and r.json()['detail'] == 'solution inconnue : cmc' and r.json()['key'] == 'error'
    r = adm.get('/api/bmcs/proposition?solution=cmc', headers={'X-Langue': 'en'})
    assert r.json()['detail'] == r.json()['erreur'] == 'unknown solution: cmc'
    r = adm.post('/api/v1/auth/login', json={'username': 'kbmc-admin', 'password': 'faux'}, headers={'X-Langue': 'en'})
    assert r.status_code == 401 and r.json()['detail'] and r.json()['key'].startswith('auth.')


def routes(api):
    for r in api.routes:
        for m in sorted((getattr(r, 'methods', None) or set()) - {'HEAD', 'OPTIONS'}):
            yield m, re.sub(r'\{[^}]+\}', 'x', r.path)


PUBLIQUES = {'/', '/favicon.ico', '/licence', '/static/x', '/source/kbmc-x.tar.gz', '/api/public', '/api/apropos', '/api/v1/about',
             '/api/v1/health', '/api/config/schema', '/api/v1/config/schema', '/auth/oidc', '/auth/callback', '/auth/fermeture'}


def test_toutes_les_routes_protegees(adm, app):
    """Aucune route d'API sans session ; un lecteur ne change rien ; un jeton lecteur non plus."""
    api = adm.app
    anonyme = TestClient(api, base_url='https://testserver', headers=ENTETES, follow_redirects=False)
    ajouter_compte(adm, 'lecteur', 'reader')
    lec = ouvrir(app, 'lecteur')
    jeton = TestClient(api, base_url='https://testserver', headers={'Authorization': 'Bearer ' + adm.post(
        '/api/v1/access/tokens', json={'name': 'l', 'role': 'reader'}).json()['valeur']})
    n = 0
    for m, p in routes(api):
        if p in PUBLIQUES or not p.startswith(('/api/', '/auth/')):
            continue
        if p.startswith(('/api/v1/setup/', '/api/v1/auth/')):         # connexion et assistant : leur propre contrôle
            continue
        n += 1
        assert anonyme.request(m, p, json={}).status_code == 401, (m, p)
        if m != 'GET' and not p.startswith('/api/v1/me') and p not in LECTEUR:
            assert lec.request(m, p, json={}).status_code == 403, (m, p)
            assert jeton.request(m, p, json={}).status_code == 403, (m, p)
    assert n > 90, n
    for p in ('status', 'start', 'account', 'totp', 'access', 'appbackup', 'appbackup/test', 'restore', 'restore/upload',
              'restore/remote'):
        for m in ('POST', 'PUT'):                                     # machine enrôlée, sans session d'enrôlement
            assert anonyme.request(m, f'/api/v1/setup/{p}', json={}).status_code >= 400, (m, p)


# gestes sans effet sur les réglages, permis à la lecture (comme les versions d'avant)
LECTEUR = {'/api/bmcs/x/rafraichir'}


def test_alias_v1(adm):
    assert adm.get('/api/v1/about').json()['licence'] == 'AGPL-3.0-or-later'
    assert adm.get('/api/v1/me').json()['methode'] == 'local'
    assert adm.get('/api/v1/auth/methods').json()['utilisateur'] == 'kbmc-admin'
    assert adm.get('/api/v1/config/schema').status_code == 200
    assert adm.get('/api/v1/ports').status_code == 200
    assert adm.get('/api/v1/access/local').json()[0]['utilisateur'] == 'kbmc-admin'


# ------------------------------------------------------------------------------------------------ jetons d'API
def test_jetons_api(adm, app):
    r = adm.post('/api/v1/access/tokens', json={'name': 'supervision', 'role': 'reader', 'days': 30})
    assert r.status_code == 200, r.text
    j = r.json()
    assert j['valeur'].startswith('kbmc_')
    liste = adm.get('/api/v1/access/tokens').json()
    assert 'valeur' not in liste[0] and 'empreinte' not in liste[0]
    assert j['valeur'] not in json.dumps(store.q('SELECT * FROM socle_jetons'))           # empreinte seule gardée
    c = TestClient(admin.creer(app, etat_service()), base_url='https://testserver', headers=ENTETES)
    h = {'Authorization': f'Bearer {j["valeur"]}'}
    assert c.get('/api/etat', headers=h).status_code == 200
    assert c.delete('/api/bmcs/srv-02', headers=h).status_code == 403                # lecture seule
    assert adm.delete(f'/api/v1/access/tokens/{j["id"]}').status_code == 200
    assert c.get('/api/etat', headers=h).status_code == 401
    assert c.get('/api/etat', headers={'Authorization': 'Bearer kbmc_faux'}).status_code == 401


def test_jeton_operateur_methode_audit(adm, app):
    j = adm.post('/api/v1/access/tokens', json={'name': 'ci', 'role': 'operator', 'reauth_password': MDP}).json()
    c = TestClient(admin.creer(app, etat_service()), base_url='https://testserver', headers=ENTETES)
    assert c.delete('/api/bmcs/srv-02', headers={'Authorization': f'Bearer {j["valeur"]}'}).status_code == 200
    a = journal(app)[0]
    assert a['methode'] == 'jeton' and a['acteur'] == 'jeton:ci'


# ------------------------------------------------------------------------------------------------ audit
def test_audit_chaine_et_filtres(adm):
    assert adm.get('/api/v1/audit/verify').json()['ok'] is True
    lignes = adm.get('/api/v1/audit?filtre=connexions').json()['entrees']
    assert lignes and all(x['action'].startswith('auth.') for x in lignes)
    i = store.q('SELECT id FROM socle_audit ORDER BY id LIMIT 1 OFFSET 1')[0]['id']
    store.x("UPDATE socle_audit SET acteur='pirate' WHERE id=?", (i,))
    v = adm.get('/api/v1/audit/verify').json()
    assert v['ok'] is False and v['rupture'] == i


# ------------------------------------------------------------------------------------------------ Accès & sécurité
def test_access_oidc_ad_recopies_sans_etre_relus(adm, app):
    """Réglages du socle, recopiés dans la configuration (fichier kbmc-config, version signée) ; secrets jamais relus."""
    r = adm.put('/api/v1/access/oidc', json={'reauth_password': MDP, 'actif': True, 'fournisseur': 'keycloak', 'client_id': 'kbmc',
                                            'emetteur': 'https://sso.exemple.lan/realms/exemple', 'secret': 'secret-du-client',
                                            'groupes_admin': ['dl-kbmc-fc'], 'url_publique': 'https://kbmc.exemple.lan'})
    assert r.status_code == 200 and 'secret-du-client' not in r.text, r.text
    assert app.secrets.oidc_client_secret == 'secret-du-client' and app.config.access.oidc.enabled
    assert app.config.access.oidc.groups_admin == ['dl-kbmc-fc']
    r = adm.put('/api/v1/access/ad', json={'reauth_password': MDP, 'actif': True, 'serveurs': ['ldaps://dc01.exemple.lan:636'],
                                          'base_dn': 'DC=exemple,DC=lan', 'compte_liaison': 'svc-kbmc@exemple.lan',
                                          'mot_de_passe': 'liaison-secrete', 'groupes_lecture': ['dl-kbmc-ro']})
    assert r.status_code == 200 and 'liaison-secrete' not in r.text, r.text
    assert app.secrets.ad_bind_password == 'liaison-secrete' and app.config.access.ad.groups_reader == ['dl-kbmc-ro']
    assert adm.get('/api/v1/auth/methods').json()['methodes'] == {'local': True, 'oidc': True, 'ad': True}
    assert 'liaison-secrete' not in adm.post('/api/config/export', json={}).text


# ------------------------------------------------------------------------------------------------ Mises à jour
def archive(version, membres=None, nom=None):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode='w:gz') as t:
        for chemin, texte in (membres or {f'kbmc-{version}/kbmc/__init__.py': f"VERSION = '{version}'\n",
                                          f'kbmc-{version}/LICENSE': 'AGPL'}).items():
            d = texte.encode()
            ti = tarfile.TarInfo(chemin)
            ti.size = len(d)
            t.addfile(ti, io.BytesIO(d))
    return b.getvalue()


# ------------------------------------------------------------------------------------------------ révisions
def test_revisions(adm):
    assert adm.put('/api/v1/settings', json={'request_log_days': 77}).status_code == 200
    r = adm.get('/api/v1/config/revisions').json()
    assert r[0]['action'] == 'settings.set' and r[0]['auteur'] == 'kbmc-admin'
    y = adm.get(f'/api/v1/config/revisions/{r[0]["id"]}').text
    assert 'request_log_days: 77' in y and 'password' not in y.lower().replace('password_hash', '')
    assert 'request_log_days: 77' in adm.get('/api/v1/config/export').text


# ------------------------------------------------------------------------------------------------ alertes
class SmtpFactice(socketserver.ThreadingTCPServer):
    allow_reuse_address = True

    def __init__(self):
        self.messages = []
        srv = self

        class H(socketserver.StreamRequestHandler):
            def handle(self):
                self.wfile.write(b'220 test\r\n')
                donnees = None
                while True:
                    l = self.rfile.readline()
                    if not l:
                        return
                    if donnees is not None:
                        if l == b'.\r\n':
                            srv.messages.append(b''.join(donnees).decode())
                            donnees = None
                            self.wfile.write(b'250 ok\r\n')
                        else:
                            donnees.append(l)
                        continue
                    c = l[:4].upper()
                    if c in (b'EHLO', b'HELO'):
                        self.wfile.write(b'250 test\r\n')
                    elif c == b'DATA':
                        donnees = []
                        self.wfile.write(b'354 go\r\n')
                    elif c == b'QUIT':
                        self.wfile.write(b'221 bye\r\n')
                        return
                    else:
                        self.wfile.write(b'250 ok\r\n')
        super().__init__(('127.0.0.1', 0), H)
        threading.Thread(target=self.serve_forever, daemon=True).start()


def test_alertes_essai_et_problemes(app, adm):
    smtp = SmtpFactice()
    s = app.socle
    try:
        r = adm.put('/api/v1/alerts', json={'actif': True, 'fournisseur': 'relais', 'serveur': '127.0.0.1',
                                           'port': smtp.server_address[1], 'securite': 'aucune',
                                           'expediteur': 'kbmc@exemple.lan', 'destinataires': ['ops@exemple.lan']})
        assert r.status_code == 200, r.text
        assert app.config.alerts.enabled and app.config.alerts.provider == 'relay' and app.config.alerts.recipients == ['ops@exemple.lan']
        assert adm.post('/api/v1/alerts/test', json={}).status_code == 200
        assert 'ops@exemple.lan' in smtp.messages[-1]
        s.etat_service.erreurs.append({'ts': time.time(), 'objet': 'srv-01', 'message': 'écoute 443 impossible'})
        n = len(smtp.messages)
        s.alertes.tour()
        p = s.alertes.problemes()
        assert [x['code'] for x in p] == ['service'] and 'srv-01' in p[0]['titre_fr']
        s.alertes.tour()                                    # même problème : un seul e-mail
        assert len(smtp.messages) == n + 1 and 'srv-01' in smtp.messages[-1]
        assert '1' in s.alertes.rapport_texte('fr')[1]
    finally:
        smtp.shutdown()


# ------------------------------------------------------------------------------------------------ journaux
def test_syslog_udp_et_audit(app, adm):
    r = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    r.bind(('127.0.0.1', 0))
    r.settimeout(5)
    try:
        app.socle.journaux.demarrer()
        x = adm.put('/api/v1/logs/syslog', json={'enabled': True, 'host': '127.0.0.1', 'port': r.getsockname()[1], 'protocol': 'udp'})
        assert x.status_code == 200, x.text
        assert app.config.syslog.enabled and app.config.syslog.port == r.getsockname()[1]
        store.audit('essai', 'config.test')
        for _ in range(10):
            t = r.recv(8192).decode()
            if 'config.test' in t:
                break
        assert t.startswith('<') and ' kbmc ' in t and 'config.test' in t
        assert adm.post('/api/v1/logs/syslog/test').status_code == 200
        assert adm.put('/api/v1/logs/syslog', json={'enabled': True, 'host': 'a b'}).status_code in (400, 422)
    finally:
        app.socle.journaux.syslog.configurer({'enabled': False})
        r.close()


def test_paquet_support(adm):
    r = adm.get('/api/v1/logs/bundle')
    assert r.status_code == 200
    t = tarfile.open(fileobj=io.BytesIO(r.content), mode='r:gz')
    noms = {n.split('/')[-1]: n for n in t.getnames()}
    assert {'config-sans-secrets.yaml', 'machine.json', 'erreurs.json', 'requetes-non-implementees.json'} <= set(noms)
    assert b'calvin' not in t.extractfile(noms['config-sans-secrets.yaml']).read()




def test_alertes_de_la_machine_dans_les_problemes(app, adm, monkeypatch):
    """Alertes gardées par root : reprises une seule fois dans la page Alertes et le paquet de support ; moteur muet deux fois : signalé."""
    from fastapi import HTTPException
    from ksocle.appliance.page import Moteur
    alerte = {'disque': {'niveau': 'danger', 'titre': 'Disque', 'titre_en': 'Disk', 'message': 'plein', 'message_en': 'full', 'ts': 5}}
    monkeypatch.setattr(Moteur, 'actif', lambda self: True)
    monkeypatch.setattr(Moteur, 'appeler', lambda self, action, **k: alerte)
    al = app.socle.alertes
    al.tour()
    p = [x for x in al.problemes() if x['code'].startswith('immuable')]
    assert [(x['titre_fr'], x['titre_en'], x['niveau']) for x in p] == [('Disque : plein', 'Disk: full', 'crit')]

    def muet(self, action, **k):
        raise HTTPException(503, 'injoignable')
    monkeypatch.setattr(Moteur, 'appeler', muet)
    al.tour()
    al.tour()
    assert sorted(x['code'] for x in al.problemes() if x['code'].startswith('immuable')) == ['immuable', 'immuable.moteur']
