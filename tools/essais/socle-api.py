#!/usr/bin/env python3
"""Essai réel de l'administration commune (API /api/v1) contre une appliance déployée.

  socle-api.py URL UTILISATEUR MDP [--syslog HOTE:PORT] [--smtp HOTE:PORT]

Connexion (code TOTP calculé depuis $KBMC_TOTP_FICHIER si le compte en a un), puis : rôles et routes /api/v1,
jeton d'API (création, usage Bearer, révocation), page Système immuable, certificat, révisions, Journal d'audit (filtres, vérification de la
chaîne), syslog distant (message d'essai vers HOTE:PORT en UDP), alertes (e-mail d'essai vers un SMTP sans TLS
HOTE:PORT), paquet de support. Rien n'est redémarré. Aucun secret affiché.
"""
import io
import json
import os
import ssl
import sys
import tarfile
import urllib.error
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'))
from kbmc import crypto  # noqa: E402

URL, UTIL, MDP = sys.argv[1].rstrip('/'), sys.argv[2], sys.argv[3]
OPTS = sys.argv[4:]
CTX = ssl._create_unverified_context()


def opt(nom):
    i = OPTS.index(nom) + 1 if nom in OPTS else len(OPTS)
    return OPTS[i] if i < len(OPTS) else None


class Client:
    def __init__(self):
        self.cookie, self.bearer = '', ''

    def req(self, m, p, corps=None, brut=None, entetes=None):
        h = {'X-Requested-With': 'kbmc', **(entetes or {})}
        if self.cookie:
            h['Cookie'] = self.cookie
        if self.bearer:
            h = {'Authorization': f'Bearer {self.bearer}'}
        data = brut
        if corps is not None:
            data, h['Content-Type'] = json.dumps(corps).encode(), 'application/json'
        r = urllib.request.Request(URL + p, data=data, method=m, headers=h)
        try:
            with urllib.request.urlopen(r, context=CTX, timeout=60) as x:
                c = x.headers.get('Set-Cookie')
                if c:
                    self.cookie = c.split(';')[0]
                b = x.read()
                return x.status, (json.loads(b) if x.headers.get_content_type() == 'application/json' else b)
        except urllib.error.HTTPError as e:
            b = e.read()
            try:
                return e.code, json.loads(b)
            except ValueError:
                return e.code, b


def ok(cond, texte):
    print(('ok   ' if cond else 'ÉCHEC ') + texte)
    if not cond:
        sys.exit(1)


def connexion(c):
    s, r = c.req('POST', '/api/v1/auth/login', {'username': UTIL, 'password': MDP})
    if s == 200 and r.get('etape') == 'totp':
        f = os.environ.get('KBMC_TOTP_FICHIER')
        ok(bool(f), 'code TOTP exigé (KBMC_TOTP_FICHIER)')
        s, r = c.req('POST', '/api/v1/auth/totp', {'ticket': r['ticket'],
                                                   'code': crypto.totp_code(open(f).read().strip())})
    ok(s == 200 and not r.get('etape'), f'connexion {UTIL} : HTTP {s}')


def main():
    c = Client()
    connexion(c)
    s, moi = c.req('GET', '/api/v1/me')
    ok(moi['role'] == 'admin' and moi['methode'] == 'local', f'me : rôle {moi["role"]}, méthode {moi["methode"]}')
    for p in ('/api/v1/about', '/api/v1/access', '/api/v1/immuable', '/api/v1/certificat', '/api/v1/alerts',
              '/api/v1/logs/syslog', '/api/v1/audit', '/api/v1/config/revisions', '/api/v1/settings',
              '/api/v1/ports', '/api/v1/setup/status', '/api/v1/security'):
        s, _ = c.req('GET', p)
        ok(s == 200, f'GET {p} : {s}')
    s, im = c.req('GET', '/api/v1/immuable')
    ok(im['actif'], f'système immuable : {im.get("hostname")}, intégrité {im.get("integrite")}')
    s, ce = c.req('GET', '/api/v1/certificat')
    print('     certificat :', ce['sujet'], ce['empreinte_sha256'][:23], '…')

    # jeton d'API
    s, j = c.req('POST', '/api/v1/access/tokens', {'name': 'essai-socle', 'role': 'reader', 'days': 1})
    ok(s == 200 and j['valeur'].startswith('kbmc_'), 'jeton créé (valeur non affichée)')
    t = Client()
    t.bearer = j['valeur']
    s, _ = t.req('GET', '/api/etat')
    ok(s == 200, f'jeton Bearer en lecture : {s}')
    s, _ = t.req('DELETE', '/api/bmcs/inexistante')
    ok(s == 403, f'jeton lecture refusé en écriture : {s}')
    s, _ = c.req('DELETE', f'/api/v1/access/tokens/{j["id"]}')
    s, _ = t.req('GET', '/api/etat')
    ok(s == 401, f'jeton révoqué : {s}')

    # ré-authentification exigée
    s, r = c.req('POST', '/api/v1/access/local', {'username': 'essai-refus', 'role': 'admin', 'password': MDP})
    ok(s == 401 and r.get('key') == 'auth.reauth', f'compte sans ré-authentification : {s} {r.get("key")}')

    # syslog
    sl = opt('--syslog')
    if sl:
        h, p = sl.rsplit(':', 1)
        s, _ = c.req('PUT', '/api/v1/logs/syslog', {'enabled': True, 'host': h, 'port': int(p), 'protocol': 'udp'})
        ok(s == 200, 'syslog distant enregistré')
        s, r = c.req('POST', '/api/v1/logs/syslog/test')
        ok(s == 200, f'message d\'essai syslog vers {sl} : {s} {r}')
    # alertes
    sm = opt('--smtp')
    if sm:
        h, p = sm.rsplit(':', 1)
        s, r = c.req('PUT', '/api/v1/alerts', {'actif': True, 'fournisseur': 'relais', 'serveur': h, 'port': int(p),
                                              'securite': 'aucune', 'expediteur': 'kbmc@exemple.lan',
                                              'destinataires': ['ops@exemple.lan']})
        ok(s == 200, f'alertes enregistrées : {s} {r if s != 200 else ""}')
        s, r = c.req('POST', '/api/v1/alerts/test', {})
        ok(s == 200, f'e-mail d\'essai vers {sm} : {s} {r}')

    # paquet de support
    s, b = c.req('GET', '/api/v1/logs/bundle')
    noms = tarfile.open(fileobj=io.BytesIO(b), mode='r:gz').getnames() if s == 200 else []
    ok('kbmc-support/service.log' in noms, f'paquet de support : {len(noms)} fichiers, {len(b)} octets')

    s, rev = c.req('GET', '/api/v1/config/revisions')
    ok(len(rev) > 0, f'révisions : {len(rev)} (dernière : {rev[0]["action"]})')
    s, au = c.req('GET', '/api/v1/audit?filtre=connexions')
    ok(all(x['action'].startswith('auth.') for x in au['entrees']), f'audit filtré connexions : {len(au["entrees"])} entrées')
    s, v = c.req('GET', '/api/v1/audit/verify')
    ok(v['ok'], f'chaîne d\'audit : {v}')


if __name__ == '__main__':
    main()
