#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Parcours et captures de l'administration (écrans de kbmc et écrans communs de ksocle) dans un navigateur sans affichage,
sans aucune machine kbmc : page Système immuable comprise (réponses du moteur root inventées), interface lancée sur 127.0.0.1, dossier temporaire, configuration d'exemple, hyperviseur factice.

Contrôle à chaque écran : aucune erreur JavaScript, aucune réponse 5xx, aucun débordement horizontal, aucun texte manquant,
textes de 12 px au moins ; puis l'assistant de premier démarrage de bout en bout et le bouton OIDC sous le formulaire.

Usage : ~/.local/kbmc/venv/bin/python tools/captures-administration.py [sortie]
        KBMC_ADMIN_PASSWORD=… … tools/captures-administration.py --url https://<appliance> [sortie]   appliance déployée :
          connexion puis tous les écrans, sans rien modifier (compte KBMC_ADMIN_USER, « kbmc-admin » par défaut ;
          code TOTP calculé depuis le fichier $KBMC_TOTP_FICHIER si le compte en a un)
        ~/.local/kbmc/venv/bin/python tools/captures-administration.py --doc   images de l'administration dans docs/screenshots et
          docs/captures (celles des BMC simulées viennent d'une appliance)
Sortie par défaut : ~/captures/kbmc/admin-ksocle. Code de sortie 1 si un contrôle échoue. Chaque image est à relire à l'œil."""
import glob
import json
import os
import re
import shutil
import sys
import tempfile
import threading
import time

import uvicorn
from playwright.sync_api import sync_playwright

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [RACINE, os.path.join(RACINE, 'tests')]
from conftest import HypFactice, administrer, etat_service  # noqa: E402
import kbmc  # noqa: E402
from kbmc import configfile as cf, crypto, engine, store  # noqa: E402
sys.path.insert(0, os.path.join(RACINE, 'appliance'))
import kbmc_socle  # noqa: E402,F401  déclaration de l'appliance
from ksocle.appliance import moteur  # noqa: E402

moteur.SOCLE_PY = os.path.join(RACINE, 'appliance', 'socle-immuable', 'bin', 'socle.py')

DISTANT = sys.argv.pop(sys.argv.index('--url') + 1).rstrip('/') if '--url' in sys.argv else ''
if DISTANT:
    sys.argv.remove('--url')
DOC = '--doc' in sys.argv
if DOC:
    sys.argv.remove('--doc')
OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.expanduser('~/captures/kbmc/admin-ksocle')
os.environ['KBMC_APPLIANCE'] = '1'           # textes de l'appliance (commandes de la console)
MDP = os.environ['KBMC_ADMIN_PASSWORD'] if DISTANT else 'Demonstration-locale-1'
UTILISATEUR = os.environ.get('KBMC_ADMIN_USER', 'kbmc-admin')
ECRANS = ['', 'bmcs', 'bmc/srv-01', 'nouvelle', 'medias', 'requetes', 'schema', 'hyperviseurs', 'ports', 'access', 'settings', 'setup',
          'security', 'config', 'appbackup', 'alerts', 'logs', 'audit', 'about']
MANQUES = ('cnx.', 'wiz.', 'undefined', 'NaN', '{0}', 'kbmc.t', 'kbmc.b', 'kbmc.m', 'kbmc.s', 'adm.', '[object')
echecs = []

CONTROLES = """() => {
  const r = {deborde: document.documentElement.scrollWidth - innerWidth, petits: []};
  const w = document.createTreeWalker(document.querySelector('#main') || document.body, NodeFilter.SHOW_TEXT);
  while (w.nextNode()) { const e = w.currentNode.parentElement;
    if (!w.currentNode.textContent.trim() || !e.checkVisibility() || e.closest('svg, script, style')) continue;
    if (parseFloat(getComputedStyle(e).fontSize) < 12) r.petits.push(w.currentNode.textContent.trim().slice(0, 40)); }
  return r; }"""


def verifie(cond, msg):
    if not cond:
        echecs.append(msg)
        print('ÉCHEC', msg, flush=True)


def instance(dossier, port, enrolee=True):
    cfg = cf.load(open(os.path.join(RACINE, 'docs', 'exemples', 'kbmc-config-exemple.yaml'), encoding='utf-8').read())
    a = engine.Appliance(os.path.join(dossier, 'etat'))
    a._hyp['vc1'] = HypFactice()
    cfg.admin.password_hash = crypto.hash_password(MDP) if enrolee else None
    if not enrolee:
        store.kv_set('premier-demarrage', kbmc.VERSION)
    a.enregistrer(cfg, cf.Secrets(hypervisor_passwords={'vc1': 'x'}, bmc_passwords={b.id: {'root': 'calvin'} for b in cfg.bmcs}), 'demonstration', 'config.init')
    etat = etat_service()
    srv = uvicorn.Server(uvicorn.Config(administrer(a, etat, MDP if enrolee else None).app, host='127.0.0.1', port=port, log_level='warning'))
    a._hyp['vc1'] = HypFactice()                       # après « administrer », qui relit la configuration
    threading.Thread(target=srv.run, daemon=True).start()
    while not srv.started:
        time.sleep(0.05)
    srv.etat = etat
    return a, srv


def a_jour(route):
    """Vérification des mises à jour sans réseau : dernière version = celle de l'instance."""
    r = route.fetch()
    j = r.json()
    m = (j.get('maj') or j) if isinstance(j, dict) else {}
    if m.get('erreur'):
        m.update(erreur=None, derniere=m['actuelle'], maj_disponible=False)
    route.fulfill(response=r, json=j)


class Nav:
    def __init__(self, b, url, langue, theme, large=1440):
        self.n, self.url = f'{langue}-{theme}' + ('-telephone' if large < 600 else ''), url
        self.ctx = b.new_context(ignore_https_errors=bool(DISTANT), viewport={'width': large, 'height': 900}, locale='fr-FR' if langue == 'fr' else 'en-GB',
                                 timezone_id='Europe/Paris', color_scheme='dark' if theme == 'sombre' else 'light')
        self.p = self.ctx.new_page()
        if not DISTANT:
            self.p.route(re.compile(r'/api/v1/about$'), a_jour)
        self.p.on('pageerror', lambda e: verifie(False, f'{self.n} {self.p.url} : JavaScript : {e}'))
        self.p.on('response', lambda r: verifie(r.status < 500 and r.status != 404, f'{self.n} : {r.status} {r.url}'))

    def controle(self, nom):
        r = self.p.evaluate(CONTROLES)
        verifie(r['deborde'] <= 1, f'{self.n} {nom} : débordement de {r["deborde"]} px')
        verifie(not r['petits'], f'{self.n} {nom} : texte < 12 px : {r["petits"][:4]}')
        t = self.p.inner_text('body')
        for x in MANQUES:
            verifie(x not in t, f'{self.n} {nom} : « {x} » affiché : {t[max(0, t.find(x) - 40):t.find(x) + 40]!r}')

    def image(self, nom):
        self.controle(nom)
        self.p.screenshot(path=os.path.join(OUT, f'{nom}-{self.n}.png'), full_page=True)

    def connexion(self):
        self.p.goto(self.url + '/')
        self.p.wait_for_selector('.auth-card form')
        self.image('connexion')
        self.p.locator('.auth-card input[autocomplete="username"]').fill(UTILISATEUR)
        self.p.locator('.auth-card input[type="password"]').fill(MDP)
        self.p.locator('.auth-card button[type="submit"]').first.click()
        code = self.p.locator('.auth-card input[autocomplete="one-time-code"]')
        self.p.wait_for_selector('#page, .auth-card input[autocomplete="one-time-code"]')
        if code.count():
            code.fill(crypto.totp_code(open(os.environ['KBMC_TOTP_FICHIER']).read().strip()))
            self.p.locator('.auth-card button[type="submit"]').first.click()
            self.p.wait_for_selector('#page')

    def ecrans(self):
        for e in ECRANS:
            if DISTANT and e == 'bmc/srv-01':
                continue
            self.p.goto(f'{self.url}/#/{e}')
            self.p.wait_for_selector('#main .page')
            self.p.wait_for_selector('#main .page h1')
            self.p.wait_for_selector('#main .chargement', state='detached')
            self.p.wait_for_load_state('networkidle')
            verifie(not self.p.locator('#main .erreur-carte').count(), f'{self.n} {e} : erreur affichée')
            self.image((e or 'tableau').replace('/', '-'))
        self.p.goto(self.url + '/#/access')
        self.p.wait_for_selector('#main [role="tab"]')
        for o in range(1, self.p.locator('#main [role="tab"]').count()):
            onglet = self.p.locator('#main [role="tab"]').nth(o)
            onglet.click()
            self.image(f'access-onglet-{o + 1}')
        if self.p.viewport_size['width'] < 600:
            self.p.click('#nav-toggle')
            self.p.screenshot(path=os.path.join(OUT, f'menu-{self.n}.png'))
            self.p.locator('#nav-scrim').click(position={'x': 380, 'y': 500})
        self.p.locator('.ks-aide-btn').click()
        self.p.screenshot(path=os.path.join(OUT, f'menu-aide-{self.n}.png'))


def assistant(nav, a):
    p = nav.p
    p.goto(nav.url + '/')
    p.wait_for_selector('#w-code')
    nav.image('assistant-1-code')
    p.fill('#w-code', a.socle.acces.code_enrolement())
    p.click('#w-f button[type="submit"]')
    p.wait_for_selector('#w-u')
    nav.image('assistant-2-compte')
    p.click('#w-restau')
    p.wait_for_selector('#ar-src')
    nav.image('assistant-restaurer')
    p.click('#e-retour')
    p.wait_for_selector('#w-u')
    p.fill('#w-u', 'ops-admin')
    p.fill('#w-p', MDP)
    p.fill('#w-p2', MDP)
    p.set_checked('#w-totp', False)
    p.click('#w-f button[type="submit"]')
    p.wait_for_selector('#as-f')
    nav.image('assistant-3-sauvegarde')
    p.click('#e-passer')
    p.wait_for_selector('#as-f', state='detached')
    nav.image('assistant-4-acces')
    p.locator('.wiz-main .btn-ghost').last.click()
    p.wait_for_load_state('networkidle')
    nav.image('assistant-5-fin')
    p.locator('.wiz-main .btn-primary').last.click()
    p.wait_for_selector('#main .page')
    verifie(a.config.admin.username == 'ops-admin', 'assistant : réglages non enregistrés')


def appliance():
    with sync_playwright() as pw:
        exe = (glob.glob(os.path.expanduser('~/.cache/ms-playwright/chromium_headless_shell-*/*/chrome-headless-shell')) or [None])[0]
        b = pw.chromium.launch(executable_path=exe, args=['--no-sandbox'])
        nav = Nav(b, DISTANT, 'fr', 'sombre')                  # une seule connexion : un code TOTP ne sert qu'une fois
        nav.connexion()
        nav.ecrans()
        b.close()


T = int(time.time())
UUID = '5f0c3a9e-7b12-4d6e-9a41-2c8e6d1f0b37'
ETAT = {'actif': True, 'hostname': 'kbmc-01', 'version': '0.0.3', 'essai': False, 'secours': False, 'propres': [],
        'emplacements': [{'partition': '/dev/sda2', 'version': '0.0.3', 'en_service': True}, {'partition': '/dev/sda3', 'vide': True}],
        'integrite': {'ok': True, 'ts': T - 1500}, 'alertes': {}, 'conf': {'partition': '/dev/sda5', 'taille': 480 << 20, 'libre': 455 << 20},
        'donnees': {'partition': '/dev/sdb1', 'taille': 64 << 30, 'libre': 51 << 30, 'lie': UUID, 'jeton': True, 'refuse': None, 'candidats': 1},
        'config': {'n': 3, 'refusees': [], 'cle_absente': False, 'indisponible': False, 'echec_enregistrement': None},
        'deux_images': {'images': [{'couche': 'socle', 'nom': 'socle', 'version': '0.0.3', 'noyau': '6.12'},
                                   {'couche': 'appli', 'nom': 'kbmc', 'version': '0.0.1-alpha', 'ksocle': '0.6.0', 'socle_min': '0.0.3', 'socle_max': '0.0.3',
                                    'emplacements': [{'version': '0.0.1-alpha', 'en_service': True}, {'version': '0.0.2-alpha'}]}],
                        'support': 'courante', 'compatibilite': {'ok': True}, 'socle_seul': False, 'en_attente': []}}
REFUSE = {**ETAT, 'donnees': {'partition': None, 'lie': UUID, 'jeton': True, 'refuse': '/dev/sdc1', 'candidats': 0},
          'config': {**ETAT['config'], 'n': None, 'refusees': [3, 2, 1], 'indisponible': True}}
VERSIONS = [{'n': n, 'valide': True, 'raison': None, 'courante': n == 3, 'ts': T - age, 'auteur': a, 'motif': mo} for n, a, mo, age in (
    (3, 'kbmc-admin', 'modifiée depuis l\'interface', 7200), (2, 'console', 'console : IPv4', 3 * 86400), (1, 'kbmc', 'premier démarrage', 9 * 86400))]
VOIE = {'attente': {'couche': 'appli', 'nom': 'kbmc', 'de': '0.0.1-alpha', 'version': '0.0.2-alpha', 'paire': '0.0.3:0.0.2-alpha'},
        'permises': ['services', 'soft-reboot', 'kexec', 'complet'], 'occupe': ['média virtuel monté depuis moins de 4 heures'], 'bloques': [],
        'pause': False, 'reglages': {'services': True, 'soft_reboot': True, 'kexec': True}, 'a_prouver': None, 'kexec_materiel': None, 'suivi': None,
        'historique': []}
ACTIONS = {'': 'etat', '/config': 'config_liste', '/maj': 'maj_statut', '/voie': 'voie_etat', '/certificat': 'certificat_lire'}
CRT = {'sujet': 'CN=kbmc-demo', 'emetteur': 'CN=kbmc-demo', 'autosigne': True, 'fin': '2029-03-09 08:00:00', 'noms': ['kbmc-demo', '192.0.2.20'],
       'sha256': ':'.join(['1A', 'C9', '5E', '07'] * 8)}


def immuable(nav, etat, langue, nom):
    """Page commune de ksocle dans l'interface de kbmc : réponses inventées, passées par la vraie traduction du moteur root."""
    p = nav.p

    def repondre(route):
        chemin = route.request.url.split('/api/v1/immuable', 1)[1].split('?')[0]
        corps = {'': etat, '/config': VERSIONS, '/maj': {'etat': 'inactive', 'envoyes': []}, '/voie': VOIE, '/certificat': CRT}.get(chemin, [])
        if chemin in ACTIONS:
            corps = moteur.traduire({'ok': True, 'result': corps}, ACTIONS[chemin], langue)['result']
        if chemin == '/config':
            corps = {'versions': corps, 'courante': {'n': etat['config']['n'], 'config': {'syslog': 'journal.exemple.lan:514', 'langue': langue}}}
        route.fulfill(status=200, content_type='application/json', body=json.dumps(corps))
    p.unroute('**/api/v1/immuable**')
    p.route('**/api/v1/immuable**', repondre)
    p.goto(nav.url + '/#/immuable')
    p.reload()
    p.wait_for_selector('#im-zone .mv [data-mv]')
    p.wait_for_load_state('networkidle')
    verifie(p.locator('.nav-item[data-route="immuable"]').count() == 1, f'{nav.n} : entrée « Système immuable » absente')
    nav.controle(nom)


INVENTAIRE = [{'nom': f'srv-0{i}', 'hote': 'esxi-01.example.com', 'alimentation': 'poweredOff' if i == 5 else 'poweredOn', 'firmware': 'efi',
               'vcpu': 8 if i == 2 else 4, 'memoire_mo': 32768 if i == 2 else 16384, 'cd': True, 'bmc': f'srv-0{i}' if i < 6 else ''} for i in range(1, 7)]


def documentation(nav):
    """Images de la doc : quatre de l'administration (README), À propos, Sécurité et Système immuable dans docs/captures."""
    p, langue = nav.p, nav.n.split('-')[0]

    def prendre(chemin, page=True):
        nav.controle(chemin)
        p.evaluate("""() => { scrollTo(0, 0); document.querySelectorAll('#main td').forEach(d => { if (d.textContent === location.origin + '/') d.textContent = 'https://192.0.2.10/'; }); }""")
        p.screenshot(path=os.path.join(RACINE, 'docs', chemin), full_page=page)

    def aller(e, attendre='#main .page h1'):
        p.goto(f'{nav.url}/#/{e}')
        p.wait_for_selector(attendre)
        p.wait_for_selector('#main .chargement', state='detached')
        p.wait_for_load_state('networkidle')
        verifie(not p.locator('#main .erreur-carte').count(), f'{nav.n} {e} : erreur affichée')
    aller('about')
    prendre(f'captures/admin-about-{nav.n}.png')
    if nav.n == 'fr-clair':
        prendre('screenshots/admin-about-light-fr.png', False)
    aller('security')
    prendre(f'captures/admin-securite-{nav.n}.png')
    for etat, nom in ((ETAT, 'admin-immuable'), (REFUSE, 'admin-immuable-refuse')):
        immuable(nav, etat, langue, nom)
        prendre(f'captures/{nom}-{nav.n}.png')
    if nav.n == 'en-sombre':
        aller('')
        prendre('screenshots/admin-dashboard-dark-en.png', False)
        aller('ports')
        prendre('screenshots/admin-ports-dark-en.png', False)
    if nav.n == 'en-sombre':
        p.route('**/api/hyperviseurs/*/inventaire', lambda r: r.fulfill(json={'vms': INVENTAIRE}))
        aller('nouvelle')
        p.locator('#main button', has_text='Next').first.click()
        p.wait_for_selector('#main table')
        prendre('screenshots/admin-new-bmc-dark-en.png', False)


def restauration(nav):
    """Restauration : mot de passe, puis code du compte à double authentification (refus du serveur simulé)."""
    p = nav.p

    def dialogue(nom):
        p.wait_for_timeout(200)
        nav.controle(nom)
        for d in p.locator('dialog[open], .dlg').all():
            b = d.bounding_box()
            verifie(b['x'] >= 0 and b['x'] + b['width'] <= p.viewport_size['width'], f'{nav.n} {nom} : fenêtre hors de l\'écran')
        p.screenshot(path=os.path.join(OUT, f'{nom}-{nav.n}.png'))

    p.route('**/api/v1/appbackup/restore', lambda r: r.fulfill(status=401, json={
        'detail': 'x', 'key': 'appbackup.reauth_code'}))

    def sauvegardes(route):
        rep = route.fetch()
        d = rep.json()
        d['local'] = [{'nom': 'kbmc-exemple-20260101-000000-v0.0.1-alpha.kbak', 'taille': 48213, 'created': '2026-01-01T00:00:00Z',
                       'host': 'kbmc-01', 'origine': 'local'}]
        route.fulfill(response=rep, json=d)

    p.route('**/api/v1/appbackup', sauvegardes)
    p.goto(nav.url + '/#/appbackup')
    p.wait_for_selector('#b-rest')
    p.click('#b-rest')
    p.click('.dlg [data-r="oui"]')
    p.wait_for_selector('#rs-c')
    dialogue('restauration-mot-de-passe-et-code')
    p.fill('#rs-p', MDP)
    p.fill('#rs-c', '123456')
    with p.expect_request('**/api/v1/appbackup/restore') as q:
        p.click('.dlg button[type="submit"]')
    envoye = q.value.post_data_json
    verifie((envoye['reauth_password'], envoye['code']) == (MDP, '123456'), f'{nav.n} : restauration sans mot de passe et code')


def main():
    os.makedirs(OUT, exist_ok=True)
    if DISTANT:
        appliance()
        print(f'{len(glob.glob(OUT + "/*.png"))} captures dans {OUT} ; {len(echecs)} écart(s)')
        return 1 if echecs else 0
    dossier = tempfile.mkdtemp(prefix='kbmc-captures-')
    exe = (glob.glob(os.path.expanduser('~/.cache/ms-playwright/chromium_headless_shell-*/*/chrome-headless-shell')) or [None])[0]
    try:
        a, srv = instance(os.path.join(dossier, 'a'), 19145)
        with sync_playwright() as pw:
            b = pw.chromium.launch(executable_path=exe, args=['--no-sandbox'])
            if DOC:
                a._hyp['vc1'].on = True
                srv.etat.ecoutes.update({b_.id: {'https': 443, 'ssh': 22, 'ipmi': 623, 'ip': b_.network.address.split('/')[0]} for b_ in a.config.bmcs})
                for langue in ('fr', 'en'):
                    for theme in ('clair', 'sombre'):
                        nav = Nav(b, 'http://localhost:19145', langue, theme)
                        nav.connexion()
                        documentation(nav)
                        nav.ctx.close()
                print(f'{len(echecs)} écart(s)')
                return 1 if echecs else 0
            for langue, theme, large in (('fr', 'sombre', 1440), ('en', 'clair', 1440), ('fr', 'clair', 390), ('en', 'sombre', 390)):
                nav = Nav(b, 'http://localhost:19145', langue, theme, large)
                nav.connexion()
                nav.ecrans()
                verifie(not nav.p.locator('.nav-item[data-route="immuable"]').count(), f'{nav.n} : « Système immuable » affiché hors appliance')
                restauration(nav)
                for etat, nom in ((ETAT, 'immuable'), (REFUSE, 'immuable-refuse')):
                    immuable(nav, etat, langue, nom)
                    nav.image(nom)
                nav.ctx.close()
            # bouton OIDC sous le formulaire
            a.socle.acces.poser_oidc({'actif': True, 'fournisseur': 'keycloak', 'emetteur': 'https://sso.exemple.lan/realms/exemple', 'client_id': 'kbmc',
                                      'secret': 'secret-de-demonstration', 'groupes_admin': ['kbmc-admins'], 'url_publique': 'https://kbmc.exemple.lan'})
            nav = Nav(b, 'http://localhost:19145', 'fr', 'sombre')
            nav.p.goto(nav.url + '/')
            nav.p.wait_for_selector('.auth-card form')
            nav.image('connexion-oidc')
            nav.ctx.close()
            srv.should_exit = True
            store.brancher(None)
            a, srv = instance(os.path.join(dossier, 'b'), 19146, enrolee=False)
            nav = Nav(b, 'http://localhost:19146', 'fr', 'sombre')
            assistant(nav, a)
            nav.ctx.close()
            srv.should_exit = True
            b.close()
    finally:
        shutil.rmtree(dossier, ignore_errors=True)
    print(f'{len(glob.glob(OUT + "/*.png"))} captures dans {OUT} ; {len(echecs)} écart(s)')
    return 1 if echecs else 0


if __name__ == '__main__':
    code = main()
    sys.stdout.flush()
    os._exit(code)
