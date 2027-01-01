# SPDX-License-Identifier: AGPL-3.0-or-later
"""Page Sécurité : CVE des deux images (socle et kbmc), droits, accord réseau, import hors ligne, alertes."""
import json
import time

import pytest
from anyio.from_thread import start_blocking_portal
from fastapi.testclient import TestClient

from conftest import journal

BASE = {'openssl': {'CVE-2026-0001': {'description': 'faille <b>x</b>', 'releases': {'trixie': {
            'status': 'resolved', 'fixed_version': '3.5.9', 'urgency': 'high'}}}},
        'samba': {'CVE-2026-0002': {'description': 'faille samba', 'releases': {'trixie': {
            'status': 'open', 'urgency': 'high'}}}}}


@pytest.fixture()
def deux(adm, monkeypatch):
    """Inventaire simulé : openssl dans le socle, smbclient dans l'image de kbmc ; tout accès réseau est un échec."""
    from ksocle import cve
    monkeypatch.setattr(cve, 'inventaire_dpkg', lambda *a: [cve.paquet('debian', 'libssl3t64', '3.5.1', 'openssl', '3.5.1', 'dpkg')])
    monkeypatch.setattr(cve, 'inventaire_image', lambda *a: [cve.paquet('debian', 'smbclient', '4.22.1', 'samba', '4.22.1', 'dpkg')])
    monkeypatch.setattr(cve, 'release_systeme', lambda *a: 'trixie')
    c = adm.socle.securite
    monkeypatch.setattr(c.client, 'telecharger', lambda *a, **k: pytest.fail('accès réseau sans accord'))
    # une seule boucle pour toutes les requêtes, comme le service : sinon le contrôle lancé en tâche de fond est annulé
    # avec la boucle de la requête d'import
    with start_blocking_portal() as adm.portal:
        yield c
    adm.portal = None


def attendre(c):
    s = c
    for _ in range(400):
        if not s.en_cours and not s._verrou.locked():
            return
        time.sleep(0.02)
    pytest.fail('contrôle non terminé')


def importer(adm, corps, nom='debian.json'):
    return adm.post(f'/api/v1/security/import?filename={nom}', content=corps)


def test_import_controle_et_image_de_chaque_faille(adm, deux):
    r = importer(adm, json.dumps(BASE).encode())
    assert r.status_code == 200, r.text
    attendre(deux)
    for _ in range(400):                  # machine chargée : le contrôle du démarrage peut finir avant celui de l'import
        d = adm.get('/api/v1/security').json()
        if (d['resultat'] or {}).get('constats'):
            break
        time.sleep(0.02)
    par = {c['id']: c for c in d['resultat']['constats']}
    assert par['CVE-2026-0001']['images'] == ['socle'] and par['CVE-2026-0002']['images'] == ['appli']
    assert d['resultat']['en_ligne'] is False
    assert d['bases']['debian']['mode'] == 'importee' and d['resultat']['inventaire']['total'] >= 2


def test_alerte_une_seule_fois(adm, deux, app):
    """Une faille haute devient un problème des Alertes (e-mail), une seule fois."""
    r = importer(adm, json.dumps(BASE).encode())
    assert r.status_code == 200, r.text
    attendre(deux)
    for _ in range(2):
        app.socle.alertes.tour()
    p = [x for x in app.socle.alertes.problemes() if 'CVE-2026-0001' in json.dumps(x)]
    assert len(p) == 1 and '{' not in p[0]['titre_fr'] + p[0]['titre_en']


def test_accord_reseau_desactive_par_defaut_et_audite(adm, deux, app):
    assert adm.get('/api/v1/security').json()['reglages']['actif'] is False
    assert adm.put('/api/v1/security/settings', json={'debian_url': 'http://127.0.0.1/x'}).status_code == 422
    r = adm.put('/api/v1/security/settings', json={'actif': True})
    assert r.status_code == 200 and r.json()['reglages']['consenti_par']
    assert len(journal(app, 'security.consent')) == 1


def test_droits(adm, deux):
    tok = adm.post('/api/v1/access/tokens', json={'name': 'lecture', 'role': 'reader'}).json()['valeur']
    t = TestClient(adm.app, base_url='https://testserver', headers={'Authorization': f'Bearer {tok}'})
    assert t.get('/api/v1/security').status_code == 403                  # failles de la machine : opérateur au moins
    assert t.put('/api/v1/security/settings', json={'actif': True}).status_code == 403
    assert t.post('/api/v1/security/check').status_code == 403
    assert t.post('/api/v1/security/import', content=b'{}').status_code == 403
    assert t.delete('/api/v1/security/import/debian').status_code == 403
    assert TestClient(adm.app, base_url='https://testserver').get('/api/v1/security').status_code == 401


def test_controle_manuel_limite(adm, deux, monkeypatch):
    s = deux
    monkeypatch.setattr(s, 'controler', lambda *a: setattr(s, 'en_cours', False))
    assert adm.post('/api/v1/security/check').status_code == 202
    attendre(deux)
    assert adm.post('/api/v1/security/check').status_code == 429


def test_import_illisible(adm, deux):
    r = importer(adm, b'pas du json', 'x')
    assert r.status_code == 422, r.text
    assert adm.delete('/api/v1/security/import/autre').status_code == 404
