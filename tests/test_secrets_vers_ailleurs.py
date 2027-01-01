# SPDX-License-Identifier: AGPL-3.0-or-later
"""Secrets enregistrés jamais envoyés à une autre adresse que la leur ; fichiers « sans secrets » sans empreinte de mot de passe."""
import io
import tarfile

import pytest

from kbmc import configfile as cf
from kbmc import sauvegarde
from ksocle import appbackup as ab

EMPREINTE = 'scrypt$'


def test_mot_de_passe_vcenter_jamais_envoye_ailleurs(adm, app, monkeypatch):
    vus = []
    monkeypatch.setattr('kbmc.admin.Vsphere', lambda *a, **k: vus.append(a))
    h = app.config.hypervisors[0]
    d = {'id': h.id, 'adresse': h.address, 'port': h.port, 'utilisateur': h.username, 'empreinte': h.thumbprint, 'mot_de_passe': '',
         'datastore': h.media_datastore}
    for change in ({'adresse': 'ailleurs.exemple.lan'}, {'port': 8443}, {'empreinte': ':'.join(['AB'] * 32)}):
        r = adm.post('/api/hyperviseurs', json={**d, **change})
        assert r.status_code == 400 and 'mot de passe' in r.json()['detail'] and not vus


def test_anciens_chemins_absents(adm):
    for p in ('/api/moi', '/api/acces/locaux', '/api/a-propos'):
        assert adm.get(p).status_code == 404, p


def test_mot_de_passe_du_nas_jamais_envoye_ailleurs(app):
    S = sauvegarde.Sauvegardes(app)
    d = {'type': 'smb', 'hote': 'nas.exemple.lan', 'partage': 'sauvegardes', 'chemin': '', 'utilisateur': 'svc'}
    S.poser_reglages({'actif': False, 'destination': d}, mot_de_passe='secret-nas', phrase='phrase-de-passe-longue')
    regle = S.reglages()['destination']
    with pytest.raises(ab.ErreurSauvegarde):
        S.poser_reglages({'actif': False, 'destination': {**d, 'hote': 'ailleurs.exemple.lan'}})
    assert S.reglages()['destination'] == regle
    assert S.destination(dict(regle, partage='autre')).mdp == 'secret-nas'
    with pytest.raises(ab.ErreurSauvegarde):
        S.destination(dict(regle, hote='ailleurs.exemple.lan'))
    assert S.destination(dict(regle, hote='ailleurs.exemple.lan'), 'saisi').mdp == 'saisi'


def test_fichiers_sans_secrets_sans_empreinte(adm, app):
    assert EMPREINTE in cf.dump_yaml(app.config)
    t = adm.post('/api/v1/config/export', json={}).text
    assert EMPREINTE not in t and EMPREINTE not in adm.get('/api/v1/config/export').text
    n = adm.get('/api/v1/config/revisions').json()[0]['id']
    assert EMPREINTE not in adm.get(f'/api/v1/config/revisions/{n}').text
    with tarfile.open(fileobj=io.BytesIO(adm.get('/api/v1/logs/bundle').content), mode='r:gz') as z:
        assert not any(EMPREINTE.encode() in z.extractfile(m).read() for m in z if m.isfile())
    # réimporté : comptes et mots de passe en service gardés
    ap = adm.post('/api/v1/config/preview', json={'texte': t}).json()
    assert not [d for d in ap['differences'] if 'password' in str(d)]
