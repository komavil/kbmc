# SPDX-License-Identifier: AGPL-3.0-or-later
"""Gestes propres à kbmc qui ouvrent un accès ou perdent une sauvegarde : refusés à un jeton d'API et à une session volée sans
mot de passe. Valeurs de la configuration, que le service écrit et que root recopie dans /etc : aucune ligne ajoutée."""
import json

import pytest
from fastapi.testclient import TestClient

from conftest import etat_service
from test_sauvegarde import MDP, PHRASE, adm2  # noqa: F401 - bancs

from kbmc import admin, configfile as cf, crypto, listes, store

REGLAGES = '/api/v1/appbackup/settings'
NAS = {'type': 'smb', 'hote': 'nas.exemple.lan', 'partage': 'kbak', 'chemin': 'kbmc', 'utilisateur': 'kbak'}


@pytest.fixture
def adm(app, adm2):  # noqa: F811
    c, _ = adm2
    r = c.put(REGLAGES, json={'reauth_password': MDP, 'actif': True, 'heure': '02:00', 'retention': 14, 'passphrase': PHRASE,
                              'password': 'mdp-du-partage', 'destination': NAS})
    assert r.status_code == 200, r.text
    return c


@pytest.fixture
def jeton(app, adm):
    """Jeton d'API administrateur (créé avec preuve), sans session."""
    v = adm.post('/api/v1/access/tokens', json={'name': 'auto', 'role': 'admin', 'reauth_password': MDP}).json()['valeur']
    return TestClient(admin.creer(app, etat_service()), base_url='https://testserver', headers={'Authorization': f'Bearer {v}'})


# ------------------------------------------------------------------------------------------------ jetons et sauvegarde
def test_un_jeton_durable_demande_une_preuve(adm, jeton):
    for role in ('operator', 'admin'):
        assert adm.post('/api/v1/access/tokens', json={'name': 'x', 'role': role}).status_code == 401
        assert jeton.post('/api/v1/access/tokens', json={'name': 'x', 'role': role, 'reauth_password': MDP}).status_code == 403
    assert adm.post('/api/v1/access/tokens', json={'name': 'x', 'role': 'reader'}).status_code == 200


def test_sauvegarde_sans_destination_rien_efface(adm, jeton):
    """Champ absent : réglage gardé. Avant, `destination` absente valait « effacée »."""
    for c in (adm, jeton):
        r = c.put(REGLAGES, json={'heure': '03:30'})
        assert r.status_code == 200, r.text
        v = adm.get(REGLAGES).json()
        assert v['heure'] == '03:30' and v['actif'] and v['retention'] == 14 and v['mot_de_passe_defini']
        assert v['destination']['hote'] == 'nas.exemple.lan' and v['destination']['partage'] == 'kbak'


@pytest.mark.parametrize('d', [{'actif': False}, {'retention': 1}, {'destination': None}, {'destination': {}, 'actif': False},
                               {'destination': {**NAS, 'hote': 'autre.exemple.lan'}}, {'password': ''}, {'passphrase': '', 'actif': False},
                               {'passphrase': 'une autre phrase longue'}])
def test_sauvegarde_perdue_ou_detournee_avec_preuve(adm, jeton, d):
    avant = adm.get(REGLAGES).json()
    sans, par_jeton = adm.put(REGLAGES, json=d), jeton.put(REGLAGES, json={**d, 'reauth_password': MDP})
    if d == {'destination': None}:                       # active sans destination : refusé d'emblée
        assert sans.status_code == par_jeton.status_code == 400
    else:
        assert sans.status_code == 401 and par_jeton.status_code == 403, (sans.text, par_jeton.text)
    assert adm.get(REGLAGES).json() == avant


def test_sauvegarde_coupee_avec_preuve(adm):
    assert adm.put(REGLAGES, json={'actif': False, 'retention': 2, 'reauth_password': MDP}).status_code == 200
    v = adm.get(REGLAGES).json()
    assert not v['actif'] and v['retention'] == 2 and v['destination']['hote'] == 'nas.exemple.lan'
    assert adm.put(REGLAGES, json={'actif': True, 'retention': 9}).status_code == 200          # sens inverse : libre


def test_apercu_sans_empreinte_de_mot_de_passe(app, adm, jeton):
    """L'aperçu d'un fichier au compte différent montrait l'empreinte du mot de passe en place, même à un jeton."""
    vraie = app.config.admin.password_hash
    d = cf.to_dict(cf.sans_empreintes(app.config))
    d['admin'] = {'username': 'autre-admin', 'password_hash': crypto.hash_password('Motdepasse-autre-56')}
    for p in ('/api/config/apercu', '/api/v1/config/preview'):
        r = jeton.post(p, json={'texte': json.dumps(d)})
        assert r.status_code == 200, r.text
        chemins = {x['path'] for x in r.json()['differences']}
        assert 'admin.password_hash' in chemins                                    # le changement se voit
        assert vraie not in r.text and 'scrypt$' not in r.text


# ------------------------------------------------------------------------------------------------ valeurs recopiées par root
SUITES = ('\n', '\nX', '\r[Service]\r', '\x00', '%eth0\nExecStart=/bin/sh', '\u2028x')
CHAMPS = [(('network', 'oob', 'interface'), 'ens224'), (('syslog', 'host'), 'log.exemple.lan'), (('admin', 'username'), 'admin-exemple')]


def document(chemin=None, valeur=None) -> dict:
    d = {'format': cf.FORMAT, 'version': cf.VERSION, 'network': {'oob': {'interface': 'ens224'}}, 'admin': {'username': 'admin-exemple'},
         'syslog': {'enabled': True, 'host': 'log.exemple.lan'}}
    if chemin:
        x = d
        for k in chemin[:-1]:
            x = x[k]
        x[chemin[-1]] = valeur
    return d


@pytest.mark.parametrize('chemin,bon', CHAMPS, ids=lambda x: '.'.join(map(str, x)) if isinstance(x, tuple) else None)
def test_valeur_du_service_jamais_une_ligne_de_plus(tmp_path, chemin, bon):
    """La base que root relit (kv « config ») et le texte à signer passent par le même contrôle."""
    store.ouvrir(str(tmp_path / 'kbmc.sqlite'))
    store.kv_set('config', document())
    assert listes.lire(str(tmp_path))['oob']['interface'] == 'ens224'               # le document de départ est accepté
    for suite in SUITES:
        d = document(chemin, bon + suite)
        store.kv_set('config', d)
        with pytest.raises(ValueError):
            listes.lire(str(tmp_path))
        with pytest.raises(ValueError):
            cf.load(json.dumps(d))


@pytest.mark.parametrize('section', [{'system': {'hostname': 'x'}}, {'updates': {'source': 'github'}}, {'network': {'admin': {'mode': 'dhcp'}}}])
def test_reglages_de_la_machine_refuses_dans_le_fichier(section):
    """Nom, réseau, heure et mises à jour : page Système immuable et console, jamais le fichier kbmc-config."""
    with pytest.raises(cf.ConfigError):
        cf.load(json.dumps({**document(), **section}))


# ------------------------------------------------------------------------------------------------ certificat et fichier de configuration
def test_certificat_par_une_personne_et_sur_l_appliance_seulement(adm, jeton):
    cert, cle = crypto.certificat_autosigne('kbmc-pirate', None, ['kbmc-pirate'])
    d = {'certificat': cert, 'cle': cle, 'machine': 'kbmc', 'secret': MDP}
    for u in ('/api/v1/immuable/certificat', '/api/v1/immuable/certificat/autosigne', '/api/v1/immuable/eteindre'):
        r = jeton.post(u, json=d)
        assert r.status_code == 403 and r.json()['key'] == 'auth.humain_requis', (u, r.text)
        assert adm.post(u, json=d).status_code == 404, u


def test_fichier_de_configuration_applique_ou_exporte_avec_preuve(adm, jeton):
    """Il remplace comptes, accès et secrets ; l'export avec phrase les sort."""
    texte = adm.post('/api/config/export', json={}).text
    assert jeton.post('/api/v1/config/apply', json={'texte': texte, 'reauth_password': MDP}).status_code == 403
    assert adm.post('/api/v1/config/apply', json={'texte': texte}).status_code == 401
    assert adm.post('/api/v1/config/apply', json={'texte': texte, 'reauth_password': MDP}).status_code == 200
    assert jeton.post('/api/v1/config/export', json={'phrase': 'p' * 16, 'reauth_password': MDP}).status_code == 403
    assert adm.post('/api/v1/config/export', json={'phrase': 'p' * 16}).status_code == 401
    assert adm.post('/api/v1/config/export', json={'phrase': 'p' * 16, 'reauth_password': MDP}).status_code == 200
    assert jeton.post('/api/v1/config/export', json={}).status_code == 200            # sans secrets : libre


def test_assistant_ferme_une_fois_la_machine_enrolee(adm, jeton):
    for c in (jeton, adm):
        for m, p, d in (('PUT', 'access', {'kind': 'oidc', 'actif': False}), ('PUT', 'appbackup', {'actif': False}),
                        ('POST', 'restore', {'name': 'x.kbak', 'passphrase': 'y'})):
            for corps in (d, {**d, 'session': 'inventee'}):
                r = c.request(m, f'/api/v1/setup/{p}', json=corps)
                assert r.status_code in (400, 401, 403), (p, r.text)
