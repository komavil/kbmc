# SPDX-License-Identifier: AGPL-3.0-or-later
"""Travaux de kbmc annoncés au moteur root (kbmc/travaux.py) et refusés pendant une mise en service : BMC, médias, consoles, sauvegarde.
Ce que le moteur en fait (attente, pause, bascule) : appliance/tests/commun/test_voies.py."""
from __future__ import annotations

import json
import os
import re
import shutil
import threading
import time
import types
from pathlib import Path

import pytest

from kbmc import VERSION, engine, server, store, travaux
from kbmc.engine import ErreurBmc

ATTENTE = int(re.search(r'^ATTENTE = (\d+)', (Path(server.__file__).parent / '_vendor/ksocle/appliance/voie.py').read_text(), re.M)[1])


@pytest.fixture
def service(tmp_path, monkeypatch):
    """Dossier des annonces du service et fichier de pause du moteur root."""
    x = types.SimpleNamespace(donnees=tmp_path / 'donnees', d=tmp_path / 'donnees' / 'travaux', pause=tmp_path / 'pause.json')
    x.donnees.mkdir()
    monkeypatch.setenv('KBMC_PAUSE', str(x.pause))
    travaux.demarrer(str(x.donnees))
    en_pause.fichier = x.pause
    yield x
    travaux._commun._dossier, travaux._commun._pause = None, ''
    travaux._tenus.clear()


def annonces(x) -> list[str]:
    return sorted(p.name.split('-')[0] for p in x.d.iterdir()) if x.d.is_dir() else []


def en_pause(oui=True):
    if oui:
        en_pause.fichier.write_text(json.dumps({'voie': 'soft-reboot', 'fin': time.clock_gettime(time.CLOCK_BOOTTIME) + 600}))
    else:
        en_pause.fichier.unlink()


def test_durees_de_la_table():
    """Lue par le moteur root et par le service : un média monté ne retient pas plus longtemps que le service ne l'annonce."""
    t = json.loads(Path(server.__file__).with_name('travaux.json').read_text())
    assert t['montage']['duree'] == engine.MONTAGE_RETENU_S and all(600 <= x['duree'] <= 6 * 3600 for x in t.values())


def test_media_transfere_puis_monte(service, sim, serveur_iso, monkeypatch):
    vus = []
    vrai_montage = sim.app.factice.monter_iso
    monkeypatch.setattr(sim.app.factice, 'monter_iso', lambda *a: (vus.append(annonces(service)), vrai_montage(*a)))
    sim.inserer('1', f'{serveur_iso}/test.iso', attendre=True)
    assert vus == [['media', 'usage']] and annonces(service) == ['montage', 'usage']
    # service relancé : la date du montage vient de l'état de la BMC, pas du nouveau fichier
    travaux.demarrer(str(service.donnees))
    sim.etat['vmedia']['1']['depuis'] -= 3600
    sim.annoncer_montage()
    f = next(service.d.glob('montage-*'))
    assert 3500 < time.time() - f.stat().st_mtime < 3700
    # ISO oubliée dans le lecteur : elle ne retient les mises à jour que quatre heures
    sim.etat['vmedia']['1']['depuis'] -= engine.MONTAGE_RETENU_S
    sim.annoncer_montage()
    assert annonces(service) == []
    sim.etat['vmedia']['1']['depuis'] = time.time()
    sim.annoncer_montage()
    sim.ejecter('1')
    assert annonces(service) == ['usage']


def test_media_impossible_annonce_retiree(service, sim, serveur_iso):
    with pytest.raises(ErreurBmc):
        sim.inserer('1', f'{serveur_iso}/absente.iso', attendre=True)
    assert annonces(service) == ['usage']


def test_ordres_annonces_lectures_non(service, sim, client):
    assert client.get('/redfish/v1/Systems/System.Embedded.1', auth=('root', 'calvin')).status_code == 200
    assert annonces(service) == []                          # une supervision sans fin ne retient pas les mises à jour
    sim.reset('On')
    assert annonces(service) == ['usage']
    f = next(service.d.iterdir())
    os.utime(f, (time.time() - 600,) * 2)
    sim.reset('ForceOff')                                   # activité prolongée : la date du début reste
    assert next(service.d.iterdir()) == f and time.time() - f.stat().st_mtime > 590
    travaux.expirer()
    assert annonces(service) == ['usage']
    travaux._tenus['srv-01:usage'][1] = 0
    travaux.expirer()
    assert annonces(service) == []


def test_demarrage_unique_annonce_jusqu_a_la_fin_du_post(service, sim, monkeypatch):
    fin = threading.Event()
    vraie = sim._consommer_demarrage_unique
    monkeypatch.setattr(sim, '_consommer_demarrage_unique', lambda gen: (vraie(gen), fin.set()))
    sim.regler_demarrage('Pxe', 'Once')
    sim.reset('On')
    assert 'demarrage' in annonces(service)
    assert fin.wait(5)
    for _ in range(100):
        if 'demarrage' not in annonces(service):
            break
        threading.Event().wait(.02)
    assert 'demarrage' not in annonces(service) and sim.etat['boot']['enabled'] == 'Disabled'


def test_ordres_refuses_pendant_la_pause(service, sim, client, serveur_iso):
    en_pause()
    for geste in (lambda: sim.reset('On'), lambda: sim.regler_demarrage('Pxe', 'Once'), lambda: sim.regler_bios({}),
                  lambda: sim.inserer('1', f'{serveur_iso}/test.iso'), lambda: sim.attr_set('x', 'y')):
        with pytest.raises(ErreurBmc) as e:
            geste()
        assert e.value.statut == 503
    assert annonces(service) == [] and sim.app.factice.on is False and sim.media('1')['etat'] == 'deconnecte'
    r = client.post('/redfish/v1/Systems/System.Embedded.1/Actions/ComputerSystem.Reset', json={'ResetType': 'On'}, auth=('root', 'calvin'))
    assert r.status_code == 503 and 'put into service' in r.text and 'ServiceTemporarilyUnavailable' in r.text
    assert client.get('/redfish/v1/Systems/System.Embedded.1', auth=('root', 'calvin')).status_code == 200
    en_pause(False)
    sim.reset('On')


def test_ordre_refuse_ne_prolonge_pas_l_attente(service, sim):
    """Outil qui réessaie sans fin après le 503 : la bascule ne l'attend pas."""
    sim.reset('On')
    fin = travaux._tenus['srv-01:usage'][1]
    en_pause()
    for _ in range(3):
        with pytest.raises(ErreurBmc):
            sim.reset('ForceOff')
    assert travaux._tenus['srv-01:usage'][1] == fin and engine.USAGE_S <= ATTENTE - 30


def test_ordre_ipmi_refuse_dit_a_l_outil(service, sim):
    """La réponse IPMI part avant l'exécution : le refus doit être dit tout de suite, jamais un succès suivi de rien."""
    import queue

    from kbmc import ipmi
    b = ipmi.BmcIpmi.__new__(ipmi.BmcIpmi)
    b.sim, b._file = sim, queue.Queue()
    codes = []
    session = types.SimpleNamespace(send_ipmi_response=lambda code=0, data=(): codes.append(code))
    pxe = {'data': [5, 0x80, 0x04]}
    en_pause()
    assert b.power_on() == b.power_cycle() == b.power_off() == 0xc0
    b.set_system_boot_options(pxe, session)
    assert codes == [0xc0] and b._file.empty() and annonces(service) == []
    en_pause(False)
    assert b.power_on() == 0
    b.set_system_boot_options(pxe, session)
    en_pause()                                              # accepté avant la pause : exécuté jusqu'au bout, annoncé
    assert codes == [0xc0, 0] and annonces(service) == ['usage']
    while not b._file.empty():
        b._file.get()()
    assert sim.app.factice.on and sim.etat['boot']['target'] == 'Pxe'


def test_ordre_qui_attend_un_media_reste_annonce(service, sim, monkeypatch):
    """Cycle demandé pendant un long transfert : annoncé jusqu'à sa fin, pas 90 s seulement."""
    vus = []
    sim.app.factice.on = True

    def attendre(n):
        for t in travaux._tenus.values():
            t[1] = 0
        travaux.expirer()
        en_pause()                                          # accepté avant : il va au bout
        vus.append(annonces(service))
    monkeypatch.setattr(sim, '_media_pret', types.SimpleNamespace(wait=attendre))
    monkeypatch.setattr(sim, 'alimentation', lambda: vus.append(annonces(service)) or 'On')
    sim.reset('ForceRestart')
    assert vus[0] == ['usage'] and vus[1] == ['usage', 'usage'] and annonces(service) == []


def test_image_du_poste_annoncee_des_le_debut_de_l_envoi(service, sim, client, monkeypatch):
    vus = []

    def morceaux():
        for _ in range(3):
            vus.append(annonces(service))
            yield b'0' * 1024
    u = '/kbmc/ui/api/televerser?nom=essai.iso'
    monkeypatch.setattr(sim, 'televerser', lambda *a: vus.append(annonces(service)))
    h = {'X-Auth-Token': client.post('/redfish/v1/SessionService/Sessions', json={'UserName': 'root', 'Password': 'calvin'}).headers['X-Auth-Token']}
    assert client.post(u, content=morceaux(), headers=h).status_code == 200
    assert all('media' in x for x in vus[1:]) and 'media' not in annonces(service)
    assert not list(Path(sim.app.cache.dossier).glob('up-*'))
    en_pause()
    r = client.post(u, content=b'0', headers=h)
    assert r.status_code == 503 and r.headers['Retry-After'] == '120' and 'retry the operation' in r.text


def test_toute_ecriture_redfish_refusee_pendant_la_pause(service, sim, client):
    a = ('root', 'calvin')
    lc = '/redfish/v1/Dell/Managers/iDRAC.Embedded.1/DellLCService/Actions/DellLCService.GetRemoteServicesAPIStatus'
    assert client.post(lc, json={}, auth=a).status_code == 200 and annonces(service) == []        # lue par POST, sans effet
    en_pause()
    s = '/redfish/v1/Systems/System.Embedded.1'
    assert client.post(f'{s}/Bios/Actions/Bios.ResetBios', json={}, auth=a).status_code == 503
    assert client.patch(s, json={'IndicatorLED': 'Lit'}, auth=a).status_code == 503
    assert client.delete('/redfish/v1/TaskService/Tasks/JID_1', auth=a).status_code == 503
    r = client.post('/redfish/v1/SessionService/Sessions', json={'UserName': 'root', 'Password': 'calvin'})     # lire reste possible
    assert r.status_code == 201


def test_travail_annonce_avant_de_lire_la_pause(service, monkeypatch):
    """Le moteur pose la pause puis lit les annonces : l'ordre inverse laisserait passer un travail."""
    vus = []
    monkeypatch.setattr(travaux._commun, 'en_pause', lambda: vus.append(annonces(service)) or False)
    with travaux.en_cours('sauvegarde'):
        travaux.maintenir('x', 'usage', 60)
    assert vus == [['sauvegarde'], ['sauvegarde', 'usage']]


def test_sauvegarde_annoncee_planifiee_reportee(service, app, monkeypatch):
    from kbmc import sauvegarde as mod
    s = mod.Sauvegardes(app)
    vus = []
    monkeypatch.setattr(s, '_lancer', lambda *a: vus.append(annonces(service)) or {'ok': True})
    monkeypatch.setattr(s, '_restaurer', lambda *a: vus.append(annonces(service)) or {})
    monkeypatch.setattr(mod.ab, 'a_lancer', lambda *a: True)
    s.lancer(), s.restaurer('x', 'y'), s.tick()
    assert vus == [['sauvegarde'], ['restauration_ksocle'], ['sauvegarde']] and annonces(service) == []
    en_pause()
    assert s.tick() is None and len(vus) == 3               # pas perdue pour la journée : l'échéance reste à faire
    with pytest.raises(travaux.EnPause):
        s.lancer()


def test_disque_plein_ou_restes_pieges(service, tmp_path):
    shutil.rmtree(service.d, ignore_errors=True)
    service.d.write_text('')                                # impossible d'annoncer : le travail se fait quand même
    with travaux.en_cours('media'):
        pass
    travaux.demarrer(str(service.donnees))
    assert not os.path.lexists(service.d)
    (service.d / 'media-1').mkdir(parents=True)
    service.d.chmod(0)
    travaux.demarrer(str(service.donnees))
    assert not service.d.exists()
    (tmp_path / 'garde').mkdir()
    (tmp_path / 'garde' / 'x').touch()
    service.d.symlink_to(tmp_path / 'garde')
    travaux.demarrer(str(service.donnees))
    assert not os.path.lexists(service.d) and (tmp_path / 'garde' / 'x').exists()


def test_console_ssh_annoncee(service, sim):
    """Session de commandes ouverte sur la BMC : annoncée jusqu'à sa fin."""
    import asyncio

    from kbmc import sshd
    vus = []

    class Entree:
        async def readline(self):
            vus.append(annonces(service))
            return 'exit\n'
    p = types.SimpleNamespace(get_extra_info=lambda k: {'kbmc_compte': ('root', 'Administrator'), 'peername': ('192.0.2.1', 1)}[k], command=None,
                              get_terminal_type=lambda: 'vt100', stdout=types.SimpleNamespace(write=lambda t: None), stdin=Entree(), exit=lambda c: None)
    asyncio.run(sshd._session(sim, p))
    assert vus == [['console']] and annonces(service) == []


# ============================================================================================== santé
def test_route_de_sante(adm, monkeypatch):
    adm.cookies.clear()
    adm.app.state.taches = ()
    r = adm.get('/api/v1/health')
    assert r.status_code == 200 and r.json() == {'version': VERSION, 'ok': True}
    fil = threading.Thread(target=lambda: None)
    fil.start()
    fil.join()
    adm.app.state.fils = [fil]         # tâche de fond morte
    assert (adm.get('/api/v1/health').status_code, adm.get('/api/v1/health').json()['defauts']) == (503, ['taches'])
    adm.app.state.fils = []
    monkeypatch.setattr(store, 'q', lambda *a: (_ for _ in ()).throw(RuntimeError('/var/lib/kbmc/data/kbmc.sqlite illisible')))
    r = adm.get('/api/v1/health')
    assert r.status_code == 503 and r.json()['defauts'] == ['base'] and 'kbmc.sqlite' not in r.text


def test_surveillance_survit_a_une_bmc_en_erreur(app, monkeypatch):
    vus, arret = [], threading.Event()
    monkeypatch.setattr(arret, 'wait', lambda n: len(vus) > 3)
    monkeypatch.setattr(engine.ServeurSimule, 'surveiller', lambda s: vus.append(s.id) or 1 / 0)
    app.demarrer_surveillance(arret)
    app.surveillance.join(5)
    assert len(vus) == 4 and set(vus) == {'srv-01', 'srv-02'}
    s = Path(server.__file__).read_text()                   # les tâches sans fin du service sont celles que la santé suit
    assert s.count('relancee(s.') == 3


def test_refus_pendant_la_pause_dit_en_clair(adm, service):
    en_pause()
    r = adm.post('/api/v1/appbackup/run', json={})
    assert (r.status_code, r.json()['key']) == (503, 'travaux.pause')
    r = adm.post('/api/v1/appbackup/run', json={}, headers={'X-Langue': 'en'})
    assert r.json()['detail'] == 'an update is being put into service: try again in a few minutes'
