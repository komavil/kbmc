"""Service lancé par l'unité commune (kbmc/main.py) : administration servie par uvicorn, BMC dans la même boucle."""
import importlib
import socket
import subprocess
import sys

import httpx
from fastapi.testclient import TestClient


def libre():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def test_bmc_servies_puis_arretees_avec_l_administration(app, monkeypatch):
    monkeypatch.setenv('KBMC_DATA', app.dossier)
    monkeypatch.setenv('KBMC_DEV_PORTS', str(libre()))
    monkeypatch.delenv('KBMC_SOCLE_SOCK', raising=False)
    sys.modules.pop('kbmc.main', None)
    m = importlib.import_module('kbmc.main')
    try:
        with TestClient(m.app, base_url='https://testserver') as c:
            r = c.get('/api/v1/health')
            assert r.status_code == 200 and r.json()['ok'] is True, r.text
            assert len(m.service.taches) == 6 and m.app.state.fils == [m.service.app.surveillance]
            e = m.service.ecoutes['srv-01']
            assert m.service.erreurs == [] and e['https']
            r = httpx.get(f'https://{e["ip"]}:{e["https"]}/redfish/v1/', verify=False)
            assert r.status_code == 200 and r.json()['RedfishVersion']
        assert m.service.arret.is_set() and m.service.ecoutes == {}
    finally:
        sys.modules.pop('kbmc.main', None)


def test_adresses_des_bmc_donnees_au_pare_feu(app, monkeypatch):
    """Sans elles, le 443 d'une BMC serait redirigé vers l'administration."""
    from kbmc import server
    s = server.Service(app.dossier)
    regles = []
    monkeypatch.setattr(server.shutil, 'which', lambda n: n)
    monkeypatch.setattr(server.subprocess, 'run', lambda c, **k: regles.append(k['input']) or subprocess.CompletedProcess(c, 0, '', ''))
    s.sans_alias = False
    s.regler_pare_feu()
    adresses = ', '.join(sorted(b.network.address.split('/')[0] for b in s.app.config.bmcs))
    assert f'flush set inet filtre bmcs\nadd element inet filtre bmcs {{ {adresses} }}\n' in regles[0]
    s.app.config.bmcs.clear()
    s.regler_pare_feu()
    assert regles[1].endswith('flush set inet filtre bmcs\n')
