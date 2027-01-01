# SPDX-License-Identifier: AGPL-3.0-or-later
"""Appliance kbmc, partie propre (appliance/kbmc_socle) : BMC, hyperviseurs, réseau hors bande et options dans la configuration signée,
adresse du SSH de l'accès système.

Lancer : python3 -m pytest appliance/tests -q (depuis la racine du dépôt)."""
from __future__ import annotations

import importlib
import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

RACINE = Path(__file__).resolve().parents[2]
for d in (RACINE / 'kbmc' / '_vendor', RACINE / 'appliance'):
    if str(d) not in sys.path:
        sys.path.insert(0, str(d))
import kbmc_socle  # noqa: E402,F401
from ksocle.appliance import declaration  # noqa: E402

FP = ':'.join(['AB'] * 32)
HYP = {'id': 'vc1', 'type': 'vsphere', 'address': 'vcenter.exemple.fr', 'port': 443, 'username': 'svc', 'thumbprint': FP,
       'scope': {'name_prefix': 'lab_', 'hosts': [], 'datacenters': []}, 'media_datastore': 'ds1', 'media_folder': 'kbmc-media'}


def bmc(i, ip, **k):
    return {'id': i, 'solution': 'idrac9', 'model': 'PowerEdge R650', 'vm': {'hypervisor': 'vc1', 'name': 'lab_a', 'moid': None},
            'network': {'address': ip, 'gateway': None, 'hostname': i}, 'accounts': [{'slot': 2, 'username': 'root', 'role': 'Administrator'}], **k}


VIDE = {'bmcs': [], 'hypervisors': [], 'oob': {'interface': None, 'vlan': None}, 'options': {'request_log_days': 14, 'unimplemented_log': True}}
PLEIN = {**VIDE, 'bmcs': [bmc('b1', '192.0.2.21/24')], 'hypervisors': [HYP], 'oob': {'interface': None, 'vlan': 20}}
IDENTITE = {'hostname': 'kbmc-01a', 'domaine': 'exemple.lan', 'ntp': [], 'fuseau': 'Europe/Paris', 'passerelle': '', 'dns': [],
            'interfaces': [{'carte': 'ens192', 'vlan': 0, 'mode': 'dhcp', 'adresse': ''}]}


@pytest.fixture
def ln(tmp_path, monkeypatch):
    """(listes, moteur) sur un socle réel aux partitions simulées ; `li.base` : ce que la base du service contient."""
    spec = importlib.util.spec_from_file_location('socle_test_kbmc', RACINE / 'appliance/socle-immuable/bin/socle.py')
    s = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(s)
    run, conf, donnees, zi = (tmp_path / n for n in ('run', 'run/conf', 'donnees', 'zoneinfo'))
    for d in (conf, donnees / 'socle', zi / 'Europe', tmp_path / 'sys/class/net/ens192/device'):
        d.mkdir(parents=True)
    (zi / 'Europe/Paris').write_text('TZif')
    e = f'{donnees}/socle'
    for k, v in {'RUN': str(run), 'CONF': str(conf), 'DONNEES': str(donnees), 'ETAT_SOCLE': e, 'REGLAGES': f'{e}/reglages.json',
                 'CLE_CONFIG': f'{e}/config.cle', 'CONFIG_DERNIERE': f'{e}/config.derniere', 'ZONEINFO': str(zi)}.items():
        monkeypatch.setattr(s, k, v, raising=False)
    vrai = os.path.ismount
    monkeypatch.setattr(s.os.path, 'ismount', lambda p: p in (str(conf), str(donnees)) or vrai(p))
    monkeypatch.setattr(os, 'fchown', lambda fd, u, g: None)
    monkeypatch.setattr(s, '_remonter', lambda mode: None)
    monkeypatch.setattr(s, 'etat_initramfs', lambda: {'donnees': True})
    monkeypatch.setattr(s, 'journal', lambda msg, prio='info': None)
    monkeypatch.setattr(s, 'alerte', lambda *a, **k: None)
    for k, v in {'ACTIF': '1', 'APP_DIR': 'lib', 'ETC': 'etc-app', 'VAR': 'var', 'RUN': 'run-app', 'RUN_ENV': 'run-env', 'RUN_INIT': 'run-init',
                 'ETC_SYS': 'etc', 'SYS': 'sys', 'ZONEINFO': 'zoneinfo'}.items():
        monkeypatch.setenv(f'SOCLE_APPLI_{k}', v if k == 'ACTIF' else str(tmp_path / v))
    for mod in [x for x in sys.modules if x.startswith('ksocle.appliance.') or x == 'kbmc_socle.listes']:
        del sys.modules[mod]
        parent, _, nom = mod.rpartition('.')
        if hasattr(sys.modules[parent], nom):
            delattr(sys.modules[parent], nom)
    m = importlib.import_module('ksocle.appliance.moteur')
    m._mod = s
    monkeypatch.setattr(m, 'journal', lambda *a, **k: None)
    monkeypatch.setattr(m, '_run', lambda cmd, *a, **k: subprocess.CompletedProcess(cmd, 0, '', ''))
    li = importlib.import_module('kbmc_socle.listes')
    li.base, li.ordres = VIDE, []

    def ctl(cmd, entree=None, delai=25):
        li.ordres.append(cmd)
        if cmd == 'listes-remettre':
            li.base, manque = entree, [b['id'] for b in entree['bmcs'] if b['id'] not in {x['id'] for x in li.base['bmcs']}]
            return {'ecarts': ['x'], 'manquants': manque}
        return li.base
    monkeypatch.setattr(li, '_ctl', ctl)
    importlib.import_module('ksocle.appliance.cycle')._enregistrer(m.FORMAT.valider({'identite': IDENTITE}), 'essai', 'test')
    return li, m


def signee():
    return importlib.import_module('ksocle.appliance.cycle').signee()


def test_declaration():
    d = declaration()
    assert (d.nom, d.uid, d.depot, d.redirections) == ('kbmc', 950, 'komavil/kbmc', {('tcp', 443): 8443})
    assert {n: t.duree for n, t in d.travaux.items()} == {n: t['duree'] for n, t in json.loads((RACINE / 'kbmc/travaux.json').read_text()).items()}


def test_droits_du_service():
    """Adresses des BMC (alias), ports 22/443/623 et ping/arping : trois capacités, jamais root."""
    d = declaration()
    assert d.uid and {d.assouplir[k][0] for k in ('AmbientCapabilities', 'CapabilityBoundingSet')} == {'CAP_NET_BIND_SERVICE CAP_NET_ADMIN CAP_NET_RAW'}


def test_pare_feu_ports_des_bmc():
    t = (RACINE / 'appliance/nftables.conf').read_text()
    assert 'policy drop' in t and 'elements = { 22, 443 }' in t and 'elements = { 623 }' in t


def test_vlan_hors_bande_module_du_socle():
    """8021q vient du noyau du socle, seulement chargé au démarrage ; rien à livrer ni à compiler."""
    assert "printf '8021q\\n' > /etc/modules-load.d/kbmc.conf" in (RACINE / 'appliance/configurer-systeme.sh').read_text()
    assert "'type', 'vlan'" in (RACINE / 'kbmc/server.py').read_text()


def test_medias_virtuels_sans_montage():
    """Partages NFS et SMB lus par nfs-cp et smbclient, en espace utilisateur : aucun montage, aucun droit de plus."""
    m = (RACINE / 'kbmc/media.py').read_text()
    assert "which('nfs-cp')" in m and "which('smbclient')" in m and "'mount'" not in m
    t = (RACINE / 'appliance/build-appli.sh').read_text().replace('\\\n', ' ')
    p = set(t[t.index('\nPAQUETS="') + 10:].split('"')[0].split())
    assert {'libnfs-utils', 'smbclient', 'python3-pyghmi', 'python3-asyncssh', 'novnc'} <= p
    assert not {'nfs-common', 'cifs-utils', 'openssh-server'} & p


def test_changement_signe_et_base_modifiee_refusee(ln):
    li, m = ln
    n = signee().n
    r = li.enregistrer({'avant': VIDE, 'listes': PLEIN, 'motif': 'ajout', 'auteur': 'adm'})
    assert r['n'] == signee().n == n + 1 and li.listes(signee().config) == PLEIN
    assert li.op('listes_comparer', {'listes': PLEIN}, None)['conforme'] is True
    assert li.enregistrer({'avant': PLEIN, 'listes': PLEIN})['inchange'] is True
    faux = {**PLEIN, 'bmcs': [bmc('b1', '192.0.2.21/24', vm={'hypervisor': 'vc1', 'name': 'autre-vm', 'moid': 'vm-9'})]}
    assert li.op('listes_comparer', {'listes': faux}, None)['conforme'] is False
    with pytest.raises(m.Refus):
        li.enregistrer({'avant': faux, 'listes': faux})
    assert signee().n == n + 1


@pytest.mark.parametrize('mauvais', [
    {'bmcs': [bmc('b1', '192.0.2.21/24'), bmc('b1', '192.0.2.22/24')]}, {'bmcs': [bmc('b1', '192.0.2.21/24'), bmc('b2', '192.0.2.21/24')]},
    {'bmcs': [bmc('b1', 'x')]}, {'bmcs': [bmc('../b', '192.0.2.21/24')]}, {'hypervisors': []}, {'hypervisors': [{**HYP, 'thumbprint': ''}]},
    {'hypervisors': [{**HYP, 'password': 'x'}]}, {'bmcs': [bmc('b1', '192.0.2.21/24', cle='-----BEGIN PRIVATE KEY-----')]},
    {'bmcs': [bmc('b1', '192.0.2.21/24', accounts=[{'slot': 2, 'password_hash': 'x'}])]}, {'oob': {'interface': 'a;b', 'vlan': None}},
    {'oob': {'interface': None, 'vlan': 5000}}, {'options': {'x': 'texte'}}, {'bmcs': [bmc('b1', '192.0.2.21/24', model='x' * 70000)]}])
def test_entrees_refusees(ln, mauvais):
    with pytest.raises(ValueError):
        ln[0].valider({**PLEIN, **mauvais})


def test_modele_de_kbmc_accepte(ln):
    """Ce que le service écrit pour une BMC et un hyperviseur complets passe le contrôle de root, sans secret."""
    from kbmc import configfile as cf
    c = cf.validate({'format': 'kbmc-config', 'version': 1, 'hypervisors': [HYP],
                     'bmcs': [bmc('b1', '192.0.2.21/24', service_tag='ABC1234')]}).model_dump(mode='json')
    d = {'bmcs': c['bmcs'], 'hypervisors': c['hypervisors'], 'oob': c['network']['oob'], 'options': c['options']}
    assert ln[0].valider(d) == d


def test_exemple_publie_accepte(ln):
    from kbmc import configfile as cf, listes as service
    d = service.de(cf.load((RACINE / 'docs/exemples/kbmc-config-exemple.yaml').read_text()))
    assert d['bmcs'] and ln[0].valider(d) == d


def test_premiere_version_egale_a_une_base_neuve(ln, tmp_path):
    """Sinon toute machine neuve serait dite modifiée hors de l'interface."""
    from kbmc import listes as service
    assert ln[0].listes(signee().config) == service.lire(str(tmp_path / 'absent'))


def test_retour_ne_rend_pas_une_bmc_retiree(ln):
    li, m = ln
    avant = m.FORMAT.valider({'identite': IDENTITE, **PLEIN})
    assert li.listes(m.FORMAT.revenir(m.FORMAT.valider({'identite': IDENTITE}), avant)) == VIDE


def test_remettre_dit_ce_qui_manque(ln):
    li, m = ln
    with pytest.raises(RuntimeError, match='b1'):
        m.FORMAT.appliquer(m.FORMAT.valider({'identite': IDENTITE, **PLEIN}))
    assert li.ordres == ['listes', 'listes-remettre']


def test_adresse_ssh_jamais_celle_d_une_bmc(ln, monkeypatch, capsys):
    li, m = ln
    sortie = '2: ens192 inet 192.0.2.21/24 scope global\n2: ens192 inet 192.0.2.10/24 scope global dynamic\n'
    monkeypatch.setattr(m, '_run', lambda cmd, *a, **k: subprocess.CompletedProcess(cmd, 0, sortie, ''))
    d = m.FORMAT.valider({'identite': IDENTITE, **PLEIN})
    assert li.adresse_admin(d) == '192.0.2.10'
    fixe = {**d, 'identite': {**IDENTITE, 'interfaces': [{'carte': 'ens192', 'vlan': 0, 'mode': 'statique', 'adresse': '192.0.2.21/24'}]}}
    assert li.adresse_admin(fixe) is None
    li.enregistrer({'avant': VIDE, 'listes': PLEIN})
    assert li.ctl('socle-ssh-adresse', []) == 0 and capsys.readouterr().out == '192.0.2.10\n'
    sortie = ''
    assert li.ctl('socle-ssh-adresse', []) == 1 and li.ctl('autre', []) is None


def test_programmes_du_service_permis():
    # dpkg-query : sans lui la page Sécurité ne verrait pas les paquets du système
    chemins = declaration().assouplir['ExecPaths'][0].split()
    assert {'/usr/bin/dpkg-query', '/usr/sbin/nft', '/usr/bin/arping', '/usr/bin/nfs-cp', '/usr/bin/smbclient', '/usr/bin/sftp'} <= set(chemins)
    # iputils-arping (socle) pose /usr/bin/arping ; /usr/sbin/arping vient d'un autre paquet : chemin absent sans « - », service refusé
    assert '/usr/sbin/arping' not in chemins


def test_programmes_du_service_presents_dans_l_image():
    """Un chemin d'ExecPaths absent de l'image, sans « - », empêche le service de démarrer (226/NAMESPACE)."""
    socle = set(re.search(r'^commandes: (.*)$', (RACINE / 'tests/donnees/socle-0.0.1.txt').read_text(), re.M)[1].split())
    construction = (RACINE / 'appliance/build-appli.sh').read_text()
    for c in declaration().assouplir['ExecPaths'][0].split():
        if c.startswith(('/usr/bin/', '/usr/sbin/')):
            assert c.rsplit('/', 1)[1] in socle or re.search(rf'(?<!\S){c}(?=[\s;])', construction), f'{c} : ni dans le socle ni contrôlé à la construction'


def test_table_des_travaux_complete():
    t = json.loads((RACINE / 'kbmc/travaux.json').read_text())
    assert all(set(x) == {'fr', 'en', 'duree'} for x in t.values())


def test_chemins_absents_en_arm64_facultatifs():
    """/lib64 n'existe pas sur Debian arm64 : exigé, systemd refuserait le service."""
    chemins = declaration().assouplir['ExecPaths'][0].split()
    assert '-/lib64' in chemins and '/lib64' not in chemins


def test_rien_des_outils_de_construction_ni_du_compte_nova_dans_l_image():
    """Paquets tirés par python3-pyghmi et novnc, refusés par le garde-fou de la couche ; fichiers du socle inchangés."""
    b = (RACINE / 'appliance/build-appli.sh').read_text(encoding='utf-8')
    assert 'python3-pbr python3-setuptools python3-pkg-resources\n' in b and 'userdel nova\n' in b
    assert b.index('apt-get install -y --no-install-recommends $PAQUETS') < b.index('userdel nova')
    assert 'ssh-agent' not in (RACINE / 'appliance/configurer-systeme.sh').read_text(encoding='utf-8')
    r = subprocess.run([sys.executable, '-c', "import sys\nfor m in ('pbr', 'setuptools', 'pkg_resources'): sys.modules[m] = None\n"
                        'from pyghmi.ipmi import bmc\nfrom pyghmi.ipmi.private import constants, serversession, session'],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
