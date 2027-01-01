# SPDX-License-Identifier: AGPL-3.0-or-later
"""Le vrai service kbmc (kbmc.main) contre le vrai moteur root et le vrai socle (partitions dans un dossier) : configuration signée,
mots de passe des BMC scellés, sauvegarde restaurée, certificat de l'administration. Un appel de `service()` = un démarrage de la machine."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent / 'commun'))
from test_acces_scelles import MDP, connexion, machine  # noqa: E402,F401
from test_appliance import IDENTITE, env, module, signer  # noqa: E402,F401

PHRASE = 'phrase-de-passe-exemple'
DEBUT = '''
import json, os, sys, types
from fastapi.testclient import TestClient
from kbmc import configfile as cf, crypto, engine, main, redfish, sauvegarde, scelles
A, S, out = main.service.app, main.service, []
c = TestClient(main.app, headers={'X-Requested-With': 'kbmc'}, base_url='https://testserver')
MDP, PHRASE = sys.argv[1:3]
ARGS = json.loads(sys.argv[3])
AUTRE = 'Nouveau-exemple-56'

def bmc(i, ip):
    return cf.Bmc.model_validate({'id': i, 'solution': 'idrac9', 'model': 'PowerEdge R650', 'service_tag': 'ABC12' + i.upper(), 'vm': {'hypervisor': 'vc1', 'name': 'lab_' + i},
        'network': {'address': ip, 'hostname': i}, 'services': {'ssh': False, 'ipmi_lan': False}, 'accounts': [{'slot': 2, 'username': 'root', 'role': 'Administrator'}]})

def ajouter(i, ip):
    cfg, sec = A.copie()
    if not cfg.hypervisors:
        cfg.hypervisors = [cf.Hypervisor.model_validate({'id': 'vc1', 'address': '127.0.0.1', 'port': 9, 'username': 'svc',
                                                         'thumbprint': ':'.join(['AB'] * 32), 'media_datastore': 'ds1'})]
        sec.hypervisor_passwords['vc1'] = 'secret-vc'
    cfg.bmcs.append(bmc(i, ip))
    sec.bmc_passwords[i] = {'root': 'motdepasse-' + i}
    A.enregistrer(cfg, sec, 'essai', 'bmc.ajout')

def entrer(mdp=MDP):
    return c.post('/api/v1/auth/login', json={'username': 'chef', 'password': mdp}).status_code

def essai(f, *a):
    try:
        f(*a)
        return 'ok'
    except Exception as e:
        return str(e)
with c:
'''


@pytest.fixture
def kbmc(machine):  # noqa: F811
    m = machine.m
    sys.modules.pop('kbmc_socle.listes', None)   # garde le moteur et les chemins de l'essai précédent
    m.FORMAT = m._format()
    faux = m._run                                 # openssl est le vrai, tout autre geste de root reste simulé
    m._run = lambda cmd, timeout=60, entree=None, brut=False: subprocess.run(cmd, input=entree, text=True, capture_output=True) \
        if cmd[0] == 'openssl' else faux(cmd, timeout, entree, brut)
    signer(m, {'identite': IDENTITE})
    machine.ports = 42000

    def service(code: str, *args, panne=False):
        machine.ports += 10
        e = machine.env() | {'KBMC_SOCLE_SOCK': '' if panne == 'absent' else machine.sock, 'KBMC_DEV_PORTS': str(machine.ports + sum(map(ord, machine.t.name + str(machine.t.parent))) % 9000)}
        (machine.t / 'session.key').unlink(missing_ok=True)
        corps = ''.join(f'    {x}\n' for x in code.strip().splitlines())
        p = subprocess.run([sys.executable, '-c', DEBUT + corps + "print('\\n' + json.dumps(out, default=str))", MDP, PHRASE, json.dumps(args)],
                           text=True, capture_output=True, env=e, cwd=machine.t, timeout=100)
        assert p.returncode == 0, p.stderr[-3000:]
        return json.loads(p.stdout.strip().split('\n')[-1])
    service.machine = machine
    service.version = lambda: module('cycle').signee()
    return service


def test_aucune_version_au_demarrage_une_par_changement(kbmc):
    n = kbmc.version().n
    assert kbmc("out.append([S.erreurs, A.enregistreur.connues is not None])") == [[[], True]]
    assert kbmc.version().n == n
    kbmc("ajouter('b1', '192.0.2.21/24')")
    v = kbmc.version()
    assert v.n == n + 1 and [b['id'] for b in module('moteur').FORMAT.valider(v.config)['bmcs']] == ['b1']
    assert kbmc("out.append([b.id for b in A.config.bmcs])") == [['b1']]
    assert kbmc.version().n == n + 1


def test_adresse_de_l_administration_refusee_a_une_bmc(kbmc):
    n = kbmc.version().n
    r, = kbmc("S.ip_admin = '192.0.2.10'\nout.append(essai(ajouter, 'b1', '192.0.2.10/24'))")
    assert "déjà utilisée par l'administration" in r and kbmc.version().n == n


def test_mot_de_passe_d_une_bmc_scelle_ou_remis(kbmc):
    """Changé par Redfish : scellé avant la réponse. Changé sur le disque de données machine éteinte : remis. Moteur muet : annulé."""
    lire = "out.append([A.secrets.bmc_passwords['b1']['root'], engine.ServeurSimule.mot_de_passe(types.SimpleNamespace(app=A, id='b1'), 'root')])"
    kbmc("ajouter('b1', '192.0.2.21/24')\nscelles.sceller()")
    changer = '''
def changer(mdp):
    cfg, sec = A.copie()
    sec.bmc_passwords['b1']['root'] = mdp
    redfish._enregistrer_compte(types.SimpleNamespace(app=A, id='b1'), cfg, sec, 'essai', 'bmc.compte.modifie', 2)
'''
    kbmc(changer + "changer('nouveau-b1')")
    assert kbmc(lire) == [['nouveau-b1'] * 2] and not kbmc.machine.alerte()
    # machine éteinte : coffre réécrit avec sa propre clé, sans passer par kbmc
    d = kbmc.machine.d
    subprocess.run([sys.executable, '-c', '''
import json, sqlite3, sys
sys.path[:0] = sys.argv[2:]
from kbmc import crypto
c = sqlite3.connect(sys.argv[1] + '/kbmc.sqlite'); k = crypto.Coffre(sys.argv[1] + '/master.key')
s = json.loads(k.dechiffrer(json.loads(c.execute("SELECT valeur FROM kv WHERE cle='secrets'").fetchone()[0]), 'secrets'))
s['bmc_passwords']['b1']['root'] = 'intrus'
c.execute("UPDATE kv SET valeur=? WHERE cle='secrets'", (json.dumps(k.chiffrer(json.dumps(s), 'secrets')),)); c.commit()
''', str(d), str(Path(__file__).resolve().parents[2]), str(Path(__file__).resolve().parents[2] / 'kbmc/_vendor')], check=True)
    assert kbmc(lire) == [['nouveau-b1'] * 2] and kbmc.machine.alerte()
    r = kbmc(changer + "import ksocle.admin.scelles as g\ndef muet(*a, **k): raise OSError('muet')\ng.appeler = muet\nout.append(essai(changer, 'perdu'))\n" + lire)
    assert r[0] != 'ok' and r[1][0] == 'nouveau-b1'


SAUVER = '''
sv = S.sauvegardes
info = sauvegarde.ab.sauvegarder(appli='kbmc', version=sauvegarde.VERSION, hote='exemple', phrase=PHRASE, preparer=sv.preparer, dossier_sortie=ARGS[0])
out.append(os.path.join(ARGS[0], os.path.basename(info['fichier'])))
'''


def test_restauration_signee_et_scellee(kbmc):
    t = kbmc.machine.t / 'sortie'
    t.mkdir()
    f, = kbmc("ajouter('b1', '192.0.2.21/24')\nscelles.sceller()\n" + SAUVER, str(t))
    kbmc("ajouter('b2', '192.0.2.22/24')\nscelles.sceller()\nassert entrer() == 200\n"
         "assert c.post('/api/v1/me/password', json={'current': MDP, 'password': AUTRE, 'confirmation': AUTRE}).status_code == 200")
    n = kbmc.version().n
    r = kbmc("S.sauvegardes.restaurer(ARGS[0], PHRASE, 'chef')\nout.append([b.id for b in A.config.bmcs])\nout.append(entrer())", f)
    assert r == [['b1'], 200]
    v = kbmc.version()
    assert v.n == n + 1 and [b['id'] for b in module('moteur').FORMAT.valider(v.config)['bmcs']] == ['b1']
    assert kbmc("out.append([[b.id for b in A.config.bmcs], entrer(), entrer(AUTRE)])") == [[['b1'], 200, 401]]
    assert kbmc.version().n == n + 1 and not kbmc.machine.alerte()


@pytest.mark.parametrize('panne', ["A.enregistreur.moteur.chemin = '/nulle/part'",
                                   "A.gardiens.clear()\nA.enregistreur.moteur.chemin = '/nulle/part'",
                                   "scelles.garde.adopter = lambda: 1 / 0"], ids=['refusée avant', 'signature', 'scellement'])
def test_restauration_impossible_a_garder_annulee(kbmc, panne):
    """Ni signée ni scellée, elle serait défaite au démarrage suivant : refusée, et l'état d'avant est entier."""
    t = kbmc.machine.t / 'sortie'
    t.mkdir()
    f, = kbmc("ajouter('b1', '192.0.2.21/24')\nscelles.sceller()\n" + SAUVER, str(t))
    kbmc("ajouter('b2', '192.0.2.22/24')\nscelles.sceller()")
    r = kbmc(panne + "\nout.append(essai(S.sauvegardes.restaurer, ARGS[0], PHRASE, 'chef'))\nout.append([b.id for b in A.config.bmcs])", f)
    assert r[0].startswith('Restauration ') and r[1] == ['b1', 'b2'], r
    assert kbmc("out.append([[b.id for b in A.config.bmcs], entrer(), A.enregistreur.connues is not None])") == [[['b1', 'b2'], 200, True]]


def test_certificat_importe_par_root(kbmc):
    m, geste = kbmc.machine.m, '''
assert entrer() == 200
cert, cle = crypto.certificat_autosigne('kbmc.exemple.lan', '192.0.2.10')
autre = crypto.certificat_autosigne('kbmc.exemple.lan', '192.0.2.10')[1]
p = lambda k, **d: c.put('/api/v1/certificat', json={'cert': cert, 'key': k, **d})
out += [p(cle).status_code, p(autre, reauth_password=MDP).status_code]
r = p(cle, reauth_password=MDP)
out += [r.status_code, cert, cle]
'''
    sans, autre, bon, cert, cle = kbmc(geste)
    assert (sans, autre, bon) == (401, 400, 200)
    tls = Path(m.TLS)
    assert (tls / 'cert.pem').read_text() == cert and (tls / 'key.pem').read_text() == cle
    assert (tls / 'key.pem').stat().st_mode & 0o777 == 0o640


def test_certificat_cle_differente_refusee_par_root(kbmc):
    li = module_listes()
    from kbmc import crypto
    a, b = (crypto.certificat_autosigne('a.exemple.lan', '192.0.2.10') for _ in range(2))
    with pytest.raises(kbmc.machine.m.Refus):
        li.op('certificat_reprendre', {'certificat': a[0], 'cle': b[1]}, None)
    with pytest.raises(ValueError):
        li.op('certificat_reprendre', {'certificat': a[0], 'cle': 3}, None)


def module_listes():
    import importlib
    return importlib.import_module('kbmc_socle.listes')


def test_syslog_de_l_interface_garde_par_la_machine(kbmc):
    """Changé sur le disque de données machine éteinte : celui de la machine revient."""
    kbmc("assert entrer() == 200\nassert c.put('/api/v1/logs/syslog', json={'enabled': True, 'host': 'journaux.exemple.lan', 'protocol': 'udp'}).status_code == 200")
    kbmc.machine.sql("UPDATE socle_reglages SET valeur=replace(valeur, 'journaux.', 'intrus.') WHERE cle='syslog'")
    assert kbmc("out.append([A.socle.journaux.cfg()['host'], A.config.syslog.host])") == [['journaux.exemple.lan'] * 2]
    assert kbmc.machine.alerte()
