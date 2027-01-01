"""BMC, hyperviseurs, réseau hors bande et options dans la configuration signée, côté service (kbmc/listes.py)."""
import io
import json
import sys
import threading

import pytest
from fastapi import HTTPException

from kbmc import configfile as cf, ctl, listes


class MoteurFactice:
    """Règles du moteur root : ne signe que si `avant` est la version signée."""

    def __init__(self, signee):
        self.signee, self.n, self.panne = signee, 1, False

    def appeler(self, action, **a):
        if self.panne:
            raise HTTPException(503, 'moteur injoignable')
        if action == 'listes_comparer':
            return {'conforme': a['listes'] == self.signee, 'n': self.n}
        if a['avant'] != self.signee:
            raise HTTPException(409, 'différents')
        self.signee, self.n = a['listes'], self.n + 1
        return {'n': self.n}


@pytest.fixture
def enr(app):
    e = listes.Enregistreur(app, MoteurFactice(listes.de(app.config)))
    arret = threading.Event()
    f = e.demarrer(arret)
    yield e
    arret.set()
    e.reveil.set()
    f.join(5)


def changer(app, **options):
    cfg, sec = app.copie()
    cfg.options = cf.Options(**options)
    app.enregistrer(cfg, sec, 'adm', 'config.options')


def test_changement_signe_tout_de_suite(app, enr):
    changer(app, request_log_days=30)
    assert enr.moteur.n == 2 and enr.moteur.signee['options']['request_log_days'] == 30


def test_changement_refuse_si_le_moteur_ne_repond_pas(app, enr):
    enr.moteur.panne = True
    with pytest.raises(cf.ConfigError):
        changer(app, request_log_days=30)
    assert app.config.options.request_log_days != 30


def test_base_modifiee_hors_de_l_interface(app):
    """Au démarrage : ni corrigée, ni signée ; aucun changement accepté tant qu'une personne n'a pas choisi."""
    signee = listes.de(app.config)
    signee['bmcs'][0]['vm']['name'] = 'autre'
    m = MoteurFactice(signee)
    e, arret = listes.Enregistreur(app, m), threading.Event()
    f = e.demarrer(arret)
    try:
        with pytest.raises(cf.ConfigError):
            changer(app, request_log_days=30)
        assert m.n == 1 and m.signee == signee
    finally:
        arret.set()
        e.reveil.set()
        f.join(5)


def test_aucun_secret_transmis(app):
    t = json.dumps(listes.de(app.config))
    assert 'calvin' not in t and 'secret-vc' not in t and 'PRIVATE' not in t


def test_remettre(app):
    v = listes.de(app.config)
    cfg, sec = app.copie()
    cfg.bmcs[0].vm.name = 'pirate'
    cfg.options = cf.Options(request_log_days=99)
    app.enregistrer(cfg, sec, 'x', 'x')
    r = listes.remettre(app, v)
    assert listes.de(app.config) == v and len(r['ecarts']) == 2 and r['manquants'] == []
    assert listes.remettre(app, v) == {'ecarts': [], 'manquants': []}


def test_remettre_retire_le_surplus_et_ne_recree_rien(app):
    entier = listes.de(app.config)
    une = {**entier, 'bmcs': entier['bmcs'][:1]}
    r = listes.remettre(app, une)
    retiree = entier['bmcs'][1]['id']
    assert r['ecarts'] == [f'{retiree} retiré'] and [b.id for b in app.config.bmcs] == [une['bmcs'][0]['id']]
    r = listes.remettre(app, entier)
    assert r['manquants'] == [retiree] and len(app.config.bmcs) == 1


def test_compte_de_bmc_sans_mot_de_passe_dit(app):
    v = listes.de(app.config)
    v['bmcs'][0]['accounts'].append({'slot': 9, 'username': 'ancien', 'role': 'Operator', 'enabled': True, 'ipmi': True})
    assert listes.remettre(app, v)['manquants'] == [f'{v["bmcs"][0]["id"]}/ancien']


def test_commandes_du_moteur_root(app, monkeypatch, capsys):
    monkeypatch.setenv('KBMC_DATA', app.dossier)
    assert ctl.main(['listes']) == 0
    v = json.loads(capsys.readouterr().out)
    assert v == listes.de(app.config)
    v['options']['request_log_days'] = 5
    monkeypatch.setattr(sys, 'stdin', io.StringIO(json.dumps(v)))
    assert ctl.main(['listes-remettre']) == 0
    assert json.loads(capsys.readouterr().out)['ecarts'] == ['options remis']
    assert ctl.main(['listes']) == 0 and json.loads(capsys.readouterr().out) == v
