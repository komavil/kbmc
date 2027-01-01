# SPDX-License-Identifier: AGPL-3.0-or-later
"""Restauration coupée ou en erreur : l'état d'avant revient en entier. Sur l'appliance (signature, scellement) : appliance/tests/test_kbmc_service.py."""
import os
import types
from pathlib import Path

import pytest

from kbmc import appbackup as ab, configfile as cf, engine, restauration, sauvegarde, server

PHRASE = 'phrase de passe des tests'


# ------------------------------------------------------------------------------------------------ restauration coupée
class Coupure(BaseException):
    """Courant coupé : rien de ce qui suit n'est exécuté."""


def _etat(A):
    return (cf.to_dict(A.config), A.secrets.model_dump(mode='json'), Path(A.dossier, 'master.key').read_bytes(),
            {str(p.relative_to(A.dossier)): p.read_bytes() for d in restauration.DOSSIERS for p in Path(A.dossier, d).glob('*')})


@pytest.fixture
def paire(app, tmp_path):
    """Sauvegarde d'une machine, à restaurer sur une autre : clé maîtresse différente."""
    (Path(app.dossier) / 'tls').mkdir(exist_ok=True)
    (Path(app.dossier) / 'tls' / 'srv-01.crt').write_text('source')
    S = sauvegarde.Sauvegardes(app)
    S.poser_reglages(ab.reglages_defaut(), phrase=PHRASE)
    info = S.lancer('test', envoyer=False)
    assert info['ok'], info
    f = Path(app.dossier, 'appbackup', info['fichier'])
    B = engine.Appliance(str(tmp_path / 'b'))
    c, s = B.copie()
    c.options.request_log_days = 77
    s.smtp_password = 'secret-b'
    B.enregistrer(c, s, 'test', 'x')
    (Path(B.dossier) / 'tls').mkdir(exist_ok=True)
    (Path(B.dossier) / 'tls' / 'srv-01.crt').write_text('cible')
    (Path(B.dossier) / 'tls' / 'seul.key').write_text('cible')
    return str(f), B


@pytest.mark.parametrize('ou', ['cle', 'base', 'fin'])
def test_restauration_coupee_l_etat_d_avant_revient(paire, monkeypatch, ou):
    f, B = paire
    avant = _etat(B)
    with monkeypatch.context() as p:
        def coupe(*a, **k):
            raise Coupure
        if ou == 'cle':
            vrai = restauration.copier
            p.setattr(restauration, 'copier', lambda s, d, mode=0o600: vrai(s, d, mode) if restauration.AVANT in d or d.endswith('master.key') else coupe())
        elif ou == 'base':
            p.setattr(ab, 'remplacer_sqlite', coupe)
        else:
            p.setattr(restauration, 'valider', coupe)
        p.setattr(restauration, 'reprendre', lambda d: False)                 # machine éteinte : personne ne répare
        with pytest.raises(Coupure):
            sauvegarde.Sauvegardes(B).restaurer(f, PHRASE)
    assert Path(B.dossier, 'master.key').read_bytes() != avant[2]
    assert restauration.en_attente(B.dossier)
    s = server.Service(B.dossier)                                              # démarrage suivant du service
    assert _etat(s.app) == avant and not restauration.en_attente(B.dossier) and 'restauration interrompue' in s.erreurs[0]['message']
    assert restauration.reprendre(B.dossier) is False


def test_restauration_en_erreur_remise_tout_de_suite(paire, monkeypatch):
    f, B = paire
    avant, vus = _etat(B), []
    service = types.SimpleNamespace(sur_changement=lambda: vus.append(1))
    vrai = ab.remplacer_sqlite

    def pleine(src, dst):
        monkeypatch.setattr(ab, 'remplacer_sqlite', vrai)
        raise OSError(28, 'No space left on device')
    monkeypatch.setattr(ab, 'remplacer_sqlite', pleine)
    with pytest.raises(OSError):
        sauvegarde.Sauvegardes(B, service).restaurer(f, PHRASE)
    assert _etat(B) == avant and vus and B.config.options.request_log_days == 77
    sauvegarde.Sauvegardes(B).restaurer(f, PHRASE)
    assert B.config.options.request_log_days != 77 and Path(B.dossier, 'tls', 'srv-01.crt').read_text() == 'source'
    assert not Path(B.dossier, 'tls', 'seul.key').exists() and not any(restauration.AVANT in n for n in os.listdir(B.dossier))


