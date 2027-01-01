# SPDX-License-Identifier: AGPL-3.0-or-later
"""Travaux en cours de kbmc, annoncés au moteur root de l'appliance (ksocle.appliance.travaux : annonce, pause pendant une mise en service).
Ce module n'ajoute que ce qui est propre à kbmc : les états qui durent tant qu'ils sont renouvelés (média monté, BMC en cours d'utilisation)
et un refus que Redfish, IPMI et les CLI des BMC savent rendre chacun à leur façon. Travaux et durées : travaux.json, lu aussi par le moteur root."""
from __future__ import annotations

import contextlib
import os
import threading
import time
from pathlib import Path

from ksocle.admin.messages import Refus
from ksocle.appliance import travaux as _commun

MESSAGE = 'mise en service d\'une mise à jour en cours : réessayer dans quelques minutes'
en_pause = _commun.en_pause
RESTAURATION = _commun.RESTAURATION               # jamais interrompue par un redémarrage ou une extinction, même forcés
_verrou = threading.Lock()
_tenus: dict[str, list] = {}             # clé → [travail, fin (monotonic)] : états qui durent, prolongés ou non


class EnPause(RuntimeError):
    """Refus clair (HTTP 503) pendant une mise en service."""

    def __init__(self):
        super().__init__(MESSAGE)


def demarrer(donnees: str) -> None:
    """À appeler une fois au démarrage du service : les restes d'un arrêt brutal sont effacés."""
    with _verrou:
        _tenus.clear()
    _commun.demarrer(Path(donnees), 'kbmc')


def ouvrir(nom: str, suite: bool = False) -> _commun.Travail:
    """Annonce un travail ; rend ce qui le termine. `suite` : prolonge un travail déjà accepté, jamais refusée."""
    try:
        return _commun.ouvrir(nom, suite)
    except Refus:
        raise EnPause() from None


@contextlib.contextmanager
def en_cours(nom: str, suite: bool = False):
    fermer = ouvrir(nom, suite)
    try:
        yield
    finally:
        fermer()


def maintenir(cle: str, nom: str, secondes: float, debut: float | None = None, suite: bool = False) -> None:
    """État qui dure (média monté, BMC en cours d'utilisation) : annoncé tant qu'il est renouvelé avant `secondes`. L'annonce
    garde la date du début : l'attente reste bornée même si l'état est renouvelé sans fin."""
    with _verrou:
        t = _tenus.get(cle)
        if t is None:
            t = [ouvrir(nom, suite), 0.0]
            if debut is not None and t[0]._fichier is not None:
                with contextlib.suppress(OSError):
                    os.utime(t[0]._fichier, (debut, debut))
            _tenus[cle] = t
        elif not suite and en_pause():           # refusé : rien n'est prolongé, un client qui réessaie ne retient pas la bascule
            raise EnPause()
        t[1] = max(t[1], time.monotonic() + secondes)


def relacher(cle: str) -> None:
    with _verrou:
        t = _tenus.pop(cle, None)
    if t:
        t[0]()


def expirer() -> None:
    """À appeler régulièrement : retire les états qui n'ont pas été renouvelés."""
    m = time.monotonic()
    with _verrou:
        finis = [_tenus.pop(c) for c in [c for c, t in _tenus.items() if t[1] < m]]
    for t in finis:
        t[0]()
