# SPDX-License-Identifier: AGPL-3.0-or-later
"""Accès scellés de kbmc (ksocle.admin.scelles), côté service. Sur l'appliance, la copie des accès qui fait foi est sur le disque
système : un accès changé sur le disque de données machine éteinte est remis au démarrage et signalé. Propre à kbmc : les mots de passe
des BMC simulées (genre « bmc »), qui pilotent de vraies VM."""
from __future__ import annotations

import contextlib
import os
import sqlite3

from ksocle import sceau

garde = None                             # ksocle.admin.scelles.GardeAdmin du service (kbmc/administration.py)


def assainir_socle(chemin: str):
    """Service de l'appliance, avant toute ouverture de la base : déclencheurs, vues et fausses tables retirés."""
    if os.environ.get('KBMC_SCEAU_SOCK'):
        from ksocle.admin import assainir_au_demarrage
        assainir_au_demarrage('kbmc', chemin)


def assainir(c: sqlite3.Connection):
    """Même contrôle pour la table des réglages de kbmc."""
    if os.environ.get('KBMC_SCEAU_SOCK'):
        from ksocle.admin.scelles import tables

        from . import store
        creation = next(s.strip() for s in store.SCHEMA.split(';\n') if ' kv(' in s)
        kv = sceau.Table('kv', 'cle', ('valeur',), creation, retenir=lambda cle: False)
        sceau.assainir(c, [kv, *tables().values()])


def marquer():
    if garde is not None:
        garde.marquer()


def bmc_ouvertes() -> bool:
    """Aucune connexion à une BMC simulée tant que les mots de passe n'ont pas été comparés à la copie."""
    if garde is not None and garde.etat == 'attente':
        garde.reessayer()
    return garde is None or garde.etat != 'attente'


def sceller():
    """Changement fait hors de l'interface d'administration (compte d'une BMC changé par Redfish) : scellé tout de suite."""
    if garde is not None:
        garde.valider()


def sceller_restauration() -> str | None:
    """Sauvegarde restaurée : ses accès deviennent ceux que la machine garde. Rend l'erreur si la copie n'a pas pu être écrite."""
    if garde is None:
        return None
    try:
        garde.adopter()
        return None
    except Exception as e:  # noqa: BLE001 - rapporté à l'administrateur
        with contextlib.suppress(Exception):
            garde.alerter('acces-restauration', 'danger', f'ceux d\'avant la restauration sont gardés ({e}).',
                          f'those from before the restore are kept ({e}).')
        return str(e)[:300]
