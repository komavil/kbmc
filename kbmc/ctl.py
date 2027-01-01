# SPDX-License-Identifier: AGPL-3.0-or-later
"""Commandes lancées par le moteur root de l'appliance (ksocle.appliance) sous le compte du service : secours de l'administration
(ksocle.admin.ctl), et celles de kbmc, qui rendent une ligne JSON :

  listes            BMC, hyperviseurs, réseau hors bande et options de la base, sans secret
  listes-remettre   ceux d'une version signée (entrée standard) remis dans la base
  config-initiale   fichier kbmc-config donné au déploiement (entrée standard)"""
from __future__ import annotations

import os
import sys

from . import VERSION


def main(argv: list[str]) -> int:
    if argv[:1] in (['listes'], ['listes-remettre'], ['config-initiale']):
        os.umask(0o077)
        from . import listes
        return listes.commande(argv[0])
    from ksocle.admin.ctl import secours
    return secours('kbmc', '', base='kbmc.sqlite', donnees=os.environ.get('KBMC_DATA', '/var/lib/kbmc/data'), argv=argv, version=VERSION,
                   ouvrir=destination_configuration)


def destination_configuration():
    """Destination de la sauvegarde de l'application, pour la copie de la configuration signée."""
    import types

    from . import crypto, sauvegarde, store
    d = os.environ.get('KBMC_DATA', '/var/lib/kbmc/data')
    store.ouvrir(os.path.join(d, 'kbmc.sqlite'))           # pas engine.Appliance : elle reprendrait l'état des BMC d'un service qui tourne
    s = sauvegarde.Sauvegardes(types.SimpleNamespace(dossier=d, coffre=crypto.Coffre(os.path.join(d, 'master.key'))))
    return s.destination() if s.destination_reglee() else None


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
