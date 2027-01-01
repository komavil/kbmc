# SPDX-License-Identifier: AGPL-3.0-or-later
"""Module du service (`uvicorn kbmc.main:app`, unité commune de ksocle.appliance). uvicorn sert l'administration ; les écoutes des BMC
simulées, chacune sur son adresse, vivent dans la même boucle, de l'ouverture à l'arrêt de l'application."""
from __future__ import annotations

import asyncio
import contextlib
import logging
import os

from . import admin, listes
from .administration import Administration
from .server import Service

logging.basicConfig(level=os.environ.get('KBMC_LOG', 'INFO'), format='%(levelname)s %(name)s %(message)s')
logging.getLogger('asyncssh').setLevel(logging.WARNING)

service = Service(os.environ.get('KBMC_DATA', '/var/lib/kbmc/data'))
# comptes, accès, audit : comparés à la copie du disque système avant toute connexion
socle = service.socle = Administration(service.app, service)
app = admin.creer(service.app, service, socle)


@contextlib.asynccontextmanager
async def vie(_app):
    await service.ouvrir()
    if service.moteur.chemin:                # configuration signée : comparée avant qu'une BMC ne réponde, jamais écrite au démarrage
        await asyncio.to_thread(listes.Enregistreur(service.app, service.moteur).demarrer, service.arret)
    socle.journaux.demarrer()                # paquet de support et syslog distant
    try:
        await service.demarrer()
        # tâches et fils sans fin, suivis par la route de santé
        app.state.taches = service.taches
        app.state.fils = [f for f in (service.app.surveillance, getattr(service.app.enregistreur, 'fil', None)) if f is not None]
        yield
    finally:
        await service.arreter()

app.router.lifespan_context = vie
