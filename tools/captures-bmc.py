#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Captures des BMC simulées pour la page d'accueil du dépôt (docs/screenshots/), sans appliance ni hyperviseur : BMC servie sur
127.0.0.1 devant l'hyperviseur factice des tests, adresses de documentation, anglais, thème sombre.

Usage : ~/.local/kbmc/venv/bin/python tools/captures-bmc.py [dossier de sortie]"""
import os
import pathlib
import socket
import sys
import tempfile
import threading
import time

RACINE = pathlib.Path(__file__).resolve().parents[1]
sys.path[:0] = [str(RACINE), str(RACINE / 'tests')]
import conftest  # noqa: E402
import uvicorn  # noqa: E402
from playwright.sync_api import sync_playwright  # noqa: E402

from kbmc import bmcapp  # noqa: E402

SORTIE = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else RACINE / 'docs' / 'screenshots'
VUES = (('idrac9', 'idrac9-dashboard-dark-en'), ('xcc2', 'xcc2-home-dark-en'))


def main():
    a = next(conftest.app.__wrapped__(pathlib.Path(tempfile.mkdtemp())))
    fab = conftest.persona_client.__wrapped__(a)
    with sync_playwright() as p:
        nav = p.chromium.launch()
        for solution, nom in VUES:
            sim, _ = fab(solution)
            s = socket.create_server(('127.0.0.1', 0))
            srv = uvicorn.Server(uvicorn.Config(bmcapp.creer(sim), log_level='warning'))
            threading.Thread(target=srv.run, kwargs={'sockets': [s]}, daemon=True).start()
            while not srv.started:
                time.sleep(0.05)
            page = nav.new_context(viewport={'width': 1440, 'height': 900}, locale='en-US', color_scheme='dark').new_page()
            page.on('pageerror', lambda e: sys.exit(f'JavaScript : {e}'))
            page.goto(f'http://127.0.0.1:{s.getsockname()[1]}/')
            page.wait_for_selector('input[type=password]')
            compte = a.secrets.bmc_passwords[sim.id] if hasattr(a, 'secrets') else a.copie()[1].bmc_passwords[sim.id]
            page.locator('input:not([type=password]):visible').first.fill(next(iter(compte)))
            page.locator('input[type=password]').fill(next(iter(compte.values())))
            page.keyboard.press('Enter')
            page.wait_for_selector('input[type=password]', state='detached')
            page.wait_for_load_state('networkidle')
            page.wait_for_timeout(1200)
            page.screenshot(path=SORTIE / f'{nom}.png')
        nav.close()


if __name__ == '__main__':
    main()
    os._exit(0)
