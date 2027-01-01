# SPDX-License-Identifier: AGPL-3.0-or-later
"""BMC simulées, hyperviseurs, réseau hors bande et options dans la configuration signée de l'appliance : côté service.

Chaque changement est transmis au moteur root, qui en fait une version signée (appliance/kbmc_socle/listes.py). Au démarrage, la base est
seulement comparée : différente, elle n'est ni corrigée ni signée ; l'écart est montré sur la page Système immuable, où une personne garde
l'état en service ou remet la version signée."""
from __future__ import annotations

import base64
import contextlib
import json
import logging
import os
import sqlite3
import sys
import threading
import urllib.request

from fastapi import HTTPException
from ksocle.appliance.page import Moteur, refus

from . import configfile as cf, store

log = logging.getLogger('kbmc.listes')
PERIODE = 300
MOTIF = 'BMC ou hyperviseurs changés dans l\'interface'


def _differe() -> HTTPException:
    return refus(409, 'BMC ou hyperviseurs différents de la configuration signée : sur la page Système immuable, les garder ou remettre la '
                 'version signée, puis recommencer', 'BMCs or hypervisors differ from the signed configuration: on the Immutable system '
                 'page, keep them or restore the signed version, then try again')


def de(cfg: cf.KbmcConfig) -> dict:
    """Ce qui est signé d'une configuration, sans secret ; tous les champs présents, listes triées : une seule écriture par état."""
    d = cfg.model_dump(mode='json', include={'bmcs', 'hypervisors', 'network', 'options'})
    return {'bmcs': sorted(d['bmcs'], key=lambda x: x['id']), 'hypervisors': sorted(d['hypervisors'], key=lambda x: x['id']),
            'oob': d['network']['oob'], 'options': d['options']}


def avec(cfg: cf.KbmcConfig, v: dict) -> cf.KbmcConfig:
    d = cf.to_dict(cfg)
    return cf.validate({**d, 'bmcs': v['bmcs'], 'hypervisors': v['hypervisors'], 'options': v['options'],
                        'network': {**(d.get('network') or {}), 'oob': v['oob']}})


def remettre(app, v: dict) -> dict:
    """Listes d'une version signée remises dans la base (choix d'une personne) : entrée en trop retirée, modifiée remise. Entrée absente :
    jamais recréée, son mot de passe n'est pas dans la version signée ; une BMC dont l'hyperviseur manque non plus."""
    cfg, sec = app.copie()
    ici = de(cfg)
    voulu, manquants = {**v}, []
    presents = {h['id'] for h in ici['hypervisors']}
    voulu['hypervisors'] = [h for h in v['hypervisors'] if h['id'] in presents]
    manquants += [h['id'] for h in v['hypervisors'] if h['id'] not in presents]
    bmcs = {b['id'] for b in ici['bmcs']}
    voulu['bmcs'] = [b for b in v['bmcs'] if b['id'] in bmcs and b['vm']['hypervisor'] in presents]
    manquants += [b['id'] for b in v['bmcs'] if b not in voulu['bmcs']]
    # compte de BMC remis par la version signée, sans mot de passe dans le coffre
    manquants += [f'{b["id"]}/{c["username"]}' for b in voulu['bmcs'] for c in b['accounts']
                  if c['username'] not in sec.bmc_passwords.get(b['id'], {})]
    ecarts = []
    for nom in ('hypervisors', 'bmcs'):
        avant, apres = {x['id']: x for x in ici[nom]}, {x['id']: x for x in voulu[nom]}
        ecarts += [f'{i} retiré' for i in sorted(avant.keys() - apres.keys())] + [f'{i} remis' for i, x in apres.items() if avant[i] != x]
    ecarts += [f'{n} remis' for n in ('oob', 'options') if ici[n] != voulu[n]]
    if ecarts:
        app.enregistrer(avec(cfg, voulu), sec, 'socle', 'socle.config.reappliquee', {'ecarts': ecarts})
    return {'ecarts': ecarts, 'manquants': manquants}


# ------------------------------------------------------------------------------------------- commandes du moteur root (compte du service)
def lire(dossier: str) -> dict:
    """Listes de la base, lue sans l'écrire ; base absente (premier démarrage) : configuration de départ."""
    base = os.path.join(dossier, 'kbmc.sqlite')
    if not os.path.exists(base):
        return de(cf.KbmcConfig())
    with contextlib.closing(sqlite3.connect(f'file:{base}?mode=ro', uri=True, timeout=10)) as c:
        try:
            r = c.execute("SELECT valeur FROM kv WHERE cle='config'").fetchone()
        except sqlite3.OperationalError as e:
            if 'no such table' not in str(e):
                raise
            r = None                                     # base créée, service jamais allé au bout
    return de(cf.validate(json.loads(r[0])) if r else cf.KbmcConfig())


def initiale(dossier: str, e: dict) -> dict:
    """Première mise en service : BMC, hyperviseurs, réseau hors bande, options et leurs secrets pris dans un fichier kbmc-config donné au
    déploiement. Réseau, comptes et accès du fichier ne sont pas repris : ceux de l'appliance viennent de ses propres réglages."""
    from .engine import Appliance
    if e.get('config'):
        t = base64.b64decode(''.join(e['config'].split()), validate=True).decode('utf-8')
    else:
        if not e['config_url'].startswith('https://'):
            raise cf.ConfigError('URL du fichier de configuration : https:// attendu')
        with urllib.request.urlopen(e['config_url'], timeout=30) as r:      # noqa: S310 - https seulement, donnée par l'administrateur
            t = r.read((8 << 20) + 1)
        if len(t) > 8 << 20:
            raise cf.ConfigError('fichier de configuration : plus de 8 Mio')
        t = t.decode('utf-8')
    lu = cf.load(t)
    app = Appliance(dossier)
    cfg, sec = app.copie()
    if lu.secrets is not None:
        s = cf.decrypt_secrets(lu.secrets, e.get('passphrase') or None)
        sec.bmc_passwords, sec.hypervisor_passwords = s.bmc_passwords, s.hypervisor_passwords
    app.enregistrer(avec(cfg, de(lu)), sec, 'deploiement', 'config.premier_demarrage', {'bmcs': len(lu.bmcs)})
    return de(app.config)


def commande(nom: str) -> int:
    dossier = os.environ.get('KBMC_DATA', '/var/lib/kbmc/data')
    if nom == 'listes':
        r = lire(dossier)
    elif nom == 'config-initiale':
        r = initiale(dossier, json.loads(sys.stdin.read()))
    else:
        from .engine import Appliance
        v = json.loads(sys.stdin.read())
        r = remettre(Appliance(dossier), v)
    print(json.dumps(r, ensure_ascii=False))
    return 0


# ------------------------------------------------------------------------------------------- service
class Enregistreur:
    """`connues` : dernières listes conformes à la version signée ; None tant que la base en diffère ou n'a pas pu être comparée."""

    def __init__(self, app, moteur: Moteur):
        self.app, self.moteur = app, moteur
        self.connues: dict | None = None
        self.verrou = threading.RLock()
        self.reveil = threading.Event()
        self.fil: threading.Thread | None = None

    def comparer(self) -> bool:
        with self.verrou:
            ici = de(self.app.config)
            self.connues = ici if self.moteur.appeler('listes_comparer', listes=ici).get('conforme') else None
            return self.connues is not None

    def enregistrer(self, motif: str, auteur: str = 'kbmc') -> dict:
        """Version signée des listes courantes ; HTTPException si le moteur refuse ou ne répond pas."""
        with self.verrou:
            ici = de(self.app.config)
            if self.connues is None and not self.comparer():
                raise _differe()
            if ici == self.connues:
                return {'inchange': True}
            r = self.moteur.appeler('listes_enregistrer', avant=self.connues, listes=ici, motif=motif[:200], auteur=auteur[:64])
            self.connues = ici
        if not r.get('inchange'):
            store.audit(auteur, 'socle.config.version', str(r.get('n')), {'motif': motif[:200]})
        return r

    def gardien(self, ancien: cf.KbmcConfig, nouveau: cf.KbmcConfig) -> None:
        """Avant l'écriture en base : un changement qui ne pourrait pas être signé est refusé, pas gardé à moitié."""
        if de(ancien) == de(nouveau):
            return
        try:
            conforme = self.comparer()
        except HTTPException as e:
            raise cf.ConfigError(f'BMC et hyperviseurs non modifiés : {e.detail}') from None
        if not conforme:
            raise cf.ConfigError(str(_differe().detail))

    def signaler(self) -> None:
        """Après un changement : signé tout de suite, un redémarrage juste après ne perd rien ; sinon repris par le fil."""
        try:
            self.enregistrer(MOTIF)
        except HTTPException as e:
            log.warning('configuration signée non enregistrée : %s', e.detail)
            self.reveil.set()

    def tour(self) -> None:
        try:
            if self.connues is None:
                self.comparer()
            else:
                self.enregistrer(MOTIF)
        except HTTPException as e:
            if e.status_code == 409:                    # version signée changée sans le service (console, page) : relue au tour suivant
                self.connues = None
            log.warning('configuration signée : %s', e.detail)

    def boucle(self, arret: threading.Event) -> None:
        while not arret.is_set():
            self.reveil.wait(PERIODE if self.connues is not None else 15)
            self.reveil.clear()
            if arret.is_set():
                return
            try:
                self.tour()
            except Exception:  # noqa: BLE001 - base verrouillée… : le fil réessaie
                log.exception('configuration signée')

    def demarrer(self, arret: threading.Event) -> threading.Thread:
        """Démarrage du service : comparaison seulement, jamais une version."""
        self.tour()
        self.app.enregistreur = self             # restauration d'une sauvegarde : signée avant de répondre
        self.app.gardiens.append(self.gardien)
        self.app.ecouteurs.append(self.signaler)
        f = self.fil = threading.Thread(target=self.boucle, args=(arret,), daemon=True, name='kbmc-listes')
        f.start()
        return f
