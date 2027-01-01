"""Écoutes des BMC simulées : pour chacune, son IP dédiée (alias sur la carte hors bande), son serveur HTTPS (web + Redfish), son SSH
(racadm) et son IPMI. Elles suivent la configuration : toute modification (interface, API, fichier) est appliquée sans redémarrer le
service. L'administration est servie par uvicorn (kbmc/main.py, unité commune de ksocle.appliance).

Variables d'environnement :
  KBMC_DATA=/var/lib/kbmc/data     état (base, clés, cache de médias)
  KBMC_NO_ALIAS=0                  1 : ne pas poser les IP dédiées (elles existent déjà sur la machine)
  KBMC_DEV_PORTS=                  base de ports pour un poste de développement (HTTPS = base+n, SSH = base+100+n,
                                   IPMI = base+200+n) ; les BMC écoutent alors toutes sur KBMC_DEV_IP
  KBMC_ADMIN_BIND=                 ip:port de l'administration pour « python3 -m kbmc serve » (poste de développement)
"""
from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import logging
import os
import shutil
import subprocess
import threading
import time

import uvicorn

from . import bmcapp, configfile as cf, crypto, engine, ipmi, ports, restauration, sauvegarde, sshd, systeme, travaux
from ksocle import serveur
from ksocle.appliance.page import Moteur
from ksocle.appliance.sante import relancee

log = logging.getLogger('kbmc')


class Serveur(uvicorn.Server):
    """Serveur uvicorn sans gestion des signaux (plusieurs serveurs dans une même boucle)."""

    @contextlib.contextmanager
    def capture_signals(self):
        yield

    def install_signal_handlers(self):
        return


async def servir(srv: uvicorn.Server, quoi: str, service: 'Service'):
    """uvicorn termine par SystemExit quand l'écoute échoue : l'erreur reste propre à ce serveur."""
    try:
        await srv.serve()
    except SystemExit:
        service.erreur(quoi, f'écoute {srv.config.host}:{srv.config.port} impossible (adresse ou port occupé)')


_ip = systeme.ip


class Service:
    def __init__(self, dossier: str):
        self.dossier = dossier
        try:
            reprise = restauration.reprendre(dossier)
        except (OSError, ValueError) as x:
            log.error('restauration interrompue, état d\'avant non remis : %s', x)
            reprise = False
        self.app = engine.Appliance(dossier)
        self.boucle: asyncio.AbstractEventLoop | None = None
        self.ecoutes: dict[str, dict] = {}          # bmc → {https, ssh, ipmi, signature}
        self._obj: dict[str, dict] = {}
        self.erreurs: list[dict] = []
        self.ip_admin: str | None = None
        self.dev_ports = int(os.environ.get('KBMC_DEV_PORTS') or 0)
        self.dev_ip = os.environ.get('KBMC_DEV_IP', '127.0.0.1')
        self.sans_alias = os.environ.get('KBMC_NO_ALIAS') == '1' or bool(self.dev_ports)
        self._verrou = asyncio.Lock()
        self.arret = threading.Event()
        self.taches: list[asyncio.Task] = []
        self.moteur = Moteur(os.environ.get('KBMC_SOCLE_SOCK', ''))         # moteur root de l'appliance ; absent ailleurs
        self.socle = None                           # administration.Administration (kbmc/main.py)
        self.sauvegardes = sauvegarde.Sauvegardes(self.app, self)
        if reprise:
            self.erreur('sauvegarde', 'restauration interrompue : l\'état d\'avant est remis ; la recommencer')

    # ---------------------------------------------------------------- réseau
    def carte_admin(self) -> str:
        return systeme.carte_admin()

    def carte_oob(self) -> str:
        o = self.app.config.network.oob
        base = o.interface or self.carte_admin()
        if o.vlan:
            nom = f'{base}.{o.vlan}'[:15]
            if _ip('link', 'show', nom).returncode != 0:
                r = _ip('link', 'add', 'link', base, 'name', nom, 'type', 'vlan', 'id', str(o.vlan))
                if r.returncode != 0:
                    self.erreur('reseau', f'VLAN {o.vlan} : {r.stderr.strip()}')
            _ip('link', 'set', nom, 'up')
            return nom
        return base

    def reseau_bmc(self) -> ipaddress.IPv4Network | None:
        """Réseau proposé pour les IP dédiées : celui de la carte hors bande."""
        r = _ip('-o', '-4', 'addr', 'show', 'dev', self.carte_oob(), 'scope', 'global')
        for ligne in r.stdout.splitlines():
            return ipaddress.ip_interface(ligne.split()[3]).network
        if self.app.config.bmcs:
            return ipaddress.ip_interface(self.app.config.bmcs[0].network.address).network
        return None

    def poser_alias(self, adresse: str, n: int) -> None:
        if self.sans_alias:
            return
        carte = self.carte_oob()
        r = _ip('-o', '-4', 'addr', 'show', 'dev', carte)
        if f' {adresse} ' in r.stdout + ' ':
            return
        r = _ip('addr', 'add', adresse, 'dev', carte, 'label', f'{carte}:k{n}'[:15])
        if r.returncode != 0 and 'File exists' not in r.stderr:
            raise OSError(f'IP {adresse} : {r.stderr.strip()}')
        subprocess.run(['arping', '-c', '2', '-U', '-I', carte, adresse.split('/')[0]], capture_output=True,
                       timeout=10)

    def retirer_alias(self, adresse: str) -> None:
        if self.sans_alias:
            return
        _ip('addr', 'del', adresse, 'dev', self.carte_oob())

    def erreur(self, quoi: str, message: str):
        log.error('%s : %s', quoi, message)
        self.erreurs.append({'ts': time.time(), 'objet': quoi, 'message': message})
        self.erreurs = self.erreurs[-100:]

    # ---------------------------------------------------------------- écoutes des BMC
    def _ports(self, b, n: int) -> tuple[str, int, int, int]:
        if self.dev_ports:
            return self.dev_ip, self.dev_ports + n, self.dev_ports + 100 + n, self.dev_ports + 200 + n
        s = b.services
        return b.network.address.split('/')[0], s.https_port, s.ssh_port, s.ipmi_port

    def _signature(self, b) -> str:
        return b.model_dump_json(exclude={'accounts'}) + str(self.app.secrets.bmc_keys.get(b.id, ''))[:80] + \
            str(sorted((a.username, a.role, a.enabled, a.ipmi, self.app.secrets.bmc_passwords.get(b.id, {}).get(
                a.username, '')) for a in b.accounts))

    def ports_ouverts(self) -> tuple[set[int], set[int]]:
        """Ports TCP et UDP que le pare-feu de l'appliance doit laisser entrer (kbmc.ports.ports_ecoute)."""
        return ports.ports_ecoute(self.app.config, os.environ.get('KBMC_ADMIN_BIND', 'auto'))

    def regler_pare_feu(self) -> None:
        """Ensembles nftables ports_tcp, ports_udp et bmcs de la table inet filtre (appliance/nftables.conf)."""
        if self.dev_ports or self.sans_alias or not shutil.which('nft'):
            return
        tcp, udp = self.ports_ouverts()
        # le port 443 des autres adresses est redirigé vers l'administration, jamais celui des BMC
        ensembles = [('ports_tcp', tcp), ('ports_udp', udp), ('bmcs', {b.network.address.split('/')[0] for b in self.app.config.bmcs})]
        regles = ''.join(f'flush set inet filtre {n}\n' + (f'add element inet filtre {n} {{ {", ".join(map(str, sorted(v)))} }}\n' if v else '')
                         for n, v in ensembles)
        r = subprocess.run(['nft', '-f', '-'], input=regles, capture_output=True, text=True, timeout=10)
        if r.returncode != 0:
            self.erreur('pare-feu', r.stderr.strip() or 'nft')

    async def reconcilier(self):
        await asyncio.to_thread(self.regler_pare_feu)
        async with self._verrou:
            voulues = {b.id: b for b in self.app.config.bmcs}
            for bid in list(self._obj):
                b = voulues.get(bid)
                if b is None or self._obj[bid]['signature'] != self._signature(b):
                    await self.arreter_bmc(bid, retirer_ip=b is None or
                                           b.network.address != self._obj[bid]['adresse'])
            for n, (bid, b) in enumerate(voulues.items(), start=1):
                if bid not in self._obj:
                    await self.demarrer_bmc(b, n)

    async def demarrer_bmc(self, b, n: int):
        sim = self.app.bmc(b.id)
        hote, p_https, p_ssh, p_ipmi = self._ports(b, n)
        o = {'signature': self._signature(b), 'adresse': b.network.address, 'serveurs': [], 'ipmi': None,
             'ssh': None, 'taches': []}
        self._obj[b.id] = o
        e = {'ip': hote, 'https': None, 'ssh': None, 'ipmi': None}
        self.ecoutes[b.id] = e
        try:
            await asyncio.to_thread(self.poser_alias, b.network.address, n)
        except OSError as x:
            self.erreur(b.id, str(x))
            return
        try:
            cert, cle = await asyncio.to_thread(self.app.certificat, b.id)
            o['signature'] = self._signature(next(x for x in self.app.config.bmcs if x.id == b.id))
            tls = os.path.join(self.dossier, 'tls')
            os.makedirs(tls, mode=0o700, exist_ok=True)
            fc, fk = os.path.join(tls, f'{b.id}.crt'), os.path.join(tls, f'{b.id}.key')
            with open(fc, 'w') as f:
                f.write(cert)
            fd = os.open(fk, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, 'w') as f:
                f.write(cle)
            if b.services.https:
                cfg = uvicorn.Config(bmcapp.creer(sim), host=hote, port=p_https, ssl_certfile=fc, ssl_keyfile=fk,
                                     log_level='warning', access_log=False, proxy_headers=False,
                                     server_header=False, ws_max_size=16 << 20, timeout_keep_alive=30,
                                     ws='websockets')
                srv = Serveur(cfg)
                o['serveurs'].append(srv)
                o['taches'].append(asyncio.create_task(servir(srv, b.id, self)))
                e['https'] = p_https
        except Exception as x:  # noqa: BLE001 — une BMC en erreur ne doit pas arrêter les autres
            self.erreur(b.id, f'HTTPS : {x}')
        if b.services.ssh:
            try:
                o['ssh'] = await sshd.demarrer(sim, hote, p_ssh, self.dossier)
                e['ssh'] = p_ssh
            except OSError as x:
                self.erreur(b.id, f'SSH : {x}')
        if b.services.ipmi_lan:
            try:
                o['ipmi'] = await asyncio.to_thread(ipmi.BmcIpmi, sim, hote, p_ipmi)
                ipmi.demarrer_boucle()
                e['ipmi'] = p_ipmi
            except OSError as x:
                self.erreur(b.id, f'IPMI : {x}')
        log.info('BMC %s : %s https=%s ssh=%s ipmi=%s (VM %s)', b.id, hote, e['https'], e['ssh'], e['ipmi'], b.vm.name)

    async def arreter_bmc(self, bid: str, retirer_ip: bool = True):
        o = self._obj.pop(bid, None)
        self.ecoutes.pop(bid, None)
        if not o:
            return
        for s in o['serveurs']:
            s.should_exit = True
        for t in o['taches']:
            try:
                await asyncio.wait_for(t, 10)
            except (asyncio.TimeoutError, Exception):  # noqa: BLE001
                t.cancel()
        if o['ssh'] is not None:
            o['ssh'].close()
        if o['ipmi'] is not None:
            o['ipmi'].fermer()
        if retirer_ip:
            await asyncio.to_thread(self.retirer_alias, o['adresse'])
        log.info('BMC %s arrêtée', bid)

    def sur_changement(self):
        if self.boucle is not None:
            self.boucle.call_soon_threadsafe(lambda: asyncio.ensure_future(self.reconcilier()))

    async def surveiller_alias(self):
        """Les IP dédiées sont reposées si un redémarrage du réseau les a retirées ; adresse de l'administration relue."""
        while not self.arret.is_set():
            await asyncio.sleep(30)
            await asyncio.to_thread(self.relever_adresse)
            for n, b in enumerate(self.app.config.bmcs, start=1):
                if b.id in self._obj:
                    try:
                        await asyncio.to_thread(self.poser_alias, b.network.address, n)
                    except (OSError, subprocess.SubprocessError) as x:
                        self.erreur(b.id, str(x))

    async def surveiller_administration(self):
        """Chaque minute : copie de l'administration dans la configuration."""
        while not self.arret.is_set():
            await asyncio.sleep(60)
            try:
                await asyncio.to_thread(self.socle.miroir)
            except Exception:  # noqa: BLE001 — une erreur inattendue ne doit pas arrêter la surveillance
                log.exception('copie de l\'administration')

    async def surveiller_sauvegarde(self):
        """Sauvegarde planifiée de l'application : échéance contrôlée toutes les 30 s (sans rattrapage multiple)."""
        while not self.arret.is_set():
            await asyncio.sleep(30)
            try:
                await asyncio.to_thread(self.sauvegardes.tick)
            except Exception:  # noqa: BLE001 — une erreur inattendue ne doit pas arrêter le planificateur
                log.exception('sauvegarde planifiée')

    # ---------------------------------------------------------------- démarrage
    def adresse_libre(self, _ancien, nouveau: cf.KbmcConfig) -> None:
        """Contrôle avant l'écriture (engine.Appliance.gardiens) : l'adresse de l'administration n'est jamais donnée à une BMC."""
        if self.ip_admin and any(b.network.address.split('/')[0] == self.ip_admin for b in nouveau.bmcs):
            raise cf.ConfigError(f'IP {self.ip_admin} déjà utilisée par l\'administration de l\'appliance')

    def relever_adresse(self) -> None:
        """Adresse de l'administration, aussi quand le DHCP ne la donne qu'après le démarrage ou la change."""
        try:
            ip = systeme.ip_admin(self.app.config)
        except (OSError, subprocess.SubprocessError) as x:
            log.warning('adresse de l\'administration : %s', x)
            return
        self.ip_admin, self.app.ip_admin = ip, ip or ''         # lien « À propos » du bandeau des BMC

    async def ouvrir(self):
        """Avant l'administration : surveillance des BMC et adresse de la machine."""
        self.boucle = asyncio.get_running_loop()
        travaux.demarrer(self.dossier)
        self.app.ecouteurs.append(self.sur_changement)
        self.app.demarrer_surveillance(self.arret)
        self.app.gardiens.append(self.adresse_libre)
        await asyncio.to_thread(self.relever_adresse)

    async def demarrer(self):
        """Écoutes des BMC et tâches de fond, suivies par la route de santé."""
        await self.reconcilier()
        s = self.socle
        self.taches = [asyncio.create_task(x) for x in (
            self.surveiller_alias(), self.surveiller_sauvegarde(), self.surveiller_administration(), relancee(s.alertes.boucle),
            relancee(s.securite.boucle), relancee(s.coupure.boucle))]

    async def arreter(self):
        self.arret.set()
        for t in self.taches:
            t.cancel()
        for bid in list(self._obj):
            await self.arreter_bmc(bid, retirer_ip=True)


def lancer():
    """Poste de développement : administration sur KBMC_ADMIN_BIND avec un certificat autosigné. L'appliance lance kbmc.main:app."""
    dossier = os.environ.setdefault('KBMC_DATA', os.path.expanduser('~/.local/kbmc/dev'))
    hote, _, port = os.environ.get('KBMC_ADMIN_BIND', '127.0.0.1:8445').rpartition(':')
    os.makedirs(os.path.join(dossier, 'dev'), mode=0o700, exist_ok=True)
    fc, fk = (os.path.join(dossier, 'dev', f'admin.{x}') for x in ('crt', 'key'))
    if not os.path.exists(fk):
        cert, cle = crypto.certificat_autosigne(hote, hote)
        for f, t in ((fc, cert), (fk, cle)):
            with os.fdopen(os.open(f, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w') as h:
                h.write(t)
    serveur.lancer('kbmc.main:app', host=hote, port=int(port), ssl_certfile=fc, ssl_keyfile=fk, server_header=False, proxy_headers=False)
