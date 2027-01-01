# SPDX-License-Identifier: AGPL-3.0-or-later
"""Appliance immuable kbmc : ce qui lui est propre. Le moteur root (configuration signée, premier démarrage, page « Système
immuable », mises en service, console) est commun : ksocle.appliance, jamais recopié ici.

Propre à kbmc : BMC simulées, hyperviseurs, réseau hors bande et options, sans aucun secret, dans la configuration signée
(listes.py), et l'adresse d'administration où s'ouvre le SSH de l'accès système : les BMC servent le leur sur le port 22 de leurs adresses."""
import json
import os

from ksocle.appliance import Travail, declarer

NOM = 'kbmc'
ICI = os.path.dirname(os.path.abspath(__file__))


def _travaux() -> dict:
    """Une seule table pour le moteur root et le service : posée à côté de ce fichier par la construction, prise dans les sources ailleurs."""
    for p in (os.path.join(ICI, 'travaux.json'), os.path.join(ICI, '..', '..', 'kbmc', 'travaux.json')):
        if os.path.isfile(p):
            with open(p, encoding='utf-8') as f:
                return {n: Travail(**t) for n, t in json.load(f).items()}
    raise FileNotFoundError('travaux.json')


def _format():
    from .listes import FormatKbmc
    return FormatKbmc(NOM)


def _op(action: str, a: dict, confirmer):
    from . import listes
    return listes.op(action, a, confirmer)


def _ctl(commande: str, args: list) -> int | None:
    from . import listes
    return listes.ctl(commande, args)


def _deploiement(proprietes: dict, adresse: str | None) -> None:
    from . import listes
    listes.configuration_initiale(proprietes)


declarer(
    nom=NOM, uid=950, depot='komavil/kbmc', paquet='kbmc', var_donnees='KBMC_DATA',
    travaux=_travaux(), format=_format, ctl=_ctl,
    actions=('listes_comparer', 'listes_enregistrer', 'certificat_reprendre'), op=_op, deploiement=_deploiement,
    # BMC, hyperviseurs et options vivent avec les données : gardés par une réinitialisation des réglages
    setup_plus=(
        {'cle': 'config', 'motif': r'^[A-Za-z0-9+/=\s]{1,4000000}$', 'secret': False},
        {'cle': 'config_url', 'motif': r'^https://[^\s\x00-\x1f]{1,2040}$', 'secret': False},
        {'cle': 'passphrase', 'motif': r'^[^\x00-\x1f]{1,1024}$', 'secret': True}),
    assouplir={
        'CapabilityBoundingSet': ('CAP_NET_BIND_SERVICE CAP_NET_ADMIN CAP_NET_RAW',
                                  'BMC simulées : ports 443, 22 et 623 sur leurs adresses, adresses posées sur la carte, annonce ARP'),
        'AmbientCapabilities': ('CAP_NET_BIND_SERVICE CAP_NET_ADMIN CAP_NET_RAW', 'mêmes raisons, pour ip, nft et arping lancés par le service'),
        'RestrictAddressFamilies': ('AF_INET AF_INET6 AF_UNIX AF_NETLINK AF_PACKET', 'ip et nft (netlink), arping (paquets ARP)'),
        'ExecPaths': ('/usr/bin/python3 /usr/bin/python3.13 /usr/bin/env /usr/bin/dpkg-query /usr/bin/ip /usr/sbin/ip /usr/sbin/nft /usr/bin/arping /usr/sbin/arping '
                      '/usr/bin/ss /usr/bin/nfs-cp /usr/bin/smbclient /usr/bin/ssh /usr/bin/sftp /usr/bin/sshpass /usr/bin/ssh-keyscan /usr/lib /lib -/lib64',
                      'adresses et pare-feu des BMC, relevé des ports, sauvegarde de l\'application (SMB, NFS, SFTP) ; env : commandes du moteur root '
                      'sous le compte du service')})
