"""Machine vue du service, sans privilège : nom, état pour le paquet de support, adresse d'administration."""
from __future__ import annotations

import os
import platform
import socket
import subprocess
import time


def nom() -> str:
    """Nom de la machine, réglé par root (page Système immuable, console)."""
    return socket.gethostname()


def _lire(f: str) -> str:
    try:
        with open(f, encoding='utf-8') as h:
            return h.read()
    except OSError:
        return ''


def os_release() -> str:
    for l in _lire('/etc/os-release').splitlines():
        if l.startswith('PRETTY_NAME='):
            return l.split('=', 1)[1].strip().strip('"')
    return platform.platform()


def machine() -> dict:
    """Système, version, en service depuis, charge, mémoire, heure (synchronisée ou non)."""
    from . import VERSION
    up = _lire('/proc/uptime').split()
    mem = {}
    for l in _lire('/proc/meminfo').splitlines():
        k, _, v = l.partition(':')
        if k in ('MemTotal', 'MemAvailable'):
            mem[k] = int(v.split()[0]) * 1024
    return {'hostname': nom(), 'systeme': os_release(), 'noyau': platform.release(), 'version': VERSION,
            'depuis': time.time() - float(up[0]) if up else None,
            'charge': [float(x) for x in _lire('/proc/loadavg').split()[:3]] or None,
            'memoire': {'totale': mem.get('MemTotal'), 'disponible': mem.get('MemAvailable')},
            'heure': time.time(), 'synchronisee': os.path.exists('/run/systemd/timesync/synchronized')}


# ------------------------------------------------------------------------------------------ adresse d'administration
def ip(*args) -> subprocess.CompletedProcess:
    return subprocess.run(['ip', *args], capture_output=True, text=True, timeout=10)


def carte_admin() -> str:
    """Carte de l'administration : celle de la route par défaut, sinon la première."""
    p = ip('-o', 'route', 'show', 'default').stdout.split()
    if 'dev' in p:
        return p[p.index('dev') + 1]
    for ligne in ip('-o', 'link', 'show').stdout.splitlines():
        n = ligne.split(':')[1].strip().split('@')[0]
        if n.startswith(('en', 'eth')):
            return n
    return 'eth0'


def ip_admin(cfg) -> str | None:
    """Adresse de l'administration, jamais celle d'une BMC simulée posée sur la même carte."""
    dediees = {b.network.address.split('/')[0] for b in cfg.bmcs}
    for ligne in ip('-o', '-4', 'addr', 'show', 'dev', carte_admin(), 'scope', 'global').stdout.splitlines():
        v = ligne.split()[3].split('/')[0]
        if v not in dediees:
            return v
    return None
