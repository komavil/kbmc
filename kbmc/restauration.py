# SPDX-License-Identifier: AGPL-3.0-or-later
"""Restauration d'une sauvegarde sans état à moitié écrit. La clé maîtresse, la base et les certificats sont plusieurs fichiers :
une coupure entre deux laisserait une base que la clé ne déchiffre plus, et un service qui ne démarre pas.

L'état en place est donc copié dans <données>/restauration-avant avant d'être touché. Tout est écrit : la copie est retirée
(`valider`). Erreur ou coupure : `reprendre` remet l'état d'avant, tout de suite ou au démarrage suivant, sous le compte du
service et avant toute ouverture de la base. Le renommage du dossier, une seule opération du disque, fait foi dans les deux sens."""
from __future__ import annotations

import contextlib
import os
import shutil
import stat

BASE = 'kbmc.sqlite'
FICHIERS = ('master.key',)
DOSSIERS = ('tls', 'ssh', 'secrets')
PROPRES = ('session.key', 'enroll-code')         # secrets/ : propres à la machine, ni sauvegardés ni effacés
AVANT = 'restauration-avant'


def _synchroniser(chemin: str):
    fd = os.open(chemin, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def copier(src: str, dst: str, mode: int = 0o600):
    """Copie remplacée d'un coup et rendue durable ; le fichier lu est ordinaire, jamais un lien."""
    tmp = dst + '.restauration'
    with contextlib.suppress(FileNotFoundError):
        os.unlink(tmp)
    s = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(s, 'rb') as e:
        if not stat.S_ISREG(os.fstat(e.fileno()).st_mode):
            raise OSError(f'{os.path.basename(src)} : fichier ordinaire attendu')
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode), 'wb') as f:
            os.fchmod(f.fileno(), mode)
            shutil.copyfileobj(e, f, 1 << 20)
            f.flush()
            os.fsync(f.fileno())
    os.replace(tmp, dst)


def poser(source: str, donnees: str):
    """Fichiers de `source` à la place de ceux de l'état, la base exceptée ; ce que `source` n'a pas est retiré."""
    for f in FICHIERS:
        if os.path.isfile(os.path.join(source, f)):
            copier(os.path.join(source, f), os.path.join(donnees, f))
    for sd in DOSSIERS:
        src, cible = os.path.join(source, sd), os.path.join(donnees, sd)
        os.makedirs(cible, mode=0o700, exist_ok=True)
        noms = [n for n in os.listdir(src) if n not in PROPRES] if os.path.isdir(src) else []
        for n in os.listdir(cible):
            p = os.path.join(cible, n)
            if n not in noms and (os.path.isfile(p) or os.path.islink(p)) and not (sd == 'secrets' and n in PROPRES):
                os.unlink(p)
        for n in noms:
            copier(os.path.join(src, n), os.path.join(cible, n), 0o644 if n.endswith(('.crt', '.pub')) else 0o600)
        _synchroniser(cible)
    _synchroniser(donnees)


def garder(donnees: str):
    """Copie de l'état en place ; erreur (disque plein…) : rien n'est encore touché."""
    from . import appbackup as ab
    avant = os.path.join(donnees, AVANT)
    prep = avant + '.partiel'
    for d in (prep, avant + '.fini'):
        shutil.rmtree(d, ignore_errors=True)
    os.makedirs(prep, mode=0o700)
    try:
        for f in FICHIERS:
            if os.path.isfile(os.path.join(donnees, f)):
                copier(os.path.join(donnees, f), os.path.join(prep, f))
        for sd in DOSSIERS:
            src, dst = os.path.join(donnees, sd), os.path.join(prep, sd)
            os.makedirs(dst, mode=0o700)
            for n in os.listdir(src) if os.path.isdir(src) else ():
                p = os.path.join(src, n)
                if n not in PROPRES and os.path.isfile(p) and not os.path.islink(p):
                    copier(p, os.path.join(dst, n))
            _synchroniser(dst)
        ab.copier_sqlite(os.path.join(donnees, BASE), os.path.join(prep, BASE))
        _synchroniser(os.path.join(prep, BASE))
        _synchroniser(prep)
        os.rename(prep, avant)
        _synchroniser(donnees)
    except BaseException:
        shutil.rmtree(prep, ignore_errors=True)
        raise


def en_attente(donnees: str) -> bool:
    return os.path.lexists(os.path.join(donnees, AVANT))


def valider(donnees: str):
    """Nouvel état complet : la copie de l'ancien ne sera plus reprise."""
    avant = os.path.join(donnees, AVANT)
    os.rename(avant, avant + '.fini')
    _synchroniser(donnees)
    shutil.rmtree(avant + '.fini', ignore_errors=True)


def reprendre(donnees: str) -> bool:
    """État d'avant une restauration interrompue remis en place ; vrai s'il y en avait une. Peut être coupé et recommencé."""
    from . import appbackup as ab
    avant = os.path.join(donnees, AVANT)
    if not en_attente(donnees):
        for reste in ('.partiel', '.fini'):
            shutil.rmtree(avant + reste, ignore_errors=True)
        return False
    if not stat.S_ISDIR(os.lstat(avant).st_mode):
        os.unlink(avant)
        return False
    poser(avant, donnees)
    ab.remplacer_sqlite(os.path.join(avant, BASE), os.path.join(donnees, BASE))
    valider(donnees)
    return True

