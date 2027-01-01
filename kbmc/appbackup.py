"""Sauvegarde de l'application : fichier .kbak et destinations SMB / NFS / SFTP de ksocle (docs/norme-sauvegarde-applis.md), avec les
refus propres à kbmc."""
from ksocle.appbackup import *  # noqa: F401,F403
from ksocle.appbackup import MESSAGES, __all__  # noqa: F401

MESSAGES |= {
    'refusee': ('Restauration refusée : {detail}', 'Restore refused: {detail}'),
    'signature': ('Restauration annulée, état d\'avant remis : {detail}', 'Restore cancelled, previous state put back: {detail}')}
