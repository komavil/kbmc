"""Base SQLite de l'appliance : configuration (état désiré), secrets chiffrés, état et journaux des BMC simulées,
tâches, cache de médias, journal des requêtes, révisions de la configuration. Comptes, sessions, jetons d'API et journal
d'audit sont ceux du socle (tables socle_* de la même base, kbmc/administration.py)."""
from __future__ import annotations

import contextvars
import json
import os
import sqlite3
import threading
import time

from . import scelles

SCHEMA = '''
CREATE TABLE IF NOT EXISTS kv(cle TEXT PRIMARY KEY, valeur TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS etat(bmc TEXT PRIMARY KEY, json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS journal(id INTEGER PRIMARY KEY AUTOINCREMENT, bmc TEXT NOT NULL, type TEXT NOT NULL,
  ts REAL NOT NULL, severite TEXT NOT NULL, msgid TEXT NOT NULL, message TEXT NOT NULL, categorie TEXT NOT NULL,
  agent TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS journal_bmc ON journal(bmc, type, id);
CREATE TABLE IF NOT EXISTS jobs(bmc TEXT NOT NULL, jid TEXT NOT NULL, ts REAL NOT NULL, json TEXT NOT NULL,
  PRIMARY KEY(bmc, jid));
CREATE TABLE IF NOT EXISTS requetes(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, bmc TEXT NOT NULL,
  proto TEXT NOT NULL, client TEXT NOT NULL, methode TEXT NOT NULL, chemin TEXT NOT NULL, statut INTEGER NOT NULL,
  ms INTEGER NOT NULL, implemente INTEGER NOT NULL, outil TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS requetes_bmc ON requetes(bmc, id);
CREATE INDEX IF NOT EXISTS requetes_ni ON requetes(implemente, id);
CREATE TABLE IF NOT EXISTS medias(sha256 TEXT PRIMARY KEY, taille INTEGER NOT NULL, source TEXT NOT NULL,
  nom TEXT NOT NULL, cree REAL NOT NULL, utilise REAL NOT NULL, local INTEGER NOT NULL DEFAULT 1,
  datastores TEXT NOT NULL DEFAULT '[]');
CREATE TABLE IF NOT EXISTS audit_attente(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS revisions(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, auteur TEXT NOT NULL,
  action TEXT NOT NULL, config TEXT NOT NULL);
'''
# contexte de la requête en cours, repris par audit() : méthode de connexion (local, oidc, ad, jeton, console) et
# adresse du client
CONTEXTE: contextvars.ContextVar[dict] = contextvars.ContextVar('kbmc_audit', default={})

_local = threading.local()
_chemin: str | None = None
_verrou = threading.RLock()


def ouvrir(chemin: str):
    global _chemin
    os.makedirs(os.path.dirname(chemin) or '.', exist_ok=True)
    _chemin = chemin
    _local.__dict__.clear()
    scelles.assainir_socle(chemin)
    c = _cnx()
    scelles.assainir(c)
    c.executescript(SCHEMA)
    c.commit()


def _cnx() -> sqlite3.Connection:
    c = getattr(_local, 'c', None)
    if c is None or getattr(_local, 'chemin', None) != _chemin:
        if _chemin is None:
            raise RuntimeError('base non ouverte')
        c = sqlite3.connect(_chemin, timeout=30, isolation_level=None)
        c.row_factory = sqlite3.Row
        c.execute('PRAGMA journal_mode=WAL')
        c.execute('PRAGMA busy_timeout=30000')
        _local.c, _local.chemin = c, _chemin
    return c


def q(sql: str, args=()) -> list[dict]:
    return [dict(r) for r in _cnx().execute(sql, args).fetchall()]


def x(sql: str, args=()) -> int:
    with _verrou:
        return _cnx().execute(sql, args).lastrowid


def kv_get(cle: str, defaut=None):
    r = q('SELECT valeur FROM kv WHERE cle=?', (cle,))
    return json.loads(r[0]['valeur']) if r else defaut


def kv_set(cle: str, valeur):
    x('INSERT INTO kv(cle, valeur) VALUES(?, ?) ON CONFLICT(cle) DO UPDATE SET valeur=excluded.valeur',
      (cle, json.dumps(valeur)))


_journal = None                     # ksocle.admin.audit.Audit du service ; None : commande lancée par le moteur root


def brancher(journal):
    """Journal d'audit du socle, ouvert par le service : reçoit d'abord les entrées notées sans lui."""
    global _journal
    _journal = journal
    if journal is None:
        return
    for r in q('SELECT id, json FROM audit_attente ORDER BY id'):
        journal.ecrire(**json.loads(r['json']))
        x('DELETE FROM audit_attente WHERE id=?', (r['id'],))


def audit(acteur: str, action: str, cible: str = '', detail: dict | None = None, methode: str | None = None,
          resultat: str = 'ok', adresse: str | None = None):
    """Entrée du journal d'audit. Hors du service (kbmc.ctl), elle est mise en attente dans la base."""
    ctx = CONTEXTE.get()
    r = {'ts': time.time(), 'acteur': acteur, 'action': action, 'objet': cible, 'detail': detail or {},
         'methode': methode or ctx.get('methode', ''), 'resultat': resultat,
         'adresse': adresse if adresse is not None else ctx.get('adresse', '')}
    if _journal is not None:
        _journal.ecrire(**r)
    else:
        x('INSERT INTO audit_attente(ts, json) VALUES(?,?)', (r['ts'], json.dumps(r, ensure_ascii=False)))


def revision(auteur: str, action: str, config: dict):
    x('INSERT INTO revisions(ts, auteur, action, config) VALUES(?,?,?,?)',
      (time.time(), auteur, action, json.dumps(config, ensure_ascii=False)))
    x('DELETE FROM revisions WHERE id NOT IN (SELECT id FROM revisions ORDER BY id DESC LIMIT 200)')


def purger(jours_requetes: int):
    lim = time.time() - jours_requetes * 86400
    x('DELETE FROM requetes WHERE ts < ?', (lim,))
