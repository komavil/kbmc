"""Sauvegarde de l'application kbmc (fichier .kbak, norme commune docs/norme-sauvegarde-applis.md du projet).

Le fichier de sauvegarde n'est pas le fichier de configuration (kbmc-config) : la configuration décrit une
installation (réglages choisis, secrets facultatifs) ; la sauvegarde remet l'appliance exactement dans son état.

Contenu (sous data/ dans l'archive) :
  kbmc.sqlite       base complète copiée à chaud par l'API de sauvegarde SQLite : configuration (BMC déclarées avec
                profils, IP dédiées, comptes, certificats ; hyperviseurs avec empreintes épinglées et périmètres ;
                comptes admin, accès centralisé, alertes, syslog), secrets chiffrés (mots de passe
                des hyperviseurs et des comptes de BMC, clés privées des BMC, TOTP, secrets OIDC / AD / SMTP),
                état et journaux des BMC (SEL, Lifecycle Log, tâches), journal des requêtes, index du cache de
                médias, journal d'audit (empreintes chaînées), jetons d'API (empreintes), révisions de la
                configuration, réglages de la sauvegarde planifiée et leurs secrets chiffrés. Retirés de la copie :
                sessions ouvertes et étapes d'enrôlement en cours (jetons de courte durée).
  master.key    clé maîtresse qui chiffre les secrets de la base (sans elle, la base restaurée serait illisible)
  tls/          certificats et clés servis par chaque BMC
  admin-tls/    certificat et clé HTTPS de l'administration (remis par root)
  ssh/          clés d'hôte SSH de chaque BMC (empreintes inchangées pour les outils qui les ont épinglées)
  secrets/      secrets du socle : client OIDC, compte de liaison AD, serveur d'envoi des alertes (sans la clé des sessions
                ni le code de premier accès, propres à la machine)
Exclus : images du cache de médias (déjà sur le datastore, re-téléchargées au besoin : l'index reste), sauvegardes
locales, réglages du système immuable (nom, réseau, heure : configuration signée, copiée à part).

Restauration : contrôles du module commun (appli, version <= installée, phrase, intégrité), contrôle de la base
restaurée (clé maîtresse et secrets lisibles) avant de toucher à l'état, sauvegarde automatique de l'état courant,
copie de l'état remise d'elle-même après une erreur ou une coupure (kbmc/restauration.py),
écoutes des BMC arrêtées (IP dédiées retirées), fichiers et base remis, configuration rechargée puis signée par root et accès scellés (échec : état d'avant remis), écoutes reposées avec
les IP dédiées et les certificats restaurés ; service relancé par root si le certificat de l'administration a changé.
"""
from __future__ import annotations

import asyncio
import contextlib
import datetime as dt
import json
import logging
import os
import shutil
import sqlite3
import threading
import time

from fastapi import HTTPException

from . import VERSION, appbackup as ab, configfile as cf, crypto, restauration, store, systeme, travaux
from .restauration import DOSSIERS, FICHIERS, PROPRES

log = logging.getLogger('kbmc.sauvegarde')

APPLI = 'kbmc'
LOCAL = 'appbackup'                 # dossier des sauvegardes locales (dans l'état, exclu des sauvegardes)
RECUS = 'recus'                     # fichiers déposés ou récupérés sur la destination avant restauration
GARDER_LOCAL = 5                    # sauvegardes locales gardées (planifiées, manuelles, avant restauration)
CLE_REGLAGES = 'appbackup'
CLE_SECRETS = 'appbackup-secrets'   # {mot_de_passe, phrase} chiffrés par la clé maîtresse (Coffre)
CLE_DERNIERE = 'appbackup-derniere'
CLE_REUSSIE = 'appbackup-reussie'
CLE_TENTATIVE = 'appbackup-tentative'
CERTIFICAT = ('cert.pem', 'key.pem')
KV_TRANSITOIRES = ('setup:%', 'enrolement:%', 'totp-connexion:%')


def _hote(A) -> str:
    return systeme.nom()


def certificat_admin(dossier: str) -> tuple[str, str] | None:
    """Certificat et clé HTTPS de l'administration, tenus par root à côté des données (ksocle.appliance) ; None ailleurs."""
    try:
        return tuple(open(os.path.join(os.path.dirname(os.path.abspath(dossier)), 'tls', n), encoding='ascii').read() for n in CERTIFICAT)
    except (OSError, UnicodeDecodeError):
        return None


class Sauvegardes:
    """Sauvegarde, restauration, réglages et planification pour une appliance (engine.Appliance)."""

    def __init__(self, A, service=None):
        self.A = A
        self.service = service
        self._verrou = threading.Lock()

    # ---------------------------------------------------------------- dossiers
    def dossier_local(self) -> str:
        d = os.path.join(self.A.dossier, LOCAL)
        os.makedirs(d, mode=0o700, exist_ok=True)
        return d

    def dossier_recus(self) -> str:
        d = os.path.join(self.dossier_local(), RECUS)
        os.makedirs(d, mode=0o700, exist_ok=True)
        return d

    def chemin_local(self, nom: str) -> str:
        p = os.path.join(self.dossier_local(), ab.nom_valide(nom))
        if not os.path.isfile(p):
            p = os.path.join(self.dossier_recus(), nom)
        if not os.path.isfile(p):
            raise FileNotFoundError(nom)
        return p

    def lister_local(self) -> list[dict]:
        res = []
        for base, origine in ((self.dossier_local(), 'local'), (self.dossier_recus(), 'recu')):
            for n in sorted(os.listdir(base)):
                p = os.path.join(base, n)
                if not (n.endswith(ab.EXTENSION) and os.path.isfile(p)):
                    continue
                e = {'nom': n, 'taille': os.path.getsize(p), 'origine': origine, 'ts': os.path.getmtime(p)}
                try:
                    h = ab.lire_entete(p)
                    e.update(app=h['app'], version=h['version'], created=h['created'], host=h['host'])
                except ab.ErreurSauvegarde as x:
                    e['erreur'] = x.code
                res.append(e)
        return sorted(res, key=lambda e: e['ts'], reverse=True)

    def _retention_locale(self):
        partis = ab.a_supprimer(os.listdir(self.dossier_local()), APPLI, _hote(self.A), GARDER_LOCAL)
        for n in partis:
            os.unlink(os.path.join(self.dossier_local(), n))
        for n in os.listdir(self.dossier_recus()):          # fichiers reçus : 2 jours
            p = os.path.join(self.dossier_recus(), n)
            if time.time() - os.path.getmtime(p) > 2 * 86400:
                os.unlink(p)

    # ---------------------------------------------------------------- réglages (secrets à part, chiffrés)
    def reglages(self) -> dict:
        r = store.kv_get(CLE_REGLAGES)
        if not r:
            return ab.reglages_defaut()
        try:
            return ab.valider_reglages(r)
        except ab.ErreurSauvegarde:
            return ab.reglages_defaut()

    def secrets(self) -> dict:
        blob = store.kv_get(CLE_SECRETS)
        if not blob:
            return {'mot_de_passe': '', 'phrase': ''}
        return json.loads(self.A.coffre.dechiffrer(blob, CLE_SECRETS))

    def poser_reglages(self, d: dict, mot_de_passe: str | None = None, phrase: str | None = None) -> dict:
        r = ab.valider_reglages(d)
        s = self.secrets()
        if mot_de_passe is not None:
            s['mot_de_passe'] = str(mot_de_passe)[:500]
        elif s['mot_de_passe'] and ab.mot_de_passe_ailleurs(self.reglages()['destination'], r['destination']):
            raise ab.ErreurSauvegarde('destination_mdp')
        if phrase is not None:
            s['phrase'] = ab.verifier_phrase(str(phrase)) if phrase else ''
            if len(s['phrase']) > 500:
                raise ab.ErreurSauvegarde('champ', champ='phrase')
        if r['actif'] and not s['phrase']:
            raise ab.ErreurSauvegarde('phrase_courte', min=ab.PHRASE_MIN)
        store.kv_set(CLE_REGLAGES, r)
        store.kv_set(CLE_SECRETS, self.A.coffre.chiffrer(json.dumps(s), CLE_SECRETS))
        return r

    def vue_reglages(self) -> dict:
        s = self.secrets()
        return {**self.reglages(), 'mot_de_passe_defini': bool(s['mot_de_passe']), 'phrase_definie': bool(s['phrase'])}

    def destination(self, d: dict | None = None, mot_de_passe: str | None = None) -> ab.Destination:
        r = self.reglages()
        dest = d if d is not None else r['destination']
        mdp = mot_de_passe or ''
        if not mdp:                         # mot de passe enregistré : jamais envoyé à un autre serveur que le sien
            mdp = self.secrets()['mot_de_passe']
            if mdp and d is not None and ab.mot_de_passe_ailleurs(r['destination'], ab.valider_destination(dest)):
                raise ab.ErreurSauvegarde('destination_mdp')
        return ab.Destination(dest, mdp, dossier_etat=self.dossier_local())

    def destination_reglee(self) -> bool:
        return bool(self.reglages()['destination'].get('hote'))

    # ---------------------------------------------------------------- collecte
    def preparer(self, d: str) -> dict:
        A = self.A
        db = os.path.join(d, 'kbmc.sqlite')
        ab.copier_sqlite(os.path.join(A.dossier, 'kbmc.sqlite'), db)
        c = sqlite3.connect(db)
        try:
            for motif in KV_TRANSITOIRES:
                c.execute('DELETE FROM kv WHERE cle LIKE ?', (motif,))
            c.commit()
            c.execute('VACUUM')
        finally:
            c.close()
        for f in FICHIERS:
            p = os.path.join(A.dossier, f)
            if os.path.isfile(p):
                shutil.copy2(p, os.path.join(d, f))
        for sd in DOSSIERS:
            src = os.path.join(A.dossier, sd)
            if os.path.isdir(src):
                for n in sorted(os.listdir(src)):
                    p = os.path.join(src, n)
                    if os.path.isfile(p) and not os.path.islink(p) and not n.endswith('.tmp') and n not in PROPRES:
                        os.makedirs(os.path.join(d, sd), mode=0o700, exist_ok=True)
                        shutil.copy2(p, os.path.join(d, sd, n))
        cert = certificat_admin(A.dossier)
        if cert is not None:
            os.makedirs(os.path.join(d, 'admin-tls'), mode=0o700)
            for n, t in zip(CERTIFICAT, cert):
                with os.fdopen(os.open(os.path.join(d, 'admin-tls', n), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w') as f:
                    f.write(t)
        cfg = A.config
        return {'hostname': systeme.nom(), 'bmcs': [b.id for b in cfg.bmcs],
                'hyperviseurs': [h.id for h in cfg.hypervisors], 'medias': store.q('SELECT COUNT(*) AS n FROM medias')[0]['n']}

    def creer(self, phrase: str | None = None) -> dict:
        phrase = phrase or self.secrets()['phrase']
        if not phrase:
            raise ab.ErreurSauvegarde('phrase_courte', min=ab.PHRASE_MIN)
        with self._verrou:
            info = ab.sauvegarder(appli=APPLI, version=VERSION, hote=_hote(self.A), phrase=phrase,
                                  preparer=self.preparer, dossier_sortie=self.dossier_local())
            self._retention_locale()
        return info

    def lancer(self, acteur: str = 'kbmc', planifiee: bool = False, envoyer: bool | None = None,
               quand: float | None = None) -> dict:
        """Sauvegarde locale puis, si une destination est réglée, envoi et rétention. Résultat gardé (tableau de
        bord), audit ; échec planifié = erreur du service (alerte e-mail, syslog)."""
        with travaux.en_cours('sauvegarde'):
            return self._lancer(acteur, planifiee, envoyer, quand)

    def _lancer(self, acteur: str, planifiee: bool, envoyer: bool | None, quand: float | None) -> dict:
        store.kv_set(CLE_TENTATIVE, quand or time.time())
        r = self.reglages()
        envoyer = self.destination_reglee() if envoyer is None else envoyer
        res = {'ts': time.time(), 'planifiee': planifiee, 'ok': False, 'destination': None}
        try:
            info = self.creer()
            res.update(fichier=info['fichier'], taille=info['taille'], sha256=info['sha256'])
            if envoyer:
                dest = self.destination()
                dest.envoyer(info['chemin'], info['fichier'])
                res['destination'] = dest.decrire()
                res['supprimes'] = dest.appliquer_retention(APPLI, _hote(self.A), r['retention'])
            res['ok'] = True
        except ab.ErreurSauvegarde as e:
            res.update(erreur=e.message('fr'), erreur_en=e.message('en'), code=e.code)
        except OSError as e:
            res.update(erreur=str(e), erreur_en=str(e), code='os')
        store.kv_set(CLE_DERNIERE, res)
        if res['ok']:
            store.kv_set(CLE_REUSSIE, res)
        store.audit(acteur, 'appbackup.run', res.get('fichier', ''),
                    {k: res.get(k) for k in ('planifiee', 'destination', 'taille', 'sha256', 'supprimes', 'erreur')
                     if res.get(k) is not None}, resultat='ok' if res['ok'] else 'echec')
        if not res['ok']:
            msg = f'sauvegarde de l\'application en échec : {res["erreur"]}'
            log.error(msg)
            if self.service is not None and hasattr(self.service, 'erreur'):
                self.service.erreur('sauvegarde', msg)
        else:
            log.info('sauvegarde de l\'application : %s (%s octets) %s', res['fichier'], res['taille'],
                     res['destination'] or 'locale')
        return res

    # ---------------------------------------------------------------- planification
    def prochaine(self) -> float | None:
        e = ab.prochaine_echeance(self.reglages(), dt.datetime.now().astimezone())
        return e.timestamp() if e else None

    def tick(self, maintenant: dt.datetime | None = None) -> dict | None:
        """Appelé périodiquement par le service : lance la sauvegarde planifiée si une échéance est passée depuis
        la dernière tentative (une seule, même après un long arrêt)."""
        maintenant = maintenant or dt.datetime.now().astimezone()
        if travaux.en_pause():               # mise à jour en train d'être mise en service : au tour suivant
            return None
        if not ab.a_lancer(self.reglages(), store.kv_get(CLE_TENTATIVE), maintenant):
            return None
        return self.lancer('planificateur', planifiee=True, quand=maintenant.timestamp())

    # ---------------------------------------------------------------- destination
    def recuperer(self, nom: str, d: dict | None = None, mot_de_passe: str | None = None) -> str:
        ab.nom_valide(nom)
        p = os.path.join(self.dossier_recus(), nom)
        self.destination(d, mot_de_passe).recuperer(nom, p + '.partiel')
        os.replace(p + '.partiel', p)
        os.chmod(p, 0o600)
        return p

    # ---------------------------------------------------------------- restauration
    def apercu(self, chemin: str, phrase: str) -> dict:
        return ab.apercu(chemin, phrase, APPLI, VERSION)

    def _controler(self, d: str):
        """La base restaurée doit s'ouvrir avec la clé maîtresse restaurée et sa configuration être valide."""
        for f in ('kbmc.sqlite', 'master.key'):
            if not os.path.isfile(os.path.join(d, f)):
                raise ab.ErreurSauvegarde('integrite', detail=f'{f} absent')
        with open(os.path.join(d, 'master.key'), 'rb') as f:
            cle = f.read()
        if len(cle) != 32:
            raise ab.ErreurSauvegarde('integrite', detail='master.key')
        c = sqlite3.connect(f'file:{os.path.join(d, "kbmc.sqlite")}?mode=ro', uri=True)
        try:
            lignes = dict(c.execute("SELECT cle, valeur FROM kv WHERE cle IN ('config', 'secrets')").fetchall())
        except sqlite3.DatabaseError as e:
            raise ab.ErreurSauvegarde('integrite', detail=f'kbmc.sqlite : {e}') from None
        finally:
            c.close()
        try:
            cfg = cf.validate(json.loads(lignes['config'])) if 'config' in lignes else cf.KbmcConfig()
            if 'secrets' in lignes:
                coffre = crypto.Coffre(os.path.join(d, 'master.key'))
                cf.Secrets.model_validate(json.loads(coffre.dechiffrer(json.loads(lignes['secrets']), 'secrets')))
        except Exception as e:  # noqa: BLE001 — base illisible ou configuration refusée : rien n'est touché
            raise ab.ErreurSauvegarde('integrite', detail=f'kbmc.sqlite : {type(e).__name__}') from None
        # mêmes contrôles qu'un changement dans l'interface : adresse de l'administration, configuration signée joignable
        for g in list(self.A.gardiens):
            try:
                g(self.A.config, cfg)
            except cf.ConfigError as e:
                raise ab.ErreurSauvegarde('refusee', detail=str(e)) from None

    def _sur_boucle(self, fabrique):
        """Exécute une coroutine du service dans sa boucle (appel depuis un fil de travail) ; sans service : rien."""
        s = self.service
        b = getattr(s, 'boucle', None)
        if b is None or not b.is_running():
            return
        try:
            courante = asyncio.get_running_loop()
        except RuntimeError:
            courante = None
        if courante is b:                                # pragma: no cover - appelé par un fil de travail
            raise RuntimeError('restauration appelée depuis la boucle du service')
        asyncio.run_coroutine_threadsafe(fabrique(), b).result(120)

    def _arreter_bmc(self):
        s = self.service
        if not hasattr(s, 'arreter_bmc'):
            return

        async def tout():
            for bid in list(getattr(s, '_obj', {})):
                await s.arreter_bmc(bid, retirer_ip=True)
        self._sur_boucle(tout)

    def _recharger(self):
        A = self.A
        A.coffre = crypto.Coffre(os.path.join(A.dossier, 'master.key'))
        A.config, A.secrets = A._charger()
        A.bmcs = {}
        A._construire()

    def _signer(self, motif: str, acteur: str) -> None:
        e = self.A.enregistreur
        if e is not None:
            e.enregistrer(motif[:200], acteur)

    def _appliquer(self, d: str, nom: str, acteur: str):
        A = self.A
        self._controler(d)
        self._arreter_bmc()
        base = os.path.join(A.dossier, 'kbmc.sqlite')
        # accès d'abord : un scellement en cours prend les deux verrous dans cet ordre
        with A.socle.verrou_acces() if A.socle is not None else contextlib.nullcontext(), A._verrou:
            for h in list(A._hyp.values()):
                try:
                    h.fermer()
                except Exception:  # noqa: BLE001
                    pass
            A._hyp.clear()
            generation = A.socle.acces.generation() if A.socle is not None else 0
            try:
                restauration.garder(A.dossier)       # erreur ou coupure ensuite : l'état d'avant revient en entier
                restauration.poser(d, A.dossier)
                ab.remplacer_sqlite(os.path.join(d, 'kbmc.sqlite'), base)
                store.ouvrir(base)
                # images du cache absentes de cette appliance : l'index reste, elles seront re-téléchargées
                for m in store.q('SELECT sha256 FROM medias WHERE local=1'):
                    if not os.path.exists(A.cache.fichier(m['sha256'])):
                        store.x('UPDATE medias SET local=0 WHERE sha256=?', (m['sha256'],))
                self._recharger()
                # version signée et accès scellés avant de valider : sinon le démarrage suivant annulerait la restauration
                try:
                    self._signer(f'restauration de {nom}', acteur)
                except HTTPException as e:
                    raise ab.ErreurSauvegarde('signature', detail=str(e.detail)) from None
                if A.socle is not None and (e := A.socle.apres_restauration(generation)):
                    raise ab.ErreurSauvegarde('signature', detail=e)
                restauration.valider(A.dossier)
            except BaseException:
                if restauration.reprendre(A.dossier):
                    store.ouvrir(base)
                    self._recharger()
                    try:
                        self._signer(f'restauration de {nom} annulée', acteur)
                    except HTTPException as e:       # dit aussi par la comparaison périodique avec la version signée
                        log.error('état d\'avant remis, configuration non signée : %s', e.detail)
                    if A.socle is not None:
                        A.socle.apres_restauration(generation)
                if hasattr(self.service, 'sur_changement'):
                    self.service.sur_changement()    # écoutes des BMC reposées
                raise
        # écoutes reposées (IP dédiées, certificats et clés SSH restaurés)
        s = self.service
        if s is not None and hasattr(s, 'sur_changement'):
            s.sur_changement()
        self._remettre_certificat(d)

    def _remettre_certificat(self, d: str):
        """Certificat de l'administration remis par root, qui contrôle la clé et relance le service s'il a changé."""
        m = getattr(self.service, 'moteur', None)
        if m is None or not m.actif() or not all(os.path.isfile(os.path.join(d, 'admin-tls', n)) for n in CERTIFICAT):
            return
        c, k = (open(os.path.join(d, 'admin-tls', n), encoding='ascii', errors='replace').read() for n in CERTIFICAT)
        try:
            m.appeler('certificat_reprendre', certificat=c, cle=k)
        except HTTPException as e:
            self.service.erreur('sauvegarde', f'certificat HTTPS de la sauvegarde non remis : {e.detail}')

    def restaurer(self, chemin: str, phrase: str, acteur: str = 'kbmc') -> dict:
        """Restauration complète ; rend l'en-tête de la sauvegarde et le nom de la sauvegarde de l'état courant."""
        with travaux.en_cours(travaux.RESTAURATION):
            return self._restaurer(chemin, phrase, acteur)

    def _restaurer(self, chemin: str, phrase: str, acteur: str) -> dict:
        avant = {}

        def sauver_avant():
            try:
                info = ab.sauvegarder(appli=APPLI, version=VERSION, hote=_hote(self.A),
                                      phrase=self.secrets()['phrase'] or phrase, preparer=self.preparer,
                                      dossier_sortie=self.dossier_local())
                avant['fichier'] = info['fichier']
                self._retention_locale()     # copie de l'état courant comptée dans les 5 gardées (ksocle ≥ 0.2.2 :
                #                              jamais d'écrasement d'un fichier de la même seconde)
            except (ab.ErreurSauvegarde, OSError, ValueError) as e:
                raise ab.ErreurSauvegarde('integrite', detail=f'sauvegarde de l\'état courant impossible ({e})') \
                    from None
            return info['fichier']

        with self._verrou:                           # pas de sauvegarde pendant la restauration
            r = ab.restaurer(chemin, phrase, appli=APPLI, version_installee=VERSION, appliquer=lambda d, _m: self._appliquer(d, os.path.basename(chemin), acteur),
                             avant=sauver_avant)
        e = r['entete']
        store.audit(acteur, 'appbackup.restore', os.path.basename(chemin),
                    {'app': e['app'], 'version': e['version'], 'created': e['created'], 'host': e['host'],
                     'sha256': e['sha256'], 'avant': avant.get('fichier')})
        log.info('restauration de %s (kbmc %s, %s, %s) ; état précédent : %s', os.path.basename(chemin),
                 e['version'], e['host'], e['created'], avant.get('fichier'))
        return {'entete': {k: e[k] for k in ('app', 'version', 'created', 'host', 'sha256')},
                'avant': avant.get('fichier'), 'bmcs': [b.id for b in self.A.config.bmcs],
                'admin': self.A.config.admin.username}

    # ---------------------------------------------------------------- tableau de bord
    def resume(self) -> dict:
        r = self.reglages()
        return {'actif': r['actif'], 'derniere': store.kv_get(CLE_DERNIERE), 'reussie': store.kv_get(CLE_REUSSIE),
                'prochaine': self.prochaine(), 'destination': self.destination().decrire()
                if r['destination'].get('hote') else None}

