# SPDX-License-Identifier: AGPL-3.0-or-later
"""Administration de kbmc sur le socle commun (ksocle.admin) : comptes locaux et double authentification, jetons d'API,
OIDC et Active Directory, sessions, journal d'audit, alertes, syslog, page Sécurité, coupure automatique, assistants.

Le socle est la seule source : ses tables (socle_*) sont dans la base de kbmc, ses secrets dans <état>/secrets. `miroir()` recopie
comptes, accès, alertes et syslog dans la configuration, d'où sort le fichier kbmc-config ; cette copie n'ouvre jamais une session.
`prendre()` fait le chemin inverse à l'import.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import time
from pathlib import Path

from ksocle.admin import Appli, Socle, reprise
from ksocle.admin.stockage import SCHEMA
from ksocle.assistant import Assistant

from fastapi import HTTPException

from . import VERSION, configfile as cf, scelles, store, systeme

log = logging.getLogger('kbmc.administration')
PAGES = ('access', 'setup', 'security', 'alerts', 'logs', 'audit', 'about', 'ports')
SECRETS = {'oidc_client_secret': 'oidc-client-secret', 'ad_bind_password': 'ad-liaison', 'smtp_password': 'smtp-password'}
FOURNISSEUR = {'relais': 'relay', 'microsoft365': 'm365'}
OIDC_EN_PLUS = {'provider': 'fournisseur', 'display_name': 'nom_affiche', 'client_type': 'type_client',
                'client_auth': 'auth_client', 'labels': 'libelles'}


def _acces(o: cf.Oidc, a: cf.ActiveDirectory) -> dict:
    """Réglages OIDC / AD au format du socle ; jamais réglés : absents."""
    out = {}
    if o != cf.Oidc():
        d = reprise.oidc(o.model_dump(mode='json'))
        d.update({k: v for en, k in OIDC_EN_PLUS.items() if (v := getattr(o, en)) is not None})
        out['oidc'] = d
    if a != cf.ActiveDirectory():
        out['ad'] = reprise.ad(a.model_dump(mode='json'))
    return out


def _alertes(a: cf.Alerts) -> dict:
    return reprise.alertes(a.model_dump(mode='json', exclude_none=True), oauth=bool(a.oauth_client_id))


# ---------------------------------------------------------------------------------------------- appli et socle
def demarrage_noyau() -> str:
    with open('/proc/sys/kernel/random/boot_id') as f:
        return f.read().strip()


def appli(dossier: str, A) -> Appli:
    """`A` : appliance en service (engine.Appliance)."""
    d = Path(dossier)

    def bmc() -> dict:
        with A._verrou:
            return {k: dict(v) for k, v in A.secrets.bmc_passwords.items() if v}

    def remettre_bmc(valeurs: dict) -> None:
        with A._verrou:
            cfg, sec = A.copie()
            sec.bmc_passwords = {k: dict(v) for k, v in valeurs.items()}
            A.enregistrer(cfg, sec, 'kbmc', 'access.restored', {'genre': 'bmc'})
    ap = Appli.depuis_env('kbmc', VERSION, base=d / 'kbmc.sqlite')
    ap.donnees, ap.pages, ap.depot_maj = d, PAGES, ''        # mise à jour par image : page Système immuable
    ap.hote = ap.hote or systeme.nom()
    ap.etapes_installation = ('sauvegarde',)
    ap.genres = {'bmc': (bmc, remettre_bmc)}
    ap.alias_1x = False
    ap.confirmer_acces = True            # identité redemandée pour ouvrir un accès, changer ou lire une sauvegarde
    ap.reglages_scelles = ('alertes', 'syslog')
    return ap


TITRES = {'service': ('{objet} : {message}', '{objet}: {message_en}'),
          'socle': ('{titre} : {message}', '{titre_en}: {message_en}'),
          'medias': ('Disque des médias plein à plus de 90 %', 'Media disk more than 90% full')}


class Administration(Socle):
    """Socle commun branché sur une appliance kbmc."""

    def __init__(self, A, etat_service=None):
        self.A, self.etat_service = A, etat_service
        dossier = A.dossier
        demarrage = self._machine_redemarree()
        super().__init__(appli(dossier, A), TITRES)
        A.socle = self
        scelles.garde = self.garde
        store.brancher(self.audit)
        self.alertes.verifier, self.alertes.rapport_texte = self.problemes, self.rapport
        self.journaux.paquet_supplement = self.paquet
        self.methodes_supplement = lambda: {
            'langue': self.appli.langue_defaut, 'installation': self.acces.besoin_enrolement(),
            'utilisateur': self.principal() or self.appli.admin_user,
            'methodes': {'local': True, 'oidc': bool(self.acces.oidc_cfg()['actif']), 'ad': bool(self.acces.ad_cfg()['actif'])}}
        self.regles += [(('POST',), '/api/bmcs', 'reader'),          # le rôle exact est contrôlé par chaque route
                        (None, '/api/bmcs', 'reader'), (('DELETE',), '/api/medias', 'operator')]
        # assistant du premier démarrage : ces routes contrôlent elles-mêmes la session d'enrôlement
        self.publiques |= {'/api/v1/setup/restore', '/api/v1/setup/restore/remote',
                           '/api/public', '/api/v1/health', '/api/apropos', '/api/v1/config/schema', '/api/config/schema'}
        # routes de kbmc qu'un jeton d'API appelait déjà ; celles qui sortent ou changent un secret demandent une preuve
        # d'identité (`reauth`), qu'un jeton ne peut pas donner
        self.jetons_permis += [(None, '/api/v1/appbackup', False), (None, '/api/v1/config', False)]
        # gestes réservés à une personne : certificat de l'administration, système immuable, copies de sauvegarde effacées
        ecriture = ('POST', 'PUT', 'PATCH', 'DELETE')
        self.humains += [(ecriture, '/api/v1/certificat', False), (ecriture, '/api/v1/immuable', False),
                         (('DELETE',), '/api/v1/appbackup/files', False)]

        def sauvegarde_reglee() -> bool:
            s = getattr(etat_service, 'sauvegardes', None)
            return bool(s and s.reglages().get('actif'))
        self.etapes_assistant(Assistant.communes(
            'acces', 'oidc', 'sauvegarde', 'alertes', 'syslog', 'maj',
            routes={'acces': '#/access', 'oidc': '#/access?onglet=oidc', 'sauvegarde': '#/appbackup', 'alertes': '#/alerts',
                    'syslog': '#/logs', 'maj': '#/immuable'},
            verifier={'oidc': lambda: bool(self.acces.methodes()['oidc']), 'sauvegarde': sauvegarde_reglee,
                      'alertes': lambda: bool(self.alertes.cfg().get('actif')),
                      'syslog': lambda: bool(self.journaux.cfg().get('enabled')),
                      'maj': lambda: bool((self.securite.socle() or {}).get('publiee') if self.securite.socle else None)}))
        self._renouveler = demarrage
        if self.garde is None:
            self.acces.initialiser()
            self._apres_controle()
        else:
            suite = self.garde.apres

            def apres():
                if suite is not None:
                    suite()
                self._apres_controle()
            self.garde.apres = apres
            if self.garde.etat == 'prete':
                self._apres_controle()
                self.garde.valider(abandonner=False)

    @staticmethod
    def _machine_redemarree() -> bool:
        """Première ouverture depuis le démarrage de la machine (identifiant tiré par le noyau à chaque démarrage : celui
        qui écrit le disque machine éteinte ne peut pas le deviner). Une relance du service seul garde le code affiché."""
        if not os.environ.get('KBMC_SCEAU_SOCK'):
            return False
        n = demarrage_noyau()
        neuf = store.kv_get('demarrage') != n
        if neuf:
            store.kv_set('demarrage', n)
        return neuf

    # ------------------------------------------------------------------------------------------ copie dans la configuration
    def comptes(self) -> list[dict]:
        return [dict(r) for r in self.stock.lire('SELECT * FROM socle_comptes ORDER BY cree, utilisateur')]

    def compte(self, nom: str) -> dict | None:
        r = self.stock.lire('SELECT * FROM socle_comptes WHERE utilisateur=?', (nom,))
        return dict(r[0]) if r else None

    def principal(self, comptes: list[dict] | None = None) -> str | None:
        """Compte administrateur principal : celui de la configuration s'il l'est toujours, sinon le plus ancien."""
        admins = [c['utilisateur'] for c in (self.comptes() if comptes is None else comptes) if c['role'] == 'admin']
        n = self.A.config.admin.username
        return n if n in admins else admins[0] if admins else None

    def composer(self, cfg: cf.KbmcConfig, sec: cf.Secrets) -> tuple[cf.KbmcConfig, cf.Secrets]:
        """Configuration et secrets avec l'administration en service."""
        def h(c):
            return c['hash'] if c['hash'] != 'desactive' else None
        comptes = self.comptes()
        p = self.principal(comptes)
        c = next((x for x in comptes if x['utilisateur'] == p), None)
        cfg.admin = cf.Admin(username=p or cfg.admin.username, password_hash=h(c) if c else None)
        sec.admin_totp = c['totp_secret'] if c and c['totp_etat'] == 'on' else None
        autres = [x for x in comptes if x['utilisateur'] != p]
        cfg.users = [cf.LocalUser(username=x['utilisateur'], role=x['role'], password_hash=h(x)) for x in autres
                     if x['utilisateur'] != cfg.admin.username]
        sec.users_totp = {x['utilisateur']: x['totp_secret'] for x in autres if x['totp_etat'] == 'on'}
        o, a, al, sl = (self.stock.reglage(k) for k in ('oidc', 'ad', 'alertes', 'syslog'))
        if o is not None:
            o = self.acces.oidc_cfg()
            d = dict(enabled=o['actif'], issuer=o['emetteur'], client_id=o['client_id'] or 'kbmc', scopes=o['portees'],
                     groups_claim=o['claim_groupes'], username_claim=o['claim_utilisateur'], public_url=o['url_publique'],
                     groups_admin=o['groupes_admin'], groups_operator=o['groupes_operateur'], groups_reader=o['groupes_lecture'])
            usuel = reprise.oidc({'issuer': o['emetteur']})
            cfg.access.oidc = cf.Oidc(**d, **{en: o[k] for en, k in OIDC_EN_PLUS.items() if o.get(k) != usuel[k]})
        if a is not None:
            a = self.acces.ad_cfg()
            cfg.access.ad = cf.ActiveDirectory(
                enabled=a['actif'], servers=a['serveurs'], starttls=a['starttls'], verify_tls=a['verifier_tls'], ca_pem=a['ca_pem'],
                base_dn=a['base_dn'], bind_user=a['compte_liaison'], user_attribute=a['attribut_utilisateur'],
                groups_admin=a['groupes_admin'], groups_operator=a['groupes_operateur'], groups_reader=a['groupes_lecture'])
        if al is not None:
            al = self.alertes.cfg()
            r = al['rapport']
            oauth = al['auth'] == 'xoauth2'
            cfg.alerts = cf.Alerts(
                enabled=al['actif'], provider=FOURNISSEUR.get(al['fournisseur'], al['fournisseur']), host=al['serveur'],
                port=al['port'], security={'aucune': 'none'}.get(al['securite'], al['securite']), username=al['utilisateur'],
                sender=al['expediteur'], recipients=al['destinataires'],
                report=('weekly' if r['frequence'] == 'semaine' else 'daily') if r['actif'] else 'off', report_hour=int(r['heure'][:2]),
                language=al['langue'] if al['langue'] != 'fr' else None, verify_tls=None if al['verifier_tls'] else False,
                oauth_tenant=al['oauth_tenant'] if oauth else None, oauth_client_id=al['oauth_client_id'] if oauth else None)
        if sl is not None:
            cfg.syslog = cf.Syslog(**self.journaux.cfg())
        for k, f in SECRETS.items():
            setattr(sec, k, self.acces.lire_secret(f) or None)
        return cfg, sec

    def miroir(self) -> bool:
        """Administration en service recopiée dans la configuration, seulement si elle en diffère."""
        if self.garde is not None and (self.garde.etat == 'attente' or self.garde.marque):
            return False                               # rien n'est encore vérifié, ou changement pas encore scellé
        with self.A._verrou:
            cfg, sec = self.composer(*self.A.copie())
            change = cfg != self.A.config or sec != self.A.secrets
            if change:
                self.A.enregistrer(cfg, sec, 'kbmc', 'access.copie', journal=False)
        return change

    def verrou_acces(self):
        """À prendre AVANT le verrou de l'appliance : un scellement en cours les prend dans cet ordre."""
        return self.garde.verrou if self.garde is not None else contextlib.nullcontext()

    def prendre(self, cfg: cf.KbmcConfig, sec: cf.Secrets, tout: bool) -> None:
        """Configuration importée → administration en service. `tout` : comptes, accès centralisé et secrets aussi ; sinon alertes et
        syslog seulement. L'appelant tient `verrou_acces()`."""
        self.stock.poser('alertes', _alertes(cfg.alerts))
        self.stock.poser('syslog', reprise.syslog(cfg.syslog.model_dump(mode='json')))
        self.journaux.syslog.configurer(self.journaux.cfg())
        if tout:
            avant = {c['utilisateur']: c for c in self.comptes()}
            ordres = [('DELETE FROM socle_comptes', ())]
            lignes = [(cfg.admin.username, 'admin', cfg.admin.password_hash, sec.admin_totp)] if cfg.admin.password_hash else []
            lignes += [(u.username, u.role, u.password_hash, sec.users_totp.get(u.username)) for u in cfg.users]
            for u, role, h, totp in lignes:
                a = avant.get(u) or {}
                etat = 'on' if totp else 'pending' if a.get('totp_etat') == 'pending' else 'off'
                ordres.append(('INSERT INTO socle_comptes (utilisateur, hash, role, totp_secret, totp_etat, cree, derniere, origine) '
                               'VALUES (?,?,?,?,?,?,?,?)', (u, h or 'desactive', role, totp, etat, a.get('cree') or time.time(),
                                                            a.get('derniere'), a.get('origine') or 'web')))
            self.stock.transaction(ordres)
            x = _acces(cfg.access.oidc, cfg.access.ad)
            for k in ('oidc', 'ad'):
                if k in x:
                    self.stock.poser(k, x[k])
                else:
                    self.stock.ecrire('DELETE FROM socle_reglages WHERE cle=?', (k,))
            for k, f in SECRETS.items():
                v = getattr(sec, k)
                self.acces.ecrire_secret(f, v) if v else self.acces.effacer_secret(f)
        self.miroir()

    def _apres_controle(self) -> None:
        """Accès vérifiés : copie de l'administration dans la configuration remise à jour. Code d'enrôlement changé à chaque démarrage de
        la machine tant qu'aucun administrateur n'existe : celui du disque de données a pu être lu machine éteinte."""
        if self._renouveler and self.acces.besoin_enrolement():
            self.acces.code_enrolement(nouveau=True)
        self._renouveler = False
        try:
            self.miroir()
        except Exception:  # noqa: BLE001 - la copie n'ouvre aucun accès : l'administration s'ouvre quand même
            log.exception('copie de l\'administration dans la configuration')

    def apres_restauration(self, generation: int) -> str | None:
        """Sauvegarde .kbak remise dans la base en service (kbmc/sauvegarde.py) : sessions fermées, accès scellés. Rend l'erreur si la
        copie de la machine n'a pas pu être écrite."""
        with self.verrou_acces():
            with self.stock.verrou:
                self.stock._ecr.executescript(SCHEMA)
            if self.acces.generation() < generation:        # aucune session d'avant la restauration ne redevient valable
                self.stock.poser('session_gen', generation)
            self.acces.fermer_sessions()
            with self.acces._verrou:
                self.acces._setup.clear()                   # session d'enrôlement de l'assistant comprise
            if self.acces.besoin_enrolement():
                self.acces.code_enrolement()
            else:
                self.acces.effacer_secret('enroll-code')
            self.journaux.syslog.configurer(self.journaux.cfg())
            e = scelles.sceller_restauration()
        self.miroir()
        return e

    # ------------------------------------------------------------------------------------------ branchements
    def alertes_systeme(self) -> dict:
        """Alertes du système immuable, gardées par root ; {} hors appliance ou si le moteur ne répond pas."""
        m = getattr(self.etat_service, 'moteur', None)
        if m is None or not m.actif():
            return {}
        try:
            return m.appeler('alertes') or {}
        except HTTPException:
            return {}

    def problemes(self) -> list[dict]:
        """Alertes du système immuable, erreurs du service des 24 dernières heures (dernière par objet et message), disque des médias
        presque plein."""
        from .messages import traduire
        t, vus = time.time(), {}
        for e in getattr(self.etat_service, 'erreurs', [])[-200:]:
            if t - e.get('ts', 0) < 86400:
                vus[(e.get('objet') or '', e.get('message') or '')] = e
        out = [{'cle': 'service-' + hashlib.sha256(f'{o}\0{m}'.encode()).hexdigest()[:16], 'niveau': 'error', 'code': 'service',
                'params': {'objet': o, 'message': m[:500], 'message_en': traduire(m, 'en')[:500], 'ts': e['ts']}}
               for (o, m), e in vus.items()]
        for code, a in self.alertes_systeme().items():
            m, titre = str(a.get('message') or '')[:500], str(a.get('titre') or code)
            out.append({'cle': f'socle-{code}-{a.get("ts")}', 'niveau': 'error' if a.get('niveau') == 'danger' else 'warn', 'code': 'socle',
                        'params': {'titre': titre, 'titre_en': str(a.get('titre_en') or titre), 'message': m,
                                   'message_en': str(a.get('message_en') or m)[:500]}})
        d = self.A.cache.occupation() or {}
        if d.get('total') and d.get('libre') is not None and (d['total'] - d['libre']) / d['total'] > 0.9:
            out.append({'cle': 'medias', 'niveau': 'warn', 'code': 'medias', 'params': {}})
        return out

    def rapport(self, langue: str) -> tuple[str, str]:
        n, en = systeme.nom(), langue == 'en'
        pbs = self.alertes.problemes()
        titre = f'[kbmc {n}] ' + (f'Report {time.strftime("%Y-%m-%d")}' if en else f'Rapport {time.strftime("%Y-%m-%d")}')
        lignes = [f'kbmc {VERSION} - {n}', f'{"Simulated BMCs" if en else "BMC simulées"} : {len(self.A.config.bmcs)}',
                  f'{"Current problems" if en else "Problèmes en cours"} : {len(pbs)}']
        return titre, '\n'.join(lignes + [f'- {p["titre_en" if en else "titre_fr"]}' for p in pbs[:50]]) + '\n'

    def paquet(self) -> dict[str, str]:
        cfg, _ = self.A.copie()
        return {'machine.json': json.dumps(systeme.machine(), ensure_ascii=False, indent=1),
                'config-sans-secrets.yaml': cf.dump_yaml(cf.sans_empreintes(cfg)),
                'alertes.json': json.dumps(self.alertes_systeme(), ensure_ascii=False, indent=1),
                'erreurs.json': json.dumps(getattr(self.etat_service, 'erreurs', []), ensure_ascii=False, indent=1),
                'requetes-non-implementees.json': json.dumps(store.q(
                    'SELECT bmc, proto, methode, chemin, outil, COUNT(*) AS n FROM requetes WHERE implemente=0 '
                    'GROUP BY bmc, proto, methode, chemin, outil ORDER BY n DESC LIMIT 500'), ensure_ascii=False)}
