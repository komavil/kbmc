"""Interface d'administration HTTPS de l'appliance kbmc (API JSON + page unique).

Comptes, connexion (locale, OIDC, Active Directory), jetons d'API, sessions, assistants, alertes, syslog, journal
d'audit, page Sécurité et coupure automatique : socle commun (ksocle.admin, branché par kbmc/administration.py). Ici, ce qui
est propre à kbmc : hyperviseurs, assistant « solution BMC → VM de l'inventaire → IP dédiée + certificat », cache de
médias, journal des requêtes (dont les non implémentées), schémas vivants, fichier de configuration et sauvegarde. Page Système
immuable : ksocle.appliance.page. Les interfaces iDRAC / iLO / XCC simulées ne passent pas par ce module.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
import socket
import subprocess
import time
import types

from pydantic import ValidationError
from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response

import ksocle
from ksocle.appliance import sante
from ksocle.appliance.page import installer as installer_immuable
from ksocle.cache import installer_cache
from ksocle.sceau import SceauErreur

from . import VERSION, configfile as cf, crypto, personas, ports, schemas, store, systeme, travaux
from .messages import langue_requete, traduire
from .engine import ErreurBmc, nouvelle_bmc_defaut
from .vsphere import ErreurHyperviseur, Perimetre, Vsphere, empreinte_tls

log = logging.getLogger('kbmc.admin')
STATIQUE = os.path.join(os.path.dirname(__file__), 'static', 'admin')
# Dossier d'installation : /opt/kbmc dans l'appliance (paquet, LICENSE, VERSION de l'OVA), racine du dépôt en
# développement. Le code source servi (AGPL-3.0 § 13) est pris dans ce dossier, liste fermée de fichiers.
RACINE_INSTALLEE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCE_INCLUS = ('kbmc', 'LICENSE', 'README.md', 'CHANGELOG.md', 'appliance', 'docs', 'tools', 'tests')
AUTEURS = {'fr': 'Gregory Roche et Claude Code', 'en': 'Gregory Roche and Claude Code'}


def a_propos() -> dict:
    """Nom, versions (logiciel et OVA), auteurs, licence et adresse du code source de l'appliance."""
    ova = None
    f = os.path.join(RACINE_INSTALLEE, 'VERSION')
    if os.path.exists(f):
        ova = {'version': open(f).read().strip(), 'date': None}
        fb = os.path.join(RACINE_INSTALLEE, 'BUILD')
        if os.path.exists(fb):
            ova['date'] = open(fb).read().strip()
    return {'nom': 'kbmc', 'version': VERSION, 'ova': ova, 'auteurs': AUTEURS, 'licence': 'AGPL-3.0-or-later',
            'licence_url': '/licence', 'source_url': f'/source/kbmc-{VERSION}.tar.gz', 'ksocle': ksocle.__version__}


def archive_source() -> bytes:
    """Archive tar.gz du code source installé (fichiers de SOURCE_INCLUS, sans caches Python)."""
    import io
    import tarfile
    tampon = io.BytesIO()

    def filtre(ti: tarfile.TarInfo):
        if '__pycache__' in ti.name.split('/') or ti.name.endswith('.pyc'):
            return None
        ti.uid = ti.gid = 0
        ti.uname = ti.gname = 'root'
        return ti
    with tarfile.open(fileobj=tampon, mode='w:gz') as t:
        for n in SOURCE_INCLUS:
            p = os.path.join(RACINE_INSTALLEE, n)
            if os.path.exists(p):
                t.add(p, arcname=f'kbmc-{VERSION}/{n}', filter=filtre)
    return tampon.getvalue()


COMMUN = os.path.join(os.path.dirname(__file__), 'static', 'commun')       # thème et langue, communs aux interfaces
CSP = ("default-src 'self'; img-src 'self' data: blob:; style-src 'self'; script-src 'self'; connect-src 'self'; "
       "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")


class Refus(Exception):
    def __init__(self, statut: int, message: str, cle: str | None = None):
        super().__init__(message)
        self.statut, self.message, self.cle = statut, message, cle


# écritures du socle qui changent ce que la configuration recopie (la connexion crée aussi le TOTP demandé au déploiement)
MIROIR = ('/api/v1/access', '/api/v1/me', '/api/v1/setup', '/api/v1/alerts', '/api/v1/logs', '/api/v1/auth/totp')
NIVEAU = {r: i for i, r in enumerate(cf.ROLES_ADMIN)}


def erreur(message: str, langue: str, cle: str | None = None, traduit: bool = False) -> dict:
    """`detail` : texte d'origine (français) pour les clients de l'API, traduit pour l'interface (en-tête X-Langue)."""
    t = traduire(message, langue)
    return {'detail': t if traduit else message, 'key': cle or 'error', 'erreur': t}


def creer(app_kbmc, etat_service, socle=None) -> FastAPI:
    """app_kbmc : engine.Appliance ; etat_service : objet du serveur (écoutes actives, IP d'administration) ; socle :
    administration.Administration (créée ici si le service ne l'a pas déjà fait)."""
    if socle is None:
        from .administration import Administration
        socle = Administration(app_kbmc, etat_service)
    api = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    installer_cache(api, prefixes=('/static/',), pages=('/',))     # ksocle ≥ 0.4.0 : revalidation après mise à jour
    A = app_kbmc
    api.state.socle = socle

    def refuser(request: Request, message: str, statut: int, cle: str | None = None) -> JSONResponse:
        return JSONResponse(erreur(message, langue_requete(request), cle, 'x-langue' in request.headers), status_code=statut)

    @api.exception_handler(Refus)
    async def _refus(request: Request, e: Refus):
        return refuser(request, e.message, e.statut, e.cle)

    @api.exception_handler(cf.ConfigError)
    async def _cfgerr(request: Request, e: cf.ConfigError):
        return refuser(request, str(e), 400)

    @api.exception_handler(ValidationError)
    async def _validation(request: Request, e: ValidationError):
        # valeurs d'un objet de la configuration refusées par le modèle (champ absent ou mal formé) : 400, pas 500
        return refuser(request, cf.errors_text(e), 400)

    @api.exception_handler(travaux.EnPause)
    async def _pause(request: Request, e: travaux.EnPause):
        return refuser(request, str(e), 503, 'travaux.pause')

    @api.exception_handler(ErreurHyperviseur)
    async def _hyperr(request: Request, e: ErreurHyperviseur):
        return refuser(request, str(e), 502)

    @api.exception_handler(ErreurBmc)
    async def _bmcerr(request: Request, e: ErreurBmc):
        return refuser(request, e.message_source, e.statut)

    @api.middleware('http')
    async def entetes(request: Request, suite):
        rep = await suite(request)
        rep.headers['X-Frame-Options'] = 'DENY'
        rep.headers['X-Content-Type-Options'] = 'nosniff'
        rep.headers['Referrer-Policy'] = 'no-referrer'
        rep.headers['Strict-Transport-Security'] = 'max-age=63072000'
        rep.headers.setdefault('Content-Security-Policy', CSP)
        return rep

    # ---------------------------------------------------------------- identité
    def client(request: Request) -> str:
        return request.client.host if request.client else ''

    def session(request: Request, role: str = 'reader') -> dict:
        """Personne ou jeton d'API reconnu par le socle (cookie, X-Requested-With, « Authorization: Bearer kbmc_… ») ; rôle
        minimum de cette route."""
        i = request.state.identite
        if i is None:
            raise Refus(401, 'Session expirée : se reconnecter.', 'auth.session')
        store.CONTEXTE.set({'methode': i.methode, 'adresse': client(request)})
        if NIVEAU.get(i.role, -1) < NIVEAU[role]:
            raise Refus(403, 'réservé aux administrateurs' if role == 'admin' else 'réservé aux opérateurs et administrateurs')
        return {'utilisateur': i.utilisateur, 'role': i.role, 'methode': 'token' if i.methode == 'jeton' else i.methode,
                'identite': i, 'cookies': request.cookies, 'adresse': client(request)}

    def reauth(s: dict, d: dict, mdp: bool = False) -> None:
        """Actions sensibles (certificat, export avec secrets, restauration) : preuve d'identité redemandée
        par le socle (mot de passe, code TOTP, nouvelle connexion OIDC) ; jeton d'API toujours refusé.
        `mdp` : mot de passe exigé d'un compte local, un code ne suffit pas."""
        preuve = next((str(d[k]) for k in ('reauth_password', 'mot_de_passe', 'password', 'code') if d.get(k)), '')
        socle.acces.reauth(s['identite'], preuve, s['cookies'], s['adresse'], mdp)

    async def corps(request: Request) -> dict:
        try:
            d = await request.json()
        except ValueError:
            raise Refus(400, 'JSON invalide') from None
        if not isinstance(d, dict):
            raise Refus(400, 'objet JSON attendu')
        return d

    def enregistrer(cfg, sec, s, action, detail=None):
        A.enregistrer(cfg, sec, s['utilisateur'], action, detail)

    # ---------------------------------------------------------------- page et fichiers
    @api.get('/')
    async def page():
        return FileResponse(os.path.join(STATIQUE, 'index.html'),
                            headers={'Cache-Control': 'no-cache', 'Content-Security-Policy': CSP})

    @api.get('/static/{f:path}')
    async def statique(f: str):
        # fichiers de kbmc, puis fichiers d'interface communs de ksocle (ports-view.js…, ksocle.chemin_web())
        bases = [(COMMUN, f[7:])] if f.startswith('commun/') else [(STATIQUE, f), (ksocle.chemin_web(), f)]
        for base, rel in bases:
            p = os.path.realpath(os.path.join(base, rel))
            if p.startswith(os.path.realpath(base) + os.sep) and os.path.isfile(p):
                return FileResponse(p, headers={'Cache-Control': 'no-cache'})
        return PlainTextResponse('introuvable', status_code=404)

    @api.get('/favicon.ico')
    async def favicon():
        return FileResponse(os.path.join(STATIQUE, 'favicon.svg'), media_type='image/svg+xml')

    # ---------------------------------------------------------------- À propos, licence, code source (AGPL § 13)
    @api.get('/api/v1/about')
    def about():
        # page À propos du socle, avec les champs de kbmc (version de l'OVA, licence et code source livrés)
        k = a_propos()
        return {**k, **socle.maj.a_propos(), 'url_licence': k['licence_url'], 'url_depot': k['source_url'],
                'url_releases': 'https://github.com/komavil/kbmc/releases', 'maj': socle.maj.resume(), 'aide': socle.aide}

    @api.get('/api/apropos')
    async def apropos():
        return {**a_propos(), 'aide': socle.aide}

    @api.get('/licence')
    async def licence():
        f = os.path.join(RACINE_INSTALLEE, 'LICENSE')
        return FileResponse(f, media_type='text/plain; charset=utf-8', headers={'Cache-Control': 'no-cache'})

    @api.get('/source/kbmc-{v}.tar.gz')
    async def source(v: str):
        if v != VERSION:
            raise Refus(404, 'version inconnue')
        donnees = await asyncio.to_thread(archive_source)
        return Response(donnees, media_type='application/gzip',
                        headers={'Content-Disposition': f'attachment; filename="kbmc-{VERSION}.tar.gz"'})

    @api.get('/api/public')
    async def public():
        return {'version': VERSION, 'nom': systeme.nom(), **socle.methodes_supplement()}

    # ---------------------------------------------------------------- état général
    def resume_bmc(b) -> dict:
        sim = A.bmcs.get(b.id)
        alim = None
        if sim is not None:
            t, v = sim._cache_alim
            alim = v or None
        e = etat_service.ecoutes.get(b.id, {})
        return {'id': b.id, 'solution': personas.get(b.solution).nom, 'id_solution': b.solution, 'modele': b.model,
                'licence': b.license, 'ip': b.network.address,
                'nom': b.network.hostname, 'vm': b.vm.name, 'hyperviseur': b.vm.hypervisor, 'alimentation': alim,
                'service_tag': b.service_tag, 'firmware': b.firmware, 'ecoutes': e,
                'media': (sim.etat['vmedia']['1'] if sim else {}).get('image'),
                'media_etat': (sim.etat['vmedia']['1'] if sim else {}).get('etat')}

    def resume_sauvegarde() -> dict | None:
        """Sauvegarde de l'application au tableau de bord : dernière tentative, dernière réussite, prochaine."""
        S = getattr(etat_service, 'sauvegardes', None)
        if S is None:
            return None
        r = S.resume()
        garder = ('ts', 'ok', 'fichier', 'taille', 'destination', 'planifiee', 'erreur', 'erreur_en')
        return {'actif': r['actif'], 'prochaine': r['prochaine'], 'destination': r['destination'],
                'derniere': {k: v for k, v in (r['derniere'] or {}).items() if k in garder} or None,
                'reussie': {k: v for k, v in (r['reussie'] or {}).items() if k in garder} or None}

    @api.get('/api/etat')
    async def etat(request: Request):
        session(request)
        c = A.config
        return {'version': VERSION, 'nom': systeme.nom(), 'ip_admin': etat_service.ip_admin,
                'hyperviseurs': [{'id': h.id, 'adresse': h.address, 'utilisateur': h.username,
                                  'datastore': h.media_datastore, 'perimetre': h.scope.model_dump()}
                                 for h in c.hypervisors],
                'bmcs': [resume_bmc(b) for b in c.bmcs], 'cache': A.cache.occupation(),
                'sauvegarde': resume_sauvegarde(),
                'erreurs': [dict(x, message=traduire(x['message'], langue_requete(request))) for x in etat_service.erreurs[-20:]]}

    @api.post('/api/bmcs/{bid}/rafraichir')
    async def rafraichir(bid: str, request: Request):
        session(request)
        sim = A.bmc(bid)
        sim._invalider()
        return {'alimentation': await asyncio.to_thread(sim.alimentation)}

    # ---------------------------------------------------------------- hyperviseurs
    @api.post('/api/hyperviseurs/empreinte')
    async def empreinte(request: Request):
        session(request, 'admin')
        d = await corps(request)
        try:
            e = await asyncio.to_thread(empreinte_tls, str(d.get('adresse', '')), int(d.get('port', 443)))
        except (OSError, ValueError) as x:
            raise Refus(502, f'injoignable : {x}') from None
        return {'empreinte': e}

    @api.post('/api/hyperviseurs')
    async def hyp_ajouter(request: Request):
        s = session(request, 'admin')
        d = await corps(request)
        cfg, sec = A.copie()
        h = cf.Hypervisor(id=d.get('id', ''), address=d.get('adresse', ''), port=int(d.get('port', 443)),
                          username=d.get('utilisateur', ''), thumbprint=d.get('empreinte', ''),
                          scope=cf.Scope(name_prefix=d.get('prefixe', ''), hosts=d.get('hotes') or [],
                                         datacenters=d.get('centres') or []),
                          media_datastore=d.get('datastore', ''))
        mdp = str(d.get('mot_de_passe', ''))
        if not mdp:                     # mot de passe enregistré : jamais envoyé à une autre machine que la sienne
            avant = next((x for x in cfg.hypervisors if x.id == h.id), None)
            if avant and (avant.address, avant.port, avant.thumbprint) != (h.address, h.port, h.thumbprint):
                raise Refus(400, "adresse ou certificat changé : saisir le mot de passe de l'hyperviseur")
            mdp = sec.hypervisor_passwords.get(h.id, '')
        v = Vsphere(h.address, h.username, mdp, h.thumbprint,
                    Perimetre(h.scope.name_prefix, list(h.scope.hosts), list(h.scope.datacenters)), h.port)
        try:
            ap = await asyncio.to_thread(v.apropos)
            manque = await asyncio.to_thread(v.privileges_manquants)
            ds = await asyncio.to_thread(v.datastores)
        finally:
            v.fermer()
        if h.media_datastore not in [x['nom'] for x in ds]:
            raise Refus(400, f'datastore {h.media_datastore} introuvable ou hors périmètre')
        cfg.hypervisors = [x for x in cfg.hypervisors if x.id != h.id] + [h]
        sec.hypervisor_passwords[h.id] = mdp
        enregistrer(cfg, sec, s, 'hyperviseur.enregistre', {'id': h.id, 'adresse': h.address})
        return {'ok': True, 'apropos': ap, 'privileges_manquants': manque}

    @api.get('/api/hyperviseurs/{hid}/inventaire')
    async def inventaire(hid: str, request: Request):
        session(request)
        h = A.hyperviseur(hid)
        vms = await asyncio.to_thread(h.arbre)
        liees = {b.vm.name: b.id for b in A.config.bmcs if b.vm.hypervisor == hid}
        for x in vms:
            x['bmc'] = liees.get(x['nom'])
        return {'vms': vms, 'datastores': await asyncio.to_thread(h.datastores)}

    @api.delete('/api/hyperviseurs/{hid}')
    async def hyp_suppr(hid: str, request: Request):
        s = session(request, 'admin')
        cfg, sec = A.copie()
        if any(b.vm.hypervisor == hid for b in cfg.bmcs):
            raise Refus(409, 'des BMC simulées utilisent cet hyperviseur')
        cfg.hypervisors = [x for x in cfg.hypervisors if x.id != hid]
        sec.hypervisor_passwords.pop(hid, None)
        enregistrer(cfg, sec, s, 'hyperviseur.supprime', {'id': hid})
        return {'ok': True}

    # ---------------------------------------------------------------- BMC simulées (assistant)
    @api.get('/api/bmcs/proposition')
    async def proposition(request: Request, solution: str = 'idrac9'):
        session(request)
        if solution not in personas.PERSONAS:
            raise Refus(400, f'solution inconnue : {solution}')
        P = personas.get(solution)
        d = nouvelle_bmc_defaut(A, solution)
        d['ip_proposee'] = ip_libre_proposee()
        d['modeles'] = list(P.modeles)
        d['licences'] = [{'id': k, 'nom': v, 'media': k in P.licences_media} for k, v in P.licences.items()]
        d['utilisateur'] = P.compte[0]
        d['suffixe'] = P.suffixe
        d['serie_long'] = P.serie_long
        d['user_max'] = P.user_max
        d['fw_motif'] = P.fw_motif
        d['solutions'] = [{'id': x.id, 'nom': x.nom, 'famille': x.famille, 'editeur': x.editeur}
                          for x in personas.PERSONAS.values()]
        d['mot_de_passe'] = crypto.random_password(12)
        return d

    def ip_libre_proposee() -> str | None:
        prises = {b.network.address.split('/')[0] for b in A.config.bmcs}
        base = etat_service.reseau_bmc()
        if not base:
            return None
        for ip in base.hosts():
            s = str(ip)
            if s in prises or s == etat_service.ip_admin or s.endswith('.254') or s.endswith('.1'):
                continue
            if int(s.split('.')[-1]) < 20:
                continue
            return f'{s}/{base.prefixlen}'
        return None

    @api.post('/api/bmcs/verifier-ip')
    async def verifier_ip(request: Request):
        session(request, 'operator')
        d = await corps(request)
        try:
            ip = str(ipaddress.ip_interface(str(d.get('adresse', ''))).ip)
        except ValueError:
            raise Refus(400, 'adresse IPv4 avec préfixe attendue (ex. 192.0.2.21/24)') from None
        if any(b.network.address.split('/')[0] == ip for b in A.config.bmcs if b.id != d.get('bmc')):
            return {'libre': False, 'raison': traduire('déjà attribuée à une autre BMC', langue_requete(request))}
        occupe = await asyncio.to_thread(adresse_repond, ip)
        return {'libre': not occupe,
                'raison': traduire('répond déjà sur le réseau (ping ou ARP)', langue_requete(request)) if occupe else ''}

    @api.post('/api/bmcs')
    async def bmc_creer(request: Request):
        s = session(request, 'operator')
        d = await corps(request)
        cfg, sec = A.copie()
        bid = str(d.get('id', ''))
        if any(b.id == bid for b in cfg.bmcs):
            raise Refus(409, f'BMC {bid} existe déjà')
        h = A.hyperviseur(str(d.get('hyperviseur', '')))
        vm = await asyncio.to_thread(h.vm, str(d.get('vm', '')))      # contrôle du périmètre
        mdp = str(d.get('mot_de_passe', ''))
        try:
            cf.verifier_mdp_bmc(mdp, 'mot de passe du compte root')
        except ValueError as e:
            raise Refus(400, str(e)) from None
        sol = str(d.get('solution') or 'idrac9')
        if sol not in personas.PERSONAS:
            raise Refus(400, f'solution inconnue : {sol}')
        defaut = nouvelle_bmc_defaut(A, sol)
        b = cf.Bmc(id=bid, solution=sol, model=d.get('modele') or defaut['model'],
                   license=d.get('licence') or defaut['license'], firmware=d.get('firmware') or defaut['firmware'],
                   service_tag=d.get('service_tag') or defaut['service_tag'],
                   bios_version=d.get('bios_version') or defaut['bios_version'],
                   vm=cf.BmcVm(hypervisor=d['hyperviseur'], name=d['vm'], moid=vm._moId),
                   network=cf.BmcNetwork(address=d.get('adresse', ''), gateway=d.get('passerelle') or None,
                                         hostname=d.get('nom', '')),
                   accounts=[cf.BmcAccount(slot=defaut['accounts'][0]['slot'],
                                           username=d.get('utilisateur') or defaut['accounts'][0]['username'],
                                           role='Administrator')],
                   sol_port=d.get('sol_port') or None)
        if d.get('certificat') and d.get('cle'):
            try:
                crypto.verifier_paire(d['certificat'], d['cle'])
            except (ValueError, TypeError) as e:
                raise Refus(400, f'certificat : {e}') from None
            b.certificate = cf.BmcCertificate(mode='imported', pem=d['certificat'])
            sec.bmc_keys[bid] = d['cle']
        cfg.bmcs.append(b)
        sec.bmc_passwords.setdefault(bid, {})[b.accounts[0].username] = mdp
        enregistrer(cfg, sec, s, 'bmc.creee', {'id': bid, 'vm': b.vm.name, 'ip': b.network.address})
        await asyncio.to_thread(A.certificat, bid)
        return {'ok': True, 'id': bid, 'avertissement': await port_serie(b, langue_requete(request))}

    async def port_serie(b, langue: str = 'fr') -> str | None:
        """SOL : port série réseau (mode serveur) ajouté à la VM ; possible seulement VM éteinte."""
        if not b.sol_port:
            return None
        try:
            await asyncio.to_thread(A.hyperviseur(b.vm.hypervisor).port_serie, b.vm.name, b.sol_port)
            return None
        except ErreurHyperviseur as e:
            return traduire(f'SOL : {e}', langue)

    @api.patch('/api/bmcs/{bid}')
    async def bmc_modifier(bid: str, request: Request):
        s = session(request, 'operator')
        d = await corps(request)
        cfg, sec = A.copie()
        b = next((x for x in cfg.bmcs if x.id == bid), None)
        if b is None:
            raise Refus(404, 'BMC inconnue')
        for cle, attr in (('modele', 'model'), ('licence', 'license'), ('firmware', 'firmware'),
                          ('bios_version', 'bios_version'), ('sol_port', 'sol_port')):
            if cle in d:
                setattr(b, attr, d[cle] if d[cle] != '' else None)
        if 'services' in d:
            b.services = cf.BmcServices(**{**b.services.model_dump(), **d['services']})
        if 'adresse' in d or 'nom' in d or 'passerelle' in d:
            b.network = cf.BmcNetwork(address=d.get('adresse', b.network.address),
                                      gateway=d.get('passerelle', b.network.gateway) or None,
                                      hostname=d.get('nom', b.network.hostname))
            b.certificate = cf.BmcCertificate() if b.certificate.mode == 'self-signed' else b.certificate
            if b.certificate.mode == 'self-signed':
                sec.bmc_keys.pop(bid, None)
        if d.get('mot_de_passe_root'):
            try:
                cf.verifier_mdp_bmc(d['mot_de_passe_root'])
            except ValueError as e:
                raise Refus(400, str(e)) from None
            sec.bmc_passwords.setdefault(bid, {})[b.accounts[0].username] = d['mot_de_passe_root']
        enregistrer(cfg, sec, s, 'bmc.modifiee', {'id': bid, 'champs': sorted(d)})
        await asyncio.to_thread(A.certificat, bid)
        return {'ok': True, 'avertissement': await port_serie(b, langue_requete(request)) if 'sol_port' in d else None}

    @api.delete('/api/bmcs/{bid}')
    async def bmc_suppr(bid: str, request: Request):
        s = session(request, 'operator')
        cfg, sec = A.copie()
        if not any(b.id == bid for b in cfg.bmcs):
            raise Refus(404, 'BMC inconnue')
        sim = A.bmcs.get(bid)
        if sim is not None and sim.media('1')['inserted']:
            try:
                await asyncio.to_thread(sim.ejecter, '1', 'admin')
            except ErreurBmc as e:
                log.warning('éjection avant suppression : %s', e.message)
        cfg.bmcs = [b for b in cfg.bmcs if b.id != bid]
        sec.bmc_passwords.pop(bid, None)
        sec.bmc_keys.pop(bid, None)
        enregistrer(cfg, sec, s, 'bmc.supprimee', {'id': bid})
        for t in ('etat', 'jobs', 'journal'):
            store.x(f'DELETE FROM {t} WHERE bmc=?', (bid,))      # noqa: S608 — nom de table constant
        return {'ok': True}

    # ---------------------------------------------------------------- cache de médias
    @api.get('/api/medias')
    async def medias(request: Request):
        session(request)
        return {'medias': A.cache.lister(), 'occupation': A.cache.occupation()}

    @api.delete('/api/medias/{sha}')
    async def media_suppr(sha: str, request: Request):
        s = session(request, 'operator')
        if any(sim.etat['vmedia'][k].get('sha256') == sha for sim in A.bmcs.values() for k in ('1', '2')):
            raise Refus(409, 'image connectée à une BMC : déconnectez-la d\'abord')
        A.cache.purger(sha)
        store.audit(s['utilisateur'], 'media.purge', sha)
        return {'ok': True}

    # ---------------------------------------------------------------- journaux
    @api.get('/api/requetes')
    async def requetes(request: Request, bmc: str = '', non_implementees: int = 0, limite: int = 300):
        session(request)
        sql, args = 'SELECT * FROM requetes WHERE 1=1', []
        if bmc:
            sql += ' AND bmc=?'
            args.append(bmc)
        if non_implementees:
            sql += ' AND implemente=0'
        sql += ' ORDER BY id DESC LIMIT ?'
        args.append(max(1, min(limite, 5000)))
        return store.q(sql, tuple(args))

    @api.get('/api/requetes/synthese')
    async def synthese(request: Request):
        session(request)
        return store.q('SELECT bmc, proto, methode, chemin, outil, COUNT(*) AS n, MAX(ts) AS dernier FROM requetes '
                       'WHERE implemente=0 GROUP BY bmc, proto, methode, chemin, outil ORDER BY n DESC LIMIT 500')

    @api.post('/api/v1/config/export')
    @api.post('/api/config/export')
    async def config_export(request: Request):
        s = session(request, 'admin')
        d = await corps(request)
        cfg, sec = A.copie()
        cfg.meta = cf.Meta(created=time.strftime('%Y-%m-%dT%H:%M:%S%z'), source_host=systeme.nom(),
                           kbmc_version=VERSION, generator='kbmc admin')
        phrase = str(d.get('phrase', ''))
        if phrase:
            if len(phrase) < 12:
                raise Refus(400, 'phrase de passe : 12 caractères au moins')
            reauth(s, d)       # tous les secrets (vCenter, BMC, Keycloak, AD, TOTP) sortent, chiffrés par l'appelant
            cfg.secrets = cf.encrypt_secrets(sec, phrase)
        store.audit(s['utilisateur'], 'config.export', 'avec secrets' if phrase else 'sans secrets')
        texte = cf.dump_yaml(cfg if phrase else cf.sans_empreintes(cfg))
        return Response(texte, media_type='application/yaml',
                        headers={'Content-Disposition': f'attachment; filename="kbmc-config-{systeme.nom()}.yaml"'})

    def lire_proposition(d: dict) -> tuple[cf.KbmcConfig, cf.Secrets]:
        nouveau = cf.load(str(d.get('texte', '')))
        sec = A.secrets.model_copy(deep=True)
        if nouveau.secrets is not None:
            sec = cf.decrypt_secrets(nouveau.secrets, str(d.get('phrase', '')) or None)
        nouveau = nouveau.model_copy(update={'secrets': None, 'meta': None})
        empreintes = {u.username: u.password_hash for u in A.config.users}      # fichier sans secrets : mots de passe en service
        for u in nouveau.users:
            u.password_hash = u.password_hash or empreintes.get(u.username)
        if nouveau.admin.password_hash is None and nouveau.admin.username == A.config.admin.username:
            nouveau.admin.password_hash = A.config.admin.password_hash
        manque = [b.id for b in nouveau.bmcs if not sec.bmc_passwords.get(b.id)]
        manque += [h.id for h in nouveau.hypervisors if not sec.hypervisor_passwords.get(h.id)]
        return nouveau, sec, manque

    @api.post('/api/v1/config/preview')
    @api.post('/api/config/apercu')
    async def config_apercu(request: Request):
        session(request, 'admin')
        d = await corps(request)
        nouveau, _, manque = lire_proposition(d)
        actuel = cf.to_dict(A.config)
        prop = cf.to_dict(nouveau)
        for x in (actuel, prop):
            x.pop('meta', None)
            x.pop('secrets', None)
            cf.masquer_empreintes(x)
        diff = cf.diff(actuel, prop)
        return {'differences': diff, 'sections': cf.sections_changees(diff), 'secrets_manquants': manque}

    @api.post('/api/v1/config/apply')
    @api.post('/api/config/appliquer')
    async def config_appliquer(request: Request):
        s = session(request, 'admin')
        d = await corps(request)
        # le texte remplace aussi le compte administrateur, les comptes, l'accès et les secrets
        reauth(s, d)
        nouveau, sec, manque = lire_proposition(d)
        if manque:
            raise Refus(400, 'secrets absents pour : ' + ', '.join(manque) + ' (exportez avec une phrase de passe, '
                        'ou déclarez ces éléments dans l\'interface)')
        if nouveau.admin.password_hash is None:      # toujours un administrateur local : celui en service
            nouveau.admin = A.config.admin.model_copy()
            sec.admin_totp = A.secrets.admin_totp
            nouveau.users = [u for u in nouveau.users if u.username != nouveau.admin.username]
        diff = cf.diff(cf.to_dict(A.config), cf.to_dict(nouveau))
        with socle.verrou_acces(), A._verrou:                 # configuration et socle changés ensemble
            enregistrer(nouveau, sec, s, 'config.appliquee', {'sections': cf.sections_changees(diff), 'n': len(diff)})
            socle.prendre(nouveau, sec, True)
        return {'ok': True, 'sections': cf.sections_changees(diff)}

    @api.get('/api/v1/config/schema')
    @api.get('/api/config/schema')
    async def config_schema():
        return JSONResponse(cf.json_schema())

    # ---------------------------------------------------------------- schémas vivants
    def donnees_schema() -> dict:
        c = A.config
        h = c.hypervisors[0] if c.hypervisors else None
        bmcs = []
        for b in c.bmcs:
            r = resume_bmc(b)
            sim = A.bmcs.get(b.id)
            hote = ''
            if sim is not None and sim._cache_hw[1]:
                hote = sim._cache_hw[1].get('hote', '')
            bmcs.append({'id': b.id, 'ip': b.network.address.split('/')[0], 'modele': b.model,
                         'solution': personas.get(b.solution).nom,
                         'vm': b.vm.name, 'hote': hote or (h.scope.hosts[0] if h and h.scope.hosts else 'ESXi'),
                         'alim': r['alimentation'] or 'Off',
                         'media': (r['media'] or '').replace('\\', '/').rsplit('/', 1)[-1]})
        return {'appliance': {'nom': systeme.nom(), 'ip': etat_service.ip_admin or ''},
                'hyperviseur': {'adresse': h.address if h else '—', 'datastore': h.media_datastore if h else ''},
                'bmcs': bmcs}

    @api.get('/api/schemas/{nom}.svg')
    async def schema_svg(nom: str, request: Request, langue: str = 'fr', theme: str = ''):
        session(request)
        if nom not in ('architecture', 'liaisons', 'flux') or langue not in ('fr', 'en'):
            raise Refus(404, 'schéma inconnu')
        for sim in list(A.bmcs.values()):
            try:
                await asyncio.to_thread(sim.alimentation)
                await asyncio.to_thread(sim.materiel)
            except ErreurBmc:
                pass
        svg = getattr(schemas, nom)(donnees_schema(), langue, theme or None)
        return Response(svg, media_type='image/svg+xml', headers={'Cache-Control': 'no-store'})

    @api.get('/api/v1/ports')
    @api.get('/api/ports')
    async def ports_api(request: Request):
        """Ports ouverts à l'instant par le pare-feu de l'appliance (le tableau et les schémas des flux sont statiques :
        /static/ports-data.js, généré depuis tools/docs/ports_data.py)."""
        session(request)
        tcp, udp = ports.ports_ecoute(A.config, os.environ.get('KBMC_ADMIN_BIND', 'auto'))
        return {'ecoutes': {'tcp': sorted(tcp), 'udp': sorted(udp)}}

    @api.get('/api/ports/releve')
    async def ports_releve(request: Request):
        """Relevé interne « ss -H -tuln » de l'appliance (lecture seule), comparé au tableau des ports."""
        session(request)
        try:
            r = subprocess.run(ports.SS, capture_output=True, text=True, timeout=10)
        except (OSError, subprocess.TimeoutExpired) as e:
            log.warning('relevé des ports : %s', e)
            raise Refus(503, 'relevé des ports impossible') from None
        if r.returncode != 0:
            log.warning('relevé des ports : %s', r.stderr.strip())
            raise Refus(503, 'relevé des ports impossible')
        lignes = ports.lire_ss(r.stdout)
        d = ports.comparer(lignes, A.config, os.environ.get('KBMC_ADMIN_BIND', 'auto'))
        return {'commande': ' '.join(ports.SS), 'date': int(time.time()), 'lignes': lignes, **d}

    @api.get('/api/v1/health')
    def health():
        """Publique : surveillance, et contrôle de l'appliance après une mise à jour (ksocle.appliance)."""
        return sante.reponse({'version': VERSION}, (lambda: store.q("SELECT cle FROM kv LIMIT 1"),
                                                    lambda: socle.stock.lire('SELECT 1 FROM socle_comptes LIMIT 1')),
                             getattr(api.state, 'taches', ()), getattr(api.state, 'fils', ()), socle.garde)

    from . import admin_appbackup, admin_socle
    outils = types.SimpleNamespace(session=session, corps=corps, enregistrer=enregistrer, reauth=reauth, client=client, socle=socle)
    admin_socle.ajouter(api, A, etat_service, outils)
    admin_appbackup.ajouter(api, A, etat_service, outils)
    installer_immuable(api, socle, 'kbmc')
    socle.installer(api)

    @api.middleware('http')
    async def copie_administration(request: Request, suite):
        """Comptes, accès, alertes et syslog changés par le socle : recopiés dans la configuration avant la réponse, une
        fois scellés : un changement annulé n'y arrive jamais."""
        rep = await suite(request)
        if request.method not in ('GET', 'HEAD', 'OPTIONS') and request.url.path.startswith(MIROIR) and rep.status_code < 400:
            try:
                if socle.garde is not None and socle.garde.marque:
                    await asyncio.to_thread(socle.garde.valider)
                await asyncio.to_thread(socle.miroir)
            except SceauErreur:
                pass                      # accès d'avant déjà remis : le socle répond 503 à la place
            except Exception as e:  # noqa: BLE001 - le changement est fait, seule sa copie manque : dit au tableau de bord
                log.exception('copie de l\'administration dans la configuration')
                etat_service.erreur('configuration', f'administration non recopiée : {type(e).__name__}')
        return rep
    return api


def adresse_repond(ip: str) -> bool:
    """Vrai si l'adresse répond déjà : ping, puis entrée ARP résolue."""
    try:
        r = subprocess.run(['ping', '-c', '1', '-W', '1', ip], capture_output=True, timeout=5)
        if r.returncode == 0:
            return True
    except (OSError, subprocess.TimeoutExpired):
        pass
    try:
        with open('/proc/net/arp') as f:
            for ligne in f.readlines()[1:]:
                p = ligne.split()
                if p and p[0] == ip and p[2] != '0x0':
                    return True
    except OSError:
        pass
    try:
        socket.create_connection((ip, 443), timeout=0.5).close()
        return True
    except OSError:
        return False
