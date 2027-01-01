"""Réglages propres à kbmc, certificat HTTPS de l'administration, export simple et révisions de la configuration, ajoutés à l'API de
admin.py. Accès, assistant, alertes, journaux et sécurité : ksocle.admin ; nom, réseau, heure, alimentation et mises à jour de la machine :
page Système immuable (ksocle.appliance.page)."""
from __future__ import annotations

import asyncio
import json
import time

from fastapi import Request
from fastapi.responses import Response

from . import VERSION, configfile as cf, crypto, sauvegarde, store, systeme


def ajouter(api, A, etat_service, h):
    from .admin import Refus

    # ================================================================ Réglages (propres à kbmc)
    @api.get('/api/v1/settings')
    async def reglages(request: Request):
        h.session(request, 'admin')
        return A.config.options.model_dump(mode='json')

    @api.put('/api/v1/settings')
    async def reglages_poser(request: Request):
        s = h.session(request, 'admin')
        d = await h.corps(request)
        cfg, sec = A.copie()
        cfg.options = cf.Options.model_validate({**cfg.options.model_dump(), **d})
        h.enregistrer(cfg, sec, s, 'settings.set', cfg.options.model_dump(mode='json'))
        return {'ok': True}

    # ================================================================ certificat HTTPS de l'administration (écrit par root)
    def moteur():
        m = getattr(etat_service, 'moteur', None)
        if m is None or not m.actif():
            raise Refus(404, 'appliance seulement')
        return m

    @api.get('/api/v1/certificat')
    async def certificat_lire(request: Request):
        h.session(request)
        pem = sauvegarde.certificat_admin(A.dossier)
        return {'actif': False} if pem is None else {'actif': True, **crypto.infos_certificat(pem[0])}

    @api.put('/api/v1/certificat')
    async def certificat_importer(request: Request):
        s = h.session(request, 'admin')
        d = await h.corps(request)
        m = moteur()
        cert, cle = str(d.get('cert', '')), str(d.get('key', ''))
        if '-----BEGIN CERTIFICATE-----' not in cert or 'PRIVATE KEY-----' not in cle or len(cert + cle) > 200000:
            raise Refus(400, 'certificat et clé PEM attendus')
        try:
            crypto.verifier_paire(cert, cle)
            info = crypto.infos_certificat(cert)
        except ValueError as e:
            raise Refus(400, f'certificat : {e}') from None
        h.reauth(s, d)                  # certificat d'un autre : il pourrait lire le mot de passe d'un administrateur
        r = await asyncio.to_thread(m.appeler, 'certificat_reprendre', certificat=cert, cle=cle)
        store.audit(s['utilisateur'], 'system.tls_import', info['sujet'], {'empreinte': info['empreinte_sha256']})
        return {'ok': True, 'certificat': info, 'relance': bool(r.get('change'))}

    # ================================================================ Configuration : export simple et révisions
    @api.get('/api/v1/config/export')
    async def config_export_simple(request: Request):
        s = h.session(request, 'admin')
        cfg, _ = A.copie()
        cfg.meta = cf.Meta(created=time.strftime('%Y-%m-%dT%H:%M:%S%z'), source_host=systeme.nom(),
                           kbmc_version=VERSION, generator='kbmc admin')
        store.audit(s['utilisateur'], 'config.export', 'sans secrets')
        return Response(cf.dump_yaml(cf.sans_empreintes(cfg)), media_type='application/yaml',
                        headers={'Content-Disposition':
                                 f'attachment; filename="kbmc-config-{systeme.nom()}.yaml"'})

    @api.get('/api/v1/config/revisions')
    async def revisions(request: Request, limite: int = 50):
        h.session(request, 'admin')
        return store.q('SELECT id, ts, auteur, action FROM revisions ORDER BY id DESC LIMIT ?',
                       (max(1, min(limite, 200)),))

    @api.get('/api/v1/config/revisions/{rid}')
    async def revision(rid: int, request: Request):
        h.session(request, 'admin')
        r = store.q('SELECT * FROM revisions WHERE id=?', (rid,))
        if not r:
            raise Refus(404, 'révision inconnue')
        cfg = cf.validate(json.loads(r[0]['config']))
        return Response(cf.dump_yaml(cf.sans_empreintes(cfg)), media_type='application/yaml',
                        headers={'Content-Disposition': f'attachment; filename="kbmc-config-revision-{rid}.yaml"'})
