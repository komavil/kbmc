# SPDX-License-Identifier: AGPL-3.0-or-later
"""BMC simulées, hyperviseurs, réseau hors bande et options de kbmc dans la configuration signée (root).

Ils vivent dans la base du service. Une base modifiée hors de l'interface (disque de données monté ailleurs) lierait une BMC à une autre VM
ou enverrait kbmc vers un autre hyperviseur : la version signée porte leur description, jamais un mot de passe ni une clé privée. Le
service transmet chaque changement ; root ne le signe que si la base était, juste avant, celle de la version signée. Une différence n'est
jamais corrigée seule : une personne garde l'état en service ou remet la version signée (page Système immuable).

Le détail d'une BMC (modèle, licence, comptes…) est validé par le service, qui l'interprète ; root n'en contrôle que l'identifiant,
l'adresse, la forme et la taille, et refuse tout champ de secret."""
from __future__ import annotations

import ipaddress
import json
import os
import re

from ksocle.appliance import moteur as m
from ksocle.appliance.formats import FormatJson

IDENT = re.compile(r'[a-z][a-z0-9-]{0,30}')
CARTE = re.compile(r'[a-z][a-z0-9.]{1,14}')
CLE = re.compile(r'[a-z][a-z0-9_]{0,40}')
EMPREINTE = re.compile(r'([0-9A-F]{2}:){31}[0-9A-F]{2}')
SECRET = re.compile(r'pass(word|phrase)|secret|token|totp|hash|private|(^|_)key')
MAXI = {'bmcs': 256, 'hypervisors': 32}
CHAMPS = (*MAXI, 'oob', 'options')
ENTREE_MAX = 64 << 10
PEM_MAX = 100_000
TOTAL_MAX = 3 << 20                                  # le socle refuse au-delà de 4 Mio, identité comprise
OPTIONS = {'request_log_days': 14, 'unimplemented_log': True}      # celles d'une base neuve : la première version signée lui est égale
CTL = ['/usr/bin/python3', '-P', '-s', '-m', 'kbmc.ctl']


# ============================================================================================== validation
def _forme(v, quoi: str, niveau: int = 0) -> None:
    """Valeurs simples, listes et objets, sans secret ; ValueError sinon."""
    if niveau > 6:
        raise ValueError(f'{quoi} : trop de niveaux')
    if isinstance(v, dict):
        for k, x in v.items():
            if not isinstance(k, str) or not CLE.fullmatch(k):
                raise ValueError(f'{quoi} : champ invalide')
            if SECRET.search(k):
                raise ValueError(f'{quoi} : {k} ne va jamais dans la configuration signée')
            _forme(x, quoi, niveau + 1)
    elif isinstance(v, list):
        for x in v:
            _forme(x, quoi, niveau + 1)
    elif isinstance(v, str):
        if 'PRIVATE KEY' in v or re.search(r'[\x00-\x08\x0b-\x1f\x7f]', v):
            raise ValueError(f'{quoi} : texte refusé')
    elif not (v is None or isinstance(v, (bool, int))):
        raise ValueError(f'{quoi} : valeur refusée')


def _entree(x, nom: str) -> dict:
    i = str(x.get('id') or '') if isinstance(x, dict) else ''
    if not IDENT.fullmatch(i):
        raise ValueError(f'{nom} : identifiant invalide ({i[:40]})')
    if len(json.dumps(x)) > ENTREE_MAX:
        raise ValueError(f'{nom} : {i} trop grand')
    _forme(x, f'{nom} : {i}')
    return x


def adresse_bmc(x: dict) -> str:
    r = x.get('network')
    try:
        a = ipaddress.IPv4Interface(str(r['address']))
    except (TypeError, KeyError, ValueError):
        raise ValueError(f'bmcs : {x["id"]} : adresse IPv4 avec préfixe attendue') from None
    return str(a.ip)


def _bmc(x) -> dict:
    x = _entree(x, 'bmcs')
    adresse_bmc(x)
    if not isinstance(x.get('vm'), dict) or not IDENT.fullmatch(str(x['vm'].get('hypervisor') or '')):
        raise ValueError(f'bmcs : {x["id"]} : VM liée attendue')
    return x


def _hyperviseur(x) -> dict:
    x = _entree(x, 'hypervisors')
    if not EMPREINTE.fullmatch(str(x.get('thumbprint') or '')):
        raise ValueError(f'hypervisors : {x["id"]} : empreinte SHA-256 du certificat attendue')
    return x


UNE = {'bmcs': _bmc, 'hypervisors': _hyperviseur}


def _oob(v) -> dict:
    v = {} if v is None else v
    if not isinstance(v, dict) or set(v) - {'interface', 'vlan'}:
        raise ValueError('oob : {interface, vlan} attendu')
    c, n = v.get('interface'), v.get('vlan')
    if c is not None and not (isinstance(c, str) and CARTE.fullmatch(c)):
        raise ValueError('oob : carte invalide')
    if n is not None and (isinstance(n, bool) or not isinstance(n, int) or not 1 <= n <= 4094):
        raise ValueError('oob : VLAN 1 à 4094')
    return {'interface': c, 'vlan': n}


def _options(v) -> dict:
    v = {} if v is None else v
    if not isinstance(v, dict) or len(v) > 40 or any(not isinstance(x, (bool, int)) for x in v.values()):
        raise ValueError('options : nombres et oui / non seulement')
    _forme(v, 'options')
    return {**OPTIONS, **v}


def _ensemble(out: dict) -> dict:
    """Ce qui lie les entrées entre elles : adresses uniques, hyperviseur déclaré, taille."""
    adresses = [adresse_bmc(b) for b in out['bmcs']]
    if len(set(adresses)) != len(adresses):
        raise ValueError('bmcs : adresse en double')
    absents = sorted({b['vm']['hypervisor'] for b in out['bmcs']} - {h['id'] for h in out['hypervisors']})
    if absents:
        raise ValueError(f'bmcs : hyperviseur non déclaré ({", ".join(absents)[:80]})')
    if len(json.dumps(out)) > TOTAL_MAX:
        raise ValueError('BMC et hyperviseurs : description trop grande pour la configuration signée')
    return out


def valider(d: dict) -> dict:
    """{bmcs, hypervisors, oob, options} validés, listes triées ; ValueError à la première entrée refusée ou en double."""
    out = {}
    for nom, une in UNE.items():
        v = d.get(nom)
        v = [] if v is None else v
        if not isinstance(v, list) or len(v) > MAXI[nom]:
            raise ValueError(f'{nom} : liste de {MAXI[nom]} entrées au plus attendue')
        r = sorted((une(x) for x in v), key=lambda x: x['id'])
        if len({x['id'] for x in r}) != len(r):
            raise ValueError(f'{nom} : entrée en double')
        out[nom] = r
    out['oob'], out['options'] = _oob(d.get('oob')), _options(d.get('options'))
    return _ensemble(out)


def listes(d: dict | None) -> dict:
    return valider({k: (d or {}).get(k) for k in CHAMPS})


def _listes_de(a: dict, cle: str) -> dict:
    v = a.get(cle)
    if not isinstance(v, dict) or set(v) != set(CHAMPS):
        raise ValueError(f'{cle} : {", ".join(CHAMPS)} attendus')
    return listes(v)


# ============================================================================================== base du service, lue et écrite sous son compte
def _ctl(cmd: str, entree: dict | None = None, delai: float = 25) -> dict:
    p = m.en_compte([*CTL, cmd], delai, json.dumps(entree) if entree is not None else None, env=m.env_ctl())
    if p.returncode:
        raise RuntimeError((p.stderr or '').strip()[-300:] or f'{cmd} : code {p.returncode}')
    try:
        r = json.loads((p.stdout or '').strip().split('\n')[-1])
    except ValueError:
        r = None
    if not isinstance(r, dict):
        raise RuntimeError(f'{cmd} : réponse illisible')
    return r


class FormatKbmc(FormatJson):
    """Identité, syslog, langue (communs), BMC, hyperviseurs, réseau hors bande et options. Un retour à une ancienne version ne rend
    jamais une BMC, un compte de BMC ni un hyperviseur retiré depuis (`REVENIR` du format commun)."""

    def valider(self, d) -> dict:
        return {**super().valider(d), **valider(d if isinstance(d, dict) else {})}

    def reels(self, signee: dict | None) -> dict:
        return self.valider({**super().reels(signee), **listes(_ctl('listes'))})

    def appliquer(self, d: dict) -> dict:
        """Réglages communs, puis la base si elle diffère. Une BMC ou un hyperviseur absent de la base n'est jamais recréé : son mot de passe
        n'est pas dans la version signée."""
        rep, manque = {}, []
        if _ctl('listes') != listes(d):
            r = _ctl('listes-remettre', listes(d))
            rep['listes'], manque = r.get('ecarts') or [], r.get('manquants') or []
            if rep['listes'] and os.environ.get('SOCLE_APPLI_ACTIF') != '1':
                # le service garde sa configuration en mémoire : relancé, il lit la base remise (sans effet au démarrage, il n'est pas lancé)
                m._run(['systemctl', 'try-restart', '--no-block', m.SERVICE], 60)
        rep.update(super().appliquer(d))
        if manque:
            raise RuntimeError('absents de la base, à déclarer de nouveau ou à retirer de la configuration (« Garder ») : ' + ', '.join(map(str, manque))[:300])
        return rep


# ============================================================================================== actions du moteur root
def _comparer(ici: dict) -> tuple[object, bool]:
    from ksocle.appliance import cycle
    s = cycle.signee()
    return s, s.config is not None and listes(s.config) == ici


def enregistrer(a: dict) -> dict:
    """Changement fait dans l'interface. `avant` : listes que le service avait lues, conformes à la version signée ; sinon la base a
    bougé hors de l'interface, et signer validerait cette différence."""
    from ksocle.appliance import cycle
    avant, apres = _listes_de(a, 'avant'), _listes_de(a, 'listes')
    s, conforme = _comparer(avant)
    if s.config is None:
        raise m.Refus('aucune configuration signée valable : BMC et hyperviseurs non enregistrés')
    if not conforme:
        raise m.Refus('BMC ou hyperviseurs différents de la configuration signée : choisir d\'abord de les garder ou de remettre la version signée')
    if apres == avant:
        return {'n': s.n, 'inchange': True}
    d = m.FORMAT.valider({**s.config, **apres})
    r = cycle._enregistrer(d, str(a.get('motif') or 'BMC ou hyperviseurs changés')[:200], m._auteur(a.get('auteur')))
    m.ecrire_json(m.SYSTEME, d)
    return {'n': r.get('n')}


def _openssl(cmd: list[str], entree: str) -> str:
    p = m._run(['openssl', *cmd], 20, entree)
    if p.returncode or not p.stdout:
        raise m.Refus('certificat ou clé illisible')
    return p.stdout


def certificat_reprendre(a: dict) -> dict:
    """Certificat HTTPS de l'administration importé dans l'interface ou remis par une sauvegarde : clé contrôlée, écrits par root ; service
    relancé pour le servir."""
    crt, cle = a.get('certificat'), a.get('cle')
    if not all(isinstance(x, str) and 0 < len(x) <= PEM_MAX for x in (crt, cle)):
        raise ValueError('certificat et clé PEM attendus')
    if _openssl(['x509', '-pubkey', '-noout'], crt) != _openssl(['pkey', '-pubout'], cle):
        raise m.Refus('la clé ne correspond pas au certificat')
    change = m.ecrire_sur(f'{m.TLS}/key.pem', cle, 0o640, m.GID)
    change |= m.ecrire_sur(f'{m.TLS}/cert.pem', crt, 0o644, m.GID)
    if change:
        m.journal('certificat HTTPS remplacé')
        m.banniere()
        if os.environ.get('SOCLE_APPLI_ACTIF') != '1':
            m._run(['systemctl', 'try-restart', '--no-block', m.SERVICE], 60)
    return {'change': change}


def op(action: str, a: dict, confirmer):
    if action == 'listes_comparer':
        s, conforme = _comparer(_listes_de(a, 'listes'))
        return {'etat': s.etat, 'n': s.n, 'conforme': conforme}
    if action == 'listes_enregistrer':
        return enregistrer(a)
    if action == 'certificat_reprendre':
        return certificat_reprendre(a)
    return None


def configuration_initiale(p: dict) -> None:
    """Propriétés config, config_url et passphrase : BMC, hyperviseurs et options d'un fichier kbmc-config, une fois. Le fichier est lu,
    téléchargé et déchiffré sous le compte du service ; la phrase de passe passe par l'entrée standard, jamais en argument."""
    g = lambda k: str(p.get(f'{m.NOM}.{k}') or '').strip()       # noqa: E731
    if not g('config') and not g('config_url'):
        return
    from ksocle.appliance import cycle
    r = _ctl('config-initiale', {'config': g('config'), 'config_url': g('config_url'), 'passphrase': p.get(f'{m.NOM}.passphrase') or ''}, 120)
    m.journal(f'fichier de configuration repris : {len(r.get("bmcs") or [])} BMC')
    s = cycle.signee()
    if s.config is not None and listes(s.config) != listes(r):
        d = m.FORMAT.valider({**s.config, **listes(r)})
        cycle._enregistrer(d, 'fichier de configuration repris au déploiement', m.NOM)
        m.ecrire_json(m.SYSTEME, d)


# ============================================================================================== adresse d'administration
def adresse_admin(d: dict) -> str | None:
    """Adresse de la carte d'administration, jamais celle d'une BMC : la carte peut porter les deux. None si elle est inconnue."""
    des_bmc = {adresse_bmc(b) for b in d['bmcs']}
    for x in d['identite']['interfaces']:
        if x['mode'] == 'statique':
            a = x['adresse'].split('/')[0]
            return None if a in des_bmc else a
    for x in d['identite']['interfaces']:
        if x['mode'] != 'dhcp':
            continue
        carte = x['carte'] + (f'.{x["vlan"]}' if x['vlan'] else '')
        r = m._run(['ip', '-4', '-o', 'addr', 'show', 'dev', carte, 'scope', 'global'], 10)
        for a in re.findall(r'inet (\d+\.\d+\.\d+\.\d+)/', r.stdout or ''):
            if a not in des_bmc:
                return a
    return None


def ctl(commande: str, args: list) -> int | None:
    """`socle-ssh-adresse` (SOCLE_SSH_ADRESSE) : adresse où le SSH de l'accès système peut écouter ; code 1 si elle est inconnue."""
    if commande != 'socle-ssh-adresse':
        return None
    from ksocle.appliance import cycle
    s = cycle.signee()
    a = adresse_admin(s.config) if s.config is not None else None
    if a is None:
        return 1
    print(a)
    return 0
