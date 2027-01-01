"""Traduction : catalogue des messages de l'appliance et contrôle automatique des interfaces (tools/i18n-check.py)."""
import ast
import re
import subprocess
import sys
from pathlib import Path

from kbmc.messages import traduire

RACINE = Path(__file__).resolve().parents[1]


def test_messages_fr_en():
    assert traduire('Mot de passe : 12 caractères minimum.', 'en') == 'Password: at least 12 characters.'
    assert traduire('Identifiant, mot de passe ou code refusé.', 'fr') == 'Identifiant, mot de passe ou code refusé.'
    assert traduire('datastore ds1 introuvable ou hors périmètre', 'en') == 'datastore ds1 not found or out of scope'
    # message imbriqué et message composé « a; b »
    assert traduire('certificat : la clé privée ne correspond pas au certificat', 'en') == \
        'certificate: the private key does not match the certificate'
    assert traduire('bmcs.0.vm : Value error, VM prod_x liée à deux BMC; x : Field required', 'fr') == \
        'bmcs.0.vm : VM prod_x liée à deux BMC; x : champ obligatoire'
    assert traduire('bmcs.0.vm : Value error, VM prod_x liée à deux BMC', 'en') == 'bmcs.0.vm: VM prod_x linked to two BMCs'
    # texte inconnu : rendu tel quel
    assert traduire('Server is already powered ON.', 'en') == 'Server is already powered ON.'


def test_messages_rendus_en_anglais():
    """Messages du tableau de bord, des actions sur les VM et du port série : aucun reste de français."""
    for fr, en in (
            ('écoute 192.0.2.10:443 impossible (adresse ou port occupé)', 'cannot listen on 192.0.2.10:443 (address or port in use)'),
            ('port série réseau absent de la VM', 'network serial port missing from the VM'),
            ('VM a hors périmètre (préfixe lab_ exigé)', 'VM a out of scope (prefix lab_ required)'),
            ("sauvegarde de l'état courant impossible (disque plein)", 'the current state could not be backed up (disque plein)'),
            ('truc : machin', 'truc: machin')):
        assert traduire(fr, 'en') == en


def test_objet_du_journal_d_audit():
    """Objet écrit par kbmc dans le journal d'audit : rendu dans la langue de l'interface (window.SOCLE.audit)."""
    js = (RACINE / 'kbmc' / 'static' / 'admin' / 'app.js').read_text(encoding='utf-8')
    assert "'config.export': x => x === T.fr.avec_secrets ? t('avec_secrets')" in js
    for fr, en in (('avec secrets', 'with secrets'), ('sans secrets', 'without secrets')):
        cle = re.search(rf"(\w+_secrets): '{fr}'", js).group(1)
        assert f"{cle}: '{en}'" in js


def test_racadm_en_anglais():
    """La ligne de commande simulée répond toujours en anglais, aide comprise."""
    source = (RACINE / 'kbmc' / 'racadm.py').read_text(encoding='utf-8')
    rendus = [n.value for n in ast.walk(ast.parse(source)) if isinstance(n, ast.Constant) and isinstance(n.value, str)
              and ('ERROR' in n.value or 'jobqueue view' in n.value)]
    assert len(rendus) > 5
    for x in rendus:
        assert not re.search(r'[éèêàçù]|<(objet|valeur|utilisateur|chemin|nombre|mot de passe)>|attendu|licences', x), x


def test_erreur_bmc_en_anglais():
    from kbmc.engine import ErreurBmc
    e = ErreurBmc('serveur injoignable : VM prod_x introuvable', 'Base.1.12.InternalError', 503)
    assert e.message == 'server unreachable: VM prod_x not found'
    assert e.message_source.startswith('serveur injoignable')


def test_controle_i18n():
    r = subprocess.run([sys.executable, str(RACINE / 'tools' / 'i18n-check.py')], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
