# SPDX-License-Identifier: AGPL-3.0-or-later
"""Socle commun copié dans l'appli (2026-12-27) : défauts reproduits sur la vraie copie de socle.py et sur la
construction de l'image.
- gpg absent de l'image : systemd-pull (mise à jour depuis GitHub) lance gpg2 puis gpg, jamais gpgv → « Signature
  verification failed » sur toute mise à jour par URL. gpg doit être dans la liste des paquets et la construction doit
  le contrôler (controle_gpg) ;
- SHA256SUMS(.gpg) d'une source locale (fichiers envoyés, écrits par le service) copiés par root en suivant les liens :
  ouverture sans suivre de lien, fichier ordinaire, taille bornée."""
import glob
import importlib.util
import os
import re
import sys

import pytest

RACINE = os.path.dirname(os.path.abspath(__file__))
while not glob.glob(os.path.join(RACINE, '*', 'socle-immuable', 'bin', 'socle.py')) and RACINE != '/':
    RACINE = os.path.dirname(RACINE)
SOCLE = glob.glob(os.path.join(RACINE, '*', 'socle-immuable'))[0]
BUILD = os.path.join(SOCLE, 'construction', 'build-socle.sh')      # paquets communs : image du socle


@pytest.fixture()
def socle_mod(monkeypatch):
    spec = importlib.util.spec_from_file_location('socle_essai', os.path.join(SOCLE, 'bin', 'socle.py'))
    m = importlib.util.module_from_spec(spec)
    monkeypatch.setattr(sys, 'dont_write_bytecode', True)   # pas de __pycache__ dans la copie du socle
    spec.loader.exec_module(m)
    monkeypatch.setattr(m, 'journal', lambda *a, **k: None)
    return m


def test_gpg_dans_les_paquets_de_l_image():
    lignes = [l for l in open(BUILD, encoding='utf-8').read().splitlines() if not l.lstrip().startswith('#')]
    liste = [l for l in lignes if re.search(r'(^|[ ,=\"])gpgv,', l)]       # liste des paquets de l'image
    assert liste, 'liste des paquets introuvable'
    assert any(re.search(r'(^|[ ,=\"])gpg(,|\\|\"|\s|$)', l) for l in liste), 'gpg absent des paquets'


def test_construction_controle_gpg():
    c = open(os.path.join(SOCLE, 'construction', 'construire.sh'), encoding='utf-8').read()
    assert 'controle_gpg()' in c and 'controle_gpg || exit 1' in c
    i = open(os.path.join(SOCLE, 'construction', 'integrer.sh'), encoding='utf-8').read()
    assert re.search(r'for c in [^;]*\bgpg\b', i)


@pytest.mark.parametrize('prefixe', ['', 'arm64_'])                  # noms publiés en amd64 et en arm64
def test_sums_source_locale_refuse_les_liens(socle_mod, tmp_path, monkeypatch, prefixe):
    monkeypatch.setattr(socle_mod, '_nom_publie', lambda n: prefixe + n)
    run = tmp_path / 'run'
    run.mkdir()
    monkeypatch.setattr(socle_mod, 'RUN', str(run))
    secret = tmp_path / 'secret-root'
    secret.write_text('clé de root')
    src = tmp_path / 'envoi'
    src.mkdir()
    (src / f'{prefixe}SHA256SUMS').symlink_to(secret)
    (src / f'{prefixe}SHA256SUMS.gpg').write_bytes(b'x')
    with pytest.raises(socle_mod.SocleErreur, match='lien'):
        socle_mod._sums_source(str(src))
    (src / f'{prefixe}SHA256SUMS').unlink()
    os.mkfifo(src / f'{prefixe}SHA256SUMS')
    with pytest.raises(socle_mod.SocleErreur, match='ordinaire'):
        socle_mod._sums_source(str(src))
    (src / f'{prefixe}SHA256SUMS').unlink()
    (src / f'{prefixe}SHA256SUMS').write_bytes(b'0' * ((4 << 20) + 2))
    with pytest.raises(socle_mod.SocleErreur, match='trop grand'):
        socle_mod._sums_source(str(src))


# micrologiciels non libres Debian et microcode CPU pour le matériel physique (2026-12-27) : section
# non-free-firmware dans les sources, paquets dans l'image, contrôle de fin (paquets + licences gardées)
MICROLOGICIELS = ('firmware-linux-free', 'firmware-realtek', 'firmware-bnx2', 'firmware-bnx2x', 'firmware-qlogic',
                  'firmware-misc-nonfree', 'firmware-intel-misc', 'intel-microcode', 'amd64-microcode')


def test_micrologiciels_non_libres_et_microcode_dans_le_socle():
    t = open(BUILD, encoding='utf-8').read()
    m = re.search(r'^FW_PAQUETS="(.*?)"', t.replace('\\\n', ''), re.M)
    assert m, 'FW_PAQUETS introuvable'
    x86 = re.search(r'^\[ "\$ARCH" != amd64 \] \|\| FW_PAQUETS="\$FW_PAQUETS (.*?)"', t, re.M)       # microcode : processeurs x86
    assert set(MICROLOGICIELS) <= {*m.group(1).split(), *x86.group(1).split()}
