# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fichier kbmc-config donné au déploiement (config, config_url, passphrase) : repris par le service, sans réseau ni comptes."""
import base64
import json

import pytest

from kbmc import configfile as cf, listes


def test_fichier_repris_sans_reseau_ni_comptes(tmp_path):
    t = json.dumps({**cf.to_dict(cf.KbmcConfig()), 'options': {'request_log_days': 3, 'unimplemented_log': False}})
    r = listes.initiale(str(tmp_path), {'config': base64.b64encode(t.encode()).decode(), 'config_url': '', 'passphrase': ''})
    assert r['options']['request_log_days'] == 3 and listes.lire(str(tmp_path)) == r


@pytest.mark.parametrize('url', ['http://serveur.exemple.local/a.yaml', 'file:///etc/shadow'])
def test_adresse_https_seulement(tmp_path, url):
    with pytest.raises(cf.ConfigError):
        listes.initiale(str(tmp_path), {'config': '', 'config_url': url, 'passphrase': ''})
