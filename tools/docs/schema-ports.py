#!/usr/bin/env python3
"""Génère la page Ports de kbmc à partir de tools/docs/ports_data.py (source unique) :
docs/images/ports-*-{fr,en}.svg, docs/ports.md, docs/ports.en.md, docs/ports.html, et pour l'interface
d'administration kbmc/static/admin/ports-data.js + ports.css (CSP style-src 'self' : feuille séparée, SVG sans
<style>) lus par ports-view.js (composant Ports commun de ksocle, servi sous /static/ports-view.js).
Générateur : ksocle.ports.schema (copie figée dans kbmc/_vendor).

Usage : python3 tools/docs/schema-ports.py
"""
import sys
from pathlib import Path

ICI = Path(__file__).resolve().parent
RACINE = ICI.parents[1]
STATIQUE = RACINE / 'kbmc' / 'static' / 'admin'
sys.path.insert(0, str(ICI))
sys.path.insert(0, str(RACINE))
import kbmc  # noqa: E402,F401  (place kbmc/_vendor, donc ksocle, dans sys.path)
from ksocle.ports import schema as ports_schema  # noqa: E402
from ports_data import DONNEES  # noqa: E402


def generer():
    return ports_schema.generer(DONNEES, RACINE, ui_js=STATIQUE / 'ports-data.js', ui_css=STATIQUE / 'ports.css')


if __name__ == '__main__':
    for p in generer():
        print(p.relative_to(RACINE))
