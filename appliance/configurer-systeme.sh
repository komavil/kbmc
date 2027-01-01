#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Réglages de l'image de l'appli kbmc, exécutés dans la racine de construction (chroot, socle dessous) par
# build-appli.sh. Usage : configurer-systeme.sh <version>
# Tout ce qui est écrit ici part dans l'image de l'appli : seulement des fichiers à elle. Les fichiers du socle qu'elle
# remplace sont ceux de socle/repris ; nom, fuseau, réseau et /etc/hosts viennent de la configuration signée, appliquée
# à chaque démarrage (kbmc-socle-config). Comptes : sysusers.d/kbmc.conf (service kbmc, uid/gid 950, sans shell ni
# mot de passe).
set -e
V="$1"
chown -R root:root /usr/lib/kbmc /usr/lib/kbmc-socle /etc/nftables.conf
chmod -R u=rwX,go=rX /usr/lib/kbmc /usr/lib/kbmc-socle
chmod 644 /etc/nftables.conf
systemd-sysusers /usr/lib/sysusers.d/kbmc.conf
# état de l'appli (persistant : disque de données, SOCLE_PERSISTE) ; droits remis à chaque démarrage par kbmc-premier
mkdir -p /etc/kbmc /var/lib/kbmc /var/lib/kbmc-coupure
chmod 700 /etc/kbmc /var/lib/kbmc-coupure
chmod 755 /var/lib/kbmc
# unités communes (service, moteur root, configuration, coupure sur faille) fabriquées par ksocle : la commande rend celles à activer
UNITES="$(kbmc-ctl unites /etc/systemd/system)"
systemctl enable $UNITES nftables.service
chown root:root /etc/systemd/system/kbmc*
chmod 644 /etc/systemd/system/kbmc*.service /etc/systemd/system/kbmc*.path /etc/systemd/system/kbmc*.timer
# bannière : /etc/issue minimal, le détail (adresse, empreinte, compte, code d'enrôlement, secours) est écrit par
# kbmc-premier dans /etc/issue.d/kbmc.issue
# sans numéro de version : /etc n'est pas remplacé par la voie « services », un fichier changé ici l'écarterait à chaque version
printf '\nkbmc \\l\n' > /etc/issue
mkdir -p /etc/issue.d
printf '\nInterface : https://\\4/\n\n' > /etc/issue.d/kbmc.issue
# aucun exécutable setuid ajouté au socle
chmod u-s,g-s /usr/lib/openssh/ssh-keysign
# python3-setuptools (dépendance de pyghmi) : fichier exécuté au lancement de chaque Python, root compris ; inutile ici
rm -f /usr/lib/python3/dist-packages/distutils-precedence.pth
chmod u-s,g-s /usr/bin/ssh-agent
# service du paquet ipmitool (journal des événements d'une BMC locale) : sans objet
systemctl disable ipmievd.service 2>/dev/null || true
systemctl mask ipmievd.service
# noVNC : seuls core/ et vendor/ sont utilisés par la console virtuelle des BMC
ln -sfn /usr/share/novnc /usr/share/kbmc/novnc
# VLAN hors bande des BMC : module du noyau du socle, chargé d'avance (le service, lui, ne peut charger aucun module)
printf '8021q\n' > /etc/modules-load.d/kbmc.conf
