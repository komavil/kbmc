#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# kbmc « système immuable » à deux images : ce script construit l'image de l'APPLI (kbmc, ksocle figé, paquets Debian de
# kbmc, unités), superposée au démarrage à l'image du SOCLE, commune à toutes les appliances et construite à part
# (appliance/socle-immuable/construction/build-socle.sh). Documentation : docs/systeme-immuable.md ;
# appliance/socle-immuable/README.md, « Deux images ».
#
# Usage (root, via sudo : la signature se fait sous le compte appelant) :
#   sudo appliance/build-appli.sh image <version> --socle DIR [--socle-precedent DIR] {--signature GNUPGHOME | --sans-signature}
#                                 [--out DIR]
#       image de l'appli construite sur le socle publié de DIR → dist/appli-<v>/ : kbmc_<v>_<uuid>.appli.raw,
#       .appli-verity.raw, kbmc_<v>.manifeste(.sig), couche.env, paquets-kbmc-<v>.txt
#       --socle-precedent  socle d'avant : l'image accepte les deux (mise à jour de l'appli avant celle du socle)
#       --sans-signature   manifeste signé plus tard (flux GitHub : travail séparé, environnement protégé)
#       --cles-essai DIR   essai (flux GitHub sans secret) : kbmc.gpg et socle.gpg de DIR, clés publiques jetables, remplacent celles du
#                          dépôt ; livrables nommés kbmc-essai-…, avec ESSAI.txt, jamais à publier
#       --phrase-fd N      phrase de passe de la clé lue (une ligne) sur le descripteur N au lieu du clavier (0 avec sudo)
#   sudo appliance/build-appli.sh livrables <version> --socle DIR [--appli DIR] {--signature GNUPGHOME | --sans-signature}
#                                 [--out DIR] [--formats iso,ova,usb]
#       livrables assemblés à partir des deux images signées, sans rien reconstruire → dist/livrables-<v>/ :
#         kbmc-<v>.ova                    VM EFI : disque système 8 Gio + disque de données 64 Gio (à la demande)
#         kbmc-<v>-amd64.iso              installation EFI (serveur physique, Proxmox VE, Hyper-V, KVM, XCP-ng)
#         kbmc-<v>-usb-amd64.img.xz       appliance complète sur clé USB
#         kbmc-<v>-usb-arm64.img.xz       socle arm64 : ce seul livrable (Raspberry Pi), avec --formats usb
#         SHA256SUMS(.gpg)
# Entre les deux : paire (socle, appli) ajoutée à dist/appli-<v>/kbmc.paires par
# appliance/socle-immuable/outils/paires.py, puis signée ; refus des livrables sans elle.
# Hôte : paquets squashfs-tools zstd fdisk dosfstools e2fsprogs xorriso mtools qemu-utils xz-utils gnupg curl kmod git
set -euo pipefail
umask 022
ICI="$(cd "$(dirname "$0")" && pwd)"
RACINE="$(cd "$ICI/.." && pwd)"
SOCLE="$ICI/socle-immuable"
CLE="$ICI/socle/kbmc-publication.gpg"
CLE_SOCLE="$ICI/socle/socle-publication.gpg"
MODE="${1:-}"
case "$MODE" in image|livrables) shift ;; *) echo "usage : $0 image|livrables <version> …" >&2; exit 2 ;; esac
V="${1:?version attendue (ex. 0.6.1)}"; shift
[[ "$V" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-(alpha|beta|rc))?$ ]] || { echo "version x.y.z ou x.y.z-alpha attendue" >&2; exit 2; }
SIGN="" SANS=0 PHRASE_FD="" OUT="" DSOCLE="" PREC="" DAPPLI="" FORMATS=iso,ova,usb ESSAI=""
while [ $# -gt 0 ]; do
  case "$1" in
    --signature) SIGN="$2"; shift 2 ;;
    --sans-signature) SANS=1; shift ;;
    --phrase-fd) PHRASE_FD="$2"; shift 2 ;;
    --socle) DSOCLE="$2"; shift 2 ;;
    --socle-precedent) PREC="$2"; shift 2 ;;
    --appli) DAPPLI="$2"; shift 2 ;;
    --formats) FORMATS="$2"; shift 2 ;;
    --cles-essai) ESSAI="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    *) echo "option inconnue : $1" >&2; exit 2 ;;
  esac
done
# construction d'essai : clés jetables à la place des clés de publication ; contrôles de signature inchangés
[ -z "$ESSAI" ] || { ESSAI="$(cd "$ESSAI" && pwd)"; CLE="$ESSAI/kbmc.gpg"; CLE_SOCLE="$ESSAI/socle.gpg"; }
[ "$(id -u)" = 0 ] || { echo "à lancer en root (sudo)" >&2; exit 1; }
[ -n "${SUDO_USER:-}" ] || { echo "lancer par sudo (signature sous le compte appelant)" >&2; exit 1; }
[ "$SANS" = 1 ] || [ -d "$SIGN" ] || { echo "--signature <GNUPGHOME> requis (clé de signature des images, hors dépôt)" >&2; exit 2; }
[ -f "$DSOCLE/socle.env" ] || { echo "--socle <dossier des fichiers publiés du socle> requis" >&2; exit 2; }
# les accès sont gardés dans le socle (sceau « acces », 0.0.2) : sur un socle d'avant, l'interface resterait fermée
for d in "$DSOCLE" ${PREC:+"$PREC"}; do
  sv="$(sed -n 's/^VERSION=//p' "$d/socle.env" | head -1 | tr -d '"')"
  [ "$(printf '%s\n' 0.0.2 "$sv" | sort -V | head -1)" = 0.0.2 ] || { echo "socle $sv ($d) : socle 0.0.2 au moins requis" >&2; exit 2; }
done
# architecture : celle du socle (amd64, ou arm64 pour Raspberry Pi : image USB seule)
ARCH="$(sed -n 's/^ARCH=//p' "$DSOCLE/socle.env" | tr -d '"')"; ARCH="${ARCH:-amd64}"
case "$ARCH" in amd64) SUFFIXE="" ;; arm64) SUFFIXE="-arm64" ;; *) echo "architecture du socle inconnue : $ARCH" >&2; exit 2 ;; esac
[ -x "$SOCLE/construction/construire-couche.sh" ] || { echo "socle absent : $SOCLE" >&2; exit 1; }
[ -s "$CLE" ] || { echo "clé publique absente : appliance/socle/kbmc-publication.gpg (clé de publication à exporter, voir docs/systeme-immuable.md)" >&2; exit 1; }
[ -s "$CLE_SOCLE" ] || { echo "clé publique du socle absente : appliance/socle/socle-publication.gpg" >&2; exit 1; }
# clé protégée par une phrase de passe (demandée ici, jamais passée en argument ; revue de sécurité S2-01)
PHRASE=""
if [ -n "$PHRASE_FD" ]; then
  [[ "$PHRASE_FD" =~ ^[0-9]$ ]] || { echo "--phrase-fd : descripteur 0 à 9 attendu" >&2; exit 2; }
  IFS= read -r PHRASE <&"$PHRASE_FD" || true
  [ -n "$PHRASE" ] || { echo "--phrase-fd $PHRASE_FD : aucune phrase de passe lue" >&2; exit 2; }
  exec </dev/null
fi
gpg_signer() {   # $1 = fichier, $2 = signature ; phrase de passe au clavier, ou par un tube (--phrase-fd)
  if [ -n "$PHRASE" ]; then
    runuser -u "$SUDO_USER" -- gpg --homedir "$SIGN" --batch --yes --pinentry-mode loopback --passphrase-fd 3 \
      --detach-sign --output "$2" "$1" 3< <(printf '%s\n' "$PHRASE")
  else
    runuser -u "$SUDO_USER" -- gpg --homedir "$SIGN" --yes --pinentry-mode loopback --detach-sign --output "$2" "$1"
  fi
}
signer() {   # $1 = fichier, $2 = signature
  gpg_signer "$1" "$2"
  gpgv --keyring "$CLE" "$2" "$1"
}

if [ "$MODE" = livrables ]; then
  A="${DAPPLI:-$RACINE/dist/appli-$V}"
  OUT="${OUT:-$RACINE/dist/livrables-$V}"
  for f in "kbmc_$V.manifeste" "kbmc_$V.manifeste.sig" kbmc.paires kbmc.paires.sig; do
    [ -s "$A/$f" ] || { echo "$A/$f absent (image signée et paire validée requises)" >&2; exit 1; }
  done
  PAIRE="$(sed -n 's/^VERSION=//p' "$DSOCLE/socle.env" | head -1):$V"
  grep -qx "COURANTE=$PAIRE" "$A/kbmc.paires" || { echo "kbmc.paires : la paire courante n'est pas $PAIRE" >&2; exit 1; }
  install -d "$OUT"
  "$SOCLE/construction/construire.sh" assembler --socle "$DSOCLE" --cle-socle "$CLE_SOCLE" --appli "$A" --sortie "$OUT" --formats "$FORMATS" \
    --ovf "$ICI/ovf.py" --disque-go 8 --donnees-go 64 --usb-go 16
  mv "$OUT/kbmc-$V$SUFFIXE.SHA256SUMS" "$OUT/SHA256SUMS"
  # page qui prépare le fichier de setup : publiée avec l'ISO et l'OVA, sous les mêmes empreintes signées
  python3 -I "$RACINE/kbmc/_vendor/ksocle/page_setup/generer.py" "$ICI/setup/setup.json" --version "$V" --sortie "$OUT/kbmc-setup.html"
  (cd "$OUT" && sha256sum kbmc-setup.html >> SHA256SUMS)
  if [ -n "$ESSAI" ]; then
    printf '%s\n' "Construction d'essai : images signées par des clés jetables. Ne pas publier, ne pas garder en service :" \
      "aucune mise à jour publiée ne sera acceptée par cette appliance." > "$OUT/ESSAI.txt"
    for f in "$OUT/kbmc-"*; do mv "$f" "$OUT/kbmc-essai-${f##*/kbmc-}"; done
    sed -i 's/  kbmc-/  kbmc-essai-/' "$OUT/SHA256SUMS"
    (cd "$OUT" && sha256sum --quiet -c SHA256SUMS)
  fi
  chown -R "$SUDO_UID:$SUDO_GID" "$OUT"
  # livrables signés aussi : l'OVA porte les clés publiques des mises à jour, son origine se vérifie (S2-05)
  [ "$SANS" = 1 ] || signer "$OUT/SHA256SUMS" "$OUT/SHA256SUMS.gpg"
  chown -R "$SUDO_UID:$SUDO_GID" "$OUT"
  cat "$OUT/SHA256SUMS"
  exit 0
fi

for c in mksquashfs zstd gpg gpgv modinfo; do
  command -v "$c" >/dev/null || { echo "$c absent (voir les paquets hôtes en tête du script)" >&2; exit 1; }
done
grep -q "^VERSION = '$V'" "$RACINE/kbmc/__init__.py" || { echo "kbmc/__init__.py : VERSION différente de $V" >&2; exit 2; }
KSOCLE="$(sed -n '1s/^ksocle-\([0-9.]*\)-py3-none-any\.whl$/\1/p' "$RACINE/kbmc/_vendor/KSOCLE")"
[[ "$KSOCLE" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "version de ksocle illisible (kbmc/_vendor/KSOCLE)" >&2; exit 2; }
OUT="${OUT:-$RACINE/dist/appli-$V}"
BUILD="${KBMC_BUILD_DIR:-/var/tmp/kbmc-build}"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$RACINE" log -1 --format=%ct 2>/dev/null || date +%s)}"
# provenance : l'image signée contient exactement le commit annoncé (À propos, AGPL § 13) ; arbre de travail propre
# exigé, code extrait par git archive (jamais un fichier modifié ou non suivi ; revue de sécurité S2-04)
COMMIT="$(git -C "$RACINE" rev-parse --short=12 HEAD 2>/dev/null)" || { echo "dépôt git requis (provenance de l'image)" >&2; exit 2; }
SALE="$(git -C "$RACINE" status --porcelain --untracked-files=all -- kbmc appliance docs tools tests LICENSE README.md CHANGELOG.md)"
[ -z "$SALE" ] || { printf 'modifications non commitées (commiter ou retirer avant de construire) :\n%s\n' "$SALE" >&2; exit 2; }

# dossier de travail root 0700, ni lien ni dossier créé d'avance par un autre compte (/var/tmp est partagé ; revue de
# sécurité S2-03)
[ ! -L "$BUILD" ] || { echo "$BUILD : lien symbolique refusé" >&2; exit 1; }
[ ! -e "$BUILD" ] || [ "$(stat -c %u "$BUILD")" = 0 ] || { echo "$BUILD : appartient à un autre compte, refusé" >&2; exit 1; }
install -d -m 0700 -o root -g root "$BUILD"
[ ! -L "$BUILD" ] && [ "$(stat -c %u:%a "$BUILD")" = "0:700" ] || { echo "$BUILD : dossier root 0700 attendu" >&2; exit 1; }
install -d "$OUT"
OUT="$(cd "$OUT" && pwd)"
W="$(mktemp -d "$BUILD/appli.XXXXXX")"
C="$W/couche"
R="$C/racine"
FINI=""
nettoyer() {
  set +e
  "$SOCLE/construction/construire-couche.sh" demonter --travail "$C"
  if [ -n "$FINI" ]; then rm -rf --one-file-system "$W"; else echo "échec : dossier de travail conservé pour diagnostic dans $W" >&2; fi
}
trap nettoyer EXIT
install -d "$C"

# moteur commun pris dans ksocle, jamais recopié ici ; crochets du socle tous déclarés
(cd "$RACINE/kbmc/_vendor" && python3 -B -P -s -c 'import sys; sys.path.insert(0, "."); from ksocle.appliance import controle; sys.exit(controle.main(sys.argv[1:]))' "$RACINE") || exit 1

echo "== kbmc $V, commit $COMMIT (code servi aussi par l'appliance : AGPL-3.0 § 13, page « À propos »)"
E="$W/stage/kbmc"
install -d "$E"
git -c safe.directory="$RACINE" -C "$RACINE" archive --format=tar HEAD -- kbmc appliance docs tools tests LICENSE README.md CHANGELOG.md \
  | tar -x --no-same-owner -C "$E"
# sources servies au public : sans les fichiers que .publication-ignore garde internes (absent de la copie publique)
if [ -f "$RACINE/.publication-ignore" ]; then
  git -c safe.directory="$RACINE" -C "$RACINE" ls-files -z -ci --exclude-from=.publication-ignore | (cd "$E" && xargs -0r rm -f --)
fi
[ -z "$(find "$E" ! -type f ! -type d -print -quit)" ] || { echo "sources : lien ou fichier spécial refusé" >&2; exit 1; }
date -u -d "@$SOURCE_DATE_EPOCH" +%Y-%m-%d > "$E/BUILD"
echo "$COMMIT" > "$E/COMMIT"
echo "$V" > "$E/VERSION"
echo immuable > "$E/EDITION"
printf '{"version": "%s", "built": "%s", "edition": "immuable"}\n' "$V" "$(cat "$E/BUILD")" > "$E/appliance.json"
# déclaration de l'appliance et sa table des travaux, celle que lit aussi le service
D="$W/stage/kbmc-socle"
install -d "$D"
cp -r "$E/appliance/kbmc_socle" "$D/kbmc_socle"
cp "$E/kbmc/travaux.json" "$D/kbmc_socle/travaux.json"
chmod -R u=rwX,go=rX "$W/stage"

echo "== paquets Debian de kbmc, sur l'image du socle"
"$SOCLE/construction/construire-couche.sh" monter --socle "$DSOCLE" --travail "$C" --cle-socle "$CLE_SOCLE"
# comptes à numéros fixes posés avant les paquets : leurs scripts d'installation les reprennent
install -m 0644 "$ICI/sysusers.d/kbmc.conf" "$R/usr/lib/sysusers.d/kbmc.conf"
chroot "$R" systemd-sysusers /usr/lib/sysusers.d/kbmc.conf
# seulement ce que le socle n'a pas (il fournit déjà fastapi, uvicorn, websockets, pydantic, cryptography, PyYAML, qrcode,
# zstandard, nftables, ping, arping, open-vm-tools…) : hyperviseur (pyvmomi), SSH et IPMI des BMC simulées (asyncssh, pyghmi),
# comptes et contrôle des CVE (jwt, ldap3, httpx), médias virtuels (libnfs-utils, smbclient), console (novnc), sauvegardes .kbak (libnfs14,
# smbclient, sshpass + openssh-client pour SFTP), diagnostic (ipmitool). Aucun module noyau. Pas de serveur SSH système :
# le SSH des BMC simulées est un service de kbmc
# pyvmomi figé : la 9 n'applique plus l'empreinte épinglée du certificat de vCenter
PAQUETS="python3-pyvmomi=8.0.3.0.1-1 python3-asyncssh python3-pyghmi python3-jwt python3-ldap3 novnc libnfs-utils \
libnfs14 smbclient openssh-client sshpass ipmitool python3-httpx"
chroot "$R" env DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8 apt-get install -y --no-install-recommends $PAQUETS

# noVNC est servi par kbmc : le mandataire websockify et Node.js, tirés par le paquet, ne servent à rien ; retirés (surface
# et failles en moins), avec ce qui n'est là que pour eux
chroot "$R" env DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8 dpkg --purge --force-depends websockify python3-websockify nodejs \
  libnode115 node-acorn node-balanced-match node-brace-expansion node-cjs-module-lexer node-corepack node-minimatch node-undici \
  node-xtend python3-numpy python3-numpy-dev python3-redis python3-jwcrypto python3-deprecated python3-wrapt \
  liblapack3 libblas3 libgfortran5     # numpy seul ; libgfortran5 vient du même paquet source que des bibliothèques du socle
# outils de construction Python tirés par python3-pyghmi (numéro de version du paquet) : rien ne les charge en service
chroot "$R" env DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8 dpkg --purge --force-depends python3-pbr python3-setuptools python3-pkg-resources
# compte « nova » créé par le paquet novnc pour OpenStack : aucun fichier ni service de l'image ne lui appartient
chroot "$R" userdel nova

echo "== kbmc dans l'image"
install -d -m 0755 "$R/usr/share/kbmc"
cp -a "$E" "$R/usr/lib/kbmc"
cp -a "$D" "$R/usr/lib/kbmc-socle"
install -m 0755 "$ICI/kbmc-ctl" "$R/usr/sbin/kbmc-ctl"
install -m 0644 "$ICI/nftables.conf" "$R/etc/nftables.conf"
# résolution de noms locale seulement : ni LLMNR ni mDNS (5355, 5353), absents du tableau des ports
install -d "$R/etc/systemd/resolved.conf.d"
printf '[Resolve]\nLLMNR=no\nMulticastDNS=no\n' > "$R/etc/systemd/resolved.conf.d/kbmc.conf"
# logo, nom et couleur de l'appli à l'écran de la machine (outils/ecran-appli.py du socle)
for i in demarrage accueil nom couleur; do install -D -m 0644 "$ICI/ecran/$i.png" "$R/usr/share/plymouth/themes/socle/$i.png"; done
sed "s/@VERSION@/$V/" "$ICI/socle/app.conf" > "$W/app.conf"
install -m 0644 "$W/app.conf" "$R/usr/lib/socle-immuable/app.conf"
# failles connues examinées une par une (page Sécurité, KBMC_VEX)
install -D -m 0644 "$ICI/vex.cdx.json" "$R/usr/share/kbmc/vex.cdx.json"
install -m 0755 "$ICI/configurer-systeme.sh" "$R/tmp/configurer-systeme.sh"
chroot "$R" sh /tmp/configurer-systeme.sh "$V"
rm -f "$R/tmp/configurer-systeme.sh"

echo "== contrôles bloquants de l'image"
RESTE="$(chroot "$R" dpkg-query -W -f '${db:Status-Abbrev} ${Package}\n' | grep -E '^ii +((unattended-upgrades|gcc|g\+\+|cpp|binutils|make|dpkg-dev|libc6-dev|linux-libc-dev|dkms|build-essential|python3-pip|python3-dev|docker\.io|docker-ce|containerd|podman|nodejs|websockify)(-[0-9.]+)?(-x86-64-linux-gnu)?|linux-headers(-.*)?)$' || true)"
[ -z "$RESTE" ] || { echo "paquets interdits dans l'image : $RESTE" >&2; exit 1; }
for f in /usr/bin/login /usr/bin/sudo /etc/pam.d/login /usr/sbin/kbmc-ctl /usr/lib/kbmc/kbmc/main.py /usr/lib/kbmc/kbmc/travaux.json /usr/lib/kbmc/LICENSE \
         /usr/lib/kbmc/kbmc/_vendor/ksocle/appliance/moteur.py /usr/lib/kbmc-socle/kbmc_socle/__init__.py /usr/lib/kbmc-socle/kbmc_socle/travaux.json /usr/lib/socle-immuable/socle.py /usr/sbin/rsyslogd /usr/sbin/nft \
         /usr/share/kbmc/novnc/core/rfb.js /usr/share/kbmc/novnc/vendor /usr/bin/nfs-cp /usr/bin/smbclient /usr/bin/ssh /usr/bin/sftp /usr/bin/ssh-keyscan /usr/bin/ss \
         /usr/bin/sshpass /usr/bin/ipmitool /usr/bin/ping /usr/bin/arping /usr/sbin/ip; do
  chroot "$R" test -e "$f" || { echo "image : $f absent" >&2; exit 1; }
done
[ "$(chroot "$R" id -u kbmc):$(chroot "$R" id -g kbmc)" = 950:950 ] || { echo "compte kbmc : 950 attendu" >&2; exit 1; }
# durcissement du service (jamais affaibli sans le voir ici)
for l in User=kbmc NoNewPrivileges=yes ProtectSystem=strict "NoExecPaths=/ -/usr/lib/klibc" PrivateTmp=yes RestrictSUIDSGID=yes \
         "CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN CAP_NET_RAW" SystemCallFilter=@system-service MemoryDenyWriteExecute=yes \
         Requires=nftables.service; do
  grep -qx "$l" "$R/etc/systemd/system/kbmc.service" || { echo "kbmc.service : $l absent" >&2; exit 1; }
done
# aucun exécutable setuid ajouté au socle ; aucun module noyau
SUID="$(find "$C/haut" -xdev -type f -perm /6000 2>/dev/null || true)"
[ -z "$SUID" ] || { echo "exécutable setuid ajouté : $SUID" >&2; exit 1; }
# code de l'appli importable avec les paquets de l'image, sous le compte du service
chroot "$R" /bin/sh -c 'd=$(mktemp -d) && chown kbmc "$d" && cd / && runuser -u kbmc -- env KBMC_DATA="$d" PYTHONPATH=/usr/lib/kbmc python3 -P -s -B \
  -c "import kbmc, kbmc.main, kbmc.ctl, kbmc.sshd, kbmc.ipmi, kbmc.media; print(kbmc.VERSION)"; rm -rf "$d"' \
  | grep -qx "$V" || { echo "image : kbmc $V non importable" >&2; exit 1; }
# bibliothèque commune embarquée : chaque fichier identique à celui de la roue publiée (RECORD)
chroot "$R" python3 -B -P -c 'import sys; sys.path.insert(0, "/usr/lib/kbmc/kbmc/_vendor"); import ksocle; r = ksocle.integrite(); sys.exit(0 if r["ok"] else str(r["ecarts"])[:500])' \
  || { echo "image : ksocle différent de la roue publiée" >&2; exit 1; }
chroot "$R" /usr/sbin/kbmc-ctl version | grep -qxF "$V" || { echo "image : kbmc-ctl ne rend pas la version $V" >&2; exit 1; }
[ -z "$(ls -A "$R/etc/ssh" 2>/dev/null | grep ssh_host_ || true)" ] || { echo "clé d'hôte SSH dans l'image" >&2; exit 1; }
[ ! -s "$R/etc/machine-id" ] || { echo "machine-id non vide" >&2; exit 1; }
chroot "$R" systemctl is-enabled kbmc.service kbmc-premier.service kbmc-socle.service kbmc-socle-config.service nftables.service socle-sain.service socle-integrite.timer >/dev/null
for u in apt-daily.timer apt-daily-upgrade.timer ipmievd.service; do
  [ "$(chroot "$R" systemctl is-enabled "$u" 2>/dev/null || true)" != enabled ] || { echo "$u activé" >&2; exit 1; }
done
chroot "$R" nft -c -f /etc/nftables.conf || { echo "nftables.conf refusé par nft" >&2; exit 1; }

echo "== image, empreinte, manifeste"
# aucun module noyau : l'image accepte les socles suivants de la même série x.y, tant que leur niveau de compatibilité
# (SYSEXT_LEVEL) et les fichiers repris ne changent pas. Un nouveau socle se publie donc sans reconstruire kbmc : la
# paire est essayée au banc, puis ajoutée à la liste signée.
SVER="$(sed -n 's/^VERSION=//p' "$DSOCLE/socle.env" | head -1)"
"$SOCLE/construction/construire-couche.sh" finir --travail "$C" --app kbmc --socle-max "${SVER%.*}.999" --label KBMC --version "$V" --ksocle "$KSOCLE" \
  --sortie "$OUT" --repris "$ICI/socle/repris" --cle-socle "$CLE_SOCLE" ${PREC:+--socle-precedent "$PREC"}
chown -R "$SUDO_UID:$SUDO_GID" "$OUT"
if [ "$SANS" = 1 ]; then echo "manifeste NON SIGNÉ (--sans-signature)"
else signer "$OUT/kbmc_$V.manifeste" "$OUT/kbmc_$V.manifeste.sig"; fi
FINI=1
ls -la "$OUT"
