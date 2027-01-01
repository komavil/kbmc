"""Flux réseau de l'appliance kbmc (source unique de la page Ports : interface d'administration, docs/ports.md,
docs/ports.en.md, docs/ports.html, docs/images/ports-*.svg ; générés par tools/docs/schema-ports.py).

Relevé dans le code : écoutes de kbmc/server.py (administration 443/TCP, BMC 443/TCP, 22/TCP, 623/UDP sur l'IP
dédiée de chaque BMC, ports réglables par BMC dans bmcs[].services), clients de kbmc/vsphere.py (API vSphere et
/folder du datastore 443/TCP, ticket WebMKS de l'hôte ESXi 443/TCP, port série réseau sol_port), kbmc/media.py
(HTTP/HTTPS, NFS par libnfs 2049 (+111 portmapper en NFSv3), SMB 445), administration commune ksocle (Keycloak
443, LDAPS 636, StartTLS 389, SMTP 587/465/25, syslog 514 UDP/TCP, 6514 TLS, images système depuis GitHub ou un miroir),
kbmc/appbackup.py (sauvegarde : SMB 445, NFS 2049 + 111 et mountd, SFTP 22), services
système de l'OVA (DHCP, DNS, NTP) ; contrôlé par « ss -tulpn » sur l'appliance.
tests/test_ports.py vérifie les ports par défaut contre le modèle de configuration et appliance/nftables.conf.
Adresses : exemples RFC 5737 uniquement.

Données littérales uniquement (chaînes, nombres, listes, dictionnaires, constantes nommées définies plus haut) : aucune
fonction, boucle ni compréhension. Le site kapsule lit ce fichier au tag de la release publique sans l'exécuter
(analyse ast) ; un schéma de plus se décrit donc en entier, nœuds et liens recopiés.
"""

OPT = False
DEV_NOTE = {'fr': "poste de développement seulement (dev-serve.sh), jamais dans l'OVA",
            'en': 'development workstation only (dev-serve.sh), never in the OVA'}
APPLIANCE = {'fr': 'Appliance kbmc', 'en': 'kbmc appliance'}
POSTE = {'fr': "Poste d'administration", 'en': 'Admin workstation'}
OUTILS = {'fr': 'Outils et opérateurs', 'en': 'Tools and operators'}
BMC = {'fr': 'IP dédiée de chaque BMC', 'en': 'Dedicated IP of each BMC'}
IMAGES = {'fr': "Serveur d'images", 'en': 'Image server'}
ESXI = {'fr': 'Hôte ESXi de la VM', 'en': 'ESXi host of the VM'}
DEVP = {'fr': 'Poste de développement', 'en': 'Development workstation'}
NAS = {'fr': 'Destination des sauvegardes (NAS)', 'en': 'Backup destination (NAS)'}

# Icône de kbmc (logo « direction A », docs/logo/, ramené au tracé 24×24) : disque avec, dans une encoche du bord,
# un petit disque (l'ordinateur dans l'ordinateur).
ICONE = 'M20.66 17A10 10 0 1 0 17 20.66 M14.77 16.77a2 2 0 1 0 4 0a2 2 0 1 0 -4 0'

# Libellés des nœuds des schémas
S_OUTILS = [{'fr': 'navigateur, Redfish, ipmitool,', 'en': 'browser, Redfish, ipmitool,'}, 'Ansible']
L_ADM = {'fr': 'Administration', 'en': 'Administration'}
L_BMCS = {'fr': 'BMC simulées', 'en': 'Simulated BMCs'}
S_BMC1 = {'fr': 'une IP dédiée chacune', 'en': 'one dedicated IP each'}
L_MOTEUR = {'fr': 'Service kbmc', 'en': 'kbmc service'}
S_MOTEUR = [{'fr': 'client vSphere,', 'en': 'vSphere client,'}, {'fr': 'cache de médias', 'en': 'media cache'}]
L_ESXI = {'fr': 'Hôte ESXi', 'en': 'ESXi host'}
S_ESXI = [{'fr': 'VM liées', 'en': 'linked VMs'}]
S_MEDIA = ['HTTP(S), NFS, SMB']

# Destinations des services réseau
PARE_FEU = {'fr': 'Pare-feu', 'en': 'Firewall'}
AD = {'fr': 'Contrôleurs Active Directory', 'en': 'Active Directory controllers'}
SMTP = {'fr': 'Serveur SMTP', 'en': 'SMTP server'}
SYSLOG = {'fr': 'Serveur syslog', 'en': 'Syslog server'}
MAJ = {'fr': 'Source des mises à jour (release GitHub, miroir HTTPS)', 'en': 'Update source (GitHub release, HTTPS mirror)'}
DHCP = {'fr': 'Serveur DHCP', 'en': 'DHCP server'}
DNS = {'fr': 'Serveurs DNS', 'en': 'DNS servers'}
NTP = {'fr': 'Serveurs NTP', 'en': 'NTP servers'}
NIC1 = {'fr': 'carte 1', 'en': 'NIC 1'}

DONNEES = {
    'id': 'kbmc', 'name': 'kbmc', 'icon_app': ICONE,
    'intro': {
        'fr': "Flux de l'appliance kbmc, relevés dans le code et contrôlés par « ss -tulpn » sur l'appliance. Son "
              "pare-feu n'ouvre que l'administration et les ports d'écoute des BMC déclarées ; tout le reste "
              'entrant est refusé.',
        'en': 'Flows of the kbmc appliance, taken from the code and checked with “ss -tulpn” on the appliance. Its '
              'firewall only opens the administration and the listening ports of the declared BMCs; all other '
              'inbound traffic is dropped.',
    },
    'flows': [
        {
            'id': 'admin', 'src': POSTE, 'dst': {'fr': "Appliance (IP d'administration)", 'en': 'Appliance (admin IP)'},
            'port': '443', 'proto': 'TCP', 'required': True,
        },
        {
            'id': 'acces-ssh', 'src': POSTE, 'dst': {'fr': "Appliance (IP d'administration)", 'en': 'Appliance (admin IP)'},
            'port': '22', 'proto': 'TCP', 'required': OPT,
            'note': {'fr': "accès système, fermé d'usine, ouvert pour une durée", 'en': 'system access, closed by default, opened for a set time'},
        },
        {
            'id': 'bmc-https', 'src': OUTILS, 'dst': BMC, 'port': '443', 'proto': 'TCP', 'required': True,
            'note': {
                'fr': "web, Redfish, console virtuelle, téléversement d'image",
                'en': 'web, Redfish, virtual console, image upload',
            },
        },
        {
            'id': 'bmc-ssh', 'src': OUTILS, 'dst': BMC, 'port': '22', 'proto': 'TCP', 'required': OPT,
            'note': {
                'fr': 'CLI SSH (racadm, SMASH CLP, CLI Lenovo), console série',
                'en': 'SSH CLI (racadm, SMASH CLP, Lenovo CLI), serial console',
            },
        },
        {
            'id': 'bmc-ipmi', 'src': OUTILS, 'dst': BMC, 'port': '623', 'proto': 'UDP', 'required': OPT,
            'note': {'fr': 'IPMI sur le LAN (RMCP+), Serial over LAN', 'en': 'IPMI over LAN (RMCP+), Serial over LAN'},
        },
        {
            'id': 'ping', 'src': {'fr': "Réseau d'administration et des BMC", 'en': 'Administration and BMC networks'},
            'dst': {'fr': 'Appliance et IP des BMC', 'en': 'Appliance and BMC IPs'}, 'port': '—', 'proto': 'ICMP',
            'required': OPT,
        },
        {
            'id': 'vcenter', 'src': APPLIANCE, 'dst': 'vCenter', 'port': '443', 'proto': 'TCP', 'required': True,
            'note': {
                'fr': 'API vSphere, dépôt des images sur le datastore (/folder)',
                'en': 'vSphere API, image transfer to the datastore (/folder)',
            },
        },
        {
            'id': 'webmks', 'src': APPLIANCE, 'dst': ESXI, 'port': '443', 'proto': 'TCP', 'required': OPT,
            'note': {'fr': 'console de la VM (ticket WebMKS)', 'en': 'VM console (WebMKS ticket)'},
        },
        {
            'id': 'serie', 'src': APPLIANCE, 'dst': ESXI, 'port': 'sol_port', 'proto': 'TCP', 'required': OPT,
            'note': {
                'fr': 'port série réseau de la VM (SOL), déclaré par BMC (1024-65535)',
                'en': 'VM network serial port (SOL), declared per BMC (1024-65535)',
            },
        },
        {'id': 'media-http', 'src': APPLIANCE, 'dst': IMAGES, 'port': '80, 443', 'proto': 'TCP', 'required': OPT},
        {'id': 'media-nfs', 'src': APPLIANCE, 'dst': IMAGES, 'port': '2049', 'proto': 'TCP', 'required': OPT},
        {
            'id': 'media-nfs-pm', 'src': APPLIANCE, 'dst': IMAGES, 'port': '111', 'proto': 'TCP', 'required': OPT,
            'note': {'fr': 'portmapper, export NFSv3', 'en': 'portmapper, NFSv3 export'},
        },
        {'id': 'media-smb', 'src': APPLIANCE, 'dst': IMAGES, 'port': '445', 'proto': 'TCP', 'required': OPT},
        {
            'id': 'dhcp', 'src': APPLIANCE, 'dst': DHCP, 'port': '67 → 68', 'proto': 'UDP', 'required': OPT,
            'note': {'fr': 'premier démarrage sans adresse fixe', 'en': 'first boot without a static address'},
        },
        {'id': 'dns', 'src': APPLIANCE, 'dst': DNS, 'port': '53', 'proto': 'TCP+UDP', 'required': OPT},
        {'id': 'ntp', 'src': APPLIANCE, 'dst': NTP, 'port': '123', 'proto': 'UDP', 'required': OPT},
        {'id': 'keycloak', 'src': APPLIANCE, 'dst': 'Keycloak (OIDC)', 'port': '443', 'proto': 'TCP', 'required': OPT},
        {'id': 'ldaps', 'src': APPLIANCE, 'dst': AD, 'port': '636', 'proto': 'TCP', 'required': OPT},
        {
            'id': 'ldap-starttls', 'src': APPLIANCE, 'dst': AD, 'port': '389', 'proto': 'TCP', 'required': OPT,
            'note': {'fr': 'StartTLS', 'en': 'StartTLS'},
        },
        {
            'id': 'smtp', 'src': APPLIANCE, 'dst': SMTP, 'port': '587, 465, 25', 'proto': 'TCP', 'required': OPT,
            'note': {'fr': 'alertes par e-mail', 'en': 'e-mail alerts'},
        },
        {'id': 'cve', 'src': APPLIANCE, 'dst': {'fr': 'Bases de failles (Debian, OSV)', 'en': 'Vulnerability databases (Debian, OSV)'},
         'port': '443', 'proto': 'TCP', 'required': OPT,
         'note': {'fr': 'security-tracker.debian.org, api.osv.dev ; après accord, rien si import par fichier',
                  'en': 'security-tracker.debian.org, api.osv.dev; once allowed, none with file import'}},
        {'id': 'syslog', 'src': APPLIANCE, 'dst': SYSLOG, 'port': '514', 'proto': 'TCP+UDP', 'required': OPT},
        {
            'id': 'syslog-tls', 'src': APPLIANCE, 'dst': SYSLOG, 'port': '6514', 'proto': 'TCP', 'required': OPT,
            'note': {'fr': 'syslog sur TLS', 'en': 'syslog over TLS'},
        },
        {
            'id': 'maj', 'src': APPLIANCE, 'dst': MAJ, 'port': '443', 'proto': 'TCP', 'required': OPT,
            'note': {
                'fr': 'image système (systemd-sysupdate, SHA256SUMS signés) ; attestation',
                'en': 'system image (systemd-sysupdate, signed SHA256SUMS); attestation',
            },
        },
        {
            'id': 'kbak-smb', 'src': APPLIANCE, 'dst': NAS, 'port': '445', 'proto': 'TCP', 'required': OPT,
            'note': {'fr': "sauvegarde de l'application, SMB 2/3 (smbclient)",
                     'en': 'application backup, SMB 2/3 (smbclient)'},
        },
        {
            'id': 'kbak-nfs', 'src': APPLIANCE, 'dst': NAS, 'port': '2049', 'proto': 'TCP', 'required': OPT,
            'note': {
                'fr': "sauvegarde de l'application, NFS v3 (libnfs, sans montage)",
                'en': 'application backup, NFS v3 (libnfs, no mount)',
            },
        },
        {
            'id': 'kbak-nfs-pm', 'src': APPLIANCE, 'dst': NAS, 'port': '111, mountd', 'proto': 'TCP', 'required': OPT,
            'note': {
                'fr': 'portmapper puis service mountd du serveur NFS (port fixé sur le serveur)',
                'en': 'portmapper then the NFS server mountd service (port set on the server)',
            },
        },
        {
            'id': 'kbak-sftp', 'src': APPLIANCE, 'dst': NAS, 'port': '22', 'proto': 'TCP', 'required': OPT,
            'note': {
                'fr': "sauvegarde de l'application, SFTP (port réglable)",
                'en': 'application backup, SFTP (port can be changed)',
            },
        },
        {
            'id': 'dev-admin', 'src': OUTILS, 'dst': DEVP, 'port': '8445', 'proto': 'TCP', 'required': OPT,
            'note': DEV_NOTE,
        },
        {
            'id': 'dev-https', 'src': OUTILS, 'dst': DEVP, 'port': '9000 + n', 'proto': 'TCP', 'required': OPT,
            'note': {
                'fr': 'HTTPS de la BMC n (KBMC_DEV_PORTS), développement seulement',
                'en': 'HTTPS of BMC n (KBMC_DEV_PORTS), development only',
            },
        },
        {
            'id': 'dev-ssh', 'src': OUTILS, 'dst': DEVP, 'port': '9100 + n', 'proto': 'TCP', 'required': OPT,
            'note': {'fr': 'SSH de la BMC n, développement seulement', 'en': 'SSH of BMC n, development only'},
        },
        {
            'id': 'dev-ipmi', 'src': OUTILS, 'dst': DEVP, 'port': '9200 + n', 'proto': 'UDP', 'required': OPT,
            'note': {'fr': 'IPMI de la BMC n, développement seulement', 'en': 'IPMI of BMC n, development only'},
        },
        {
            'id': 'dev-iso', 'src': DEVP, 'dst': {'fr': "Serveur d'images des essais", 'en': 'Test image server'},
            'port': '8780', 'proto': 'TCP', 'required': OPT,
            'note': {
                'fr': 'tools/essais/serveur-iso.py, développement seulement',
                'en': 'tools/essais/serveur-iso.py, development only',
            },
        },
    ],
    'notes': [
        {
            'fr': "Ports des BMC réglables par BMC (bmcs[].services) : le pare-feu de l'appliance suit sans "
                  'redémarrage.',
            'en': 'BMC ports can be changed per BMC (bmcs[].services): the appliance firewall follows without a '
                  'restart.',
        },
        {
            'fr': "SOL : la règle « remoteSerialPort » du pare-feu de l'hôte ESXi doit être active.",
            'en': 'SOL: the “remoteSerialPort” rule of the ESXi host firewall must be enabled.',
        },
    ],
    'deployments': [
        {
            'id': 'alias', 'title': {'fr': 'BMC en alias IP', 'en': 'BMCs as IP aliases'},
            'desc': {
                'fr': "Appliance seule : les IP des BMC sont des alias sur la carte d'administration.",
                'en': 'Appliance alone: the BMC IPs are aliases on the administration NIC.',
            },
            'nodes': [
                {'id': 'poste', 'col': 0, 'row': 0, 'rows': 2, 'icon': 'navigateur', 'label': POSTE},
                {'id': 'outils', 'col': 0, 'row': 2, 'rows': 3, 'icon': 'poste', 'label': OUTILS, 'sub': S_OUTILS},
                {'id': 'adm', 'col': 1, 'row': 0, 'rows': 2, 'icon': 'self', 'label': L_ADM, 'sub': [NIC1]},
                {
                    'id': 'bmcs', 'col': 1, 'row': 2, 'rows': 3, 'icon': 'bmc', 'label': L_BMCS,
                    'sub': [S_BMC1, {'fr': 'alias IP (carte 1)', 'en': 'IP aliases (NIC 1)'}],
                },
                {'id': 'moteur', 'col': 1, 'row': 5, 'rows': 6, 'icon': 'self', 'label': L_MOTEUR, 'sub': S_MOTEUR},
                {'id': 'vc', 'col': 2, 'row': 5, 'rows': 2, 'icon': 'vmware', 'label': 'vCenter'},
                {'id': 'esxi', 'col': 2, 'row': 7, 'rows': 2, 'icon': 'vmware', 'label': L_ESXI, 'sub': S_ESXI},
                {'id': 'media', 'col': 2, 'row': 9, 'rows': 2, 'icon': 'stockage', 'label': IMAGES, 'sub': S_MEDIA},
            ],
            'zones': [{'label': APPLIANCE, 'nodes': ['adm', 'bmcs', 'moteur']}],
            'links': [
                {'from': 'poste', 'to': 'adm', 'port': '443', 'proto': 'tcp', 'flow': 'admin'},
                {'from': 'poste', 'to': 'adm', 'port': '22', 'proto': 'tcp', 'flow': 'acces-ssh'},
                {'from': 'outils', 'to': 'bmcs', 'port': '443', 'proto': 'tcp', 'flow': 'bmc-https'},
                {'from': 'outils', 'to': 'bmcs', 'port': '22', 'proto': 'tcp', 'flow': 'bmc-ssh'},
                {'from': 'outils', 'to': 'bmcs', 'port': '623', 'proto': 'udp', 'flow': 'bmc-ipmi'},
                {'from': 'outils', 'to': 'bmcs', 'proto': 'autre', 'autre': 'ICMP', 'flow': 'ping'},
                {'from': 'moteur', 'to': 'vc', 'port': '443', 'proto': 'tcp', 'flow': 'vcenter'},
                {'from': 'moteur', 'to': 'esxi', 'port': '443', 'proto': 'tcp', 'flow': 'webmks'},
                {'from': 'moteur', 'to': 'esxi', 'port': 'sol_port', 'proto': 'tcp', 'flow': 'serie'},
                {'from': 'moteur', 'to': 'media', 'port': '80, 443', 'proto': 'tcp', 'flow': 'media-http'},
                {'from': 'moteur', 'to': 'media', 'port': '2049, 111', 'proto': 'tcp', 'flow': 'media-nfs'},
                {'from': 'moteur', 'to': 'media', 'port': '2049, 111', 'proto': 'tcp', 'flow': 'media-nfs-pm'},
                {'from': 'moteur', 'to': 'media', 'port': '445', 'proto': 'tcp', 'flow': 'media-smb'},
            ],
        },
        {
            'id': 'vlan', 'title': {'fr': 'VLAN dédié aux BMC', 'en': 'Dedicated BMC VLAN'},
            'desc': {
                'fr': 'BMC sur un VLAN hors bande : seconde carte ou sous-interface 802.1Q (network.oob).',
                'en': 'BMCs on an out-of-band VLAN: second NIC or 802.1Q sub-interface (network.oob).',
            },
            'nodes': [
                {'id': 'poste', 'col': 0, 'row': 0, 'rows': 2, 'icon': 'navigateur', 'label': POSTE},
                {'id': 'outils', 'col': 0, 'row': 3, 'rows': 3, 'icon': 'poste', 'label': OUTILS, 'sub': S_OUTILS},
                {'id': 'adm', 'col': 1, 'row': 0, 'rows': 2, 'icon': 'self', 'label': L_ADM, 'sub': [NIC1]},
                {
                    'id': 'bmcs', 'col': 1, 'row': 3, 'rows': 3, 'icon': 'bmc', 'label': L_BMCS,
                    'sub': [S_BMC1, {'fr': 'carte 2 ou VLAN', 'en': 'NIC 2 or VLAN'}],
                },
                {'id': 'moteur', 'col': 1, 'row': 6, 'rows': 6, 'icon': 'self', 'label': L_MOTEUR, 'sub': S_MOTEUR},
                {'id': 'vc', 'col': 2, 'row': 6, 'rows': 2, 'icon': 'vmware', 'label': 'vCenter'},
                {'id': 'esxi', 'col': 2, 'row': 8, 'rows': 2, 'icon': 'vmware', 'label': L_ESXI, 'sub': S_ESXI},
                {'id': 'media', 'col': 2, 'row': 10, 'rows': 2, 'icon': 'stockage', 'label': IMAGES, 'sub': S_MEDIA},
            ],
            'zones': [
                {'label': {'fr': "Réseau d'administration", 'en': 'Administration network'}, 'nodes': ['poste']},
                {'label': {'fr': 'VLAN des BMC', 'en': 'BMC VLAN'}, 'nodes': ['outils']},
                {'label': APPLIANCE, 'nodes': ['adm', 'bmcs', 'moteur']},
            ],
            'links': [
                {'from': 'poste', 'to': 'adm', 'port': '443', 'proto': 'tcp', 'flow': 'admin'},
                {'from': 'poste', 'to': 'adm', 'port': '22', 'proto': 'tcp', 'flow': 'acces-ssh'},
                {'from': 'outils', 'to': 'bmcs', 'port': '443', 'proto': 'tcp', 'flow': 'bmc-https'},
                {'from': 'outils', 'to': 'bmcs', 'port': '22', 'proto': 'tcp', 'flow': 'bmc-ssh'},
                {'from': 'outils', 'to': 'bmcs', 'port': '623', 'proto': 'udp', 'flow': 'bmc-ipmi'},
                {'from': 'outils', 'to': 'bmcs', 'proto': 'autre', 'autre': 'ICMP', 'flow': 'ping'},
                {'from': 'moteur', 'to': 'vc', 'port': '443', 'proto': 'tcp', 'flow': 'vcenter'},
                {'from': 'moteur', 'to': 'esxi', 'port': '443', 'proto': 'tcp', 'flow': 'webmks'},
                {'from': 'moteur', 'to': 'esxi', 'port': 'sol_port', 'proto': 'tcp', 'flow': 'serie'},
                {'from': 'moteur', 'to': 'media', 'port': '80, 443', 'proto': 'tcp', 'flow': 'media-http'},
                {'from': 'moteur', 'to': 'media', 'port': '2049, 111', 'proto': 'tcp', 'flow': 'media-nfs'},
                {'from': 'moteur', 'to': 'media', 'port': '2049, 111', 'proto': 'tcp', 'flow': 'media-nfs-pm'},
                {'from': 'moteur', 'to': 'media', 'port': '445', 'proto': 'tcp', 'flow': 'media-smb'},
            ],
        },
        {
            'id': 'pare-feu', 'title': {'fr': 'Avec pare-feu', 'en': 'With firewalls'},
            'desc': {
                'fr': "Pare-feu entre la zone des outils, l'appliance et la zone des hyperviseurs : flux à autoriser.",
                'en': 'Firewalls between the tools zone, the appliance and the hypervisor zone: flows to allow.',
            },
            'nodes': [
                {'id': 'poste', 'col': 0, 'row': 0, 'rows': 2, 'icon': 'navigateur', 'label': POSTE},
                {'id': 'outils', 'col': 0, 'row': 3, 'rows': 3, 'icon': 'poste', 'label': OUTILS, 'sub': S_OUTILS},
                {'id': 'pf1', 'col': 1, 'row': 0, 'rows': 6, 'icon': 'parefeu', 'label': PARE_FEU},
                {'id': 'adm', 'col': 2, 'row': 0, 'rows': 2, 'icon': 'self', 'label': L_ADM},
                {'id': 'bmcs', 'col': 2, 'row': 3, 'rows': 3, 'icon': 'bmc', 'label': L_BMCS, 'sub': [S_BMC1]},
                {'id': 'moteur', 'col': 2, 'row': 7, 'rows': 6, 'icon': 'self', 'label': L_MOTEUR, 'sub': S_MOTEUR},
                {'id': 'pf2', 'col': 1, 'row': 7, 'rows': 6, 'icon': 'parefeu', 'label': PARE_FEU},
                {'id': 'vc', 'col': 0, 'row': 7, 'rows': 2, 'icon': 'vmware', 'label': 'vCenter'},
                {'id': 'esxi', 'col': 0, 'row': 9, 'rows': 2, 'icon': 'vmware', 'label': L_ESXI, 'sub': S_ESXI},
                {'id': 'media', 'col': 0, 'row': 11, 'rows': 2, 'icon': 'stockage', 'label': IMAGES, 'sub': S_MEDIA},
            ],
            'zones': [
                {'label': {'fr': 'Zone des outils', 'en': 'Tools zone'}, 'nodes': ['poste', 'outils']},
                {'label': APPLIANCE, 'nodes': ['adm', 'bmcs', 'moteur']},
                {'label': {'fr': 'Zone des hyperviseurs', 'en': 'Hypervisor zone'}, 'nodes': ['vc', 'esxi', 'media']},
            ],
            'links': [
                {'from': 'poste', 'to': 'pf1', 'port': '443', 'proto': 'tcp', 'flow': 'admin'},
                {'from': 'outils', 'to': 'pf1', 'port': '443', 'proto': 'tcp', 'flow': 'bmc-https'},
                {'from': 'outils', 'to': 'pf1', 'port': '22', 'proto': 'tcp', 'flow': 'bmc-ssh'},
                {'from': 'outils', 'to': 'pf1', 'port': '623', 'proto': 'udp', 'flow': 'bmc-ipmi'},
                {'from': 'outils', 'to': 'pf1', 'proto': 'autre', 'autre': 'ICMP', 'flow': 'ping'},
                {'from': 'pf1', 'to': 'adm', 'port': '443', 'proto': 'tcp', 'flow': 'admin'},
                {'from': 'pf1', 'to': 'bmcs', 'port': '443', 'proto': 'tcp', 'flow': 'bmc-https'},
                {'from': 'pf1', 'to': 'bmcs', 'port': '22', 'proto': 'tcp', 'flow': 'bmc-ssh'},
                {'from': 'pf1', 'to': 'bmcs', 'port': '623', 'proto': 'udp', 'flow': 'bmc-ipmi'},
                {'from': 'pf1', 'to': 'bmcs', 'proto': 'autre', 'autre': 'ICMP', 'flow': 'ping'},
                {'from': 'moteur', 'to': 'pf2', 'port': '443', 'proto': 'tcp', 'flow': 'vcenter'},
                {'from': 'moteur', 'to': 'pf2', 'port': '443', 'proto': 'tcp', 'flow': 'webmks'},
                {'from': 'moteur', 'to': 'pf2', 'port': 'sol_port', 'proto': 'tcp', 'flow': 'serie'},
                {'from': 'moteur', 'to': 'pf2', 'port': '80, 443', 'proto': 'tcp', 'flow': 'media-http'},
                {'from': 'moteur', 'to': 'pf2', 'port': '2049, 111', 'proto': 'tcp', 'flow': 'media-nfs'},
                {'from': 'moteur', 'to': 'pf2', 'port': '2049, 111', 'proto': 'tcp', 'flow': 'media-nfs-pm'},
                {'from': 'moteur', 'to': 'pf2', 'port': '445', 'proto': 'tcp', 'flow': 'media-smb'},
                {'from': 'pf2', 'to': 'vc', 'port': '443', 'proto': 'tcp', 'flow': 'vcenter'},
                {'from': 'pf2', 'to': 'esxi', 'port': '443', 'proto': 'tcp', 'flow': 'webmks'},
                {'from': 'pf2', 'to': 'esxi', 'port': 'sol_port', 'proto': 'tcp', 'flow': 'serie'},
                {'from': 'pf2', 'to': 'media', 'port': '80, 443', 'proto': 'tcp', 'flow': 'media-http'},
                {'from': 'pf2', 'to': 'media', 'port': '2049, 111', 'proto': 'tcp', 'flow': 'media-nfs'},
                {'from': 'pf2', 'to': 'media', 'port': '2049, 111', 'proto': 'tcp', 'flow': 'media-nfs-pm'},
                {'from': 'pf2', 'to': 'media', 'port': '445', 'proto': 'tcp', 'flow': 'media-smb'},
            ],
        },
        {
            'id': 'services', 'title': {'fr': 'Services réseau', 'en': 'Network services'},
            'desc': {
                'fr': 'Flux sortants facultatifs, selon les réglages (Système, Accès & sécurité, Alertes, Journaux, '
                      "Mises à jour, Sauvegarde de l'application).",
                'en': 'Optional outbound flows, depending on the settings (System, Access & security, Alerts, Logs, '
                      'Updates, Application backup).',
            },
            'nodes': [
                {'id': 'dhcp', 'col': 0, 'row': 0, 'rows': 2, 'icon': 'reseau', 'label': DHCP},
                {'id': 'dns', 'col': 0, 'row': 2, 'rows': 2, 'icon': 'dns', 'label': DNS},
                {'id': 'ntp', 'col': 0, 'row': 4, 'rows': 2, 'icon': 'horloge', 'label': NTP},
                {'id': 'kc', 'col': 0, 'row': 6, 'rows': 2, 'icon': 'keycloak', 'label': 'Keycloak', 'sub': ['OIDC']},
                {
                    'id': 'ad', 'col': 0, 'row': 8, 'rows': 2, 'icon': 'annuaire', 'label': 'Active Directory',
                    'sub': ['LDAPS'],
                },
                {'id': 'cve', 'col': 2, 'row': 10, 'rows': 2, 'icon': 'internet',
                 'label': {'fr': 'Bases de failles', 'en': 'Vulnerability data'}, 'sub': ['Debian, OSV']},
                {'id': 'app', 'col': 1, 'row': 0, 'rows': 12, 'icon': 'self', 'label': APPLIANCE},
                {
                    'id': 'smtp', 'col': 2, 'row': 0, 'rows': 2, 'icon': 'mail', 'label': SMTP,
                    'sub': [{'fr': 'alertes', 'en': 'alerts'}],
                },
                {'id': 'syslog', 'col': 2, 'row': 2, 'rows': 3, 'icon': 'journal', 'label': SYSLOG,
                 'sub': ['RFC 5424']},
                {
                    'id': 'maj', 'col': 2, 'row': 5, 'rows': 2, 'icon': 'github',
                    'label': {'fr': 'Mises à jour', 'en': 'Updates'},
                    'sub': [{'fr': 'image système', 'en': 'system image'},
                            {'fr': 'GitHub, miroir HTTPS', 'en': 'GitHub, HTTPS mirror'}],
                },
                {
                    'id': 'nas', 'col': 2, 'row': 7, 'rows': 3, 'icon': 'stockage', 'label': NAS,
                    'sub': [{'fr': 'sauvegarde .kbak', 'en': '.kbak backup'}, 'SMB, NFS, SFTP'],
                },
            ],
            'links': [
                {'from': 'app', 'to': 'dhcp', 'port': '67 → 68', 'proto': 'udp', 'flow': 'dhcp'},
                {'from': 'app', 'to': 'dns', 'port': '53', 'proto': 'tcp+udp', 'flow': 'dns'},
                {'from': 'app', 'to': 'ntp', 'port': '123', 'proto': 'udp', 'flow': 'ntp'},
                {'from': 'app', 'to': 'kc', 'port': '443', 'proto': 'tcp', 'flow': 'keycloak'},
                {'from': 'app', 'to': 'ad', 'port': '636', 'proto': 'tcp', 'flow': 'ldaps'},
                {'from': 'app', 'to': 'ad', 'port': '389', 'proto': 'tcp', 'flow': 'ldap-starttls'},
                {'from': 'app', 'to': 'smtp', 'port': '587, 465, 25', 'proto': 'tcp', 'flow': 'smtp'},
                {'from': 'app', 'to': 'syslog', 'port': '514', 'proto': 'tcp+udp', 'flow': 'syslog'},
                {'from': 'app', 'to': 'syslog', 'port': '6514', 'proto': 'tcp', 'flow': 'syslog-tls'},
                {'from': 'app', 'to': 'cve', 'port': '443', 'proto': 'tcp', 'flow': 'cve'},
                {'from': 'app', 'to': 'maj', 'port': '443', 'proto': 'tcp', 'flow': 'maj'},
                {'from': 'app', 'to': 'nas', 'port': '445', 'proto': 'tcp', 'flow': 'kbak-smb'},
                {'from': 'app', 'to': 'nas', 'port': '2049', 'proto': 'tcp', 'flow': 'kbak-nfs'},
                {'from': 'app', 'to': 'nas', 'port': '111, mountd', 'proto': 'tcp', 'flow': 'kbak-nfs-pm'},
                {'from': 'app', 'to': 'nas', 'port': '22', 'proto': 'tcp', 'flow': 'kbak-sftp'},
            ],
        },
        {
            'id': 'dev', 'title': DEVP,
            'desc': {
                'fr': "tools/essais/dev-serve.sh, sans alias IP : jamais dans l'OVA.",
                'en': 'tools/essais/dev-serve.sh, without IP aliases: never in the OVA.',
            },
            'nodes': [
                {'id': 'outils', 'col': 0, 'row': 0, 'rows': 3, 'icon': 'poste', 'label': OUTILS, 'sub': S_OUTILS},
                {
                    'id': 'dev', 'col': 1, 'row': 0, 'rows': 3, 'icon': 'self',
                    'label': {'fr': 'kbmc (dev-serve.sh)', 'en': 'kbmc (dev-serve.sh)'},
                    'sub': [{'fr': 'BMC n : ports 9000/9100/9200 + n', 'en': 'BMC n: ports 9000/9100/9200 + n'}],
                },
                {
                    'id': 'iso', 'col': 2, 'row': 0, 'rows': 3, 'icon': 'stockage', 'label': IMAGES,
                    'sub': ['serveur-iso.py'],
                },
            ],
            'links': [
                {'from': 'outils', 'to': 'dev', 'port': '8445', 'proto': 'tcp', 'flow': 'dev-admin'},
                {'from': 'outils', 'to': 'dev', 'port': '9000 + n', 'proto': 'tcp', 'flow': 'dev-https'},
                {'from': 'outils', 'to': 'dev', 'port': '9100 + n', 'proto': 'tcp', 'flow': 'dev-ssh'},
                {'from': 'outils', 'to': 'dev', 'port': '9200 + n', 'proto': 'udp', 'flow': 'dev-ipmi'},
                {'from': 'dev', 'to': 'iso', 'port': '8780', 'proto': 'tcp', 'flow': 'dev-iso'},
            ],
        },
    ],
}
