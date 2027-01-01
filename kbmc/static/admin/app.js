// SPDX-License-Identifier: AGPL-3.0-or-later
// kbmc — écrans propres à kbmc : BMC simulées, hyperviseurs, médias, requêtes, réglages,
// configuration, sauvegarde. Barre, menus, connexion, assistant de premier démarrage, comptes et accès, page Sécurité,
// Setup, alertes, journaux, audit, compte et À propos : ksocle (/static/socle/) ; page Système immuable : ksocle.appliance
// (/ksocle/appliance/immuable.js) ; jamais recopiés ici.
// $, $$, esc, octets, api, toast, MOI, aLeRole, LANGUE viennent de socle/noyau.js et socle/langue.js.
/* global $, $$, esc, octets, MOI, aLeRole, LANGUE, kyTheme, ICA, SOCLE, entetePage, confirmer, dialogue, avecReauth, toast, textes, coquille,
   compteurNav, estAnnulation, texteRefus, panneauVoies, window */
const langue = LANGUE;

const T = {
  fr: {
    accroche: 'Des VM vues comme des serveurs physiques.',
    ap_non_affil: 'Les noms de produits cités décrivent une compatibilité ; kbmc n\'est affilié à aucun éditeur et ne reprend ni les logos, ni les images, ni le code des constructeurs de serveurs. Les noms et logos cités (page Ports : logos Simple Icons, CC0) sont des marques de leurs propriétaires respectifs.', modifier_bmc: 'Modifier la BMC', sv_reconnecter: 'Se reconnecter',
    utilisateur: 'Utilisateur', mdp: 'Mot de passe',
    code: 'Code d\'enrôlement',
    tableau: 'Tableau de bord', bmcs: 'BMC simulées', nouvelle: 'Nouvelle BMC', hyperviseurs: 'Hyperviseurs', medias: 'Cache de médias',
    requetes: 'Journal des requêtes', config: 'Configuration', schema: 'Schémas',
    exploitation: 'Exploitation', aucune_bmc: 'Aucune BMC simulée. Déclarez un hyperviseur puis lancez l\'assistant.',
    vm: 'VM liée', ip: 'IP dédiée', alim: 'Alimentation', ouvrir: 'Ouvrir l\'interface de la BMC', modifier: 'Modifier', supprimer: 'Supprimer',
    ecoutes: 'Écoutes', media: 'Média virtuel', aucun: 'aucun', libres: '{0} libres', enregistrer: 'Enregistrer', annuler: 'Annuler',
    adresse: 'Adresse (nom DNS ou IP)', port: 'Port', empreinte: 'Empreinte SHA-256 du certificat', lire_empreinte: 'Lire l\'empreinte',
    prefixe: 'Préfixe obligatoire des noms de VM (périmètre)', hote_vm: 'Hôte', hotes: 'Hôtes autorisés (séparés par des virgules)', centres: 'Centres de données autorisés',
    datastore: 'Datastore du cache de médias', identifiant: 'Identifiant', privileges: 'Privilèges manquants', aucun_manque: 'aucun',
    suivant: 'Suivant', precedent: 'Précédent',
    solution: 'Solution simulée', modele: 'Modèle de serveur', licence: 'Licence', firmware: 'Version du micrologiciel', sans_media: 'sans média virtuel ni console',
    service_tag: 'Numéro de série (Service Tag)', hyperviseur: 'Hyperviseur', choisir_vm: 'Choisissez la VM qui jouera le serveur physique',
    nom_dns: 'Nom DNS de la BMC', passerelle: 'Passerelle', verifier: 'Vérifier que l\'adresse est libre', libre: 'adresse libre', occupee: 'adresse occupée',
    certificat: 'Certificat', autosigne: 'Auto-signé généré par kbmc (CN = nom DNS, SAN = IP)', importer: 'Importer un certificat et sa clé (PEM)',
    compte_root: 'Compte administrateur de la BMC', creer: 'Créer la BMC simulée', sol: 'Port série réseau de la VM (SOL, facultatif)',
    taille: 'Taille', source: 'Source', utilise: 'Dernière utilisation', purger: 'Purger', occupation: 'Occupation',
    non_impl: 'Requêtes non implémentées seulement', synthese: 'Synthèse des requêtes non implémentées', date: 'Date', proto: 'Protocole',
    client: 'Client', requete: 'Requête', statut: 'Statut', outil: 'Outil', action: 'Action', detail: 'Détail',
    exporter: 'Exporter', phrase: 'Phrase de passe pour inclure les secrets chiffrés (facultatif, 12 caractères au moins)',
    importer_cfg: 'Importer un fichier de configuration', apercu: 'Aperçu des différences', appliquer: 'Appliquer', fichier: 'Fichier',
    aucune_diff: 'Aucune différence.', sections: 'Sections modifiées', avant: 'Avant', apres: 'Après', chemin: 'Chemin',
    fait: 'Fait.', confirmer_suppr: 'Supprimer définitivement ?',
    sch_architecture: 'Architecture', sch_liaisons: 'Liaisons BMC et VM', sch_flux: 'Flux réseau',
    schema_intro: 'Schémas dessinés avec les valeurs réelles de l\'appliance (état des VM relu à l\'affichage).', rafraichir: 'Rafraîchir',
    firmware_vm: 'Micrologiciel', cle_privee: 'Clé privée (PEM)', datastores: 'Datastores',
    schema_json: 'Schéma JSON', secrets_manquants: 'Secrets manquants',
    erreurs: 'Erreurs récentes du service', on: 'allumée', off: 'éteinte', inconnu: 'inconnu',
    media_telechargement: 'téléchargement', media_depot: 'dépôt sur le datastore', media_montage: 'montage', media_erreur: 'erreur',
    ports_releve: 'Relevé interne des ports en écoute', ports_releve_p: 'Sockets en écoute relevées dans l\'appliance à l\'ouverture de la page, comparées aux ports ouverts ci-dessus (adresses de bouclage exclues). Lecture seule.',
    rafraichir_releve: 'Relever', releve_conforme: 'Conforme aux ports ouverts', releve_manquants: 'Attendus mais absents', releve_inattendus: 'En écoute hors des ports ouverts', processus: 'Processus', adresse_locale: 'Adresse locale',
    ports: 'Ports',
    ports_ouverts: 'Ports ouverts actuellement par le pare-feu de l\'appliance',
    ap_desc: 'Simulateur de BMC : fait passer des machines virtuelles pour des serveurs physiques, chacune avec sa BMC sur une IP dédiée.',
    fonctions: 'BMC simulées iDRAC, iLO, XCC et IMM2, chacune sur son adresse|Redfish, SSH, IPMI, console et média virtuel|Reliées aux VM de l\'inventaire de l\'hyperviseur',
    etape1: '1. Solution BMC', etape2: '2. VM de l\'inventaire', etape3: '3. IP dédiée et certificat',
    // administration commune des applis locales
    settings: 'Réglages', alerts: 'Alertes',
    actif: 'Activé',
    inchange: 'inchangé (laisser vide)',
    nom: 'Nom',
    reglages_aide: 'Réglages propres à kbmc.', opt_ni: 'Journal des requêtes non implémentées', opt_jours: 'Durée de conservation du journal des requêtes (jours)',
    cert_https: 'Certificat HTTPS', sujet: 'Sujet', emetteur: 'Émetteur', validite: 'Validité', importer_cert: 'Importer', certificat_pem: 'Certificat (PEM)',
    cert_aide: 'Le service redémarre avec le nouveau certificat : recharger la page.',
    revisions: 'Révisions', auteur: 'Auteur', telecharger: 'Télécharger',
    // sauvegarde de l'application (.kbak)
    appbackup: 'Sauvegarde de l\'application',
    sv_intro: 'La sauvegarde de l\'application (fichier .kbak chiffré) remet l\'appliance exactement dans son état : base complète, BMC déclarées avec leurs IP dédiées, comptes, certificats et clés SSH, hyperviseurs et leurs empreintes, clé maîtresse des secrets, comptes et TOTP, jetons d\'API, accès centralisé, alertes et syslog, journal d\'audit et journaux, index du cache de médias (les images restent sur le datastore).',
    sv_pas_config: 'Ce n\'est pas le fichier de configuration (page Configuration) : celui-ci décrit les réglages choisis pour reproduire une installation, sans l\'historique, les journaux, les comptes ni les clés de l\'appliance.',
    sv_etat: 'État', sv_derniere: 'Dernière tentative', sv_reussie: 'Dernière réussite', sv_prochaine: 'Prochaine sauvegarde planifiée', sv_aucune: 'aucune',
    sv_lancer: 'Sauvegarder maintenant', sv_lancee: 'Sauvegarde créée : {0}', sv_planif: 'Sauvegarde planifiée', sv_actif: 'Activer la sauvegarde planifiée',
    sv_frequence: 'Fréquence', sv_quotidienne: 'quotidienne', sv_hebdomadaire: 'hebdomadaire', sv_jour: 'Jour (hebdomadaire)',
    sv_j0: 'lundi', sv_j1: 'mardi', sv_j2: 'mercredi', sv_j3: 'jeudi', sv_j4: 'vendredi', sv_j5: 'samedi', sv_j6: 'dimanche',
    sv_heure: 'Heure (heure de l\'appliance)', sv_retention: 'Fichiers gardés sur la destination', sv_destination: 'Destination', sv_type: 'Type',
    d_smb: 'SMB 2/3 (NAS, serveur Windows)', d_nfs: 'NFS v3', d_sftp: 'SFTP', sv_hote: 'Serveur (nom DNS ou IP)', sv_partage: 'Partage',
    sv_export: 'Export NFS', sv_chemin: 'Dossier (facultatif)', sv_util: 'Utilisateur', sv_domaine: 'Domaine (facultatif)', sv_mdp: 'Mot de passe de la destination',
    sv_phrase: 'Phrase de passe des sauvegardes (12 caractères au moins)', sv_phrase2: 'Confirmation de la phrase de passe',
    sv_phrase_aide: 'Gardée chiffrée sur l\'appliance pour les sauvegardes planifiées, jamais réaffichée. À conserver aussi hors de l\'appliance : sans elle, une sauvegarde ne peut pas être restaurée.',
    sv_phrases_diff: 'Les deux phrases de passe diffèrent.', sv_tester: 'Tester la destination', sv_test_ok: 'Destination joignable : écriture, relecture, liste et suppression réussies ({0}).',
    sv_locales: 'Sauvegardes sur l\'appliance', sv_locales_aide: 'Les {0} dernières sauvegardes de l\'appliance, les fichiers envoyés et la sauvegarde automatique faite avant chaque restauration.',
    sv_distantes: 'Sauvegardes sur la destination', sv_lister: 'Lister', sv_cree: 'Créée le', sv_hote_src: 'Appliance', sv_origine: 'Origine',
    sv_origine_local: 'appliance', sv_origine_recu: 'envoyé', sv_restaurer: 'Restaurer', sv_apercu: 'Aperçu', sv_envoyer: 'Envoyer un fichier .kbak',
    sv_restau_titre: 'Restaurer une sauvegarde', sv_restau_aide: 'Contrôles : appli kbmc, version inférieure ou égale à la version installée, phrase de passe, intégrité (SHA-256 de chaque élément). L\'état courant est sauvegardé automatiquement avant la restauration. Les BMC reviennent avec leurs IP dédiées et leurs certificats ; la session est fermée.',
    sv_restau_ok: 'Restauration terminée (sauvegarde du {0}, kbmc {1}, appliance {2}). État précédent sauvegardé : {3}. Se connecter avec un compte de la sauvegarde.',
    sv_reauth: 'Confirmer la restauration avec votre mot de passe et un code de votre application d\'authentification.', sv_code: 'Code à 6 chiffres',
    sv_confirmer: 'Restaurer {0} ? L\'état actuel de l\'appliance sera remplacé.', sv_elements: '{0} éléments, {1}',
    sv_ports: 'Flux sortants vers la destination : SMB 445/TCP, NFS 2049/TCP et 111/TCP (portmapper), SFTP 22/TCP (page Ports).',
    sv_echec: 'échec', sv_ok: 'réussie', sv_source: 'Source', sv_src_fichier: 'Fichier .kbak', sv_src_dest: 'Destination (NAS)', sv_choisir: 'Sauvegarde',
    sv_planifiee: 'planifiée', sv_manuelle: 'manuelle', sv_locale: 'sur l\'appliance seulement', sv_phrase_definie: 'Phrase de passe enregistrée',
    et_sauvegarde: 'Sauvegarde planifiée',
    as_restau_aide: 'Appliance de remplacement : restaurer une sauvegarde .kbak remet tout l\'état (comptes compris). Sinon, passer à l\'étape suivante.',
    as_sauv_aide: 'Proposé : sauvegarde quotidienne à 02:00 vers un NAS (SMB, NFS ou SFTP), 14 fichiers gardés. Modifiable ensuite dans Administration › Sauvegarde de l\'application.',
    passer: 'Passer',
    // Système immuable
    // textes du socle commun (données du moteur root, en français) : même texte en français, traduit en anglais
    avec_secrets: 'avec secrets', sans_secrets: 'sans secrets',
  },
  en: {
    accroche: 'VMs that look like physical servers.',
    ap_non_affil: 'Product names describe compatibility only; kbmc is not affiliated with any vendor and uses none of the server vendors\' logos, images or code. Names and logos shown (Ports page: Simple Icons logos, CC0) are trademarks of their respective owners.', modifier_bmc: 'Edit the BMC', sv_reconnecter: 'Sign in again',
    utilisateur: 'User', mdp: 'Password',
    code: 'Enrolment code',
    tableau: 'Dashboard', bmcs: 'Simulated BMCs', nouvelle: 'New BMC', hyperviseurs: 'Hypervisors',
    medias: 'Media cache', requetes: 'Request log', config: 'Configuration', schema: 'Diagrams',
    exploitation: 'Operations', aucune_bmc: 'No simulated BMC yet. Declare a hypervisor, then run the wizard.',
    vm: 'Linked VM', ip: 'Dedicated IP', alim: 'Power', ouvrir: 'Open the BMC interface', modifier: 'Edit', supprimer: 'Delete',
    ecoutes: 'Listeners', media: 'Virtual media', aucun: 'none', libres: '{0} free', enregistrer: 'Save', annuler: 'Cancel',
    adresse: 'Address (DNS name or IP)', port: 'Port', empreinte: 'Certificate SHA-256 fingerprint', lire_empreinte: 'Read fingerprint',
    prefixe: 'Mandatory VM name prefix (scope)', hote_vm: 'Host', hotes: 'Allowed hosts (comma separated)', centres: 'Allowed datacenters',
    datastore: 'Media cache datastore', identifiant: 'Identifier', privileges: 'Missing privileges', aucun_manque: 'none',
    suivant: 'Next', precedent: 'Back',
    solution: 'Simulated solution', modele: 'Server model', licence: 'License', firmware: 'Firmware version', sans_media: 'no virtual media or console',
    service_tag: 'Serial number (Service Tag)', hyperviseur: 'Hypervisor', choisir_vm: 'Pick the VM that will play the physical server',
    nom_dns: 'BMC DNS name', passerelle: 'Gateway', verifier: 'Check that the address is free', libre: 'address free', occupee: 'address in use',
    certificat: 'Certificate', autosigne: 'Self-signed, generated by kbmc (CN = DNS name, SAN = IP)', importer: 'Import a certificate and its key (PEM)',
    compte_root: 'BMC administrator account', creer: 'Create the simulated BMC', sol: 'VM network serial port (SOL, optional)',
    taille: 'Size', source: 'Source', utilise: 'Last used', purger: 'Purge', occupation: 'Usage',
    non_impl: 'Unimplemented requests only', synthese: 'Unimplemented requests summary', date: 'Date', proto: 'Protocol',
    client: 'Client', requete: 'Request', statut: 'Status', outil: 'Tool', action: 'Action', detail: 'Detail',
    exporter: 'Export', phrase: 'Passphrase to include encrypted secrets (optional, at least 12 characters)',
    importer_cfg: 'Import a configuration file', apercu: 'Preview differences', appliquer: 'Apply', fichier: 'File',
    aucune_diff: 'No differences.', sections: 'Changed sections', avant: 'Before', apres: 'After', chemin: 'Path',
    fait: 'Done.', confirmer_suppr: 'Delete permanently?',
    sch_architecture: 'Architecture', sch_liaisons: 'BMC and VM links', sch_flux: 'Network flows',
    schema_intro: 'Diagrams drawn with the live values of the appliance (VM state read when displayed).', rafraichir: 'Refresh',
    firmware_vm: 'Firmware', cle_privee: 'Private key (PEM)', datastores: 'Datastores',
    schema_json: 'JSON Schema', secrets_manquants: 'Missing secrets',
    erreurs: 'Recent service errors', on: 'on', off: 'off', inconnu: 'unknown',
    media_telechargement: 'downloading', media_depot: 'uploading to the datastore', media_montage: 'mounting', media_erreur: 'error',
    ports_releve: 'Internal listing of listening ports', ports_releve_p: 'Listening sockets read inside the appliance when the page opens, compared with the open ports above (loopback addresses excluded). Read only.',
    rafraichir_releve: 'Read again', releve_conforme: 'Matches the open ports', releve_manquants: 'Expected but missing', releve_inattendus: 'Listening outside the open ports', processus: 'Process', adresse_locale: 'Local address',
    ports: 'Ports',
    ports_ouverts: 'Ports currently opened by the appliance firewall',
    ap_desc: 'BMC simulator: makes virtual machines look like physical servers, each with its own BMC on a dedicated IP.',
    fonctions: 'Simulated iDRAC, iLO, XCC and IMM2 BMCs, each on its own address|Redfish, SSH, IPMI, console and virtual media|Linked to the VMs of the hypervisor inventory',
    etape1: '1. BMC solution', etape2: '2. Inventory VM', etape3: '3. Dedicated IP and certificate',
    settings: 'Settings', alerts: 'Alerts',
    actif: 'Enabled',
    inchange: 'unchanged (leave empty)',
    nom: 'Name',
    reglages_aide: 'kbmc settings.', opt_ni: 'Log of unimplemented requests', opt_jours: 'Request log retention (days)',
    cert_https: 'HTTPS certificate', sujet: 'Subject', emetteur: 'Issuer', validite: 'Validity', importer_cert: 'Import', certificat_pem: 'Certificate (PEM)',
    cert_aide: 'The service restarts with the new certificate: reload the page.',
    revisions: 'Revisions', auteur: 'Author', telecharger: 'Download',
    // application backup (.kbak)
    appbackup: 'Application backup',
    sv_intro: 'The application backup (encrypted .kbak file) puts the appliance back exactly as it was: full database, declared BMCs with their dedicated IPs, accounts, certificates and SSH keys, hypervisors and their fingerprints, the master key of the secrets, accounts and TOTP, API tokens, central access, alerts and syslog, audit log and logs, media cache index (the images stay on the datastore).',
    sv_pas_config: 'It is not the configuration file (Configuration page): that file describes the chosen settings to reproduce an installation, without the history, logs, accounts or keys of the appliance.',
    sv_etat: 'Status', sv_derniere: 'Last attempt', sv_reussie: 'Last success', sv_prochaine: 'Next scheduled backup', sv_aucune: 'none',
    sv_lancer: 'Back up now', sv_lancee: 'Backup created: {0}', sv_planif: 'Scheduled backup', sv_actif: 'Enable the scheduled backup',
    sv_frequence: 'Frequency', sv_quotidienne: 'daily', sv_hebdomadaire: 'weekly', sv_jour: 'Day (weekly)',
    sv_j0: 'Monday', sv_j1: 'Tuesday', sv_j2: 'Wednesday', sv_j3: 'Thursday', sv_j4: 'Friday', sv_j5: 'Saturday', sv_j6: 'Sunday',
    sv_heure: 'Time (appliance time)', sv_retention: 'Files kept on the destination', sv_destination: 'Destination', sv_type: 'Type',
    d_smb: 'SMB 2/3 (NAS, Windows server)', d_nfs: 'NFS v3', d_sftp: 'SFTP', sv_hote: 'Server (DNS name or IP)', sv_partage: 'Share',
    sv_export: 'NFS export', sv_chemin: 'Folder (optional)', sv_util: 'User', sv_domaine: 'Domain (optional)', sv_mdp: 'Destination password',
    sv_phrase: 'Backup passphrase (at least 12 characters)', sv_phrase2: 'Confirm the passphrase',
    sv_phrase_aide: 'Kept encrypted on the appliance for scheduled backups, never shown again. Keep it outside the appliance too: without it, a backup cannot be restored.',
    sv_phrases_diff: 'The two passphrases differ.', sv_tester: 'Test the destination', sv_test_ok: 'Destination reachable: write, read back, list and delete succeeded ({0}).',
    sv_locales: 'Backups on the appliance', sv_locales_aide: 'The last {0} backups of the appliance, uploaded files and the automatic backup made before each restore.',
    sv_distantes: 'Backups on the destination', sv_lister: 'List', sv_cree: 'Created', sv_hote_src: 'Appliance', sv_origine: 'Origin',
    sv_origine_local: 'appliance', sv_origine_recu: 'uploaded', sv_restaurer: 'Restore', sv_apercu: 'Preview', sv_envoyer: 'Upload a .kbak file',
    sv_restau_titre: 'Restore a backup', sv_restau_aide: 'Checks: kbmc application, version lower than or equal to the installed version, passphrase, integrity (SHA-256 of every item). The current state is backed up automatically before the restore. BMCs come back with their dedicated IPs and certificates; the session is closed.',
    sv_restau_ok: 'Restore finished (backup of {0}, kbmc {1}, appliance {2}). Previous state saved: {3}. Sign in with an account of the backup.',
    sv_reauth: 'Confirm the restore with your password and a code from your authenticator app.', sv_code: '6-digit code',
    sv_confirmer: 'Restore {0}? The current state of the appliance will be replaced.', sv_elements: '{0} items, {1}',
    sv_ports: 'Outbound flows to the destination: SMB 445/TCP, NFS 2049/TCP and 111/TCP (portmapper), SFTP 22/TCP (Ports page).',
    sv_echec: 'failed', sv_ok: 'succeeded', sv_source: 'Source', sv_src_fichier: '.kbak file', sv_src_dest: 'Destination (NAS)', sv_choisir: 'Backup',
    sv_planifiee: 'scheduled', sv_manuelle: 'manual', sv_locale: 'on the appliance only', sv_phrase_definie: 'Passphrase saved',
    et_sauvegarde: 'Scheduled backup',
    as_restau_aide: 'Replacement appliance: restoring a .kbak backup brings back the whole state (accounts included). Otherwise, go to the next step.',
    as_sauv_aide: 'Suggested: daily backup at 02:00 to a NAS (SMB, NFS or SFTP), 14 files kept. Can be changed later in Administration › Application backup.',
    passer: 'Skip',
    // Immutable system
    // texts of the common base (data of the root engine, in French): same text in French, translated in English
    avec_secrets: 'with secrets', sans_secrets: 'without secrets',
  },
};
const dp = () => (langue === 'fr' ? ' :' : ':');
const t = (k, ...a) => String(T[langue][k] ?? k).replace(/\{(\d)\}/g, (_, i) => a[i] ?? '');

// appel de l'API : appel('POST', chemin, corps) ; brut : rend la réponse (téléchargement)
const appel = (m, p, c, brut = false) => api(p, { method: m, body: c, brut });
// Geste sensible (socle.js, avecReauth) : mot de passe ou code TOTP demandé, ou nouvelle confirmation chez le fournisseur
// OIDC ; fn(r) reçoit { reauth_password, code } à joindre au corps. Annulé : rien n'est envoyé ni annoncé.
const preuve = x => x.confirmation ? { reauth_password: x.confirmation, code: /^\d{6}$/.test(x.confirmation) ? x.confirmation : '' } : {};
const essaiReauth = (fn, ok) => essai(() => avecReauth(x => fn(preuve(x))), ok);
// Restauration : mot de passe, et code TOTP en plus si le compte a la double authentification (401 appbackup.reauth_code).
function demanderMdpEtCode() {
  return new Promise(ok => {
    let r = null;
    const dl = dialogue({ titre: t('sv_restaurer'), surFermer: () => ok(r) });
    dl.el.innerHTML = `<form class="form-pile" novalidate><p class="dlg-texte">${esc(t('sv_reauth'))}</p>
      <div class="champ"><label for="rs-p">${t('mdp')}</label><input class="input" id="rs-p" type="password" autocomplete="current-password" required></div>
      <div class="champ"><label for="rs-c">${t('sv_code')}</label><input class="input" id="rs-c" inputmode="numeric" maxlength="6" autocomplete="one-time-code" required></div>
      <div class="btn-ligne"><button type="button" class="btn btn-ghost" id="rs-non">${t('annuler')}</button><button type="submit" class="btn btn-primary">${t('sv_restaurer')}</button></div></form>`;
    $('#rs-non', dl.el).onclick = () => dl.fermer();
    $('form', dl.el).onsubmit = ev => {
      ev.preventDefault();
      const mdp = $('#rs-p', dl.el).value, code = $('#rs-c', dl.el).value.trim();
      if (!mdp) return $('#rs-p', dl.el).focus();
      if (!/^\d{6}$/.test(code)) return $('#rs-c', dl.el).focus();
      r = { reauth_password: mdp, code }; dl.fermer();
    };
    $('#rs-p', dl.el).focus();
  });
}
async function restaurerConfirme(fn) {
  try { return await avecReauth(x => fn(preuve(x))); } catch (e) {
    if (e.cle !== 'appbackup.reauth_code') throw e;
    const r = await demanderMdpEtCode();
    return r ? fn(r) : undefined;
  }
}
const demander = (titre, txt = '') => confirmer(titre, txt || titre, titre);
const liste = v => String(v || '').split(',').map(x => x.trim()).filter(Boolean);
function deposer(blob, nom) {
  const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = nom; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 60000);
}
const nomFichier = (r, defaut) => (r.headers.get('content-disposition') || '').match(/filename="([^"]+)"/)?.[1] || defaut;
const telecharger = async p => { const r = await essai(() => appel('GET', p, undefined, true)); if (r) deposer(await r.blob(), nomFichier(r, 'kbmc')); };
const peut = r => aLeRole(r);
const message = (txt, type = '') => toast(txt, type === 'erreur');
async function essai(fn, ok) {
  try { const r = await fn(); if (ok) message(ok, 'ok'); return r; } catch (e) { if (!estAnnulation(e)) message(texteRefus(e), 'erreur'); return undefined; }
}
const date = ts => ts ? new Date(ts * 1000).toLocaleString(langue === 'fr' ? 'fr-FR' : 'en-GB') : '';
const lu = id => $('#' + id).value.trim();
const themeEffectif = () => kyTheme.actuel();
// o : { min, max, ph (texte d'aide dans le champ) } ; type « secret » : mot de passe jamais prérempli
const champ = (id, lib, v = '', type = 'text', o = {}) => `<label for="${id}">${lib}</label><input id="${id}" type="${type === 'secret' ? 'password' : type}" value="${esc(v)}"
  autocomplete="${type === 'secret' ? 'off' : 'on'}" min="${o.min ?? ''}" max="${o.max ?? ''}" placeholder="${esc(o.ph ?? '')}">`;
const caseCoche = (id, lib, v) => `<label class="case"><input type="checkbox" id="${id}" ${v ? 'checked' : ''}> ${lib}</label>`;
const P = {};

const etatAlim = a => a === 'On' ? `<span class="pastille ok"></span>${t('on')}` : a === 'Off' ? `<span class="pastille off"></span>${t('off')}` : t('inconnu');

P.tableau = async () => {
  const e = await appel('GET', '/api/etat');
  $('#page').innerHTML = `${entetePage(t('tableau'))}
    <div class="grille"><div class="carte"><h2>kbmc</h2><table class="cv">
      <tr><th>Administration</th><td>${esc(location.origin)}/</td></tr>
      <tr><th>${t('hyperviseurs')}</th><td>${e.hyperviseurs.map(h => esc(h.adresse)).join(', ') || '—'}</td></tr>
      <tr><th>${t('bmcs')}</th><td>${e.bmcs.length}</td></tr>
      <tr><th>${t('medias')}</th><td>${octets(e.cache.utilise)} / ${esc(t('libres', octets(e.cache.libre)))}</td></tr></table></div>
    ${e.sauvegarde ? `<div class="carte"><h2>${t('appbackup')}</h2><table class="cv">
      <tr><th>${t('sv_reussie')}</th><td>${etatSauvegarde(e.sauvegarde.reussie)}</td></tr>
      ${e.sauvegarde.derniere && !e.sauvegarde.derniere.ok ? `<tr><th>${t('sv_derniere')}</th><td>${etatSauvegarde(e.sauvegarde.derniere)}</td></tr>` : ''}
      <tr><th>${t('sv_prochaine')}</th><td>${e.sauvegarde.prochaine ? date(e.sauvegarde.prochaine) : t('sv_aucune')}</td></tr></table>
</div>` : ''}
    ${e.erreurs.length ? `<div class="carte"><h2>${t('erreurs')}</h2><table>${e.erreurs.slice().reverse().map(x => `<tr><td>${date(x.ts)}</td><td>${esc(x.objet)}</td><td>${esc(x.message)}</td></tr>`).join('')}</table></div>` : ''}</div>
    <h2>${t('bmcs')}</h2>${cartesBmc(e.bmcs)}
    <h2 class="mt20">${t('schema')}</h2><div class="schema"><img alt="" src="/api/schemas/liaisons.svg?langue=${langue}&amp;theme=${themeEffectif()}&amp;t=${Date.now()}"></div>`;
  brancherCartes();
};
function cartesBmc(l) {
  if (!l.length) return `<div class="message">${t('aucune_bmc')}</div>`;
  return `<div class="cartes-bmc">${l.map(b => `<div class="carte"><h2>${esc(b.id)} — ${esc(b.solution)} · ${esc(b.modele)}</h2>
    <table class="cv"><tr><th>${t('ip')}</th><td>${esc(b.ip)} <span class="sous">(${esc(b.nom)})</span></td></tr>
    <tr><th>${t('vm')}</th><td>${esc(b.vm)}</td></tr><tr><th>${t('alim')}</th><td id="alim-${esc(b.id)}">${etatAlim(b.alimentation)}</td></tr>
    <tr><th>${t('licence')}</th><td>${esc(b.licence)}</td></tr><tr><th>${t('media')}</th><td>${esc(b.media || t('aucun'))}${b.media_etat && b.media_etat !== 'connecte' && b.media_etat !== 'deconnecte' ? ` (${esc(t('media_' + b.media_etat))})` : ''}</td></tr>
    <tr><th>${t('ecoutes')}</th><td>${['https', 'ssh', 'ipmi'].map(k => `<span class="badge ${b.ecoutes[k] ? 'ok' : 'ko'}">${k.toUpperCase()} ${b.ecoutes[k] || '—'}</span>`).join(' ')}</td></tr></table>
    <div class="actions"><a class="bouton" target="_blank" rel="noopener" href="https://${esc(b.ecoutes.ip || b.ip.split('/')[0])}${b.ecoutes.https && b.ecoutes.https !== 443 ? ':' + b.ecoutes.https : ''}/">${t('ouvrir')}</a>
    <button class="second" data-rafr="${esc(b.id)}">${t('rafraichir')}</button>${peut('operator') ? `<button class="second" data-mod="${esc(b.id)}">${t('modifier')}</button>` : ''}</div></div>`).join('')}</div>`;
}
function brancherCartes() {
  $$('[data-rafr]').forEach(x => x.onclick = async () => { const r = await essai(() => appel('POST', `/api/bmcs/${x.dataset.rafr}/rafraichir`)); if (r) $(`#alim-${x.dataset.rafr}`).innerHTML = etatAlim(r.alimentation); });
  $$('[data-mod]').forEach(x => x.onclick = () => { location.hash = `#/bmc/${x.dataset.mod}`; });
}
P.bmcs = async () => { const e = await appel('GET', '/api/etat'); $('#page').innerHTML = `${entetePage(t('bmcs'))}${cartesBmc(e.bmcs)}`; brancherCartes(); };

P.bmc = async id => {
  const e = await appel('GET', '/api/etat');
  const b = e.bmcs.find(x => x.id === id);
  if (!b) { $('#page').textContent = '?'; return; }
  const p = await appel('GET', `/api/bmcs/proposition?solution=${encodeURIComponent(b.id_solution)}`);
  $('#page').innerHTML = `${entetePage(`${b.id} — ${b.solution}`)}<div class="carte"><div class="ligne-champs">
    <div><label>${t('modele')}</label><select id="mo">${p.modeles.map(m => `<option ${m === b.modele ? 'selected' : ''}>${esc(m)}</option>`).join('')}</select></div>
    <div><label>${t('licence')}</label><select id="li">${p.licences.map(l => `<option value="${esc(l.id)}" ${l.id === b.licence ? 'selected' : ''}>${esc(l.nom)}</option>`).join('')}</select></div>
    <div><label>${t('firmware')}</label><input id="fw" value="${esc(b.firmware)}"></div>
    <div><label>${t('ip')}</label><input id="ad" value="${esc(b.ip)}"></div><div><label>${t('nom_dns')}</label><input id="no" value="${esc(b.nom)}"></div>
    <div><label>${t('compte_root')} — ${t('mdp')}</label><input id="mr" type="password" autocomplete="new-password"></div></div>
    <div class="actions"><button id="b-ok">${t('enregistrer')}</button><button class="danger" id="b-suppr">${t('supprimer')}</button></div></div>`;
  $('#b-ok').onclick = async () => {
    const c = { modele: lu('mo'), licence: lu('li'), firmware: lu('fw') };
    if (lu('ad') !== b.ip) c.adresse = lu('ad');
    if (lu('no') !== b.nom) c.nom = lu('no');
    if ($('#mr').value) c.mot_de_passe_root = $('#mr').value;
    if (await essai(() => appel('PATCH', `/api/bmcs/${id}`, c), t('fait'))) location.hash = '#/bmcs';
  };
  $('#b-suppr').onclick = async () => { if (await demander(t('supprimer'), t('confirmer_suppr')) && await essai(() => appel('DELETE', `/api/bmcs/${id}`), t('fait'))) location.hash = '#/bmcs'; };
};

// ------------------------------------------------------------------ assistant
const A = { etape: 1 };
P.nouvelle = async () => {
  const e = await appel('GET', '/api/etat');
  if (!e.hyperviseurs.length) { $('#page').innerHTML = `${entetePage(t('nouvelle'))}<div class="message">${t('aucune_bmc')}</div>`; return; }
  if (!A.prop || A.prop.solution !== (A.solution || 'idrac9')) A.prop = await appel('GET', `/api/bmcs/proposition?solution=${encodeURIComponent(A.solution || 'idrac9')}`);
  A.hyp ||= e.hyperviseurs[0].id;
  const ent = `${entetePage(t('nouvelle'))}<div class="etapes">${[1, 2, 3].map(n => `<span class="${A.etape === n ? 'actif' : ''}">${t('etape' + n)}</span>`).join('')}</div>`;
  if (A.etape === 1) {
    const p = A.prop;
    $('#page').innerHTML = ent + `<div class="carte"><div class="ligne-champs">
      <div><label>${t('solution')}</label><select id="so">${p.solutions.map(x => `<option value="${esc(x.id)}" ${x.id === p.solution ? 'selected' : ''}>${esc(x.editeur)} ${esc(x.nom)}</option>`).join('')}</select></div>
      <div><label>${t('modele')}</label><select id="mo">${p.modeles.map(m => `<option ${m === (A.modele || p.model) ? 'selected' : ''}>${esc(m)}</option>`).join('')}</select></div>
      <div><label>${t('licence')}</label><select id="li">${p.licences.map(l => `<option value="${esc(l.id)}" ${l.id === (A.licence || p.license) ? 'selected' : ''}>${esc(l.nom)}${l.media ? '' : ` (${esc(t('sans_media'))})`}</option>`).join('')}</select></div>
      <div><label>${t('firmware')}</label><input id="fw" value="${esc(A.firmware || p.firmware)}"></div>
      <div><label>${t('service_tag')}</label><input id="st" value="${esc(A.service_tag || p.service_tag)}" maxlength="${p.serie_long}"></div></div>
      <div class="actions"><button id="b-s">${t('suivant')}</button></div></div>`;
    $('#so').onchange = () => { ['modele', 'licence', 'firmware', 'service_tag', 'nom', 'utilisateur'].forEach(k => delete A[k]); A.solution = lu('so'); P.nouvelle(); };
    $('#b-s').onclick = () => { Object.assign(A, { solution: lu('so'), modele: lu('mo'), licence: lu('li'), firmware: lu('fw'), service_tag: lu('st').toUpperCase(), etape: 2 }); P.nouvelle(); };
  } else if (A.etape === 2) {
    $('#page').innerHTML = ent + `<div class="carte"><label>${t('hyperviseur')}</label><select id="hy">${e.hyperviseurs.map(h => `<option ${h.id === A.hyp ? 'selected' : ''} value="${esc(h.id)}">${esc(h.id)} — ${esc(h.adresse)}</option>`).join('')}</select>
      <p>${t('choisir_vm')}</p><div id="inv" class="attente">…</div>
      <div class="actions"><button class="second" id="b-p">${t('precedent')}</button><button id="b-s" disabled>${t('suivant')}</button></div></div>`;
    $('#hy').onchange = () => { A.hyp = lu('hy'); A.vm = null; P.nouvelle(); };
    $('#b-p').onclick = () => { A.etape = 1; P.nouvelle(); };
    $('#b-s').onclick = () => { A.etape = 3; P.nouvelle(); };
    const inv = await essai(() => appel('GET', `/api/hyperviseurs/${A.hyp}/inventaire`));
    if (!inv) return;
    $('#inv').className = '';
    $('#inv').innerHTML = `<table><tr><th>VM</th><th>${t('hote_vm')}</th><th>${t('alim')}</th><th>${t('firmware_vm')}</th><th>vCPU</th><th>RAM</th><th>CD</th><th>BMC</th></tr>
      ${inv.vms.map(v => `<tr class="cliquable ${v.nom === A.vm ? 'choisie' : ''}" data-vm="${esc(v.nom)}" data-bmc="${esc(v.bmc || '')}"><td>${esc(v.nom)}</td><td>${esc(v.hote)}</td><td>${esc(v.alimentation)}</td><td>${esc(v.firmware)}</td><td>${v.vcpu}</td><td>${octets(v.memoire_mo * 1048576)}</td><td>${v.cd ? '✓' : '—'}</td><td>${esc(v.bmc || '')}</td></tr>`).join('')}</table>`;
    $$('[data-vm]').forEach(r => r.onclick = () => { if (r.dataset.bmc) return; A.vm = r.dataset.vm; $$('[data-vm]').forEach(x => x.classList.toggle('choisie', x === r)); $('#b-s').disabled = false; });
    if (A.vm) $('#b-s').disabled = false;
  } else {
    const p = A.prop;
    A.id ||= A.vm.replace(/^[^a-z0-9]+/i, '').toLowerCase().replace(/[^a-z0-9-]/g, '-').slice(0, 30);
    $('#page').innerHTML = ent + `<div class="carte"><div class="ligne-champs">
      <div><label>${t('identifiant')}</label><input id="id" value="${esc(A.id)}"></div>
      <div><label>${t('ip')} (CIDR)</label><input id="ad" value="${esc(A.adresse || p.ip_proposee || '')}"></div>
      <div><label>${t('passerelle')}</label><input id="gw" value="${esc(A.passerelle || '')}"></div>
      <div><label>${t('nom_dns')}</label><input id="no" value="${esc(A.nom || (A.id + p.suffixe))}"></div></div>
      <div class="actions"><button class="second" id="b-v">${t('verifier')}</button><span id="v-res"></span></div>
      <h2 class="mt18">${t('certificat')}</h2>
      <label><input type="radio" name="ce" value="auto" checked class="mw0"> ${t('autosigne')}</label>
      <label><input type="radio" name="ce" value="imp" class="mw0"> ${t('importer')}</label>
      <div id="imp" hidden><label>PEM</label><textarea id="crt" rows="5" cols="70"></textarea><label>${t('cle_privee')}</label><textarea id="key" rows="5" cols="70"></textarea></div>
      <h2 class="mt18">${t('compte_root')}</h2><div class="ligne-champs">
      <div><label>${t('utilisateur')}</label><input id="ur" value="${esc(A.utilisateur || p.utilisateur)}" maxlength="${p.user_max}"></div>
      <div><label>${t('mdp')} (1-20)</label><input id="mr" value="${esc(p.mot_de_passe)}" maxlength="20"></div>
      <div><label>${t('sol')}</label><input id="sp" type="number" min="1024" max="65535"></div></div>
      <div class="actions"><button class="second" id="b-p">${t('precedent')}</button><button id="b-c">${t('creer')}</button></div></div>`;
    $$('[name=ce]').forEach(r => r.onchange = () => { $('#imp').hidden = $('[name=ce]:checked').value !== 'imp'; });
    $('#b-p').onclick = () => { A.etape = 2; P.nouvelle(); };
    $('#b-v').onclick = async () => { const r = await essai(() => appel('POST', '/api/bmcs/verifier-ip', { adresse: lu('ad') })); if (r) $('#v-res').innerHTML = r.libre ? `<span class="etat-ok">${t('libre')}</span>` : `<span class="etat-ko">${t('occupee')}${dp()} ${esc(r.raison)}</span>`; };
    $('#b-c').onclick = async () => {
      const c = { id: lu('id'), solution: A.solution || 'idrac9', modele: A.modele, licence: A.licence, firmware: A.firmware, service_tag: A.service_tag,
        hyperviseur: A.hyp, vm: A.vm, adresse: lu('ad'), passerelle: lu('gw'), nom: lu('no'), utilisateur: lu('ur'), mot_de_passe: $('#mr').value,
        sol_port: $('#sp').value ? Number($('#sp').value) : null };
      if ($('[name=ce]:checked').value === 'imp') { c.certificat = $('#crt').value; c.cle = $('#key').value; }
      const v = await essai(() => appel('POST', '/api/bmcs/verifier-ip', { adresse: c.adresse }));
      if (!v) return;
      if (!v.libre && !await demander(t('creer'), `${t('occupee')}${dp()} ${v.raison}`)) return;
      const r = await essai(() => appel('POST', '/api/bmcs', c), t('fait'));
      if (r) { if (r.avertissement) message(r.avertissement, 'erreur'); Object.keys(A).forEach(k => delete A[k]); A.etape = 1; location.hash = '#/bmcs'; }
    };
  }
};

// ------------------------------------------------------------------ hyperviseurs
P.hyperviseurs = async () => {
  const e = await appel('GET', '/api/etat');
  $('#page').innerHTML = `${entetePage(t('hyperviseurs'))}
    ${e.hyperviseurs.map(h => `<div class="carte"><h2>${esc(h.id)} — vCenter ${esc(h.adresse)}</h2><table class="cv">
      <tr><th>${t('utilisateur')}</th><td>${esc(h.utilisateur)}</td></tr><tr><th>${t('datastore')}</th><td>${esc(h.datastore)}</td></tr>
      <tr><th>${t('prefixe')}</th><td>${esc(h.perimetre.name_prefix)}</td></tr><tr><th>${t('hotes')}</th><td>${esc(h.perimetre.hosts.join(', '))}</td></tr>
      <tr><th>${t('centres')}</th><td>${esc(h.perimetre.datacenters.join(', '))}</td></tr></table>
      <div class="actions"><button class="danger" data-suppr="${esc(h.id)}">${t('supprimer')}</button></div></div>`).join('')}
    <div class="carte"><h2>vCenter</h2><div class="ligne-champs">
      <div><label>${t('identifiant')}</label><input id="hid" value="vc${e.hyperviseurs.length + 1}"></div>
      <div><label>${t('adresse')}</label><input id="had"></div><div><label>${t('port')}</label><input id="hpo" value="443" type="number"></div></div>
      <div class="ligne-champs"><div><label>${t('empreinte')}</label><input id="hem" size="70"></div><button class="second" id="b-em">${t('lire_empreinte')}</button></div>
      <div class="ligne-champs"><div><label>${t('utilisateur')}</label><input id="hus" autocomplete="off"></div>
      <div><label>${t('mdp')}</label><input id="hmd" type="password" autocomplete="new-password"></div></div>
      <div class="ligne-champs"><div><label>${t('prefixe')}</label><input id="hpr"></div><div><label>${t('hotes')}</label><input id="hho"></div>
      <div><label>${t('centres')}</label><input id="hce"></div><div><label>${t('datastore')}</label><input id="hds"></div></div>
      <div class="actions"><button id="b-ok">${t('enregistrer')}</button></div><div id="h-res"></div></div>`;
  $$('[data-suppr]').forEach(b => b.onclick = async () => { if (await demander(t('supprimer'), t('confirmer_suppr')) && await essai(() => appel('DELETE', `/api/hyperviseurs/${b.dataset.suppr}`), t('fait'))) P.hyperviseurs(); });
  $('#b-em').onclick = async () => { const r = await essai(() => appel('POST', '/api/hyperviseurs/empreinte', { adresse: lu('had'), port: Number(lu('hpo')) })); if (r) $('#hem').value = r.empreinte; };
  const liste = s => s.split(',').map(x => x.trim()).filter(Boolean);
  $('#b-ok').onclick = async () => {
    const r = await essai(() => appel('POST', '/api/hyperviseurs', { id: lu('hid'), adresse: lu('had'), port: Number(lu('hpo')), empreinte: lu('hem'),
      utilisateur: lu('hus'), mot_de_passe: $('#hmd').value, prefixe: lu('hpr'), hotes: liste(lu('hho')), centres: liste(lu('hce')), datastore: lu('hds') }), t('fait'));
    if (r) $('#h-res').innerHTML = `<div class="message ok">${esc(r.apropos?.fullName || '')} — ${t('privileges')}${dp()} ${esc(r.privileges_manquants.join(', ') || t('aucun_manque'))}</div>`;
  };
};

// ------------------------------------------------------------------ médias, journaux, audit
P.medias = async () => {
  const r = await appel('GET', '/api/medias');
  $('#page').innerHTML = `${entetePage(t('medias'))}<div class="carte"><p>${t('occupation')}${dp()} ${octets(r.occupation.utilise)} — ${octets(r.occupation.libre)} (${r.medias.length} images)</p>
    <table><tr><th>SHA-256</th><th>${t('source')}</th><th>${t('taille')}</th><th>${t('datastores')}</th><th>${t('utilise')}</th><th></th></tr>
    ${r.medias.map(m => `<tr><td class="mono">${esc(m.sha256.slice(0, 16))}…</td><td class="mono">${esc(m.source)}</td><td>${octets(m.taille)}</td><td>${esc(m.datastores.join(', '))}</td><td>${date(m.utilise)}</td>
      <td>${peut('operator') ? `<button class="second" data-p="${esc(m.sha256)}">${t('purger')}</button>` : ''}</td></tr>`).join('')}</table></div>`;
  $$('[data-p]').forEach(b => b.onclick = async () => { if (await essai(() => appel('DELETE', `/api/medias/${b.dataset.p}`), t('fait'))) P.medias(); });
};
P.requetes = async () => {
  const ni = sessionStorage.getItem('kbmc-ni') === '1';
  const [l, s] = await Promise.all([appel('GET', `/api/requetes?non_implementees=${ni ? 1 : 0}&limite=400`), appel('GET', '/api/requetes/synthese')]);
  $('#page').innerHTML = `${entetePage(t('requetes'))}
    <div class="carte"><h2>${t('synthese')}</h2><table><tr><th>BMC</th><th>${t('proto')}</th><th>${t('requete')}</th><th>${t('outil')}</th><th>n</th><th>${t('date')}</th></tr>
      ${s.map(x => `<tr><td>${esc(x.bmc)}</td><td>${esc(x.proto)}</td><td class="mono">${esc(x.methode)} ${esc(x.chemin)}</td><td>${esc(x.outil)}</td><td>${x.n}</td><td>${date(x.dernier)}</td></tr>`).join('') || `<tr><td colspan="6">${t('aucun')}</td></tr>`}</table></div>
    <div class="carte"><label><input type="checkbox" id="ni" ${ni ? 'checked' : ''} class="mw0"> ${t('non_impl')}</label>
    <table><tr><th>${t('date')}</th><th>BMC</th><th>${t('proto')}</th><th>${t('client')}</th><th>${t('requete')}</th><th>${t('statut')}</th><th>ms</th><th>${t('outil')}</th></tr>
    ${l.map(x => `<tr><td>${date(x.ts)}</td><td>${esc(x.bmc)}</td><td>${esc(x.proto)}</td><td>${esc(x.client)}</td><td class="mono">${x.implemente ? '' : '<span class="etat-warn">✗ </span>'}${esc(x.methode)} ${esc(x.chemin)}</td><td>${x.statut}</td><td>${x.ms}</td><td>${esc(x.outil)}</td></tr>`).join('')}</table></div>`;
  $('#ni').onchange = () => { sessionStorage.setItem('kbmc-ni', $('#ni').checked ? '1' : '0'); P.requetes(); };
};

P.config = async () => {
  $('#page').innerHTML = `${entetePage(t('config'))}
    <div class="carte"><h2>${t('exporter')}</h2><label>${t('phrase')}</label><input id="ph" type="password" autocomplete="new-password" size="40">
      <div class="actions"><button id="b-ex">${t('exporter')}</button><a class="bouton second" href="/api/v1/config/schema" target="_blank">${t('schema_json')}</a></div></div>
    <div class="carte"><h2>${t('importer_cfg')}</h2><label>${t('fichier')}</label><input type="file" id="fi" accept=".yaml,.yml,.json">
      <textarea class="config" id="tx"></textarea><label>${t('phrase')}</label><input id="ph2" type="password" autocomplete="off" size="40">
      <div class="actions"><button class="second" id="b-ap">${t('apercu')}</button><button id="b-app" disabled>${t('appliquer')}</button></div><div id="diff"></div></div>
    <div class="carte"><h2>${t('revisions')}</h2><div id="revs"></div></div>`;
  appel('GET', '/api/v1/config/revisions').then(l => {
    $('#revs').innerHTML = `<table><tr><th>${t('date')}</th><th>${t('auteur')}</th><th>${t('action')}</th><th></th></tr>${l.map(r => `<tr><td>${date(r.ts)}</td><td>${esc(r.auteur)}</td><td>${esc(r.action)}</td><td><button class="second" data-rev="${r.id}">${t('telecharger')}</button></td></tr>`).join('')}</table>`;
    $$('[data-rev]').forEach(b => b.onclick = () => telecharger(`/api/v1/config/revisions/${b.dataset.rev}`));
  }).catch(e => message(e.message, 'erreur'));
  $('#b-ex').onclick = async () => {
    const ph = $('#ph').value;
    const r = await (ph ? essaiReauth(x => appel('POST', '/api/config/export', { phrase: ph, ...x }, true)) : essai(() => appel('POST', '/api/config/export', { phrase: '' }, true)));
    if (r) deposer(await r.blob(), nomFichier(r, 'kbmc-config.yaml'));
  };
  $('#fi').onchange = async () => { const f = $('#fi').files[0]; if (f) $('#tx').value = await f.text(); };
  $('#b-ap').onclick = async () => {
    const r = await essai(() => appel('POST', '/api/config/apercu', { texte: $('#tx').value, phrase: $('#ph2').value }));
    if (!r) return;
    $('#diff').innerHTML = (r.secrets_manquants.length ? `<div class="message erreur">${t('secrets_manquants')}${dp()} ${esc(r.secrets_manquants.join(', '))}</div>` : '') +
      (r.differences.length ? `<p>${t('sections')}${dp()} ${esc(r.sections.join(', '))}</p><table><tr><th>${t('chemin')}</th><th>${t('avant')}</th><th>${t('apres')}</th></tr>
      ${r.differences.map(d => `<tr><td class="mono">${esc(d.path)}</td><td class="mono diff-av">${esc(JSON.stringify(d.before))}</td><td class="mono diff-ap">${esc(JSON.stringify(d.after))}</td></tr>`).join('')}</table>` : `<p>${t('aucune_diff')}</p>`);
    $('#b-app').disabled = !r.differences.length;
  };
  $('#b-app').onclick = async () => { if (await essaiReauth(r => appel('POST', '/api/config/appliquer', { texte: $('#tx').value, phrase: $('#ph2').value, ...r }), t('fait'))) $('#b-app').disabled = true; };
};

// ------------------------------------------------------------------ sauvegarde de l'application (.kbak, norme commune)
// Formulaire de destination (SMB, NFS, SFTP) commun à la page et à l'assistant ; préfixe des identifiants des champs.
function formDestinationKbmc(p, d = {}, mdpDefini = false) {
  const ty = d.type || 'smb';
  return `<div class="ligne-champs"><div><label for="${p}-ty">${t('sv_type')}</label><select id="${p}-ty">${['smb', 'nfs', 'sftp'].map(x => `<option value="${x}" ${x === ty ? 'selected' : ''}>${t('d_' + x)}</option>`).join('')}</select></div>
    <div>${champ(p + '-h', t('sv_hote'), d.hote || '')}</div></div>
    <div class="ligne-champs"><div data-pour="smb">${champ(p + '-pa', t('sv_partage'), d.partage || '')}</div><div data-pour="nfs">${champ(p + '-ex', t('sv_export'), d.export || '')}</div>
    <div data-pour="sftp">${champ(p + '-po', t('port'), d.port || 22, 'number')}</div><div>${champ(p + '-ch', t('sv_chemin'), d.chemin || '')}</div></div>
    <div class="ligne-champs" data-pour="smb sftp"><div>${champ(p + '-u', t('sv_util'), d.utilisateur || '')}</div><div data-pour="smb">${champ(p + '-do', t('sv_domaine'), d.domaine || '')}</div>
    <div>${champ(p + '-m', t('sv_mdp'), '', 'secret', { ph: mdpDefini ? t('inchange') : '' })}</div></div>`;
}
function brancherDestination(p) {
  const sel = $('#' + p + '-ty'), zone = sel.closest('form');
  const maj = () => $$('[data-pour]', zone).forEach(e => { e.hidden = !e.dataset.pour.split(' ').includes(sel.value); });
  sel.onchange = maj; maj();
}
const luDestination = p => ({ type: lu(p + '-ty'), hote: lu(p + '-h'), partage: lu(p + '-pa'), export: lu(p + '-ex'), port: Number(lu(p + '-po') || 22),
  chemin: lu(p + '-ch'), utilisateur: lu(p + '-u'), domaine: lu(p + '-do') });
const etatSauvegarde = r => !r ? t('sv_aucune') : `${date(r.ts)} — ${r.ok ? `<span class="etat-ok">${t('sv_ok')}</span>` : `<span class="etat-ko">${t('sv_echec')}</span>`}${r.fichier ? ` <span class="mono">${esc(r.fichier)}</span>` : ''}${r.ok ? '' : ` — ${esc(langue === 'en' ? r.erreur_en || r.erreur : r.erreur)}`}`;
// Envoi d'un fichier .kbak (corps brut) ; session de l'assistant dans l'en-tête X-Kbmc-Setup.
const envoyerKbakKbmc = (url, f, setup = '') => api(url, { method: 'POST', corpsBrut: f, publique: !!setup,
  headers: { 'X-Kbmc-Fichier': encodeURIComponent(f.name), ...(setup ? { 'X-Kbmc-Setup': setup } : {}) } });
const resumeApercu = r => `<p>${esc(r.entete.app)} ${esc(r.entete.version)} — ${esc(r.entete.host)} — ${esc(r.entete.created)}<br>${t('sv_elements', r.elements.length, octets(r.elements.reduce((a, e) => a + e.taille, 0)))}</p>
  <details><summary>${t('detail')}</summary><pre class="code">${esc(r.elements.map(e => `${e.chemin}  ${e.taille}`).join('\n'))}</pre></details>`;
// Comptes et sessions remplacés : le résultat est montré, puis la page est rechargée sur la connexion.
function apresRestauration(r) {
  const dl = dialogue({ titre: t('sv_restau_titre'), surFermer: () => { location.hash = '#/'; location.reload(); } });
  dl.el.innerHTML = `<p class="dlg-texte">${esc(t('sv_restau_ok', r.entete.created, r.entete.version, r.entete.host, r.avant || '—'))}</p>
    <div class="btn-ligne"><button type="button" class="btn btn-primary">${esc(t('sv_reconnecter'))}</button></div>`;
  $('.btn', dl.el).onclick = () => dl.fermer();
}
P.appbackup = async () => {
  const b = await appel('GET', '/api/v1/appbackup'), r = b.settings, s = b.status;
  const jours = [0, 1, 2, 3, 4, 5, 6].map(j => `<option value="${j}" ${j === r.jour ? 'selected' : ''}>${t('sv_j' + j)}</option>`).join('');
  $('#page').innerHTML = `${entetePage(t('appbackup'))}<div class="message">${t('sv_intro')}<br>${t('sv_pas_config')}</div>
    <div class="grille"><div class="carte"><h2>${t('sv_etat')}</h2><table class="cv">
      <tr><th>${t('sv_derniere')}</th><td>${etatSauvegarde(s.derniere)}</td></tr><tr><th>${t('sv_reussie')}</th><td>${etatSauvegarde(s.reussie)}</td></tr>
      <tr><th>${t('sv_prochaine')}</th><td>${s.prochaine ? date(s.prochaine) : t('sv_aucune')}</td></tr>
      <tr><th>${t('sv_destination')}</th><td class="mono">${esc(s.destination || '—')}</td></tr></table>
      <div class="actions"><button id="b-run">${t('sv_lancer')}</button></div></div>
    <div class="carte"><h2>${t('sv_planif')}</h2><form id="f-sv">${caseCoche('sv-a', t('sv_actif'), r.actif)}
      <div class="ligne-champs"><div><label for="sv-f">${t('sv_frequence')}</label><select id="sv-f">${['quotidienne', 'hebdomadaire'].map(x => `<option value="${x}" ${x === r.frequence ? 'selected' : ''}>${t('sv_' + x)}</option>`).join('')}</select></div>
      <div><label for="sv-j">${t('sv_jour')}</label><select id="sv-j">${jours}</select></div><div>${champ('sv-hh', t('sv_heure'), r.heure, 'time')}</div>
      <div>${champ('sv-r', t('sv_retention'), r.retention, 'number')}</div></div>
      <h3>${t('sv_destination')}</h3>${formDestinationKbmc('sv', r.destination, r.mot_de_passe_defini)}
      ${champ('sv-p1', t('sv_phrase'), '', 'secret', { ph: r.phrase_definie ? t('inchange') : '' })}${champ('sv-p2', t('sv_phrase2'), '', 'secret')}
      <div class="aide">${t('sv_phrase_aide')}</div><div class="aide">${t('sv_ports')}</div>
      <div class="actions"><button>${t('enregistrer')}</button><button type="button" class="second" id="b-test">${t('sv_tester')}</button></div></form></div></div>
    <div class="carte"><h2>${t('sv_restau_titre')}</h2><p class="aide">${t('sv_restau_aide')}</p>
      <div class="ligne-champs"><div><label for="sv-src">${t('sv_source')}</label><select id="sv-src"><option value="local">${t('sv_locales')}</option><option value="remote">${t('sv_distantes')}</option></select></div>
      <div><label for="sv-nom">${t('sv_choisir')}</label><select id="sv-nom"></select></div><div><button type="button" class="second" id="b-lister">${t('sv_lister')}</button></div></div>
      ${champ('sv-rp', t('sv_phrase'), '', 'secret')}<label for="sv-up">${t('sv_envoyer')}</label><input type="file" id="sv-up" accept=".kbak">
      <div class="actions"><button type="button" class="second" id="b-ap">${t('sv_apercu')}</button><button type="button" id="b-rest">${t('sv_restaurer')}</button></div><div id="sv-apercu"></div></div>
    <div class="carte"><h2>${t('sv_locales')}</h2><p class="aide">${t('sv_locales_aide', b.retention_local)}</p><div id="sv-l"></div></div>
    <div class="carte"><h2>${t('sv_distantes')}</h2><div id="sv-d"><button class="second" id="b-dist">${t('sv_lister')}</button></div></div>`;
  brancherDestination('sv');
  const local = b.local, tableau = (l, src) => l.length ? `<table><tr><th>${t('fichier')}</th><th>${t('taille')}</th>${src === 'local' ? `<th>${t('sv_cree')}</th><th>${t('sv_hote_src')}</th><th>${t('sv_origine')}</th>` : ''}<th></th></tr>
    ${l.map(e => `<tr><td class="mono sv-fichier">${esc(e.nom)}</td><td>${octets(e.taille)}</td>${src === 'local' ? `<td>${esc(e.created || '')}</td><td>${esc(e.host || '')}</td><td>${t('sv_origine_' + e.origine)}</td>` : ''}
      <td><button class="second" data-tel="${esc(e.nom)}" data-src="${src}">${t('telecharger')}</button>${src === 'local' ? ` <button class="second" data-sup="${esc(e.nom)}">${t('supprimer')}</button>` : ''}</td></tr>`).join('')}</table>` : `<p>${t('sv_aucune')}</p>`;
  const brancherListe = () => {
    $$('[data-tel]').forEach(x => x.onclick = () => telecharger(`/api/v1/appbackup/${x.dataset.src === 'local' ? 'files' : 'remote'}/${encodeURIComponent(x.dataset.tel)}`));
    $$('[data-sup]').forEach(x => x.onclick = async () => { if (await demander(t('supprimer'), t('confirmer_suppr')) && await essai(() => appel('DELETE', `/api/v1/appbackup/files/${encodeURIComponent(x.dataset.sup)}`), t('fait'))) P.appbackup(); });
  };
  $('#sv-l').innerHTML = tableau(local, 'local'); brancherListe();
  let distants = [];
  const choix = () => { const l = lu('sv-src') === 'local' ? local : distants; $('#sv-nom').innerHTML = l.map(e => `<option>${esc(e.nom)}</option>`).join(''); };
  const listerDistants = async () => { const d = await essai(() => appel('GET', '/api/v1/appbackup/remote')); if (!d) return; distants = d.files.slice().reverse(); $('#sv-d').innerHTML = tableau(distants, 'remote'); brancherListe(); choix(); };
  choix();
  $('#sv-src').onchange = () => { if (lu('sv-src') === 'remote' && !distants.length) listerDistants(); else choix(); };
  $('#b-lister').onclick = () => lu('sv-src') === 'remote' ? listerDistants() : P.appbackup();
  $('#b-dist').onclick = listerDistants;
  $('#b-run').onclick = async () => { const x = await essai(() => appel('POST', '/api/v1/appbackup/run', {})); if (x) { await P.appbackup(); message(t('sv_lancee', x.fichier), 'ok'); } };
  $('#b-test').onclick = async () => {
    const c = { destination: luDestination('sv') }; if ($('#sv-m').value) c.password = $('#sv-m').value;
    const x = await essai(() => appel('POST', '/api/v1/appbackup/test', c)); if (x) message(t('sv_test_ok', x.destination), 'ok');
  };
  $('#f-sv').onsubmit = async ev => {
    ev.preventDefault();
    if ($('#sv-p1').value !== $('#sv-p2').value) return message(t('sv_phrases_diff'), 'erreur');
    const c = { actif: $('#sv-a').checked, frequence: lu('sv-f'), jour: Number(lu('sv-j')), heure: lu('sv-hh'), retention: Number(lu('sv-r')), destination: luDestination('sv') };
    if ($('#sv-m').value) c.password = $('#sv-m').value; if ($('#sv-p1').value) c.passphrase = $('#sv-p1').value;
    if (await essaiReauth(r => appel('PUT', '/api/v1/appbackup/settings', { ...c, ...r }), t('fait'))) P.appbackup();
  };
  $('#sv-up').onchange = async () => { const f = $('#sv-up').files[0]; if (f && await essai(() => envoyerKbakKbmc('/api/v1/appbackup/upload', f), t('fait'))) P.appbackup(); };
  const choisi = () => ({ source: lu('sv-src'), name: lu('sv-nom'), passphrase: $('#sv-rp').value });
  $('#b-ap').onclick = async () => { const x = await essai(() => appel('POST', '/api/v1/appbackup/preview', choisi())); if (x) $('#sv-apercu').innerHTML = resumeApercu(x); };
  $('#b-rest').onclick = async () => {
    const c = choisi(); if (!c.name || !await demander(t('sv_restaurer'), t('sv_confirmer', c.name))) return;
    const x = await essai(() => restaurerConfirme(r => appel('POST', '/api/v1/appbackup/restore', { ...c, ...r }))); if (x) apresRestauration(x);
  };
};

// ------------------------------------------------------------------ Réglages (propres à kbmc)
// Certificat HTTPS de l'administration : lu ici, contrôlé et écrit par root (appliance seulement).
const carteCertificat = c => `<div class="carte"><h2>${t('cert_https')}</h2><table class="cv"><tr><th>${t('sujet')}</th><td>${esc(c.sujet)}</td></tr><tr><th>${t('emetteur')}</th><td>${esc(c.emetteur)}</td></tr>
  <tr><th>${t('validite')}</th><td>${esc(c.debut.slice(0, 10))} → ${esc(c.fin.slice(0, 10))}</td></tr><tr><th>SAN</th><td>${esc(c.san.join(', '))}</td></tr><tr><th>SHA-256</th><td class="mono">${esc(c.empreinte_sha256)}</td></tr></table>
  <label for="c-c">${t('certificat_pem')}</label><textarea id="c-c" class="config court"></textarea><label for="c-k">${t('cle_privee')}</label><textarea id="c-k" class="config court"></textarea>
  <p class="aide">${t('cert_aide')}</p><div class="actions"><button id="b-ci">${t('importer_cert')}</button></div></div>`;
P.settings = async () => {
  const [r, c] = await Promise.all([appel('GET', '/api/v1/settings'), appel('GET', '/api/v1/certificat')]);
  $('#page').innerHTML = `${entetePage(t('settings'))}<div class="carte"><p class="aide">${t('reglages_aide')}</p>
    ${caseCoche('s-ni', t('opt_ni'), r.unimplemented_log)}${champ('s-j', t('opt_jours'), r.request_log_days, 'number', { min: 1, max: 365 })}
    <div class="actions"><button id="b-s">${t('enregistrer')}</button></div></div>${c.actif ? carteCertificat(c) : ''}`;
  if (c.actif) $('#b-ci').onclick = () => essaiReauth(x => appel('PUT', '/api/v1/certificat', { ...x, cert: $('#c-c').value, key: $('#c-k').value }), t('cert_aide'));
  $('#b-s').onclick = () => essai(() => appel('PUT', '/api/v1/settings', { unimplemented_log: $('#s-ni').checked, request_log_days: Number(lu('s-j')) }), t('fait'));
};

P.schema = async () => {
  const s = Date.now();
  $('#page').innerHTML = `${entetePage(t('schema'))}<p>${t('schema_intro')}</p><div class="actions"><button class="second" id="b-r">${t('rafraichir')}</button></div>
    ${['architecture', 'liaisons', 'flux'].map(n => `<div class="schema"><img alt="${t('sch_' + n)}" src="/api/schemas/${n}.svg?langue=${langue}&amp;theme=${themeEffectif()}&amp;t=${s}"></div>`).join('')}`;
  $('#b-r').onclick = P.schema;
};

// Composant Ports commun de ksocle (ports-view.js), données générées (ports-data.js) et feuille ports.css (CSP style-src 'self').
P.ports = async () => {
  const d = await appel('GET', '/api/ports');
  const tab = (cols, lignes) => `<div class="defile"><table class="ports"><thead><tr>${cols.map(c => `<th>${esc(c)}</th>`).join('')}</tr></thead>
    <tbody>${lignes.map(l => `<tr>${l.map(c => `<td>${esc(c)}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;
  $('#page').innerHTML = `${entetePage(t('ports'))}
    <div id="vue-ports"></div>
    <div class="carte mt20"><h2>${t('ports_ouverts')}</h2><span class="badge ok">TCP ${d.ecoutes.tcp.join(', ')}</span> <span class="badge ok">UDP ${d.ecoutes.udp.join(', ')}</span></div>
    <div class="carte" id="releve"><h2>${t('ports_releve')} <button class="second" id="b-releve">${t('rafraichir_releve')}</button></h2><p>${t('ports_releve_p')}</p><div id="releve-corps"></div></div>`;
  window.PortsView.render($('#vue-ports'), window.PORTS_DATA, langue, themeEffectif() === 'sombre' ? 'dark' : 'light');
  const releve = async () => {
    const r = await appel('GET', '/api/ports/releve');
    const ecart = (l, cls, k) => l.length ? `<span class="badge ${cls}">${t(k)}${dp()} ${l.map(x => `${x.proto} ${x.port}`).join(', ')}</span>` : '';
    const ok = !r.manquants.length && !r.inattendus.length;
    $('#releve-corps').innerHTML = `<p><code>${esc(r.commande)}</code> — ${esc(new Date(r.date * 1000).toLocaleString(langue))}</p>
      <p>${ok ? `<span class="badge ok">${t('releve_conforme')}</span>` : ecart(r.manquants, 'ko', 'releve_manquants') + ' ' + ecart(r.inattendus, 'warn', 'releve_inattendus')}</p>
      ${tab([t('proto'), t('adresse_locale'), t('port'), t('processus')], r.lignes.map(x => [x.proto, x.adresse, x.port, x.processus || '—']))}`;
  };
  $('#b-releve').onclick = () => releve().catch(e => message(e.message, 'erreur'));
  releve().catch(e => message(e.message, 'erreur'));
};

// ------------------------------------------------------------------ assistant de premier démarrage : étapes propres
// zone : contenu de l'étape ; suite() : étape suivante ; erreur(ex, élément) : session d'enrôlement finie.
const cadreErreur = '<div class="form-erreur" id="e-err" role="alert"></div>';
// Proposition de la sauvegarde planifiée (quotidienne 02:00, 14 fichiers).
function etapeSauvegarde(zone, { session, suite, erreur }) {
  zone.className = 'kb';
  zone.innerHTML = `<form id="e-f"><p class="aide">${t('as_sauv_aide')}</p>
    <div class="ligne-champs"><div><label for="as-f">${t('sv_frequence')}</label><select id="as-f"><option value="quotidienne">${t('sv_quotidienne')}</option><option value="hebdomadaire">${t('sv_hebdomadaire')}</option></select></div>
    <div>${champ('as-hh', t('sv_heure'), '02:00', 'time')}</div><div>${champ('as-r', t('sv_retention'), 14, 'number')}</div></div>
    ${formDestinationKbmc('as', { type: 'smb' })}${champ('as-p1', t('sv_phrase'), '', 'secret')}${champ('as-p2', t('sv_phrase2'), '', 'secret')}
    <div class="aide">${t('sv_phrase_aide')}</div>${cadreErreur}
    <div class="actions"><button type="button" class="second" id="e-passer">${t('passer')}</button><button type="button" class="second" id="e-test">${t('sv_tester')}</button><button>${t('enregistrer')}</button></div></form>`;
  brancherDestination('as');
  const pw = () => $('#as-m').value ? { password: $('#as-m').value } : {}, err = $('#e-err');
  $('#e-passer').onclick = suite;
  $('#e-test').onclick = async () => {
    err.textContent = '';
    try { message(t('sv_test_ok', (await api('/api/v1/setup/appbackup/test', { method: 'POST', publique: true, body: { session, destination: luDestination('as'), ...pw() } })).destination)); } catch (e) { erreur(e, err); }
  };
  $('#e-f').onsubmit = async ev => {
    ev.preventDefault();
    if ($('#as-p1').value !== $('#as-p2').value) { err.textContent = t('sv_phrases_diff'); return; }
    try {
      await api('/api/v1/setup/appbackup', { method: 'PUT', publique: true, body: { session, actif: true, frequence: lu('as-f'), jour: 0, heure: lu('as-hh'),
        retention: Number(lu('as-r')), destination: luDestination('as'), passphrase: $('#as-p1').value, ...pw() } });
      suite();
    } catch (e) { erreur(e, err); }
  };
}
// « Restaurer une sauvegarde » au lieu de créer le compte : fichier ou destination, et phrase de passe.
function restaurerAssistant(zone, { session, retour, erreur }) {
  zone.className = 'kb';
  zone.innerHTML = `<form id="e-f"><p class="aide">${t('as_restau_aide')}</p>
    <label for="ar-src">${t('sv_source')}</label><select id="ar-src"><option value="file">${t('sv_src_fichier')}</option><option value="remote">${t('sv_src_dest')}</option></select>
    <div id="ar-fichier"><label for="ar-f">${t('fichier')}</label><input type="file" id="ar-f" accept=".kbak"></div>
    <div id="ar-dest" hidden>${formDestinationKbmc('ar', { type: 'smb' })}<div class="actions"><button type="button" class="second" id="e-lister">${t('sv_lister')}</button></div>
      <label for="ar-nom">${t('sv_choisir')}</label><select id="ar-nom"></select></div>
    ${champ('ar-p', t('sv_phrase'), '', 'secret')}<div id="ar-apercu"></div>${cadreErreur}
    <div class="actions"><button type="button" class="second" id="e-retour">${t('precedent')}</button><button type="button" class="second" id="e-ap">${t('sv_apercu')}</button><button>${t('sv_restaurer')}</button></div></form>`;
  brancherDestination('ar');
  const err = $('#e-err'), poster = (p, c) => api(p, { method: 'POST', publique: true, body: { session, ...c } });
  const tenter = async fn => { err.textContent = ''; try { return await fn(); } catch (e) { erreur(e, err); return undefined; } };
  $('#ar-src').onchange = () => { $('#ar-fichier').hidden = lu('ar-src') !== 'file'; $('#ar-dest').hidden = lu('ar-src') === 'file'; };
  const dest = () => ({ destination: luDestination('ar'), ...($('#ar-m').value ? { password: $('#ar-m').value } : {}) });
  let envoye = null, nom = '';
  $('#e-lister').onclick = () => tenter(async () => {
    const r = await poster('/api/v1/setup/restore/remote', dest());
    $('#ar-nom').innerHTML = r.files.slice().reverse().map(e => `<option>${esc(e.nom)}</option>`).join('');
  });
  const corps = async () => {
    const c = { passphrase: $('#ar-p').value };
    if (lu('ar-src') === 'remote') return { ...c, ...dest(), source: 'remote', name: lu('ar-nom') };
    const f = $('#ar-f').files[0]; if (!f) throw new Error(t('sv_src_fichier'));
    if (envoye !== f) { nom = (await envoyerKbakKbmc('/api/v1/setup/restore/upload', f, session)).name; envoye = f; }
    return { ...c, source: 'local', name: nom };
  };
  $('#e-retour').onclick = retour;
  $('#e-ap').onclick = () => tenter(async () => { $('#ar-apercu').innerHTML = resumeApercu(await poster('/api/v1/setup/restore', { ...(await corps()), preview: true })); });
  $('#e-f').onsubmit = ev => {
    ev.preventDefault();
    tenter(async () => { const c = await corps(); if (await demander(t('sv_restaurer'), t('sv_confirmer', c.name))) apresRestauration(await poster('/api/v1/setup/restore', c)); });
  };
}

// ------------------------------------------------------------------ menu et routes (coquille de ksocle)
const ico = d => `<svg class="ico" viewBox="0 0 24 24" aria-hidden="true">${d}</svg>`;
const MENU = [
  ['tableau', 'reader', '<path d="M3.5 15a8.5 8.5 0 0 1 17 0"/><path d="m12 15 4.2-4.2"/><circle cx="12" cy="15" r="1.4"/><path d="M4 19.5h16"/>'],
  ['bmcs', 'reader', '<rect x="3" y="6" width="18" height="12" rx="1"/><path d="M7 10h4v4H7zM14 10h4M14 14h4M6 21v-3M18 21v-3"/>'],
  ['nouvelle', 'operator', '<path d="M12 5v14M5 12h14"/>'],
  ['medias', 'reader', '<circle cx="12" cy="12" r="8.5"/><circle cx="12" cy="12" r="2.5"/>'],
  ['requetes', 'reader', '<rect x="2.5" y="4" width="19" height="16" rx="1.5"/><path d="m6.5 9 3 3-3 3M11.5 15h5"/>'],
  ['schema', 'reader', '<rect x="8.5" y="3" width="7" height="5" rx="1"/><rect x="3" y="16" width="7" height="5" rx="1"/><rect x="14" y="16" width="7" height="5" rx="1"/><path d="M12 8v4M6.5 16v-4h11v4"/>'],
  ['hyperviseurs', 'reader', '<rect x="3.5" y="3.5" width="17" height="7" rx="1"/><rect x="3.5" y="13.5" width="17" height="7" rx="1"/><path d="M7 7h.01M7 17h.01M11 7h6M11 17h6"/>'],
];
textes([['cnx.tagline', T.fr.accroche, T.en.accroche], ['kbmc.exploitation', T.fr.exploitation, T.en.exploitation], ['kbmc.bmc', T.fr.modifier_bmc, T.en.modifier_bmc],
  ['kbmc.sauvegarde', T.fr.et_sauvegarde, T.en.et_sauvegarde], ['kbmc.settings', T.fr.settings, T.en.settings], ['apropos.desc', `${T.fr.ap_desc} ${T.fr.ap_non_affil}`, `${T.en.ap_desc} ${T.en.ap_non_affil}`],
  ...MENU.map(([k]) => ['kbmc.' + k, T.fr[k], T.en[k]])]);
window.SOCLE = {
  appli: 'kbmc', accueil: '#/',
  marque: grand => `<span class="marque${grand ? ' marque-lg' : ''}"><img class="logo-marque vt-clair" src="/static/logo-complet-clair.svg" alt="kbmc"><img class="logo-marque vt-sombre" src="/static/logo-complet-sombre.svg" alt="kbmc"></span>`,
  fonctions: T[langue].fonctions.split('|').map(esc),
  etapesInstallation: [{ id: 'sauvegarde', titre: 'kbmc.sauvegarde', rendre: etapeSauvegarde }],
  restaurer: restaurerAssistant,
  // journal d'audit : objet écrit par kbmc lui-même (tout autre objet est un nom saisi, affiché tel quel)
  audit: { 'config.export': x => x === T.fr.avec_secrets ? t('avec_secrets') : x === T.fr.sans_secrets ? t('sans_secrets') : x },
};
// Écran de kbmc : rempli dans #page ; schémas (SVG faits par le serveur) redemandés quand le thème change.
const ecran = (k, titre, role = 'reader', nav) => ({ titre, role, nav, fn: async (page, ctx) => {
  page.id = 'page'; page.classList.add('kb');
  await P[k](ctx.segments[0]);
  if (!['tableau', 'schema', 'ports'].includes(k)) return;
  let th = themeEffectif();
  kyTheme.surChangement(n => { if (ctx.actif() && n !== th) { th = n; P[k](ctx.segments[0]); } });
} });
const deSocle = (route, cle, icone, role, avant) => ({ route, cle, ico: ICA[icone], role, avant });
coquille({
  nom: 'kbmc', logo: '/static/logo-sombre.svg', sansReglages: false,
  menu: [{ titre: 'kbmc.exploitation', entrees: MENU.map(([k, role, d]) => ({ route: k === 'tableau' ? '' : k, cle: 'kbmc.' + k, ico: ico(d), role })) }],
  adminEnPlus: [deSocle('config', 'adm.config', 'm_config', 'admin', 'alerts'), deSocle('appbackup', 'adm.sauvegarde', 'm_sauvegarde', 'admin', 'alerts')],
  ecrans: {
    ...Object.fromEntries(MENU.map(([k, role]) => [k === 'tableau' ? '' : k, ecran(k, 'kbmc.' + k, role)])),
    tableau: ecran('tableau', 'kbmc.tableau', 'reader', ''), bmc: ecran('bmc', 'kbmc.bmc', 'operator', 'bmcs'),
    settings: ecran('settings', 'kbmc.settings', 'admin'),
    config: ecran('config', 'adm.config', 'admin'), appbackup: ecran('appbackup', 'adm.sauvegarde', 'admin'),
    ports: ecran('ports', 'adm.ports'), 'a-propos': SOCLE_ECRANS.about,
  },
});
// À propos sans session : lien du bandeau des BMC simulées.
if (/^#\/(a-propos|about)$/.test(location.hash)) api('/api/v1/auth/methods', { publique: true }).then(m => { if (!m.connecte) ouvrirAPropos(); }).catch(() => {});
