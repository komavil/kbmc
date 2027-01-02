<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo/kbmc-logo-sombre.svg">
    <img src="docs/logo/kbmc-logo-clair.svg" alt="kbmc" height="72">
  </picture>
</p>

**by [Komavil](https://komavil.eu)** · [GitHub](https://github.com/komavil) · [YouTube](https://www.youtube.com/@komavil)

**Faire passer des machines virtuelles pour des serveurs physiques** : chacune reçoit son iDRAC, iLO ou XCC simulé. Pour se former et essayer
des outils de déploiement sans matériel. Version alpha.

[English version](README.md)

![iDRAC 9](docs/screenshots/idrac9-storage-dark-fr.png)

## Télécharger

[Dernière version](https://github.com/komavil/kbmc/releases/latest)

| Machine | Fichier |
|---|---|
| VMware | `kbmc-<version>.ova` |
| Autre hyperviseur, serveur physique | `kbmc-<version>-amd64.iso` |
| Clé USB | `kbmc-<version>-usb-amd64.img.xz` |
| Réglages préparés à l'avance (facultatif) | `kbmc-setup.html` |

Les serveurs simulés sont des machines virtuelles VMware vSphere. Après l'installation, l'écran affiche l'adresse à ouvrir et un code pour
créer l'administrateur.

## Fonctions

- **Dell** iDRAC 8 / 9 / 10, **HPE** iLO 5 / 6 / 7, **Lenovo** XCC / XCC2 / IMM2
- **Une adresse IP** par serveur simulé
- **Interface web, Redfish, IPMI, SSH** (`racadm`…)
- **Actions réelles** sur la machine virtuelle : alimentation, démarrage, média virtuel, console
- **Pannes simulées**, capteurs, journaux, licences
- **Connexion** : comptes locaux, Active Directory, Keycloak, Entra ID, double authentification
- **Sauvegarde** de l'application, chiffrée, à la main ou planifiée
- **Mises à jour** avec retour automatique à l'ancienne version
- **Thème** : clair ou sombre
- **Langues** : français, anglais

## Documentation

[Ports réseau](docs/ports.md) · [Construire](docs/building.md) (en anglais) · [Journal des versions](CHANGELOG.md) (en anglais)

## Licence

[AGPL-3.0-or-later](LICENSE) — Gregory Roche et Claude Code. Les noms de produits décrivent seulement la compatibilité ; kbmc n'est pas
affilié à Dell, HPE ou Lenovo.

> **L'intelligence artificielle est formidable, ne lui faites pas confiance.** Écrit avec l'aide d'une IA : vérifiez vos sauvegardes 😊
