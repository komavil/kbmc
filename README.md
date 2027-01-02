<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo/kbmc-logo-sombre.svg">
    <img src="docs/logo/kbmc-logo-clair.svg" alt="kbmc" height="72">
  </picture>
</p>

**by [Komavil](https://komavil.eu)** · [GitHub](https://github.com/komavil) · [YouTube](https://www.youtube.com/@komavil)

**Make virtual machines look like physical servers**: each one gets its own simulated iDRAC, iLO or XCC. For training and for testing
deployment tools without hardware. Alpha version.

[Version française](README.fr.md)

![Dashboard](docs/screenshots/admin-dashboard-dark-en.png)

## Download

[Latest release](https://github.com/komavil/kbmc/releases/latest)

| Machine | File |
|---|---|
| VMware | `kbmc-<version>.ova` |
| Other hypervisor, physical server | `kbmc-<version>-amd64.iso` |
| USB stick | `kbmc-<version>-usb-amd64.img.xz` |
| Settings prepared in advance (optional) | `kbmc-setup.html` |

The simulated servers are VMware vSphere virtual machines. After installation, the screen shows the address to open and a code to create the
administrator.

## Features

- **Dell** iDRAC 8 / 9 / 10, **HPE** iLO 5 / 6 / 7, **Lenovo** XCC / XCC2 / IMM2
- **One IP address** per simulated server
- **Web interface, Redfish, IPMI, SSH** (`racadm`…)
- **Real actions** on the virtual machine: power, boot order, virtual media, console
- **Simulated faults**, sensors, logs, licences
- **Sign-in**: local accounts, Active Directory, Keycloak, Entra ID, two-factor authentication
- **Backup** of the application, encrypted, by hand or scheduled
- **Updates** with automatic return to the previous version
- **Theme**: light or dark
- **Languages**: English, French

| | |
|---|---|
| ![iDRAC 9](docs/screenshots/idrac9-dashboard-dark-en.png) | ![iLO 6](docs/screenshots/ilo6-information-dark-en.png) |
| ![XCC2](docs/screenshots/xcc2-home-dark-en.png) | ![New simulated server](docs/screenshots/admin-new-bmc-dark-en.png) |

## Documentation

[Network ports](docs/ports.en.md) · [Build](docs/building.md) · [Changelog](CHANGELOG.md)

## License

[AGPL-3.0-or-later](LICENSE) — Gregory Roche and Claude Code. Product names only describe compatibility; kbmc is not affiliated with Dell,
HPE or Lenovo.

> **Artificial intelligence is amazing — don't trust it.** Written with the help of an AI: check your backups 😊
