# LogSentinel-CLI

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Bash](https://img.shields.io/badge/Shell-Bash-4EAA25?logo=gnubash&logoColor=white)
![Tests](https://img.shields.io/badge/Tests-4%20passed%20(pytest)-brightgreen?logo=pytest)
![Platform](https://img.shields.io/badge/OS-Ubuntu%20Linux-E95420?logo=ubuntu&logoColor=white)

**LogSentinel-CLI** est un outil d'audit de sécurité défensive en ligne de commande conçu en **Python 3** et **Bash** pour analyser les journaux d'authentification Linux (`/var/log/auth.log`), détecter les attaques par force brute SSH et générer des rapports exploitables en **JSON** (intégration SIEM/API) et **Markdown**.

---

## Architecture Modulaire

```text
logsentinel-cli/
├── src/
│   ├── parser.py        # Extraction par expressions régulières (re) des échecs SSH
│   ├── analyzer.py      # Corrélation par IP, seuils brute-force et niveaux de sévérité
│   ├── reporter.py      # Export dual JSON (SIEM) & Markdown (documentation/audit)
│   └── cli.py           # Interface CLI standardisée (argparse) & codes de sortie Unix
├── scripts/
│   └── sentinel_watch.sh # Automatisation Bash avec contrôle de permissions & alertes ANSI
├── data/
│   └── sample_auth.log  # Jeu d'essai réaliste (trafic légitime + 2 attaques simulées)
└── tests/
    └── test_sentinel.py # Tests unitaires automatisés avec pytest
### Seuils de détection
- Validation des niveaux LOW, MEDIUM et CRITICAL sur sample_auth.log.
