import re
from pathlib import Path
from typing import List, Dict

# Motif compatible Ubuntu/Debian auth.log (utilisateurs valides et invalides)
FAILED_SSH_PATTERN = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd\[\d+\]:\s+"
    r"Failed password for (?:invalid user )?(?P<user>\S+)\s+"
    r"from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+port\s+(?P<port>\d+)"
)


def parse_log_file(file_path: str) -> Dict[str, object]:
    """
    Analyse un fichier de log Linux et extrait les tentatives d'authentification échouées.

    Args:
        file_path: Chemin vers le fichier de log (ex: /var/log/auth.log).

    Returns:
        Dictionnaire contenant le nombre total de lignes lues et la liste des événements extraits.
    """
    path = Path(file_path)
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"Fichier de log introuvable : {file_path}")

    events: List[Dict[str, str]] = []
    total_lines = 0

    with path.open("r", encoding="utf-8", errors="replace") as f:
        for line_number, line in enumerate(f, start=1):
            total_lines += 1
            match = FAILED_SSH_PATTERN.search(line.strip())
            if match:
                events.append(
                    {
                        "line": line_number,
                        "timestamp": match.group("timestamp"),
                        "host": match.group("host"),
                        "user": match.group("user"),
                        "ip": match.group("ip"),
                        "port": match.group("port"),
                    }
                )

    return {
        "file": str(path),
        "total_lines": total_lines,
        "failed_attempts_count": len(events),
        "events": events,
    }