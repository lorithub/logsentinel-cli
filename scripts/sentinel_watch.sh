#!/usr/bin/env bash
set -euo pipefail

# Couleurs ANSI pour le terminal Linux
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

# Résolution dynamique de la racine du projet
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"

LOG_FILE="${1:-$PROJECT_ROOT/data/sample_auth.log}"
THRESHOLD="${2:-5}"
OUTPUT_DIR="$PROJECT_ROOT/reports"

echo -e "${CYAN}${BOLD}====================================================${NC}"
echo -e "${CYAN}${BOLD}   🛡️  LogSentinel-CLI — Audit de Sécurité Linux    ${NC}"
echo -e "${CYAN}${BOLD}====================================================${NC}"

# 1. Vérification de l'interpréteur Python (venv prioritaire)
if [[ -x "$PROJECT_ROOT/.venv/bin/python" ]]; then
    PYTHON_BIN="$PROJECT_ROOT/.venv/bin/python"
else
    PYTHON_BIN="$(command -v python3 || true)"
fi

if [[ -z "$PYTHON_BIN" ]]; then
    echo -e "${RED}[ERREUR] Python 3 est introuvable sur ce système.${NC}" >&2
    exit 1
fi

# 2. Vérification de l'existence et des permissions de lecture du log
if [[ ! -e "$LOG_FILE" ]]; then
    echo -e "${RED}[ERREUR] Fichier introuvable : $LOG_FILE${NC}" >&2
    exit 1
fi

if [[ ! -r "$LOG_FILE" ]]; then
    echo -e "${YELLOW}[PERMISSION] Lecture refusée sur $LOG_FILE (essayez avec sudo).${NC}" >&2
    exit 1
fi

echo -e "${BOLD}Cible :${NC} $LOG_FILE | ${BOLD}Seuil :${NC} $THRESHOLD tentatives"
echo ""

# 3. Exécution du moteur d'analyse (capture du code de retour 0 ou 2)
cd "$PROJECT_ROOT"
set +e
PYTHONPATH="$PROJECT_ROOT" "$PYTHON_BIN" -m src.cli \
    --file "$LOG_FILE" \
    --threshold "$THRESHOLD" \
    --output-dir "$OUTPUT_DIR" \
    --format both
EXIT_CODE=$?
set -e

echo ""
if [[ $EXIT_CODE -eq 0 ]]; then
    echo -e "${GREEN}${BOLD}[OK] Audit terminé : aucune menace brute-force détectée.${NC}"
elif [[ $EXIT_CODE -eq 2 ]]; then
    echo -e "${RED}${BOLD}[ALERTE] Activité brute-force détectée ! Consultez $OUTPUT_DIR/audit_report.md${NC}"
else
    echo -e "${RED}${BOLD}[ÉCHEC] Une erreur est survenue lors de l'analyse.${NC}"
    exit $EXIT_CODE
fi