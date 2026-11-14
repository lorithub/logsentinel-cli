import json
import pytest
from src.parser import parse_log_file
from src.analyzer import analyze_events, compute_severity
from src.reporter import export_reports
from src.cli import main


def test_parse_sample_log():
    """Vérifie que le parseur extrait exactement les 25 tentatives échouées du fichier d'exemple."""
    result = parse_log_file("data/sample_auth.log")
    assert result["total_lines"] == 50
    assert result["failed_attempts_count"] == 25
    assert result["events"][0]["ip"] == "185.220.101.42"
    assert result["events"][0]["user"] == "admin"


def test_bruteforce_detection_and_severity():
    """Vérifie la détection des 2 attaques brute-force et leurs niveaux CRITICAL / MEDIUM."""
    parsed = parse_log_file("data/sample_auth.log")
    analysis = analyze_events(parsed, threshold=5)

    assert analysis["global_status"] == "CRITICAL"
    assert analysis["alerts_count"] == 2
    assert analysis["alerts"][0]["ip"] == "185.220.101.42"
    assert analysis["alerts"][0]["attempts"] == 16
    assert analysis["alerts"][0]["severity"] == "CRITICAL"
    assert analysis["alerts"][1]["ip"] == "45.33.32.156"
    assert analysis["alerts"][1]["severity"] == "MEDIUM"
    assert compute_severity(2, threshold=5) == "LOW"


def test_export_reports_json_and_markdown(tmp_path):
    """Vérifie la génération valide des fichiers JSON et Markdown dans un répertoire temporaire."""
    parsed = parse_log_file("data/sample_auth.log")
    analysis = analyze_events(parsed, threshold=5)
    files = export_reports(analysis, output_dir=str(tmp_path), fmt="both")

    assert len(files) == 2
    json_data = json.loads((tmp_path / "audit_report.json").read_text(encoding="utf-8"))
    md_content = (tmp_path / "audit_report.md").read_text(encoding="utf-8")

    assert json_data["summary"]["alerts_count"] == 2
    assert "185.220.101.42" in md_content


def test_cli_exit_codes(tmp_path):
    """Vérifie que la CLI retourne 2 lorsqu'une alerte est détectée et 0 sous un seuil élevé."""
    exit_alert = main(["--file", "data/sample_auth.log", "--threshold", "5", "--output-dir", str(tmp_path)])
    exit_clean = main(["--file", "data/sample_auth.log", "--threshold", "50", "--output-dir", str(tmp_path)])

    assert exit_alert == 2
    assert exit_clean == 0