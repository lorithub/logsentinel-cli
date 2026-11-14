import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Any, List


def generate_json_report(analysis: Dict[str, Any], output_path: Path) -> Path:
    """Exporte l'analyse au format JSON structuré pour intégration SIEM/API."""
    payload = {
        "tool": "LogSentinel-CLI",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "source_file": analysis["source_file"],
            "global_status": analysis["global_status"],
            "total_lines_scanned": analysis["total_lines_scanned"],
            "total_failed_attempts": analysis["total_failed_attempts"],
            "unique_source_ips": analysis["unique_source_ips"],
            "threshold": analysis["threshold"],
            "alerts_count": analysis["alerts_count"],
        },
        "alerts": analysis["alerts"],
        "all_sources": analysis["all_sources"],
    }
    output_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return output_path


def generate_markdown_report(analysis: Dict[str, Any], output_path: Path) -> Path:
    """Exporte un rapport d'audit lisible en Markdown."""
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    lines: List[str] = [
        "# 🛡️ Rapport d'Audit de Sécurité — LogSentinel-CLI",
        "",
        f"- **Date de génération :** `{timestamp}`",
        f"- **Fichier analysé :** `{analysis['source_file']}`",
        f"- **Statut global :** **{analysis['global_status']}**",
        f"- **Lignes scannées :** {analysis['total_lines_scanned']}",
        f"- **Tentatives échouées détectées :** {analysis['total_failed_attempts']}",
        f"- **Seuil d'alerte configuré :** {analysis['threshold']} tentatives",
        "",
        "## 🚨 Alertes Brute-Force Détectées",
        "",
    ]

    if analysis["alerts"]:
        lines.extend(
            [
                "| Adresse IP Source | Tentatives | Sévérité | Comptes Ciblés | Fenêtre Temporelle |",
                "| :--- | :---: | :---: | :--- | :--- |",
            ]
        )
        for alert in analysis["alerts"]:
            users = ", ".join(f"`{u}`" for u in alert["targeted_users"])
            window = f"{alert['first_seen']} → {alert['last_seen']}"
            lines.append(
                f"| `{alert['ip']}` | **{alert['attempts']}** | `{alert['severity']}` | {users} | {window} |"
            )
    else:
        lines.append("✅ *Aucune attaque brute-force n'a dépassé le seuil configuré.*")

    lines.extend(
        [
            "",
            "## 📊 Synthèse Complète des IP Sources",
            "",
            "| Adresse IP | Tentatives | Sévérité | Statut |",
            "| :--- | :---: | :---: | :--- |",
        ]
    )

    for src in analysis["all_sources"]:
        status_label = "Alerte Brute-Force" if src["is_bruteforce"] else "Bruit de fond"
        lines.append(
            f"| `{src['ip']}` | {src['attempts']} | `{src['severity']}` | {status_label} |"
        )

    lines.append("")
    output_path.write_text("\n".join(lines), encoding="utf-8")
    return output_path


def export_reports(
    analysis: Dict[str, Any], output_dir: str = "reports", fmt: str = "both"
) -> List[Path]:
    """Gère l'exportation selon le format demandé (json, md, both)."""
    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    generated_files: List[Path] = []

    if fmt in ("json", "both"):
        generated_files.append(generate_json_report(analysis, out_path / "audit_report.json"))
    if fmt in ("md", "both"):
        generated_files.append(generate_markdown_report(analysis, out_path / "audit_report.md"))

    return generated_files