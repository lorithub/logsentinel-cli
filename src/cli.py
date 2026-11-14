import argparse
import sys
from src.parser import parse_log_file
from src.analyzer import analyze_events
from src.reporter import export_reports


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="logsentinel",
        description="LogSentinel-CLI : Détection d'intrusions SSH et audit de logs Linux.",
    )
    parser.add_argument(
        "-f",
        "--file",
        default="/var/log/auth.log",
        help="Chemin du fichier de log à analyser (défaut: /var/log/auth.log)",
    )
    parser.add_argument(
        "-t",
        "--threshold",
        type=int,
        default=5,
        help="Seuil d'échecs par IP déclenchant une alerte brute-force (défaut: 5)",
    )
    parser.add_argument(
        "-o",
        "--output-dir",
        default="reports",
        help="Dossier de destination des rapports générés (défaut: reports)",
    )
    parser.add_argument(
        "--format",
        choices=["json", "md", "both"],
        default="both",
        help="Format d'export des rapports : json, md ou both (défaut: both)",
    )
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        parsed = parse_log_file(args.file)
        analysis = analyze_events(parsed, threshold=args.threshold)
        generated = export_reports(analysis, output_dir=args.output_dir, fmt=args.format)
    except (FileNotFoundError, PermissionError, ValueError) as exc:
        print(f"[ERREUR] {exc}", file=sys.stderr)
        return 1

    print(f"[+] Fichier analysé     : {analysis['source_file']}")
    print(f"[+] Lignes scannées     : {analysis['total_lines_scanned']}")
    print(f"[+] Échecs SSH détectés : {analysis['total_failed_attempts']}")
    print(f"[+] Alertes brute-force : {analysis['alerts_count']} (seuil >= {analysis['threshold']})")
    print(f"[+] Statut global       : {analysis['global_status']}")

    for report_path in generated:
        print(f"[+] Rapport exporté     : {report_path}")

    return 2 if analysis["alerts_count"] > 0 else 0


if __name__ == "__main__":
    sys.exit(main())