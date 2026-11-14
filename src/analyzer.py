from collections import Counter, defaultdict
from typing import Dict, List, Any


def compute_severity(attempts: int, threshold: int) -> str:
    """Détermine le niveau de sévérité selon le ratio par rapport au seuil configuré."""
    if attempts >= threshold * 3:
        return "CRITICAL"
    if attempts >= threshold:
        return "MEDIUM"
    return "LOW"


def analyze_events(parsed_data: Dict[str, Any], threshold: int = 5) -> Dict[str, Any]:
    """
    Analyse les événements extraits pour détecter les comportements brute-force.

    Args:
        parsed_data: Résultat retourné par parse_log_file().
        threshold: Nombre minimal d'échecs pour qualifier une alerte brute-force.

    Returns:
        Rapport structuré des alertes, IP suspectes et statistiques globales.
    """
    if threshold < 1:
        raise ValueError("Le seuil (--threshold) doit être supérieur ou égal à 1.")

    events: List[Dict[str, str]] = parsed_data.get("events", [])
    ip_counter: Counter = Counter()
    targeted_users_by_ip: Dict[str, set] = defaultdict(set)
    timestamps_by_ip: Dict[str, List[str]] = defaultdict(list)

    for event in events:
        ip = event["ip"]
        ip_counter[ip] += 1
        targeted_users_by_ip[ip].add(event["user"])
        timestamps_by_ip[ip].append(event["timestamp"])

    ranked_ips: List[Dict[str, Any]] = []
    alerts: List[Dict[str, Any]] = []

    for ip, count in ip_counter.most_common():
        severity = compute_severity(count, threshold)
        entry = {
            "ip": ip,
            "attempts": count,
            "severity": severity,
            "targeted_users": sorted(targeted_users_by_ip[ip]),
            "first_seen": timestamps_by_ip[ip][0],
            "last_seen": timestamps_by_ip[ip][-1],
            "is_bruteforce": count >= threshold,
        }
        ranked_ips.append(entry)
        if count >= threshold:
            alerts.append(entry)

    global_status = "SAFE"
    if any(a["severity"] == "CRITICAL" for a in alerts):
        global_status = "CRITICAL"
    elif alerts:
        global_status = "WARNING"

    return {
        "source_file": parsed_data.get("file", "unknown"),
        "total_lines_scanned": parsed_data.get("total_lines", 0),
        "total_failed_attempts": len(events),
        "unique_source_ips": len(ip_counter),
        "threshold": threshold,
        "global_status": global_status,
        "alerts_count": len(alerts),
        "alerts": alerts,
        "all_sources": ranked_ips,
    }