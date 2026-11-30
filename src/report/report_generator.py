import argparse
import json
from pathlib import Path

from src.alert.alert_manager import format_alert, normalize_timestamp
from src.alert.config import SEVERITY_LEVELS, load_config
from src.alert.repository import create_repository


class ReportGenerator:
    """Builds statistics for a time period from the Alert Repository only (never reads packets)."""

    def __init__(self, repository, top_n=5):
        self.repository = repository
        self.top_n = top_n

    def generate(self, from_time=None, to_time=None):
        alerts = self.repository.query(from_time, to_time)
        by_sid = rank(alerts, "sid")
        messages = {alert["sid"]: alert.get("msg") for alert in alerts}
        for entry in by_sid:
            entry["msg"] = messages[entry["sid"]]
        by_classtype = rank(alerts, "classtype")
        return {
            "period": {
                "from": normalize_timestamp(from_time) if from_time is not None else None,
                "to": normalize_timestamp(to_time) if to_time is not None else None,
            },
            "total_alerts": len(alerts),
            "total_events": sum(alert["count"] for alert in alerts),
            "severity_distribution": {
                level: sum(1 for alert in alerts if alert["severity"] == level)
                for level in reversed(SEVERITY_LEVELS)
            },
            "top_n": self.top_n,
            "by_sid": by_sid,
            "top_sids": by_sid[: self.top_n],
            "by_classtype": by_classtype,
            "top_classtypes": by_classtype[: self.top_n],
            "top_src_ips": rank(alerts, "src_ip")[: self.top_n],
            "top_dst_ips": rank(alerts, "dst_ip")[: self.top_n],
            "by_protocol": rank(alerts, "protocol"),
            "by_application_protocol": rank(alerts, "application_protocol"),
            "alerts_per_hour": per_hour(alerts),
            "latest_alerts": sorted(alerts, key=lambda alert: alert["last_seen"], reverse=True)[: self.top_n],
        }


def per_hour(alerts):
    """Alerts/events per hour in time order; an aggregated alert counts in the hour of its first_seen."""
    hours = {}
    for alert in alerts:
        hour = alert["first_seen"][:13] + ":00:00Z"
        entry = hours.setdefault(hour, {"hour": hour, "alerts": 0, "events": 0})
        entry["alerts"] += 1
        entry["events"] += alert["count"]
    return [hours[hour] for hour in sorted(hours)]


def rank(alerts, field):
    """Group alerts by one field; most alerts first, then most events, then key."""
    stats = {}
    for alert in alerts:
        key = alert.get(field)
        if key is None:
            key = "unknown"
        entry = stats.setdefault(key, {field: key, "alerts": 0, "events": 0})
        entry["alerts"] += 1
        entry["events"] += alert["count"]
    return sorted(stats.values(), key=lambda e: (-e["alerts"], -e["events"], str(e[field])))


def to_text(report):
    """Human-readable report built only from the JSON report, so both always agree."""
    period = report["period"]
    severity = report["severity_distribution"]
    lines = [
        "IDS SECURITY REPORT",
        f"Period: {period['from'] or '*'} -> {period['to'] or '*'}",
        f"Total alerts: {report['total_alerts']} | Total events: {report['total_events']}",
        " | ".join(f"{level.title()}: {count}" for level, count in severity.items()),
    ]
    headline = []
    for title, key, field in (
        ("Top SID", "top_sids", "sid"),
        ("Top source", "top_src_ips", "src_ip"),
        ("Top destination", "top_dst_ips", "dst_ip"),
    ):
        if report[key]:
            headline.append(f"{title}: {report[key][0][field]} ({report[key][0]['alerts']})")
    if headline:
        lines.append(" | ".join(headline))

    sections = (
        (f"Top {report['top_n']} SIDs", "top_sids", "sid"),
        (f"Top {report['top_n']} classtypes", "top_classtypes", "classtype"),
        (f"Top {report['top_n']} source IPs", "top_src_ips", "src_ip"),
        (f"Top {report['top_n']} destination IPs", "top_dst_ips", "dst_ip"),
        ("Transport protocols", "by_protocol", "protocol"),
        ("Application protocols", "by_application_protocol", "application_protocol"),
        ("Alerts per hour", "alerts_per_hour", "hour"),
    )
    for title, key, field in sections:
        lines += ["", title]
        for entry in report[key]:
            label = f"{entry[field]} {entry['msg']}" if key == "top_sids" else str(entry[field])
            lines.append(f"  {label:<40} alerts={entry['alerts']:<4} events={entry['events']}")
        if not report[key]:
            lines.append("  (no data)")

    lines += ["", "Latest alerts"]
    lines += [f"  {format_alert(alert)}" for alert in report["latest_alerts"]] or ["  (no data)"]
    return "\n".join(lines) + "\n"


def write_report(report, text_path, json_path):
    for path in (Path(text_path), Path(json_path)):
        path.parent.mkdir(parents=True, exist_ok=True)
    Path(text_path).write_text(to_text(report), encoding="utf-8")
    Path(json_path).write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description="Generate an IDS alert report from the Alert Repository")
    parser.add_argument("--from", dest="from_time", help="period start, ISO-8601 (default: all)")
    parser.add_argument("--to", dest="to_time", help="period end, ISO-8601 (default: all)")
    parser.add_argument("--config", help="config file (default: config/alert_report.json)")
    parser.add_argument("--storage", help="override storage path from the config")
    parser.add_argument("--text", default="output/report.txt", help="human-readable report file")
    parser.add_argument("--json", default="output/report.json", help="machine-readable report file")
    args = parser.parse_args()

    config = load_config(args.config)
    if args.storage:
        config["storage"]["path"] = args.storage
    report = ReportGenerator(create_repository(config), config["report"]["top_n"]).generate(
        args.from_time, args.to_time
    )
    write_report(report, args.text, args.json)
    print(to_text(report), end="")
    print(f"\n[INFO] Text report: {args.text}\n[INFO] JSON report: {args.json}")


if __name__ == "__main__":
    main()
