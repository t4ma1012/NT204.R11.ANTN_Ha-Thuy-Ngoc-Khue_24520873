from src.alert.alert_manager import normalize_timestamp
from src.alert.config import SEVERITY_LEVELS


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
