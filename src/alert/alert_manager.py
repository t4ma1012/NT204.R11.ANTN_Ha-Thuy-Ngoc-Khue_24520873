import uuid
from datetime import datetime, timezone

from src.alert.config import SEVERITY_LEVELS, load_config


REQUIRED_FIELDS = ("timestamp", "sid", "src_ip", "dst_ip", "protocol")
OPTIONAL_FIELDS = ("msg", "src_port", "dst_port", "application_protocol", "flow_id")


class AlertManager:
    """Turns Detection Events from the Core Engine into normalized Alert Objects."""

    def __init__(self, config=None, repository=None):
        self.config = config if config is not None else load_config()
        self.repository = repository
        # aggregation key (sid, src_ip, dst_ip) -> newest alert group for that key
        self.groups = {}

    def process(self, event):
        result = self.evaluate(event)
        if self.repository is not None and "alert" in result:
            self.repository.save(result["alert"])
        return result

    def evaluate(self, event):
        """Return {"status": created|partial|aggregated|filtered|rejected, ...}; never raises on bad input."""
        if not isinstance(event, dict):
            return {"status": "rejected", "reason": "event is not a JSON object"}

        missing = [field for field in REQUIRED_FIELDS if event.get(field) in (None, "")]
        if missing:
            return {"status": "rejected", "reason": "missing required fields: " + ", ".join(missing)}

        try:
            alert = self.create_alert(event)
        except (TypeError, ValueError, OverflowError, OSError) as error:
            return {"status": "rejected", "reason": f"invalid field value: {error}"}

        filter_reason = self.filter_reason(alert)
        if filter_reason:
            return {"status": "filtered", "reason": filter_reason, "sid": alert["sid"]}

        group = self.find_group(alert)
        if group is not None:
            group["first_seen"] = min(group["first_seen"], alert["timestamp"])
            group["last_seen"] = max(group["last_seen"], alert["timestamp"])
            group["count"] += 1
            return {"status": "aggregated", "alert": group}
        self.groups[aggregation_key(alert)] = alert

        missing_optional = [field for field in OPTIONAL_FIELDS if event.get(field) is None]
        if missing_optional:
            return {"status": "partial", "missing_fields": missing_optional, "alert": alert}
        return {"status": "created", "alert": alert}

    def create_alert(self, event):
        timestamp = normalize_timestamp(event.get("timestamp"))
        return {
            "alert_id": "A" + uuid.uuid4().hex,
            "timestamp": timestamp,
            "sid": int(event.get("sid")),
            "rev": event.get("rev"),
            "msg": event.get("msg"),
            "priority": event.get("priority"),
            "severity": self.map_severity(event.get("priority")),
            "classtype": event.get("classtype"),
            "src_ip": event.get("src_ip"),
            "src_port": event.get("src_port"),
            "dst_ip": event.get("dst_ip"),
            "dst_port": event.get("dst_port"),
            "protocol": str(event.get("protocol")).upper(),
            "application_protocol": event.get("application_protocol"),
            "flow_id": event.get("flow_id"),
            "first_seen": timestamp,
            "last_seen": timestamp,
            "count": 1,
        }

    def filter_reason(self, alert):
        """Return why an alert must not be kept as a normal alert, or None to keep it."""
        if alert["sid"] in {int(sid) for sid in self.config.get("suppressed_sids", [])}:
            return f"sid {alert['sid']} is suppressed"
        for field in ("src_ip", "dst_ip", "protocol"):
            ignored = self.config.get(f"ignored_{field}s", [])
            if alert[field] in ignored:
                return f"{field} {alert[field]} is ignored"
        minimum = self.config["min_severity"]
        if SEVERITY_LEVELS.index(alert["severity"]) < SEVERITY_LEVELS.index(minimum):
            return f"severity {alert['severity']} is below minimum {minimum}"
        return None

    def find_group(self, alert):
        """Existing group with the same key whose window (counted from first_seen) covers this alert."""
        aggregation = self.config["aggregation"]
        group = self.groups.get(aggregation_key(alert))
        if not aggregation["enabled"] or group is None:
            return None
        gap = abs((parse_time(alert["timestamp"]) - parse_time(group["first_seen"])).total_seconds())
        return group if gap <= aggregation["window_seconds"] else None

    def map_severity(self, priority):
        """Single place that turns rule priority into severity (mapping lives in config)."""
        mapping = self.config["severity_mapping"]
        return mapping.get(str(priority), self.config["default_severity"])


def aggregation_key(alert):
    return alert["sid"], alert["src_ip"], alert["dst_ip"]


def parse_time(timestamp):
    return datetime.strptime(timestamp, "%Y-%m-%dT%H:%M:%SZ")


def normalize_timestamp(value):
    """Accept ISO-8601 strings or epoch seconds; return 'YYYY-MM-DDTHH:MM:SSZ' in UTC."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        moment = datetime.fromtimestamp(value, tz=timezone.utc)
    else:
        moment = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def format_alert(alert):
    """One-line console/file form of an alert."""
    protocol = alert["protocol"]
    if alert.get("application_protocol"):
        protocol += "/" + alert["application_protocol"]
    return (
        f"[{alert['severity']}] {alert['last_seen']} sid={alert['sid']} "
        f"{alert['src_ip']}:{alert.get('src_port')} -> {alert['dst_ip']}:{alert.get('dst_port')} "
        f"{protocol} count={alert['count']} {alert.get('msg') or ''}".rstrip()
    )
