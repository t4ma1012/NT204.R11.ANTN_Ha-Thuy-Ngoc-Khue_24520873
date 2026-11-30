import uuid
from datetime import datetime, timezone

from src.alert.config import load_config


REQUIRED_FIELDS = ("timestamp", "sid", "src_ip", "dst_ip", "protocol")
OPTIONAL_FIELDS = ("msg", "src_port", "dst_port", "application_protocol", "flow_id")


class AlertManager:
    """Turns Detection Events from the Core Engine into normalized Alert Objects."""

    def __init__(self, config=None):
        self.config = config if config is not None else load_config()

    def process(self, event):
        """Return {"status": created|partial|rejected, ...}; never raises on bad input."""
        if not isinstance(event, dict):
            return {"status": "rejected", "reason": "event is not a JSON object"}

        missing = [field for field in REQUIRED_FIELDS if event.get(field) in (None, "")]
        if missing:
            return {"status": "rejected", "reason": "missing required fields: " + ", ".join(missing)}

        try:
            alert = self.create_alert(event)
        except (TypeError, ValueError, OverflowError, OSError) as error:
            return {"status": "rejected", "reason": f"invalid field value: {error}"}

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

    def map_severity(self, priority):
        """Single place that turns rule priority into severity (mapping lives in config)."""
        mapping = self.config["severity_mapping"]
        return mapping.get(str(priority), self.config["default_severity"])


def normalize_timestamp(value):
    """Accept ISO-8601 strings or epoch seconds; return 'YYYY-MM-DDTHH:MM:SSZ' in UTC."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        moment = datetime.fromtimestamp(value, tz=timezone.utc)
    else:
        moment = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
