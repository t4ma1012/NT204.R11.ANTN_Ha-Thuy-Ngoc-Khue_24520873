import json
import os
from pathlib import Path

from src.alert.alert_manager import normalize_timestamp


class AlertRepository:
    """Stores alerts as JSON Lines (one alert per line, keyed by alert_id)."""

    def __init__(self, path):
        self.path = Path(path)

    def save(self, alert):
        """Insert a new alert or replace the stored copy of an aggregated one."""
        # shortcut: rewrites the whole file per save, fine for lab-sized data; switch to SQLite if alerts reach ~100k
        alerts = {stored["alert_id"]: stored for stored in self.load_all()}
        alerts[alert["alert_id"]] = alert
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temp_path = self.path.with_name(self.path.name + ".tmp")
        with temp_path.open("w", encoding="utf-8") as f:
            for stored in alerts.values():
                f.write(json.dumps(stored, ensure_ascii=False) + "\n")
        os.replace(temp_path, self.path)  # atomic swap: a crash never leaves a half-written file

    def load_all(self):
        """Read every stored alert; corrupt lines are skipped instead of crashing."""
        if not self.path.exists():
            return []
        alerts = []
        with self.path.open(encoding="utf-8") as f:
            for line in f:
                try:
                    alert = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(alert, dict) and "alert_id" in alert:
                    alerts.append(alert)
        return alerts

    def query(self, from_time=None, to_time=None, **criteria):
        """Alerts active in [from_time, to_time] that equal every given field
        (severity, sid, src_ip, dst_ip, protocol), sorted by first_seen."""
        start = normalize_timestamp(from_time) if from_time is not None else None
        end = normalize_timestamp(to_time) if to_time is not None else None
        criteria = {field: value for field, value in criteria.items() if value is not None}
        if "sid" in criteria:
            criteria["sid"] = int(criteria["sid"])
        for field in ("severity", "protocol"):
            if field in criteria:
                criteria[field] = str(criteria[field]).upper()

        matches = []
        for alert in self.load_all():
            # an aggregated alert counts if its [first_seen, last_seen] overlaps the period
            if start is not None and alert["last_seen"] < start:
                continue
            if end is not None and alert["first_seen"] > end:
                continue
            if all(alert.get(field) == value for field, value in criteria.items()):
                matches.append(alert)
        return sorted(matches, key=lambda alert: alert["first_seen"])


def create_repository(config):
    storage = config["storage"]
    if storage["type"] != "jsonl":
        raise ValueError(f"unsupported storage type: {storage['type']}")
    return AlertRepository(storage["path"])
