import json
import os
from pathlib import Path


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


def create_repository(config):
    storage = config["storage"]
    if storage["type"] != "jsonl":
        raise ValueError(f"unsupported storage type: {storage['type']}")
    return AlertRepository(storage["path"])
