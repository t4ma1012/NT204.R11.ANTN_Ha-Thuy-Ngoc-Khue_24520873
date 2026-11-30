from src.alert.alert_manager import normalize_timestamp
from src.alert.config import SEVERITY_LEVELS


class ReportGenerator:
    """Builds statistics for a time period from the Alert Repository only (never reads packets)."""

    def __init__(self, repository, top_n=5):
        self.repository = repository
        self.top_n = top_n

    def generate(self, from_time=None, to_time=None):
        alerts = self.repository.query(from_time, to_time)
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
        }
