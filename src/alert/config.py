import json
from pathlib import Path

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parents[2] / "config" / "alert_report.json"

SEVERITY_LEVELS = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]


def load_config(path=None, overrides=None):
    """Read the JSON config file, then apply top-level overrides (used by tests/CLI)."""
    with Path(path or DEFAULT_CONFIG_PATH).open(encoding="utf-8") as f:
        config = json.load(f)
    config.update(overrides or {})
    return config
