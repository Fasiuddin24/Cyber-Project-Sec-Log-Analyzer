"""Rule configuration: defaults, loading and validation."""
import copy
import json
from pathlib import Path

VALID_SEVERITIES = ("Low", "Medium", "High", "Critical")


class ConfigError(Exception):
    """Raised when the rule configuration is missing or invalid."""


DEFAULT_CONFIG = {
    "R1": {
        "enabled": True,
        "name": "Repeated failed logins",
        "threshold": 5,
        "window_seconds": 300,
        "severity": "Medium",
        "escalate_at_multiple": 2,
        "escalated_severity": "High",
    },
    "R2": {
        "enabled": True,
        "name": "Successful login after failures",
        "min_failures": 3,
        "window_seconds": 300,
        "severity": "High",
    },
    "R3": {
        "enabled": True,
        "name": "Privileged account change",
        "privileged_groups": ["Administrators", "Domain Admins", "sudo", "wheel", "root"],
        "severity": "High",
    },
    "R4": {
        "enabled": True,
        "name": "Unusual activity volume",
        "threshold": 50,
        "window_seconds": 60,
        "severity": "Medium",
        "escalate_at_multiple": 2,
        "escalated_severity": "High",
    },
    "R5": {
        "enabled": True,
        "name": "Repeated access denied",
        "threshold": 4,
        "window_seconds": 120,
        "severity": "Low",
        "escalate_at_multiple": 2,
        "escalated_severity": "Medium",
    },
}

_POSITIVE_INT_KEYS = ("threshold", "window_seconds", "min_failures", "escalate_at_multiple")
_REQUIRED_KEYS = {
    "R1": ("threshold", "window_seconds"),
    "R2": ("min_failures", "window_seconds"),
    "R3": ("privileged_groups",),
    "R4": ("threshold", "window_seconds"),
    "R5": ("threshold", "window_seconds"),
}


def validate_config(cfg: dict) -> None:
    if not isinstance(cfg, dict) or not cfg:
        raise ConfigError("Configuration must be a non-empty JSON object keyed by rule ID.")
    for rule_id, params in cfg.items():
        if rule_id not in _REQUIRED_KEYS:
            raise ConfigError(f"Unknown rule ID '{rule_id}'. Known rules: {sorted(_REQUIRED_KEYS)}")
        if not isinstance(params, dict):
            raise ConfigError(f"{rule_id}: settings must be an object.")
        for key in _REQUIRED_KEYS[rule_id]:
            if key not in params:
                raise ConfigError(f"{rule_id}: missing required setting '{key}'.")
        for key in _POSITIVE_INT_KEYS:
            if key in params and (not isinstance(params[key], int) or isinstance(params[key], bool) or params[key] <= 0):
                raise ConfigError(f"{rule_id}: '{key}' must be a positive integer.")
        for key in ("severity", "escalated_severity"):
            if key in params and params[key] not in VALID_SEVERITIES:
                raise ConfigError(f"{rule_id}: '{key}' must be one of {VALID_SEVERITIES}.")
        if rule_id == "R3" and not all(isinstance(g, str) for g in params["privileged_groups"]):
            raise ConfigError("R3: 'privileged_groups' must be a list of strings.")
        params.setdefault("enabled", True)
        params.setdefault("severity", "Medium")
        params.setdefault("name", DEFAULT_CONFIG[rule_id]["name"])


def load_config(path=None) -> dict:
    """Load rule settings from a JSON file, or return the documented defaults."""
    if path is None:
        cfg = copy.deepcopy(DEFAULT_CONFIG)
    else:
        p = Path(path)
        if not p.is_file():
            raise ConfigError(f"Config file not found: {p}")
        try:
            with open(p, "r", encoding="utf-8") as fh:
                cfg = json.load(fh)
        except json.JSONDecodeError as exc:
            raise ConfigError(f"Config file is not valid JSON: {exc}") from exc
    validate_config(cfg)
    return cfg
