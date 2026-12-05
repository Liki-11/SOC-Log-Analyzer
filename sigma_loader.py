"""
Sigma Rule Loader.

Reads Sigma-format YAML rules from the `rules/` directory and binds each one
to its Python implementation in analyzer.py via the custom
`x-soc-analyzer-impl` field.

This is a pragmatic hybrid: the YAML files follow real Sigma structure so
they're human-readable and portable in concept, while the actual detection
logic lives in Python (a full Sigma → Python compiler is out of scope for
this project). In a production pipeline you'd replace this loader with
pySigma and compile the same YAML to native SIEM queries.
"""

from pathlib import Path

import yaml


DEFAULT_RULES_DIR = Path(__file__).resolve().parent / "rules"


class SigmaRule:
    """Lightweight wrapper around a parsed Sigma YAML document."""

    def __init__(self, path, data, impl):
        self.path = path
        self.id = data.get("id", path.stem)
        self.title = data.get("title", path.stem)
        self.description = (data.get("description") or "").strip()
        self.level = (data.get("level") or "medium").lower()
        self.tags = data.get("tags", []) or []
        self.mitre_techniques = [t.split(".", 1)[1].upper() for t in self.tags if t.startswith("attack.t")]
        self.references = data.get("references", []) or []
        self.falsepositives = data.get("falsepositives", []) or []
        self.impl = impl

    def run(self, logs):
        """Run the Python implementation and enrich every alert with YAML metadata."""
        alerts = self.impl(logs)
        for alert in alerts:
            alert.setdefault("rule_id", self.id)
            alert.setdefault("rule_title", self.title)
            alert.setdefault("sigma_level", self.level)
            alert.setdefault("tags", self.tags)
            if self.references:
                alert.setdefault("references", self.references)
        return alerts

    def __repr__(self):
        return f"<SigmaRule {self.id} '{self.title}' -> {self.impl.__name__}>"


def load_rules(rules_dir=None, impl_registry=None):
    """
    Load all `*.yml` / `*.yaml` rules from `rules_dir` and bind them to
    Python functions via the `x-soc-analyzer-impl` field.

    impl_registry: dict mapping impl names (str) to callables. Usually passed
    in from analyzer.py so this loader stays decoupled from the detector code.
    """
    rules_dir = Path(rules_dir) if rules_dir else DEFAULT_RULES_DIR
    if not rules_dir.exists():
        return []

    if impl_registry is None:
        impl_registry = {}

    loaded = []
    for path in sorted(list(rules_dir.glob("*.yml")) + list(rules_dir.glob("*.yaml"))):
        with open(path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)
        if not data:
            continue

        impl_name = data.get("x-soc-analyzer-impl")
        if not impl_name:
            print(f"[!] Skipping {path.name}: no x-soc-analyzer-impl binding")
            continue

        impl = impl_registry.get(impl_name)
        if impl is None:
            print(f"[!] Skipping {path.name}: impl '{impl_name}' not found in registry")
            continue

        loaded.append(SigmaRule(path, data, impl))

    return loaded
