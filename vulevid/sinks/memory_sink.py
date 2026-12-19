from sinks import sink_matcher as sm
from sinks.sink_matcher import SinkDef
from security_rules.repository import RULES_PATH, api_match_modes, memory_apis


def install_vocab(path=RULES_PATH):
    entries = memory_apis(path)
    strict, exact_only = api_match_modes(path)
    registry = {}
    for name, e in entries.items():
        registry[name] = SinkDef(
            name=name,
            category=e["category"],
            key_arg_positions=dict(e["key_args"]),
            patterns=[name],
            severity=e.get("severity", "high"),
            implicit_size=bool(e.get("implicit_size", False)),
            notes=e.get("notes", ""),
        )
    sm.ALL_SINKS = registry
    sm.EXACT_ONLY_STRICT = {n for n in strict if n in registry}
    sm.EXACT_MATCH_ONLY = {n for n in exact_only if n in registry}
    return registry
