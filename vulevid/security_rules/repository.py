import json
import os
from functools import lru_cache

HERE = os.path.dirname(os.path.abspath(__file__))
RULES_PATH = os.path.join(HERE, "rules.json")

_DOCS = {}


def load_rules(path=RULES_PATH):
    key = os.path.abspath(path)
    if key not in _DOCS:
        with open(key, encoding="utf-8") as f:
            doc = json.load(f)
        if not isinstance(doc, dict) or not isinstance(doc.get("rules"), list):
            raise ValueError(f"{key}: not a rule file (expects an object with a rules list)")
        _DOCS[key] = doc
    return _DOCS[key]


def rules_of(kind, path=RULES_PATH):
    return [r for r in load_rules(path)["rules"] if r["kind"] == kind]


def operations(path=RULES_PATH):
    return rules_of("operation", path)


def memory_apis(path=RULES_PATH):
    return {
        r["id"]: {"category": r["condition"]["category"],
                  "key_args": dict(r["operands"]),
                  "implicit_size": r["implicit_size"],
                  "notes": r["condition"]["text"],
                  "severity": r["severity"],
                  "source": r["source"]}
        for r in rules_of("api", path)}


@lru_cache(maxsize=8)
def lifetime_apis(path=RULES_PATH):
    return {name: entry for name, entry in memory_apis(path).items()
            if entry.get("category") == "lifetime_violation"}


@lru_cache(maxsize=8)
def allocator_apis(path=RULES_PATH):
    return {name: entry for name, entry in lifetime_apis(path).items()
            if "size_arg" in (entry.get("key_args") or {})
            or "count_arg" in (entry.get("key_args") or {})
            or entry.get("implicit_size")}


@lru_cache(maxsize=8)
def deallocator_apis(path=RULES_PATH):
    return {name: entry for name, entry in lifetime_apis(path).items()
            if "ptr_arg" in (entry.get("key_args") or {})}


@lru_cache(maxsize=8)
def memory_api_roles(path=RULES_PATH):
    return {name: dict(entry.get("key_args") or {})
            for name, entry in memory_apis(path).items()}


@lru_cache(maxsize=8)
def copy_apis(path=RULES_PATH):
    return {name: entry for name, entry in memory_apis(path).items()
            if "dst_arg" in (entry.get("key_args") or {})
            and "src_arg" in (entry.get("key_args") or {})}


@lru_cache(maxsize=8)
def size_role_positions(path=RULES_PATH):
    out = {}
    for name, entry in memory_apis(path).items():
        ka = entry.get("key_args") or {}
        idxs = tuple(sorted({v for k, v in ka.items()
                             if k in ("size_arg", "count_arg")}))
        if idxs:
            out[name] = idxs
    return out


@lru_cache(maxsize=16)
def sized_call_positions(rule_id, path=RULES_PATH):
    ops = {r["id"]: r for r in operations(path)}
    rule = ops.get(rule_id)
    if rule is None:
        return {}
    entries = memory_apis(path)
    out = {}
    for name in rule.get("operation", {}).get("apis", []):
        ka = (entries.get(name) or {}).get("key_args") or {}
        if "size_arg" in ka:
            out[name] = ka["size_arg"]
    return out


def api_match_modes(path=RULES_PATH):
    apis = rules_of("api", path)
    return ({r["id"] for r in apis if r["scope"].get("exact_only_strict")},
            {r["id"] for r in apis if r["scope"].get("exact_match_only")})


def contracts(path=RULES_PATH):
    out = {}
    for r in rules_of("contract", path):
        entry = {"source": r["source"],
                 "cwe": r["condition"]["category"],
                 "severity": r["severity"],
                 "contract": r["condition"]["text"],
                 "triggers": {k: list(v) for k, v in r["operation"].items()}}
        if "deterministic_check" in r["scope"]:
            entry["deterministic_check"] = r["scope"]["deterministic_check"]
        out[r["id"]] = entry
    return out
