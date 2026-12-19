from typing import Dict, List, Tuple

from knowledge_base.render import _calls_by_name
from code_facts.c_facts import int_literal


def _calls_at(func: str, apis: set, line: int) -> List[List[str]]:
    out = []
    for name, sites in _calls_by_name(func).items():
        if name not in apis:
            continue
        for c in sites:
            if c["line"] == line:
                out.append(c["args"])
    return out


def run_deterministic(func: str, sigs: List[Dict], lib: Dict) -> Tuple[List[str], List[Dict]]:
    confirmed = []
    kept = []
    for sig in sigs:
        entry = lib.get(sig["rule"], {})
        chk = entry.get("deterministic_check")
        if not chk:
            kept.append(sig)
            continue
        kind = chk.get("kind")
        if kind == "bits_set":
            verdict = _check_bits(func, sig, chk)
            if verdict == "violation":
                confirmed.append(
                    f"[rule:{sig['rule']}] {sig['evidence']} at L{sig['line']} — "
                    f"deterministic check mechanically holds: mode & "
                    f"0{chk['mask']:o} ≠ 0 ({chk.get('note', '')})")
            elif verdict == "safe":
                continue
            else:
                kept.append(sig)
        elif kind == "arg_contains":
            if _check_arg_contains(func, sig, chk) == "safe":
                continue
            kept.append(sig)
        elif kind == "coexist":
            if _check_coexist(func, chk) == "safe":
                continue
            kept.append(sig)
        else:
            kept.append(sig)
    return confirmed, kept


def _check_bits(func: str, sig: Dict, chk: Dict) -> str:
    verdicts = []
    for args in _calls_at(func, set(chk.get("apis", [])), sig["line"]):
        if len(args) <= chk["arg"]:
            continue
        val = int_literal(args[chk["arg"]])
        if val is None:
            verdicts.append("unknown")
        else:
            verdicts.append("violation" if val & chk["mask"] else "safe")
    if "violation" in verdicts:
        return "violation"
    if verdicts and all(v == "safe" for v in verdicts):
        return "safe"
    return "unknown"


def _check_arg_contains(func: str, sig: Dict, chk: Dict) -> str:
    hits = []
    for args in _calls_at(func, set(chk.get("apis", [])), sig["line"]):
        if len(args) <= chk["arg"]:
            continue
        hits.append(chk["needle"] in args[chk["arg"]])
    if hits and all(hits):
        return "safe"
    return "unknown"


def _check_coexist(func: str, chk: Dict) -> str:
    names = set(_calls_by_name(func))
    if chk["anchor"] not in names:
        return "unknown"
    if any(e in names for e in chk.get("expect_any", [])):
        return "safe"
    return "unknown"
