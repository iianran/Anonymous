import re

from security_rules.rule_checks import run_deterministic
from pipeline.text_fields import next_id_number
from knowledge_base.render import _calls_by_name
from security_rules.repository import RULES_PATH, contracts

UNIFIED_QUESTION = (
    "Does this function violate this rule at the anchored call? "
    "If YES: report the violating line, a one-sentence claim, a trigger "
    "condition, and a step-by-step candidate path. If NO: cite the specific "
    "line that satisfies the rule.")

_LIB = None


def load_lib(path=RULES_PATH):
    global _LIB
    if _LIB is None:
        _LIB = contracts(path)
    return _LIB


def _alg_match(api, algs):
    for alg in algs:
        if re.search(r"(^|[^A-Z0-9])" + alg + r"([^A-Z0-9]|$)", api) or \
                re.search(r"(^|[A-Z]{2}|[^a-zA-Z0-9])" + alg.lower() +
                          r"([^a-z0-9]|$)", api):
            return True
    return False


def collect_rule_signals(func):
    lib = load_lib()
    calls = _calls_by_name(func)
    lines = func.split("\n")
    sigs, seen = [], set()
    for api_name, call_sites in calls.items():
        for qid, e in lib.items():
            t = e["triggers"]
            hit = (api_name in set(t.get("apis", []))
                   or any(api_name.startswith(p)
                          for p in t.get("prefixes", []))
                   or _alg_match(api_name, t.get("name_contains", [])))
            if not hit:
                continue
            for call in call_sites:
                if (qid, call["line"]) in seen:
                    continue
                seen.add((qid, call["line"]))
                sigs.append({"rule": qid, "line": call["line"],
                             "evidence": lines[call["line"] - 1].strip()[:80],
                             "contract": e["contract"]})
    sigs.sort(key=lambda s: s["line"])
    return sigs


def render_rule_signals(func, start_n):
    sigs = collect_rule_signals(func)
    confirmed, kept = run_deterministic(func, sigs, load_lib())
    items, ids = [], []
    for i, r in enumerate(kept):
        ids.append(f"OC-J{start_n + i}")
        items.append(
            f"OC-J{start_n + i}. [rule:{r['rule']}] `{r['evidence']}` at "
            f"L{r['line']} — {r['contract'][:150]}\n"
            f"  anchor question: {UNIFIED_QUESTION}")
    return confirmed, items, ids


def inject_confirmed(head, confirmed):
    if not confirmed:
        return head
    from pipeline.prompt_templates import confirmed_slot
    before, occ, after = confirmed_slot(head)
    start = next_id_number(occ, "OC-C")
    block = "\n".join(f"OC-C{start + i}. {s}" for i, s in enumerate(confirmed))
    occ = "\n".join(line for line in occ.split("\n") if line.strip() != "(none)")
    occ = occ.rstrip("\n")
    occ = (occ + "\n") if occ.strip() else ""
    return before + occ + block + after
