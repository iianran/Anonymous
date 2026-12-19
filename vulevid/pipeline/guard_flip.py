import re

from code_facts.c_facts import is_identifier
from pipeline.text_fields import field_id, leading_id, line_numbers, numbered_ids

_GUARD_VERBS = ("guard", "check", "ensur", "verif", "valid", "bound",
                "limit", "protect", "clamp", "restrict")


def norm_stance(text):
    t = (text or "").strip().lower()
    return "reject" if (t.startswith("reject") or t.startswith("not")) else "attack"


def parse_reject_blocks(response):
    out = []
    resp = response or ""
    n_heads = sum(1 for _ in numbered_ids(resp, "R", suffix=":"))
    n_read = 0
    for m in re.finditer(r"R\d+:([^\n]*)\n(.*?)(?=\nR\d+:|\Z)", resp, re.S):
        head_tail = (m.group(1) or "").strip()
        block = (head_tail + "\n" + m.group(2)) if head_tail else m.group(2)
        claim = re.search(r"CLAIM:\s*(.*?)(?=\n\s*TRIGGER:|\Z)",
                          block, re.S)
        if not claim:
            continue
        n_read += 1
        st_val = None
        for ln in block.splitlines():
            s = ln.strip()
            if s.startswith("TYPE:"):
                st_val = s[len("TYPE:"):].strip()
                break
        if st_val is None or norm_stance(st_val) != "reject":
            continue
        sig = field_id(block, "OBLIGATION:", "OC-J")
        if not sig:
            continue
        claim_txt = claim.group(1)
        out.append({"signal": sig, "claim": claim_txt,
                    "text": block,
                    "cited": line_numbers(claim_txt),
                    "cited_all": line_numbers(block)})
    if n_heads > n_read:
        print(f"[guard_flip] R-block parse trace: {n_heads} heads / {n_read} readable"
              f" (difference {n_heads - n_read}: truncated last block or CLAIM missing; "
              f"a persistently large difference = format drift, compare with the main parser)",
              flush=True)
    return out


def signal_facts(head):
    facts = {}
    lines = head.splitlines()
    i = 0
    while i < len(lines):
        ocj = leading_id(lines[i], "OC-J", ". ")
        if ocj:
            sinks = line_numbers(lines[i])
            arg = None
            j = i + 1
            while j < len(lines) and not leading_id(lines[j], "OC-J", ". "):
                key, _, value = lines[j].lstrip().partition(":")
                if key == "suspicious arg" and value.strip():
                    arg = value.split(None, 1)[0].rstrip(",;")
                    break
                j += 1
            facts[ocj] = {"sink_lines": sinks, "arg": arg}
            i = j
        else:
            i += 1
    return facts


def assignments_to(func_x, var, parser=None):
    from sinks.sink_matcher import SinkMatcher
    if parser is None:
        parser = SinkMatcher().parser
    root = parser.parse(func_x.encode()).root_node
    hits = set()
    for node in _walk(root):
        if node.type == "assignment_expression" and node.children:
            lhs = node.children[0]
            if lhs.type == "identifier" and lhs.text.decode() == var:
                hits.add(lhs.start_point[0] + 1)
        elif node.type == "update_expression":
            opnd = node.child_by_field_name("argument")
            if opnd is not None and opnd.type == "identifier" \
                    and opnd.text.decode() == var:
                hits.add(opnd.start_point[0] + 1)
        elif node.type == "init_declarator" and node.children:
            decl = node.children[0]
            while decl is not None and decl.type != "identifier":
                decl = decl.named_children[0] if decl.named_children else None
            if decl is not None and decl.text.decode() == var:
                hits.add(decl.start_point[0] + 1)
    return hits


def _walk(node):
    yield node
    for c in node.children:
        yield from _walk(c)


def condition_spans(parser, func_x):
    root = parser.parse(func_x.encode()).root_node
    spans = []
    for node in _walk(root):
        if node.type not in ("if_statement", "while_statement",
                             "do_statement", "for_statement"):
            continue
        cond = node.child_by_field_name("condition")
        if cond is None:
            cond = next((c for c in node.children
                         if c.type in ("parenthesized_expression",
                                       "condition_clause")), None)
        if cond is not None:
            spans.append((cond.start_point[0] + 1, cond.end_point[0] + 1))
    return spans


def defuse_window(func_x, var, sink_line, parser=None):
    if not is_identifier(var):
        return None
    from sinks.sink_matcher import SinkMatcher
    if parser is None:
        parser = SinkMatcher().parser
    src_lines = func_x.splitlines()

    def code_at(l):
        return src_lines[l - 1].strip()[:60] if 1 <= l <= len(src_lines) else ""

    assign_lines = sorted(a for a in assignments_to(func_x, var, parser)
                          if a < sink_line)
    if not assign_lines:
        return None
    last = assign_lines[-1]
    guards = []
    for s, e in condition_spans(parser, func_x):
        if e < last or s >= sink_line:
            continue
        if var in "\n".join(src_lines[s - 1:e]):
            guards.append((s, code_at(s)))
    return {"writes": [(l, code_at(l)) for l in assign_lines],
            "last": (last, code_at(last)), "window_guards": guards}


def render_defuse(func_x, var, sink_line):
    try:
        dw = defuse_window(func_x, (var or "").strip(), sink_line)
    except Exception:
        return ""
    if not dw:
        return ""
    ws = ",".join(f"L{l}" for l, _ in dw["writes"][:6])
    la, lac = dw["last"]
    if dw["window_guards"]:
        gs = "; ".join(f"L{l} `{t[:44]}`" for l, t in dw["window_guards"][:3])
        return (f"  def-use (mechanical): `{var.strip()}` written at {ws} "
                f"before the sink; last write L{la}; conditions on it "
                f"between L{la} and the sink: {gs}")
    return (f"  def-use (mechanical): `{var.strip()}` written at {ws} before "
            f"the sink; last write L{la} `{lac}`; NO condition on it between "
            f"L{la} and the sink — checks or bounds established before "
            f"L{la} (e.g. where this value was stored from) do not hold "
            f"for it: the value was rewritten at L{la} after them")


_REFRESH_RE = re.compile(
    r"re-[a-z]+"
    r"|reread|recheck|reassign|refreshed|refreshes"
    r"|read again|written again|set again|fetched again"
    r"|updated after|rewritten after", re.I)


def _call_lines(func_x, parser):
    root = parser.parse(func_x.encode()).root_node
    return {n.start_point[0] + 1 for n in _walk(root)
            if n.type == "call_expression"}


def _addr_taken(func_x, parser):
    root = parser.parse(func_x.encode()).root_node
    out = set()
    for n in _walk(root):
        if n.type == "pointer_expression" and n.children:
            op = n.children[0]
            inner = n.named_children[0] if n.named_children else None
            if op.text == b"&" and inner is not None \
                    and inner.type == "identifier":
                out.add(inner.text.decode())
    return out


def _write_targets(root):
    for node in _walk(root):
        if node.type == "assignment_expression" and node.children:
            lhs = node.children[0]
            if lhs.type == "identifier":
                yield lhs.start_point[0] + 1, lhs.text.decode()
        elif node.type == "update_expression":
            opnd = node.child_by_field_name("argument")
            if opnd is not None and opnd.type == "identifier":
                yield opnd.start_point[0] + 1, opnd.text.decode()
        elif node.type == "init_declarator" and node.children:
            d = node.children[0]
            while d is not None and d.type != "identifier":
                d = d.named_children[0] if d.named_children else None
            if d is not None:
                yield d.start_point[0] + 1, d.text.decode()


def _write_line_vars(func_x, parser):
    root = parser.parse(func_x.encode()).root_node
    out = {}
    for ln, name in _write_targets(root):
        out.setdefault(ln, name)
    return out


def falsify(func_x, response, head, key_ids):
    facts = signal_facts(head)
    src_lines = func_x.splitlines()
    rejects = parse_reject_blocks(response)
    assign_cache = {}
    from sinks.sink_matcher import SinkMatcher
    parser = SinkMatcher().parser
    cond_spans = condition_spans(parser, func_x)
    call_lines = _call_lines(func_x, parser)
    addr_out = _addr_taken(func_x, parser)
    line2var = _write_line_vars(func_x, parser)
    hits = []
    for r in rejects:
        if r["signal"] not in key_ids or not r["cited"]:
            continue
        if _REFRESH_RE.search(r.get("text") or r["claim"]):
            cands = sorted({line2var[l] for l in r["cited_all"]
                            if l in line2var} - addr_out)
            n_ref = 0
            for v in cands:
                if n_ref >= 1 or len(v) < 2:
                    continue
                if v not in assign_cache:
                    assign_cache[v] = assignments_to(func_x, v, parser)
                wv = assign_cache[v]
                cap = wv & set(r["cited_all"])
                if not cap:
                    continue
                anchors = [a for a in r["cited_all"]
                           if a in call_lines and a > max(cap)]
                if anchors and max(wv) <= min(anchors):
                    hits.append({"signal": r["signal"], "arg": v,
                                 "kind": "refresh",
                                 "refresh": {"last_write": max(wv),
                                             "after": min(anchors)}})
                    n_ref += 1
        f = facts.get(r["signal"])
        if not f or not f["sink_lines"]:
            continue
        arg = f["arg"]
        if not is_identifier(arg):
            continue
        if not any(w in r["claim"].lower() for w in _GUARD_VERBS):
            continue
        if arg not in assign_cache:
            assign_cache[arg] = assignments_to(func_x, arg, parser)
        assigns_all = assign_cache[arg]
        guards = []
        for lc in r["cited"]:
            if lc < 1 or lc > len(src_lines) or lc in assigns_all:
                continue
            if arg not in src_lines[lc - 1]:
                continue
            if not any(s <= lc <= e for s, e in cond_spans):
                continue
            sinks_after = [s for s in f["sink_lines"] if s > lc]
            if not sinks_after:
                continue
            guards.append((lc, min(sinks_after)))
        stale = []
        for lc, ls in guards:
            mid = sorted(a for a in assigns_all if lc < a < ls)
            if mid:
                stale.append({"guard_line": lc, "sink_line": ls,
                              "assigns": mid})
        if stale and len(stale) == len(guards):
            hits.append({"signal": r["signal"], "arg": arg,
                         "guards": stale})
            continue
        if len(f["sink_lines"]) == 1:
            sink = f["sink_lines"][0]
            last_write = max((a for a in assigns_all if a < sink),
                             default=None)
            if last_write:
                conds = [lc for lc in r["cited_all"]
                         if 1 <= lc <= len(src_lines)
                         and lc != last_write and lc < sink
                         and lc not in assigns_all
                         and arg in src_lines[lc - 1]
                         and any(s <= lc <= e for s, e in cond_spans)]
                if conds and max(conds) < last_write:
                    hits.append({"signal": r["signal"], "arg": arg,
                                 "guards": [{"guard_line": max(conds),
                                             "sink_line": sink,
                                             "assigns": [last_write]}]})
    return hits


def describe(hit):
    if hit.get("kind") == "refresh":
        rf = hit["refresh"]
        return (f"{hit['signal']}[{hit['arg']}]: a re-read after L{rf['after']} is asserted, "
                f"but nothing is written after the last write at L{rf['last_write']} "
                f"(the re-read does not exist)")
    gs = "; ".join(
        f"guard L{g['guard_line']} -> sink L{g['sink_line']}, reassigned at "
        + ",".join(f"L{a}" for a in g["assigns"])
        for g in hit["guards"])
    return f"{hit['signal']}[{hit['arg']}]: {gs}"


_REASK_SECTION = """
## Mechanical Falsification Notice (authoritative, from static def-use analysis)
One or more of your not-violated blocks rests on an assertion that is
mechanically INVALID (a cited guard voided by reassignment, or an asserted
re-read that has no corresponding write):
{items}
A check on a variable does not survive reassignment of that variable between
the check and the use; a value does not become fresh without a write. The
falsified basis cannot support the reject.
Re-judge ONLY the obligation(s) above: either report a hypothesis (TYPE:
hypothesis) with a trigger condition you can establish and a full PATH, or
provide a not-violated block that does NOT rely on the falsified basis —
cite a different line that actually dominates the sink (for freshness: the
actual assignment line), or show that no trigger condition can be
established for it.
End with an updated final line:
VERDICT: VULNERABLE | SAFE
"""


def reask_addendum(hits):
    items = "\n".join(
        _reask_item(h) for h in hits)
    return _REASK_SECTION.format(items=items)


def _reask_item(h):
    if h.get("kind") == "refresh":
        rf = h["refresh"]
        return (f"- {h['signal']}: your not-violated block asserts `{h['arg']}` is "
                f"re-read / refreshed after L{rf['after']}, but `{h['arg']}` "
                f"is written only at L{rf['last_write']} — no assignment to "
                f"`{h['arg']}` exists anywhere after L{rf['last_write']} in "
                f"the snippet. The asserted re-read does not exist: a value "
                f"does not become fresh without a write (def-use fact).")
    return (f"- {h['signal']}: your not-violated block cited the guard at "
            + " / ".join(f"L{g['guard_line']}" for g in h["guards"])
            + f" for variable `{h['arg']}`, but `{h['arg']}` is reassigned at "
            + " / ".join(",".join(f"L{a}" for a in g["assigns"])
                        for g in h["guards"])
            + " between that guard and the sink — the guard is void.")
