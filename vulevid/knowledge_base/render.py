from functools import lru_cache

from sinks.sink_matcher import SinkMatcher
from code_facts.c_facts import c_words, has_identifier
from code_facts.func_index import FunctionIndex
from pipeline.text_fields import next_id_number


def _unwrap_declarator_name(n):
    while n is not None and n.type in ("pointer_declarator",
                                       "reference_declarator",
                                       "array_declarator"):
        n = n.child_by_field_name("declarator")
    return n if (n is not None and n.type == "identifier") else None


def _local_variable_names(root):
    names = {}

    def add(n, line):
        ident = _unwrap_declarator_name(n)
        if ident is not None and ident.start_point[0] + 1 <= line:
            names.setdefault(ident.text.decode("utf8"),
                             ident.start_point[0] + 1)

    def walk(n):
        if n.type == "declaration":
            for c in n.children:
                if c.type == "init_declarator":
                    d = c.child_by_field_name("declarator")
                    if d is not None:
                        add(d, c.start_point[0] + 1)
                elif c.type in ("identifier", "pointer_declarator",
                                "reference_declarator", "array_declarator"):
                    add(c, c.start_point[0] + 1)
        elif n.type == "parameter_declaration":
            d = n.child_by_field_name("declarator")
            if d is not None:
                add(d, n.start_point[0] + 1)
        for c in n.children:
            walk(c)

    walk(root)
    return names


def _declarative_constructions(root):
    out = []
    locals_ = None

    def emit(type_node, args, node):
        out.append({
            "func_name": type_node.text.decode("utf8"),
            "method_name": None,
            "args": args,
            "line": node.start_point[0] + 1,
            "col": node.start_point[1],
            "raw_text": node.text.decode("utf8"),
            "node": node,
        })

    def walk(n):
        nonlocal locals_
        if n.type == "declaration":
            type_node = next((c for c in n.children
                              if c.type in ("type_identifier",
                                            "qualified_identifier")), None)
            if type_node is not None:
                for d in (c for c in n.children
                          if c.type == "init_declarator"):
                    declarator = d.child_by_field_name("declarator")
                    value = d.child_by_field_name("value")
                    if (declarator is not None
                            and declarator.type == "identifier"
                            and value is not None
                            and value.type == "argument_list"):
                        args = [c.text.decode("utf8")
                                for c in value.children
                                if c.type not in ("(", ")", ",")]
                        emit(type_node, args, d)
                for d in (c for c in n.children
                          if c.type == "function_declarator"):
                    declarator = d.child_by_field_name("declarator")
                    params = d.child_by_field_name("parameters")
                    if (declarator is None
                            or declarator.type != "identifier"
                            or params is None
                            or params.type != "parameter_list"):
                        continue
                    inner = [c for c in params.children
                             if c.type not in ("(", ")", ",")]
                    tname = type_node.text.decode("utf8")
                    if not (tname[:1].isupper() or "::" in tname):
                        continue
                    if (len(inner) == 1
                            and inner[0].type == "parameter_declaration"
                            and len(inner[0].children) == 1
                            and inner[0].children[0].type in
                            ("identifier", "type_identifier")):
                        arg = inner[0].children[0].text.decode("utf8")
                        line = d.start_point[0] + 1
                        if locals_ is None:
                            locals_ = _local_variable_names(root)
                        if locals_.get(arg, 10 ** 9) < line:
                            emit(type_node, [arg], d)
        for c in n.children:
            walk(c)

    walk(root)
    return out


@lru_cache(maxsize=512)
def _calls_by_name(func):
    m = SinkMatcher()
    root = m.parser.parse(func.encode()).root_node
    calls = {}
    for call in m._collect_call_expressions(root) + \
            _declarative_constructions(root):
        n = call["func_name"]
        for sep in ("::", "->", "."):
            if sep in n:
                n = n.rsplit(sep, 1)[-1]
        if "<" in n:
            n = n.split("<")[0].strip()
        calls.setdefault(n, []).append(call)
    return calls


def _arg_facts(idx, arg_expr, call_line):
    idents = set(c_words(arg_expr))
    facts = []
    cap = idx.capacity(arg_expr, call_line)
    if cap:
        facts.append(f"declared capacity {cap}")
    elif has_identifier(arg_expr):
        facts.append("⚠ variable expression")
    srcs = idx.assignments(arg_expr, call_line)
    if srcs:
        facts.append("value source: " + "; ".join(
            f"L{a['line']} {a['op']} {a['rhs']}" +
            (" (constant)" if a["const"] else "") for a in srcs))
    guards = idx.guard_lines(idents, call_line)
    if guards:
        facts.append(f"prior guards L{',L'.join(str(g) for g in guards)}")
    first_use = idx.first_use(idents, call_line)
    if first_use:
        checks = idx.check_lines(idents, call_line, first_use)
        facts.append(f"first use L{first_use}, " +
                     (f"check at L{checks[0]} in between" if checks
                      else "no check in between"))
    return facts


def next_ocj_number(head):
    return next_id_number(head, "OC-J")


def render_kb_cards(func, cards, start_n, project=None):
    calls = _calls_by_name(func)
    fidx = FunctionIndex(func)
    sites = []
    for api, card in cards.items():
        base, form_arity = api, None
        if "/" in api:
            b, s = api.rsplit("/", 1)
            if s.isdigit():
                base, form_arity = b, int(s)
        short = base
        for sep in ("::", "->", "."):
            if sep in short:
                short = short.rsplit(sep, 1)[-1]
        sp = card.get("source_projects")
        if sp and project is not None and project not in sp:
            continue
        arity = form_arity if form_arity is not None else card.get("arity")
        hits = arity_rej = 0
        sites0 = len(sites)
        for call in calls.get(base, []) + \
                (calls.get(short, []) if short != base else []):
            hits += 1
            if arity is not None and len(call["args"]) != arity:
                arity_rej += 1
                continue
            args = call["args"]
            roles, risky = [], False
            for da in card.get("danger_args", []):
                idx = da.get("index")
                expr = args[idx] if isinstance(idx, int) and \
                    0 <= idx < len(args) else "?"
                facts = _arg_facts(fidx, expr, call["line"])
                if has_identifier(expr) and \
                        not fidx.capacity(expr, call["line"]):
                    risky = True
                roles.append(
                    f"{expr} ({da.get('role', '')} | {'; '.join(facts)})")
            if not roles:
                notes = [p["text"] for p in card.get("preconditions") or []
                         if p.get("index") is None]
                notes.extend(rv["text"] for rv in card.get("return_value") or [])
                roles = [" ".join(notes) or "danger amount: see behavior"]
            sites.append((risky, api, card, call["line"], roles))
        if hits and arity_rej == hits and len(sites) == sites0:
            print(f"  ⚠️ [kb] card {api} (arity={arity}) rejects all "
                  f"{hits} same-name calls in this snippet: the arity looks wrong "
                  f"(example form copied wrong, or suffix mis-derived?); check the /N key "
                  f"or the example", flush=True)
    merged = {}
    for risky, api, card, line, roles in sites:
        g = merged.setdefault(api, {"card": card, "risky": False,
                                    "lines": [], "roles": []})
        g["risky"] = g["risky"] or risky
        g["lines"].append(line)
        g["roles"].append(f"L{line}: {' | '.join(roles)}")
    merged_sites = [(g["risky"], api, g["card"], sorted(g["lines"]),
                     g["roles"]) for api, g in merged.items()]
    merged_sites.sort(key=lambda s: -int(s[0]))
    out, ids, meta = [], [], []
    n = start_n
    for risky, api, card, lines, roles in merged_sites:
        ids.append(f"OC-J{n}")
        meta.append({"id": f"OC-J{n}", "api": api, "line": lines[0]})
        lines_txt = ", ".join(f"L{l}" for l in lines)
        body = (f"OC-J{n}. [kb] {api} at {lines_txt} — "
                f"{card.get('behavior', '')}\n"
                f"    danger args: {' | '.join(roles)}\n"
                f"    question: {card.get('question', '')}\n"
                f"    violation effect: {card.get('violation', '')}")
        out.append(body.replace("\n", "\n    ").rstrip())
        n += 1
    return out, ids, meta


def inject_kb_signals(head, items):
    if not items:
        return head
    from pipeline.prompt_templates import OBLIGATION_PREAMBLE
    block = "\n\n".join(items)
    pre = "\n\n" + OBLIGATION_PREAMBLE + "\n"
    pos = head.find(pre)
    if pos < 0:
        return head + "\n\n" + block
    cut = pos + len(pre)
    tail = head[cut:]
    if tail.startswith("(none)"):
        tail = ""
    return head[:cut] + block + ("\n\n" + tail if tail else "")
