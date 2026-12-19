import re

from analysis import numeric_contract_checker as ncc
from analysis.numeric_contract_checker import NumericContractChecker, Sink
from code_facts.c_facts import c_words, is_identifier, is_signed_type, is_unsigned_type
from security_rules.repository import RULES_PATH, memory_apis, sized_call_positions
from analysis.semantic.ast import callee_name


def build_from_vocab(path=RULES_PATH):
    entries = memory_apis(path)
    alloc_sizes, alloc_multi = {}, {}
    for name, e in entries.items():
        ka = e.get("key_args", {})
        if e.get("category") == "lifetime_violation" and "size_arg" in ka:
            alloc_sizes[name] = ka["size_arg"]
            if "count_arg" in ka:
                alloc_multi[name] = (ka["count_arg"], ka["size_arg"])
    read_pos = dict(sized_call_positions("num-read-size", path))
    snprintf_pos = dict(sized_call_positions("num-snprintf-size", path))
    return alloc_sizes, alloc_multi, read_pos, snprintf_pos


def _find_func_decl(n):
    for ch in n.named_children:
        if ch.type == "function_declarator":
            return ch
        if ch.type == "pointer_declarator":
            r = _find_func_decl(ch)
            if r:
                return r
    return None


def _func_decl(node):
    return _find_func_decl(node)


def _func_name(node):
    fd = _func_decl(node)
    return _id_of(fd) if fd is not None else None


def _id_of(node):
    for ch in node.named_children:
        if ch.type == "identifier":
            return ch.text.decode()
        r = _id_of(ch)
        if r:
            return r
    return None


def _returns_pointer(node):
    for ch in node.named_children:
        if ch.type == "pointer_declarator" and _find_func_decl(ch):
            return True
    return False


def _param_types(node):
    out = []
    fd = _func_decl(node)
    if fd is None:
        return out
    for g in fd.named_children:
        if g.type == "parameter_list":
            i = 0
            for p in g.named_children:
                if p.type != "parameter_declaration":
                    continue
                t = ""
                for c in p.named_children:
                    if c.type in ("primitive_type", "sized_type_specifier",
                                  "pointer_declarator", "qualified_identifier",
                                  "type_identifier"):
                        t = c.text.decode()
                        break
                out.append((t, i))
                i += 1
    return out


def _is_unsigned_type(t):
    return is_unsigned_type(t)


class _Heuristic:

    def __init__(self, root):
        self.defs = {}
        stack = [root]
        while stack:
            n = stack.pop()
            if n.type == "function_definition":
                name = _func_name(n)
                if name:
                    self.defs.setdefault(name, n)
            stack.extend(n.children)


def _alloc_sink_v2(self, n, sinks):
    fn = n.child_by_field_name("function")
    if fn is None:
        return
    base = callee_name(fn) or fn.text.decode().rsplit("::", 1)[-1].rsplit(".", 1)[-1]
    pos = ALLOC_SIZES.get(base)
    if pos is None:
        pos = _heuristic_size_arg(self, base)
        if pos is None:
            return
    args = n.child_by_field_name("arguments")
    if args is None:
        return
    arglist = [a for a in args.named_children]
    if base in ALLOC_MULTI:
        i, j = ALLOC_MULTI[base]
        if i < len(arglist) and j < len(arglist):
            expr = f"{arglist[i].text.decode()} * {arglist[j].text.decode()}"
            self._add_arith_sink(sinks, "alloc", n, expr, node=arglist[i],
                                 factors=(arglist[i], arglist[j]))
        return
    if pos < len(arglist):
        a = arglist[pos]
        if a.type == "binary_expression" and self._op(a) in "+-*/":
            self._add_arith_sink(sinks, "alloc", n, a.text.decode(), node=a)
        elif a.type in ("identifier", "parenthesized_expression"):
            self._add_arith_sink(sinks, "alloc", n, a.text.decode(), node=a)


def _snprintf_sink_v2(self, n, sinks):
    fn = n.child_by_field_name("function")
    if fn is None:
        return
    base = callee_name(fn) or fn.text.decode().rsplit("::", 1)[-1].rsplit(".", 1)[-1]
    pos = SNPRINTF_SIZE_POS.get(base)
    if pos is None:
        return
    args = n.child_by_field_name("arguments")
    if args is None or len(args.named_children) <= pos:
        return
    size_arg = args.named_children[pos]
    if size_arg.type != "binary_expression":
        return
    sinks.append(Sink("snprint_size", n.start_point[0] + 1,
                      " ".join(size_arg.text.decode().split()),
                      node=size_arg,
                      extra=f"{base} size", domain_lo=0))


ALLOC_SIZES = {}
ALLOC_MULTI = {}
READ_SIZE_POS = {}
SNPRINTF_SIZE_POS = {}


def _heuristic_size_arg(self, base):
    if "alloc" not in base.lower():
        return None
    if getattr(self, "_heur_defs", None) is None:
        self._heur_defs = _Heuristic(self._ast_root).defs
    node = self._heur_defs.get(base)
    if node is None:
        return None
    if not _returns_pointer(node):
        return None
    uns = [(t, i) for t, i in _param_types(node) if _is_unsigned_type(t)]
    if len(uns) != 1:
        return None
    return uns[0][1]


def install(path=RULES_PATH):
    global ALLOC_SIZES, ALLOC_MULTI, READ_SIZE_POS, SNPRINTF_SIZE_POS
    ALLOC_SIZES, ALLOC_MULTI, READ_SIZE_POS, SNPRINTF_SIZE_POS = \
        build_from_vocab(path)
    NumericContractChecker._READ_SIZE_POS = READ_SIZE_POS
    NumericContractChecker._alloc_sink = _alloc_sink_v2
    NumericContractChecker._snprintf_sink = _snprintf_sink_v2
    ncc.ALLOC_SIZES = ALLOC_SIZES
    ncc.ALLOC_MULTI = ALLOC_MULTI
    return {"alloc": len(ALLOC_SIZES), "read": len(READ_SIZE_POS),
            "snprintf": len(SNPRINTF_SIZE_POS)}


_NOISE_GRAY = "operand ranges unknown — LLM decides with facts: none"
_NOISE_GRAY_IDX = "index use with no provable bounds facts — LLM decides"


_SIZE_SLOTS = {}
for _n, _e in memory_apis().items():
    _ka = _e.get("key_args", {})
    if "size_arg" in _ka:
        _SIZE_SLOTS.setdefault(_n, set()).add(_ka["size_arg"])
    if "count_arg" in _ka:
        _SIZE_SLOTS.setdefault(_n, set()).add(_ka["count_arg"])


def _top_minus(expr):
    depth, prev, out, i, n = 0, "", [], 0, len(expr)
    while i < n:
        c = expr[i]
        if c in "\"'":
            j = i + 1
            while j < n and expr[j] != c:
                j += 1
            prev, i = c, j + 1
            continue
        if c in "([":
            depth += 1
        elif c in ")]":
            depth -= 1
        elif c == "-" and depth == 0:
            two = expr[i:i + 2]
            if two == "->":
                i, prev = i + 2, ">"
                continue
            if two == "--":
                i, prev = i + 2, "-"
                continue
            if prev and (prev.isalnum() or prev in "_)]}.\"'"):
                nxt = expr[i + 1:].lstrip()
                if nxt and nxt[0] not in (">", "="):
                    out.append(i)
        if not c.isspace():
            prev = c
        i += 1
    return out


def _dlb_operand_idents(expr):
    return set(c_words(re.sub(r"\bsizeof\s*\([^)]*\)", " ", expr)))


def _dlb_decl_unsigned(func, v):
    for m in re.finditer(
            rf"(?m)^[^;{{}}]*\b{re.escape(v)}\b\s*(?:\[[^\]]*\])?\s*"
            r"(?:=[^;]*)?[;,)]?", func):
        seg = m.group(0)
        if "=" in seg and not re.search(rf"\b{re.escape(v)}\b\s*=", seg):
            continue
        if is_unsigned_type(seg):
            return True
    return False


def _dlb_declared_signed(func, v):
    for m in re.finditer(
            rf"(?m)^[\s\w*,\s]*\b{re.escape(v)}\b\s*(?:\[[^\]]*\])?\s*[=,;]",
            func):
        seg = m.group(0)
        return is_signed_type(seg)
    return False


def _dlb_defs_of(func, v):
    out = []
    for ln, line in enumerate(func.split("\n"), 1):
        m = re.search(rf"(?<![A-Za-z0-9_]){re.escape(v)}\s*(-=)\s*([^;]+);",
                      line)
        if m:
            out.append((ln, m.group(2), True))
            continue
        m = re.search(rf"(?<![A-Za-z0-9_]){re.escape(v)}\s*=(?!=)\s*([^;]+);",
                      line)
        if m:
            out.append((ln, m.group(1), False))
    return out


def _dlb_clamp_between(func_lines, v, lo, hi):
    from code_facts.line_layout import if_condition
    from analysis import numeric_contract_checker as _ncc
    pat_v = re.escape(v)
    func_text = "\n".join(func_lines)
    for ln in range(lo + 1, hi):
        if ln - 1 >= len(func_lines):
            break
        s = func_lines[ln - 1]
        if re.search(rf"{pat_v}\s*(?:[<>]=?)\s*(?:0\b|-+\d)", s) or \
           re.search(rf"(?:-\d|(?<![\w.])0)\s*(?:[<>]=?)\s*{pat_v}\b", s):
            if if_condition(func_lines, ln - 1) is not None and \
                    _ncc.if_body_stops(func_text, ln):
                return True
            continue
        if re.search(rf"\bmax\s*\([^)]*\b{pat_v}\b", s, re.I):
            return True
    return False


def diff_lower_bound_hits(func):
    from knowledge_base.render import _calls_by_name
    hits, seen = [], set()
    lines = func.split("\n")
    for name, sites in _calls_by_name(func).items():
        idxs = _SIZE_SLOTS.get(name)
        if not idxs:
            continue
        for site in sites:
            args = site.get("args") or []
            for idx in idxs:
                if idx >= len(args):
                    continue
                arg = args[idx].strip()
                use_line = site["line"]
                if _top_minus(arg):
                    if not _dlb_operand_idents(arg):
                        continue
                    if any(_dlb_decl_unsigned(func, o)
                           for o in _dlb_operand_idents(arg)):
                        continue
                    if (arg, use_line) not in seen:
                        seen.add((arg, use_line))
                        hits.append({"var": arg, "def_line": use_line,
                                     "use_line": use_line, "sink": name,
                                     "arg": arg, "direct": True})
                    continue
                if not is_identifier(arg):
                    continue
                v = arg
                if _dlb_decl_unsigned(func, v) or \
                        not _dlb_declared_signed(func, v):
                    continue
                cand = None
                for ln, rhs, compound in _dlb_defs_of(func, v):
                    if ln >= use_line:
                        break
                    cand = (ln, rhs, compound)
                if cand is None:
                    continue
                dln, rhs, compound = cand
                if not compound and not _top_minus(rhs):
                    continue
                if _dlb_clamp_between(lines, v, dln, use_line):
                    continue
                if (v, use_line) not in seen:
                    seen.add((v, use_line))
                    hits.append({"var": v, "def_line": dln,
                                 "use_line": use_line, "sink": name,
                                 "arg": rhs, "direct": False})
    return hits


_FIELD_CHAIN = r"[A-Za-z_]\w*(?:\s*(?:\.|->)\s*[A-Za-z_]\w*)+"


def _fdlb_has_lower_guard(prefix_text, src_field):
    esc = re.escape(src_field)
    if re.search(rf"{esc}\s*(?:<|<=)\s*(?:\d|sizeof\b|STRLEN\w*\(|[A-Z_][A-Z0-9_]*\s*\()",
                 prefix_text):
        return True
    if re.search(rf"\bif\s*\(\s*!?\s*{esc}\s*\)", prefix_text):
        return True
    return False


def field_diff_lower_bound_hits(func):
    from tree_sitter import Language, Parser
    import tree_sitter_cpp
    lang = Language(tree_sitter_cpp.language())
    parser = Parser(lang)
    tree = parser.parse(func.encode("utf-8", errors="replace"))
    root = tree.root_node
    lines = func.split("\n")

    def _line(node):
        return node.start_point[0] + 1

    def _t(node):
        return node.text.decode("utf-8", "replace")

    hits, seen = [], set()

    def _src_field_of(rhs_text):
        m = re.match(rf"\s*({_FIELD_CHAIN})", rhs_text)
        return m.group(1).replace(" ", "") if m else None

    for n in _ts_walk(root):
        if n.type != "assignment_expression":
            continue
        ops = [c for c in n.children if c.type in ("-=", "+=")]
        if not ops:
            continue
        operands = n.named_children
        if len(operands) < 2 or operands[0].type != "field_expression":
            continue
        left, right = operands[0], operands[1]
        rhs = _t(right)
        if not re.fullmatch(
                rf"(?:{_FIELD_CHAIN}|[A-Za-z_]\w*)\s*\+\s*(\d+)", rhs):
            continue
        if int(re.search(r"\+(\s*\d+)", rhs).group(1)) < 1:
            continue
        target = _t(left).replace(" ", "")
        src = _src_field_of(rhs)
        src_for_guard = src if src and ("." in src or "->" in src) else target
        prefix = "\n".join(lines[:_line(n) - 1])
        if src_for_guard and _fdlb_has_lower_guard(prefix, src_for_guard):
            continue
        key = (target, _line(n))
        if key not in seen:
            seen.add(key)
            hits.append({"var": target, "def_line": _line(n),
                         "use_line": _line(n), "sink": "cursor-advance",
                         "arg": rhs.strip(), "direct": True})

    for n in _ts_walk(root):
        if n.type not in ("for_statement", "while_statement"):
            continue
        cond = n.child_by_field_name("condition")
        if cond is None:
            cond = next((c for c in n.named_children
                         if c.type in ("binary_expression",
                                       "parenthesized_expression")), None)
        if cond is None:
            continue
        cond_text = _t(cond)
        for m in re.finditer(
                rf"({_FIELD_CHAIN})\s*-\s*(?:\d+|[A-Za-z_]\w*)", cond_text):
            field = m.group(1).replace(" ", "")
            prefix = "\n".join(lines[:_line(n) - 1])
            if _fdlb_has_lower_guard(prefix, field):
                continue
            key = (field, _line(n))
            if key not in seen:
                seen.add(key)
                hits.append({"var": field, "def_line": _line(n),
                             "use_line": _line(n), "sink": "loop-bound",
                             "arg": m.group(0).replace(" ", ""),
                             "direct": True})
    return hits


def _ts_walk(node):
    cur = [node]
    while cur:
        n = cur.pop()
        yield n
        cur.extend(n.named_children)


def collect_numeric_evidence(func_code):
    install()
    chk = NumericContractChecker()
    out, seen = [], set()
    for r in chk.analyze(func_code):
        key = (r.get("kind"), r.get("line"), r.get("expr") or "")
        if key in seen:
            continue
        seen.add(key)
        if r.get("verdict") == "gray" and \
                str(r.get("reason", "")) in (_NOISE_GRAY, _NOISE_GRAY_IDX):
            continue
        out.append(r)
    for h in diff_lower_bound_hits(func_code):
        expr = h["var"] if h["direct"] else f"{h['var']}=`{h['arg']}`"
        out.append({
            "kind": "diff-lower-bound", "verdict": "gray",
            "line": h["use_line"], "expr": expr,
            "reason": (
                f"signed difference {expr} (def L{h['def_line']}) reaches "
                f"the size/count argument of `{h['sink']}` with no "
                "lower-bound clamp in between — a negative value converts "
                "to a huge size_t (CERT INT31-C)"),
        })
    for h in field_diff_lower_bound_hits(func_code):
        out.append({
            "kind": "diff-lower-bound", "verdict": "gray",
            "line": h["use_line"], "expr": h["var"],
            "reason": (
                f"field difference `{h['var']} {h['arg'] if h['sink'] == 'cursor-advance' else '- …'}` "
                f"at L{h['use_line']} ({h['sink']}) has no lower-bound "
                "check on the source field — an exhausted/short source "
                "makes the unsigned subtraction wrap to a huge value"),
        })
    return out
