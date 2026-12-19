import re

from sinks.sink_matcher import SinkMatcher
from code_facts.c_facts import c_words, is_decimal_or_hex, is_identifier

MAX_PASSES = 5

_BAD_OPS = re.compile(r'(?<!#)##(?!#)|(?<![#\w])#(?=[A-Za-z_])')


def _collect_fn_macros(root):
    out = {}

    def walk(n):
        if n.type == "preproc_function_def":
            nm = n.child_by_field_name("name")
            params = n.child_by_field_name("parameters")
            val = n.child_by_field_name("value")
            if nm is not None and val is not None:
                ptxt = params.text.decode() if params else ""
                pnames = c_words(ptxt)
                out[nm.text.decode()] = (pnames,
                                         val.text.decode())
        for c in n.children:
            walk(c)

    walk(root)
    return out


def _strip_continuations(text):
    return re.sub(r'\\\s*\n\s*', ' ', text)


def _mask_strings(text):
    out, lits, i, n = [], [], 0, len(text)
    while i < n:
        ch = text[i]
        if ch in ('"', "'"):
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == ch:
                    break
                j += 1
            end = min(j + 1, n)
            lits.append(text[i:end])
            out.append("\x00" * (end - i))
            i = end
        else:
            out.append(ch)
            i += 1
    return "".join(out), lits


def _unmask_strings(masked, literals):
    out, i, k, n = [], 0, 0, len(masked)
    while i < n:
        if masked[i] == "\x00":
            out.append(literals[k])
            k += 1
            while i < n and masked[i] == "\x00":
                i += 1
        else:
            out.append(masked[i])
            i += 1
    return "".join(out)


def _expand_params(replacement, pnames, args):
    if not pnames:
        return replacement
    masked, lits = _mask_strings(replacement)
    def sub(m):
        i = pnames.index(m.group(0))
        return f"({args[i]})"

    return _unmask_strings(
        re.sub(r'\b(' + '|'.join(map(re.escape, pnames)) + r')\b',
               sub, masked), lits)


def _line_count(text):
    return text.count("\n") + 1


def _conserve_lines(expanded, want_lines):
    if _line_count(expanded) > want_lines:
        expanded = expanded.replace("\n", " ")
    n = _line_count(expanded)
    if n < want_lines:
        expanded += "\n" * (want_lines - n)
    return expanded


def _call_sites(root, macro_names):
    sites = []

    def walk(n):
        if n.type == "call_expression":
            fn = n.child_by_field_name("function")
            if fn is not None and fn.type == "identifier":
                nm = fn.text.decode()
                if nm in macro_names:
                    args = []
                    for c in n.named_children:
                        if c.type == "argument_list":
                            args = [a.text.decode() for a in c.named_children]
                    sites.append((nm, args, n.start_byte, n.end_byte,
                                  n.start_point[0] + 1,
                                  n.text.decode()))
        for c in n.children:
            walk(c)

    walk(root)
    innermost = []
    for nm, args, s, e, line, raw in sites:
        if any(s < s2 and e2 < e for (_, _, s2, e2, _, _) in sites):
            continue
        innermost.append((nm, args, s, e, line, raw))
    return innermost


def expand_once(func_code):
    m = SinkMatcher()
    root = m.parser.parse(func_code.encode()).root_node
    macros = _collect_fn_macros(root)
    if not macros:
        return func_code, []
    edits, log = [], []
    for name, args, start, end, line, raw in _call_sites(root, set(macros)):
        pnames, repl = macros[name]
        if len(args) != len(pnames):
            continue
        if _BAD_OPS.search(repl):
            continue
        repl = _strip_continuations(repl)
        if "//" in repl or ("/*" in repl and "*/" not in repl):
            continue
        want = raw.count("\n") + 1
        expanded = _expand_params(repl, pnames, args)
        expanded = _conserve_lines(expanded, want)
        edits.append((start, end, expanded))
        log.append({"macro": name, "line": line,
                    "call": raw[:60],
                    "expanded": expanded.replace("\n", " ")[:80]})
    if not edits:
        return func_code, []
    buf = func_code.encode()
    for start, end, text in sorted(edits, reverse=True):
        buf = buf[:start] + text.encode() + buf[end:]
    return buf.decode(errors="replace"), log


def _collect_obj_macros(root):
    out = {}

    def walk(n):
        if n.type == "preproc_def":
            nm = n.child_by_field_name("name")
            val = n.child_by_field_name("value")
            if nm is not None and val is not None:
                out[nm.text.decode()] = \
                    _strip_continuations(val.text.decode()).strip()
        for c in n.children:
            walk(c)

    walk(root)
    return out


def _resolve_numeric_table(obj):
    table = {}
    for _ in range(MAX_PASSES):
        changed = False
        for name, val in obj.items():
            v = val.strip()
            if is_decimal_or_hex(v):
                if table.get(name) != v:
                    table[name] = v
                    changed = True
            elif is_identifier(v) and v in table \
                    and v != name:
                if table.get(name) != table[v]:
                    table[name] = table[v]
                    changed = True
        if not changed:
            break
    return table


def expand_object_once(func_code):
    m = SinkMatcher()
    root = m.parser.parse(func_code.encode()).root_node
    table = _resolve_numeric_table(_collect_obj_macros(root))
    if not table:
        return func_code, []
    edits = []
    first_use = {}

    def walk(n, parent):
        t = n.type
        if t in ("preproc_def", "preproc_function_def", "preproc_include",
                 "preproc_call", "preproc_arg", "preproc_defined"):
            return
        if t.startswith("preproc"):
            directive_fields = ("name", "value", "condition", "path",
                                "argument", "arguments", "parameters")
            for i, c in enumerate(n.children):
                if n.field_name_for_child(i) in directive_fields:
                    continue
                walk(c, n)
            return
        if t == "identifier":
            nm = n.text.decode()
            if nm in table:
                fn = parent.child_by_field_name("function") \
                    if parent is not None else None
                if fn is None or fn.id != n.id:
                    edits.append((n.start_byte, n.end_byte, table[nm]))
                    first_use.setdefault(nm, n.start_point[0] + 1)
            return
        for c in n.children:
            walk(c, n)

    walk(root, None)
    if not edits:
        return func_code, []
    buf = func_code.encode()
    for s, e, t in sorted(edits, reverse=True):
        buf = buf[:s] + t.encode() + buf[e:]
    log = [{"macro": f"{nm} = {table[nm]}", "line": first_use[nm],
            "call": nm, "expanded": table[nm]}
           for nm in first_use]
    return buf.decode(errors="replace"), log


def expand(func_code):
    code, full_log = func_code, []
    for _ in range(MAX_PASSES):
        new_code, log = expand_once(code)
        if not log:
            break
        full_log.extend(log)
        code = new_code
    if full_log and _err_count(code) > _err_count(func_code):
        return func_code, []
    code2, log2 = expand_object_once(code)
    if code2 is not code and _err_count(code2) > _err_count(code):
        code2, log2 = code, []
    full_log.extend(log2)
    return code2, full_log


def _err_count(code):
    m = SinkMatcher()
    root = m.parser.parse(code.encode()).root_node

    def cnt(n):
        return (1 if n.type == "ERROR" else 0) \
            + sum(cnt(c) for c in n.children)

    return cnt(root)


def render_notes(log):
    if not log:
        return ""
    lines = ["Macro expansions applied for analysis "
             "(original line numbers preserved):"]
    for e in log[:20]:
        lines.append(f"  L{e['line']}: {e['call']}  ->  {e['expanded']}")
    if len(log) > 20:
        lines.append(f"  ... {len(log) - 20} more")
    return "\n".join(lines)

from functools import lru_cache


@lru_cache(maxsize=64)
def expand_cached(func_code):
    code, log = expand(func_code)
    return code, render_notes(log)
