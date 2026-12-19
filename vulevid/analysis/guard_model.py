import re
from dataclasses import dataclass
from typing import List, Optional, Tuple

from tree_sitter import Language, Parser
import tree_sitter_cpp
from code_facts import c_facts
from code_facts.c_facts import NEVER_RETURNS
from analysis.semantic.cfg import (FlowGraph as _FlowGraph,
                                   PREPROC_CONDS as _PREPROC_CONDS,
                                   PREPROC_CONTAINERS as _PREPROC_CONTAINERS,
                                   node_key as _key)


_NULL_IDS = ("NULL", "nullptr")


@dataclass
class Guard:
    expr: str
    chain: tuple
    est_end_line: int
    est_end_col: int
    end_line: int
    kind: str
    via: str
    watch: tuple = ()
    dom: frozenset = frozenset()
    end_col: Optional[int] = None


def _walk(node):
    return c_facts.walk_nodes(node)


def _norm(text: str) -> str:
    return "".join(text.split())


def _op_token(node):
    return next((c for c in node.children if not c.is_named), None)


def _is_null_side(node) -> bool:
    if node is None:
        return False
    t = node.type
    if t == "null":
        return True
    if t == "identifier":
        return node.text.decode() in _NULL_IDS
    if t == "number_literal":
        return node.text.decode() == "0"
    return False


def _seg_chain(node, prefixes=None):
    if prefixes is None:
        prefixes = []
    t = node.type
    own = _norm(node.text.decode())
    if t == "parenthesized_expression":
        inner = node.named_children[0] if node.named_children else None
        if inner is not None:
            return _seg_chain(inner, prefixes)
        return prefixes, own
    if t == "field_expression":
        op = _op_token(node)
        base = node.child_by_field_name("argument")
        if op is not None and op.text == b"->" and base is not None:
            bp, bt = _seg_chain(base, list(prefixes))
            prefixes[:] = bp
            prefixes.append(bt)
        elif base is not None:
            _seg_chain(base, prefixes)
        return prefixes, own
    if t == "subscript_expression":
        base = node.child_by_field_name("argument")
        if base is not None:
            bp, bt = _seg_chain(base, list(prefixes))
            prefixes[:] = bp
            prefixes.append(bt)
        return prefixes, own
    return prefixes, own


def _probes(node, v_then=True, v_else=False):
    if node is None:
        return []
    t = node.type
    if t in ("parenthesized_expression", "condition_clause"):
        inner = node.named_children[0] if node.named_children else None
        return _probes(inner, v_then, v_else)
    if t == "unary_expression":
        op = _op_token(node)
        if op is not None and op.text == b"!" and node.named_children:
            return _probes(node.named_children[0],
                           None if v_then is None else not v_then,
                           None if v_else is None else not v_else)
        return _emit_probe(node, v_then, v_else)
    if t == "binary_expression":
        kids = node.named_children
        op = _op_token(node)
        opb = op.text if op is not None else b""
        if len(kids) >= 2 and opb == b"&&":
            t_down = True if v_then is True else None
            e_down = True if v_else is True else None
            return (_probes(kids[0], t_down, e_down)
                    + _probes(kids[-1], t_down, e_down))
        if len(kids) >= 2 and opb == b"||":
            e_down = False if v_else is False else None
            return (_probes(kids[0], None, e_down)
                    + _probes(kids[-1], None, e_down))
        if len(kids) >= 2 and opb in (b"==", b"!="):
            l, r = kids[0], kids[-1]
            if _is_null_side(r):
                return _emit_null_cmp(l, opb == b"!=", v_then, v_else)
            if _is_null_side(l):
                return _emit_null_cmp(r, opb == b"!=", v_then, v_else)
            return _emit_probe(node, v_then, v_else)
        return _emit_probe(node, v_then, v_else)
    return _emit_probe(node, v_then, v_else)


def _emit_probe(node, v_then, v_else):
    out = []
    if v_then is True:
        out.append((node, True, True, False))
    if v_else is True:
        out.append((node, False, False, True))
    return out


def _emit_null_cmp(leaf, is_ne, v_then, v_else):
    def _map(v):
        if v is None:
            return None
        return v if is_ne else not v

    return _emit_probe(leaf, _map(v_then), _map(v_else))


_FRAG_STMT_PARSER = None


def _decl_id(d):
    while d is not None:
        t = d.type
        if t == "identifier":
            return d.text.decode()
        if t in ("pointer_declarator", "reference_declarator",
                 "array_declarator", "function_declarator",
                 "init_declarator", "parenthesized_declarator"):
            parent = d
            d = d.child_by_field_name("declarator")
            if d is None and t == "init_declarator":
                inner = [c for c in parent.named_children
                         if c.type != "comment"]
                d = inner[0] if inner else None
            continue
        return None
    return None


def _base_id(n):
    while n is not None:
        t = n.type
        if t == "identifier":
            return n.text.decode()
        if t == "field_expression":
            n = n.child_by_field_name("argument")
        elif t == "subscript_expression":
            n = next((c for c in n.named_children
                      if c.type != "subscript_argument_list"), None)
        elif t in ("pointer_expression", "unary_expression",
                   "parenthesized_expression", "cast_expression"):
            kids = [c for c in n.named_children if c.type != "comment"]
            n = kids[0] if kids else None
        else:
            return None
    return None


def _frag_root(text: str):
    global _FRAG_STMT_PARSER
    try:
        if _FRAG_STMT_PARSER is None:
            _FRAG_STMT_PARSER = Parser(Language(tree_sitter_cpp.language()))
        t = text.strip()
        if not t:
            return None
        root = _FRAG_STMT_PARSER.parse(t.encode()).root_node
        stmt = root.named_children[0] if root.named_children else None
        while stmt is not None and stmt.type == "expression_statement":
            inner = [c for c in stmt.named_children if c.type != "comment"]
            stmt = inner[0] if inner else None
        if stmt is None:
            return None
        if stmt.type == "declaration":
            for d in stmt.named_children:
                if d.type == "init_declarator" and \
                        d.child_by_field_name("value") is not None:
                    return _decl_id(d)
            return None
        if stmt.type == "assignment_expression":
            lhs = stmt.named_children[0] if stmt.named_children else None
            return _base_id(lhs)
        return None
    except Exception:
        return None


def _ends_run(node) -> bool:
    kids = [c for c in node.named_children if c.type != "comment"]
    if node.type != "expression_statement" or len(kids) != 1 \
            or kids[0].type != "call_expression":
        return False
    fn = kids[0].child_by_field_name("function")
    return fn is not None and fn.type == "identifier" \
        and fn.text.decode() in NEVER_RETURNS


def _exit_kinds(node, calls_stop=False):
    t = node.type
    if t in ("return_statement", "goto_statement",
             "break_statement", "continue_statement"):
        return frozenset((t,))
    if calls_stop and _ends_run(node):
        return frozenset(("noreturn",))
    if t == "labeled_statement":
        inner = [c for c in node.named_children if c.type != "comment"]
        if len(inner) == 1:
            return _exit_kinds(inner[0], calls_stop)
        return frozenset(("fall",))
    if t == "if_statement":
        then = node.child_by_field_name("consequence")
        alt = node.child_by_field_name("alternative")
        out = set()
        if then is not None:
            out |= _exit_kinds(then, calls_stop)
        else:
            out.add("fall")
        if alt is not None:
            eb = alt.named_children[0] if alt.type == "else_clause" \
                and alt.named_children else alt
            out |= _exit_kinds(eb, calls_stop)
        else:
            out.add("fall")
        return frozenset(out)
    if t == "compound_statement":
        kids = [c for c in node.named_children if c.type != "comment"]
        if not kids:
            return frozenset(("fall",))
        out, running = set(), True
        for c in kids:
            if not running:
                break
            ck = _exit_kinds(c, calls_stop)
            out |= ck - {"fall"}
            running = "fall" in ck
        if running:
            out.add("fall")
        return frozenset(out)
    return frozenset(("fall",))


def _no_fallthrough(node) -> bool:
    return "fall" not in _exit_kinds(node)


def _terminates(block) -> bool:
    if block is None:
        return False
    return _exit_kinds(block, True) <= {"return_statement", "goto_statement", "noreturn"}


def _else_block(alt):
    if alt is None or alt.type != "else_clause":
        return None
    for c in alt.named_children:
        if c.type == "comment":
            continue
        return c
    return None


def _branch_cap(node, root) -> int:
    n = node.parent
    while n is not None and n is not root:
        t = n.type
        if t == "else_clause":
            return n.end_point[0] + 1
        if t == "case_statement":
            return n.end_point[0] + 1
        if t == "compound_statement":
            p = n.parent
            if p is not None and p.type in ("if_statement",
                                            "for_statement",
                                            "while_statement"):
                con = p.child_by_field_name("consequence") \
                    or p.child_by_field_name("body")
                if con is not None and con.start_byte == n.start_byte \
                        and con.end_byte == n.end_byte:
                    return n.end_point[0] + 1
        n = n.parent
    return 0



def _mk(probe, est_point, end_line, kind, via, watch=(), dom=frozenset()) -> Guard:
    prefixes, own = _seg_chain(probe)
    return Guard(expr=own, chain=tuple(prefixes + [own]),
                 est_end_line=est_point[0], est_end_col=est_point[1],
                 end_line=end_line, kind=kind, via=via, watch=watch, dom=dom)


_MEMBER = ("->", ".", "[")
_STORE, _ESCAPE, _BY_VALUE, _CALL = "store", "escape", "by_value", "call"


def _location(text: str) -> str:
    return re.sub(r"\[[^\]]*\]", "[", text)


def _within(prefix: str) -> tuple:
    return tuple(prefix + m for m in _MEMBER)


def _reaches(target: str, chain) -> bool:
    t = _location(target)
    return any(_location(c).startswith(_within(t)) for c in chain)


def _covers(target: str, location: str) -> bool:
    t, c = _location(target), _location(location)
    return t == c or c.startswith(_within(t)) \
        or (t.endswith("[") and c.startswith(_within(t[:-1])))


def _changes(target: str, kind: str, g: Guard, local_names) -> bool:

    if kind == _BY_VALUE:
        return _reaches(target, g.chain)
    if target == g.chain[0]:
        return True
    t = target[1:] if target.startswith("*") else target
    if any(_covers(t, c) for c in g.chain[1:]):
        return True
    if kind == _ESCAPE:
        return _reaches(target, g.chain)
    return kind == _CALL and g.chain[0] not in local_names


def _local_names(root) -> set:
    names = set()
    for n in _walk(root):
        if n.type == "parameter_declaration":
            for c in n.named_children:
                name = _decl_id(c)
                if name:
                    names.add(name)
        elif n.type == "declaration":
            if any(c.type == "storage_class_specifier" and c.text == b"extern"
                   for c in n.children):
                continue
            for c in n.named_children:
                name = _decl_id(c)
                if name:
                    names.add(name)
    return names


class _NoFlowGraph:
    ok = False


def _branch_guard(probe, est_point, kind, branch, via, dom) -> Guard:
    g = _mk(probe, est_point, branch.end_point[0] + 1, kind, via, dom=dom)
    g.end_col = branch.end_point[1]
    return g


def _past_end(g: Guard, line: int, col: Optional[int]) -> bool:
    end_col = getattr(g, "end_col", None)
    return end_col is not None and col is not None and \
        line == g.end_line and col > end_col


def extract_guards(root) -> List[Guard]:
    func_end = root.end_point[0] + 1
    guards: List[Guard] = []
    try:
        fg = _FlowGraph(root)
    except RecursionError:
        fg = _NoFlowGraph()

    def _span_lines(n):
        return frozenset(range(n.start_point[0] + 1, n.end_point[0] + 2))

    def _cond_lines(stmt):
        cond = stmt.child_by_field_name("condition")
        if cond is None:
            return frozenset()
        return frozenset(range(cond.start_point[0] + 1,
                               cond.end_point[0] + 2))

    def _scope(anchor, within=None):
        if not fg.ok or anchor is None:
            return frozenset(), None
        dl, _ = fg.scope(anchor)
        if within is not None:
            dl = dl & within
        return dl, (max(dl) if dl else None)

    for node in _walk(root):
        t = node.type
        if t == "if_statement":
            cond = node.child_by_field_name("condition")
            then = node.child_by_field_name("consequence")
            alt = node.child_by_field_name("alternative")
            eb = _else_block(alt)
            an = fg.if_anchor.get(_key(node)) if fg.ok else None
            for probe, pol, tok, nok in _probes(cond):
                pest = (probe.end_point[0] + 1, probe.end_point[1])
                nest = (node.end_point[0] + 1, node.end_point[1])
                if pol and tok and then is not None:
                    dom, _ = _scope(an and an["then"], _span_lines(then))
                    if dom:
                        dom = dom | _cond_lines(node)
                    guards.append(_branch_guard(probe, pest, "block", then,
                                               f"if (...) at L{node.start_point[0]+1}",
                                               dom))
                if not pol and nok and eb is not None:
                    dom, _ = _scope(an and an["else"], _span_lines(eb))
                    guards.append(_branch_guard(probe, (eb.start_point[0] + 1, eb.start_point[1]),
                                               "else-block", eb,
                                               f"else of if at L{node.start_point[0]+1}",
                                               dom))
                if not pol and nok and _terminates(then):
                    dom, dend = _scope(an and an["exit"])
                    if fg.ok and an is not None:
                        end = dend if dend is not None \
                            else node.end_point[0] + 1
                    else:
                        cap = _branch_cap(node, root)
                        end = min(func_end, cap or func_end)
                    g = _mk(probe, nest, end,
                            "after",
                            f"if (!...) exits at L{node.start_point[0]+1}",
                            dom=dom)
                    if eb is not None:
                        g.watch = (eb.start_point[0] + 1, eb.end_point[0] + 1)
                    guards.append(g)
                if pol and tok and _terminates(eb):
                    dom, dend = _scope(an and an["then"])
                    if fg.ok and an is not None:
                        end = dend if dend is not None \
                            else node.end_point[0] + 1
                    else:
                        cap = _branch_cap(node, root)
                        end = min(func_end, cap or func_end)
                    guards.append(_mk(
                        probe, nest, end, "after",
                        f"else exits at L{node.start_point[0]+1}",
                        watch=(then.start_point[0] + 1, then.end_point[0] + 1),
                        dom=dom))
        elif t in ("for_statement", "while_statement"):
            cond = node.child_by_field_name("condition")
            body = node.child_by_field_name("body")
            if body is None:
                continue
            la = fg.loop_anchor.get(_key(node)) if fg.ok else None
            for probe, pol, tok, nok in _probes(cond):
                if not pol or not tok:
                    continue
                pest = (probe.end_point[0] + 1, probe.end_point[1])
                dom, _ = _scope(la and la["body"], _span_lines(body))
                if dom:
                    dom = dom | _cond_lines(node)
                    upd = node.child_by_field_name("update")
                    if upd is not None:
                        dom = dom | _span_lines(upd)
                guards.append(_mk(probe, pest,
                                  body.end_point[0] + 1, "loop",
                                  f"loop condition at L{node.start_point[0]+1}",
                                  dom=dom))

    guards.extend(_dereferences(root, fg))
    _cut_invalidations(guards, root)
    return guards


def _same(a, b) -> bool:
    return a is not None and b is not None and _key(a) == _key(b)


def _not_evaluated(node) -> bool:
    n = node
    while n is not None:
        t = n.type
        if t in ("sizeof_expression", "alignof_expression"):
            return True
        if t == "call_expression":
            fn = n.child_by_field_name("function")
            return fn is not None and fn.type == "identifier" and fn.text == b"assert"
        if t == "pointer_expression":
            op = _op_token(n)
            if op is not None and op.text == b"&":
                return True
        if t.endswith("_statement") or t == "declaration":
            return False
        n = n.parent
    return False


def _deref_operand(node):
    t = node.type
    if t == "field_expression":
        op = _op_token(node)
        if op is None or op.text != b"->" or _not_evaluated(node):
            return None
        p = node.parent
        if p is not None and p.type == "call_expression" and \
                _same(p.child_by_field_name("function"), node):
            return None
        return node.child_by_field_name("argument")
    if t == "pointer_expression":
        op = _op_token(node)
        if op is None or op.text != b"*" or _not_evaluated(node):
            return None
        return node.child_by_field_name("argument")
    return None


_PLACE = re.compile(r"[A-Za-z_]\w*(?:->[A-Za-z_]\w*)*")
_HEADS = ("if_statement", "while_statement", "for_statement", "do_statement",
          "switch_statement")


def _paths_of(deref):
    node, paths = deref, {"then", "else"}
    parent = node.parent
    while parent is not None:
        t = parent.type
        if t == "binary_expression":
            op = _op_token(parent)
            if op is not None and not _same(parent.named_children[0], node):
                if op.text == b"&&":
                    paths &= {"then"}
                elif op.text == b"||":
                    paths &= {"else"}
        elif t == "conditional_expression":
            if not _same(parent.child_by_field_name("condition"), node):
                return None, None, None
        elif t.endswith("_statement") or t == "declaration" \
                or t == "field_declaration":
            return parent, node, paths
        node, parent = parent, parent.parent
    return None, None, None


def _dereferences(root, fg) -> List[Guard]:
    if not fg.ok:
        return []
    out = []

    def lines_of(anchor):
        return set(fg.scope(anchor)[0]) if anchor is not None else set()

    for n in _walk(root):
        operand = _deref_operand(n)
        if operand is None:
            continue
        if not _PLACE.fullmatch(_norm(operand.text.decode())):
            continue
        owner, child, paths = _paths_of(n)
        if owner is None or paths is None:
            continue
        if owner.type == "declaration" and owner.parent is not None \
                and owner.parent.type == "for_statement" \
                and _same(owner.parent.child_by_field_name("initializer"), owner):
            owner, child = owner.parent, owner
        key = _key(owner)
        lines = set()
        if owner.type in _HEADS and any(_same(owner.child_by_field_name(f), child)
                                        for f in ("condition", "initializer", "update")):
            anchors = fg.if_anchor.get(key) or fg.loop_anchor.get(key) or {}
            if _same(child, owner.child_by_field_name("condition")):
                if owner.type == "do_statement":
                    lines |= lines_of(anchors.get("exit"))
                elif owner.type == "switch_statement":
                    lines |= lines_of(fg.entry_of.get(key))
                else:
                    if "then" in paths:
                        lines |= lines_of(anchors.get("then") or anchors.get("body"))
                    if "else" in paths:
                        lines |= lines_of(anchors.get("else") or anchors.get("exit"))
            elif _same(child, owner.child_by_field_name("initializer")):
                lines |= lines_of(fg.entry_of.get(key))
        else:
            place = fg.entry_of.get(key)
            if place is not None:
                lines |= {l for l in fg.scope(place)[0]
                          if l > owner.end_point[0] + 1}
        if lines:
            out.append(_mk(operand, (n.end_point[0] + 1, n.end_point[1]),
                           max(lines), "deref",
                           f"dereferenced at L{n.start_point[0] + 1}",
                           dom=frozenset(lines)))
    return out


_EXPRESSIONS = ("call_expression", "argument_list", "initializer_list",
               "condition_clause")


def _whole_expression(node):
    while node.parent is not None and \
            (node.parent.type.endswith("_expression") or node.parent.type in _EXPRESSIONS):
        node = node.parent
    return node


_SEQUENCED = (b"&&", b"||", b",")


def _effect_point(node):
    if node.type in ("assignment_expression", "init_declarator", "update_expression"):
        return node.end_point[0] + 1, node.end_point[1]
    cur, start = node, None
    while cur.parent is not None:
        parent = cur.parent
        if parent.type == "binary_expression":
            op = _op_token(parent)
            if op is not None and op.text in _SEQUENCED \
                    and not _same(parent.named_children[0], cur):
                start = cur.start_point
        elif parent.type == "conditional_expression" and \
                not _same(parent.child_by_field_name("condition"), cur):
            start = cur.start_point
        cur = parent
    if start is None:
        start = _whole_expression(node).start_point
    return start[0] + 1, start[1]


def _cut_invalidations(guards: List[Guard], root) -> None:
    events = []
    for n in _walk(root):
        t = n.type
        if t == "assignment_expression":
            lhs = n.named_children[0] if n.named_children else None
            if lhs is not None:
                events.append((*_effect_point(n), _STORE, _norm(lhs.text.decode())))
        elif t == "init_declarator":
            lhs = n.named_children[0] if n.named_children else None
            if lhs is not None:
                events.append((*_effect_point(n), _STORE, _norm(lhs.text.decode())))
        elif t == "update_expression":
            opnd = n.named_children[0] if n.named_children else None
            if opnd is not None:
                events.append((*_effect_point(n), _STORE, _norm(opnd.text.decode())))
        elif t == "call_expression":
            line, col = _effect_point(n)
            events.append((line, col, _CALL, ""))
            for c in n.named_children:
                if c.type != "argument_list":
                    continue
                for a in c.named_children:
                    txt = _norm(a.text.decode())
                    if txt.startswith("&"):
                        events.append((*_effect_point(a), _ESCAPE, txt[1:]))
                    else:
                        events.append((*_effect_point(a), _BY_VALUE, txt))
    local_names = _local_names(root)
    for g in guards:
        cuts = []
        for line, col, kind, w in events:
            if line == g.est_end_line:
                if line > g.end_line:
                    continue
                in_win = col > g.est_end_col
            else:
                in_win = g.est_end_line < line <= g.end_line
            if not in_win and g.watch:
                in_win = g.watch[0] <= line <= g.watch[1]
            if in_win and _changes(w, kind, g, local_names):
                cuts.append((line, col))
        if cuts:
            g.end_line, g.end_col = min(cuts)


def dissolve(guards: List[Guard], expr: str, line: int,
             col: Optional[int] = None) -> Tuple[bool, str]:
    e = _norm(expr)
    for g in guards:
        if e not in g.chain:
            continue
        if line < g.est_end_line or line > g.end_line or _past_end(g, line, col):
            continue
        if g.dom and line not in g.dom:
            continue
        if line == g.est_end_line and (col is None or col < g.est_end_col):
            continue
        return True, (f"guard on `{g.expr}` {g.via} ({g.kind}, established "
                      f"by L{g.est_end_line}, holds to L{g.end_line})")
    return False, ""


def guard_note(guards: List[Guard], expr: str, line: int,
              col: Optional[int] = None) -> str:
    e = _norm(expr)
    hits = [g for g in guards if e in g.chain]
    if hits:
        def _prio(g):
            non_dom = line > g.end_line or line < g.est_end_line
            return (0 if non_dom else 1, abs(g.est_end_line - line))
        facts = []
        for g in sorted(hits, key=_prio):
            did = "dereferenced" if g.kind == "deref" else "checked"
            if line > g.end_line or line < g.est_end_line \
                    or _past_end(g, line, col):
                facts.append(
                    f"`{g.expr}` {did} at L{g.est_end_line} ({g.kind}, "
                    f"holds to L{g.end_line}): use at L{line} is outside "
                    f"its scope — it does not dominate this use")
            elif line == g.est_end_line:
                facts.append(
                    f"`{g.expr}` {did} at L{g.est_end_line}: that is "
                    f"this evaluation of `{e}` itself, so it cannot stand "
                    f"before it")
            if len(facts) >= 2:
                break
        if facts:
            return "; ".join(facts)
    pref = [g for g in guards if g.expr != e and e.startswith(g.expr)]
    if pref:
        g = pref[0]
        did = "dereferenced" if g.kind == "deref" else "checked"
        return (f"`{g.expr}` {did} at L{g.est_end_line} — prefix fact "
                f"only; evaluating `{g.expr}` does not require `{e}` to be "
                f"non-NULL")
    return ""
