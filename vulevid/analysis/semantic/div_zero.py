
import re
from typing import Dict, List

from code_facts.cond_facts import leaves
from code_facts.c_facts import int_literal
from analysis.semantic.symbols import FunctionModel
from analysis.semantic.cfg import build_cfg, condition_expr
from analysis.semantic.dataflow import Dataflow

_TOP, _ZERO, _NZ = "T", "0", "N"

_MACROS = ("ENSURE", "CHECK")

_WRAPPERS = ("unlikely", "likely", "__builtin_expect")

_REL = {"<", "<=", ">", ">=", "==", "!="}
_MIRROR = {"<": ">", "<=": ">=", ">": "<", ">=": "<=", "==": "==", "!=": "!="}
_AUG_OPS = ("=", "/=", "%=", "+=", "-=", "*=", "&=", "|=", "^=", "<<=", ">>=")

def _unwrap(n):
    while n is not None and n.type == "parenthesized_expression":
        inner = list(n.named_children)
        if len(inner) != 1:
            break
        n = inner[0]
    return n


def _canon(text: str) -> str:
    t = "".join(text.split())
    while t.startswith("(") and t.endswith(")"):
        d, ok = 0, True
        for i, ch in enumerate(t):
            if ch == "(":
                d += 1
            elif ch == ")":
                d -= 1
                if d == 0 and i != len(t) - 1:
                    ok = False
                    break
        if not ok:
            break
        t = t[1:-1]
    return t


def _node_canon(n) -> str:
    return _canon(n.text.decode("utf8", "replace")) if n is not None else ""


def _const_value(n):
    n = _unwrap(n)
    if n is None:
        return None
    t = n.type
    if t == "number_literal":
        s = n.text.decode("utf8", "replace").strip().rstrip("uUlLfF")
        iv = int_literal(s)
        if iv is not None:
            return iv
        try:
            return float(s)
        except ValueError:
            return None
    if t == "char_literal":
        s = n.text.decode("utf8", "replace").strip()
        if len(s) == 3 and s[0] == "'" and s[2] == "'":
            return ord(s[1])
        return None
    if t == "unary_expression" and n.children and \
            n.children[0].type in ("-", "+"):
        v = _const_value(n.children[-1])
        if v is None:
            return None
        return -v if n.children[0].type == "-" else v
    return None


def _has_call(n) -> bool:
    if n is None:
        return False
    stack = [n]
    while stack:
        x = stack.pop()
        if x.type == "call_expression":
            return True
        stack.extend(x.children)
    return False



def _identifiers(n) -> set:
    out = set()
    stack = [n]
    while stack:
        x = stack.pop()
        if x.type == "identifier":
            out.add(x.text.decode("utf8", "replace"))
        stack.extend(x.children)
    return out


_PATH_KEY_RE = re.compile(
    r'^[A-Za-z_]\w*(?:(?:->|\.)[A-Za-z_]\w*|\[[^\[\]]*\])*$')


def _is_path_key(k) -> bool:
    return bool(_PATH_KEY_RE.match(k))


def _path_prefix(p: str, k: str) -> bool:
    return k == p or k.startswith(p + "->") or k.startswith(p + ".") \
        or k.startswith(p + "[")


def _addr_operand(n):
    n = _unwrap(n)
    if n is not None and n.type == "pointer_expression" and n.children and \
            n.children[0].type == "&":
        return n.children[-1]
    return None


def _rel_holds(op, a, b):
    return {"<": a < b, "<=": a <= b, ">": a > b, ">=": a >= b,
            "==": a == b, "!=": a != b}[op]


def _cmp_domain(op, const, truth):
    sat0 = _rel_holds(op, 0, const)
    if truth:
        if not sat0:
            return _NZ
        return _ZERO if (op == "==" and const == 0) else _TOP
    if sat0:
        return _NZ
    return _ZERO if (op == "!=" and const == 0) else _TOP


class _State:
    __slots__ = ("keys", "dom", "prov", "why")

    def __init__(self, keys):
        self.keys = keys
        self.dom = {k: _TOP for k in keys}
        self.prov = {}
        self.why = {}

    def copy(self):
        s = _State(self.keys)
        s.dom = dict(self.dom)
        s.prov = dict(self.prov)
        s.why = dict(self.why)
        return s

    def set_fact(self, key, dom, line, desc, kind):
        self.dom[key] = dom
        if dom == _TOP:
            self.prov.pop(key, None)
        else:
            self.prov[key] = (line, desc, kind)
        return self

    def kill(self, key, why, line=0):
        self.dom[key] = _TOP
        self.prov.pop(key, None)
        if why:
            self.why[key] = f"{why} (L{line})" if line else why
        return self

    def join_with(self, other):
        for k in self.keys:
            a, b = self.dom[k], other.dom[k]
            if a != b:
                self.dom[k] = _TOP
                self.prov.pop(k, None)
                if a == _TOP or b == _TOP:
                    self.why[k] = (self.why.get(k) or other.why.get(k)
                                   or "different ranges for d on different paths")
                else:
                    self.why[k] = "different ranges for d on different paths"
            elif a == _TOP:
                self.why[k] = self.why.get(k) or other.why.get(k) or ""
        return self

    def join_all_top(self, why):
        for k in self.keys:
            self.kill(k, why)
        return self

    def equals(self, other):
        return (self.dom == other.dom and self.prov == other.prov
                and self.why == other.why)


class DivZeroAnalyzer:

    def analyze(self, func_code: str, div_sinks) -> List[Dict]:
        model = FunctionModel(func_code)
        root = model.root

        div_nodes = []
        if root is not None:
            for line, col, node in self._collect_div_nodes(root):
                den = self._denominator_node(node)
                div_nodes.append((line, col, node, den,
                                  _node_canon(den) if den is not None else ""))

        self._records = {}
        self._node_sink = {}
        self._sink_nodes = {}
        self._keys = set()
        self._sink_keys = {}
        self._cfg = None
        untrackable = {}
        for i, s in enumerate(div_sinks):
            want = _canon(s.args[0].strip()) if s.args else ""
            node = self._resolve_node(div_nodes, s.line, s.col, want)
            if node is None:
                untrackable[i] = "AST location failed"
                continue
            den = self._denominator_node(node)
            if den is None:
                untrackable[i] = "denominator node not located"
                continue
            self._node_sink[(node.start_byte, node.end_byte)] = i
            self._sink_nodes[i] = den
            key = _node_canon(den)
            self._sink_keys[i] = key
            if _has_call(den):
                untrackable[i] = "the denominator expression contains a call, so its range cannot be tracked"
                continue
            self._keys.add(key)

        if root is not None and self._keys:
            self._cfg = build_cfg(root)
            Dataflow(self._cfg, self._transfer,
                     self._edge_refine).run(_State(self._keys))

        return [self._report(i, s, untrackable) for i, s in enumerate(div_sinks)]

    @staticmethod
    def _resolve_node(div_nodes, line, col, want):
        cands = [d for d in div_nodes if d[0] == line and d[4] == want]
        if len(cands) == 1:
            return cands[0][2]
        if len(cands) > 1:
            exact = [d for d in cands if d[1] == col]
            if len(exact) == 1:
                return exact[0][2]
            return None
        same_line = [d for d in div_nodes if d[0] == line and d[1] == col]
        if len(same_line) == 1:
            return same_line[0][2]
        return None

    def _st(self):
        return _State(self._keys)


    def _report(self, i, sink, untrackable) -> Dict:
        denom = sink.args[0].strip() if sink.args else ""
        dkey = _canon(denom)
        rep = {
            "line": sink.line,
            "expression": sink.raw_text,
            "denominator": denom,
            "last_assign_line": None,
            "check_line": None,
            "check_form": None,
            "protected": False,
            "reason": "",
        }
        dval = int_literal(dkey)
        if dval == 0:
            rep["reason"] = "denominator is the literal 0 — certain divide-by-zero"
            rep["check_form"] = "zero"
            return rep
        if dval is not None:
            rep["protected"] = True
            rep["check_form"] = "assign"
            rep["reason"] = "constant non-zero denominator"
            return rep
        if i in untrackable:
            rep["reason"] = (f"cannot prove the denominator is non-zero — "
                             f"{untrackable[i]}; not established, left to the judge")
            return rep
        key = self._sink_keys.get(i, dkey)
        st = self._records.get(i)
        if st is None:
            rep["reason"] = ("cannot prove the denominator is non-zero — "
                             "this site is not in a reachable statement (unreachable "
                             "or not parsed); not established, left to the judge")
            return rep
        dom = st.dom.get(key, _TOP)
        prov = st.prov.get(key) or (0, "unknown origin", "cmp")
        why = st.why.get(key, "")
        if prov[0]:
            rep["check_line"] = prov[0]
            rep["check_form"] = prov[2]
        if dom == _NZ:
            rep["protected"] = True
            rep["reason"] = (f"denominator provably non-zero at the division "
                             f"({prov[1]} at L{prov[0]})")
        elif dom == _ZERO:
            rep["reason"] = (f"denominator is provably zero where the division "
                             f"executes ({prov[1]} at L{prov[0]})")
        else:
            tail = f" ({why})" if why else ""
            rep["reason"] = (f"cannot prove the denominator is non-zero at the "
                             f"division{tail}; not established, left to the judge")
        return rep


    def _collect_div_nodes(self, root):
        out = []
        stack = [root]
        while stack:
            n = stack.pop()
            t = n.type
            if t in ("binary_expression", "assignment_expression",
                     "augmented_assignment_expression"):
                ops = ("/", "%") if t == "binary_expression" else ("/=", "%=")
                op_child = next((c for c in n.children if c.type in ops), None)
                named = [c for c in n.children if c.is_named]
                if op_child is not None and len(named) >= 2:
                    out.append((n.start_point[0] + 1, n.start_point[1], n))
            stack.extend(n.children)
        return out

    @staticmethod
    def _denominator_node(node):
        named = [c for c in node.children if c.is_named]
        return named[-1] if len(named) >= 2 else None

    @staticmethod
    def _operator(node):
        for c in node.children:
            if not c.is_named:
                return c.type
        return ""


    def _edge_refine(self, st, cond, truth):
        self._refine(cond, truth, st)
        return st

    def _top_state(self, why=""):
        s = self._st()
        if why:
            for k in self._keys:
                s.kill(k, why)
        return s

    def _transfer_decl(self, n, st):
        for c in n.named_children:
            if c.type == "init_declarator":
                val = c.child_by_field_name("value")
                if val is not None:
                    self._walk_expr(val, st)
                self._assign_event(c.child_by_field_name("declarator") or c,
                                   val, st)
            elif c.type == "identifier":
                self._kill_for_lhs(c, st, "declared without an initializer")
            elif c.type in ("pointer_declarator", "array_declarator"):
                self._kill_for_lhs(self._decl_ident(c), st, "declared without an initializer")

    def _transfer(self, cfgnode, st):
        kind = cfgnode.kind
        n = cfgnode.ast
        if kind in ("start", "exit", "join", "preproc_cond"):
            return st
        if kind == "top":
            return self._top_state(cfgnode.phase)
        if kind == "label":
            return self._top_state(cfgnode.phase or "goto label entry")
        if kind == "range_for":
            return self._top_state(cfgnode.phase or "range-for loop header")
        if kind == "switch_cond":
            ce = condition_expr(n.child_by_field_name("condition"))
            if ce is not None:
                self._walk_expr(ce, st)
            return self._top_state("switch case entry")
        if kind in ("if_cond", "while_cond", "for_cond", "do_cond"):
            ce = condition_expr(n.child_by_field_name("condition"))
            if ce is not None:
                self._walk_expr(ce, st)
            return st
        if kind == "for_init":
            init = n.child_by_field_name("initializer")
            if init is not None:
                if init.type == "declaration":
                    self._transfer_decl(init, st)
                else:
                    self._walk_expr(init, st)
            return st
        if kind == "for_update":
            upd = n.child_by_field_name("update")
            if upd is not None:
                self._walk_expr(upd, st)
            return st
        if kind == "stmt":
            t = n.type
            if t == "expression_statement":
                for c in n.named_children:
                    self._walk_expr(c, st)
                return st
            if t == "declaration":
                self._transfer_decl(n, st)
                return st
            if t == "return_statement":
                for c in n.named_children:
                    self._walk_expr(c, st)
                return st
            if t in ("break_statement", "continue_statement", "goto_statement"):
                return st
            return st
        return st

    @staticmethod
    def _decl_ident(n):
        stack = [n]
        while stack:
            x = stack.pop()
            if x.type == "identifier":
                return x
            stack.extend(x.named_children)
        return n

    def _walk_expr(self, n, st):
        if n is None or st is None:
            return
        t = n.type

        if t in ("binary_expression", "assignment_expression",
                 "augmented_assignment_expression"):
            op = self._operator(n)
            named = [c for c in n.children if c.is_named]
            if len(named) < 2:
                for c in n.named_children:
                    self._walk_expr(c, st)
                return
            left, right = named[0], named[-1]
            is_div = op in ("/", "%", "/=", "%=")
            entry = st.copy() if is_div else None

            if op == "&&":
                self._walk_expr(left, st)
                st_r = st.copy()
                self._refine(left, True, st_r)
                self._walk_expr(right, st_r)
                st.join_with(st_r)
                return
            if op == "||":
                self._walk_expr(left, st)
                st_r = st.copy()
                self._refine(left, False, st_r)
                self._walk_expr(right, st_r)
                st.join_with(st_r)
                return

            st_before = st.copy()
            self._walk_expr(left, st)
            st_for_right = st_before.join_with(st.copy())
            self._walk_expr(right, st_for_right)
            st.join_with(st_for_right)
            if is_div:
                self._record_sink(n, entry.join_with(st))
            if op in _AUG_OPS:
                self._assign_event(left, right, st, op)
            return

        if t == "call_expression":
            fn = n.child_by_field_name("function")
            name = fn.text.decode("utf8", "replace") if fn is not None else ""
            args = n.child_by_field_name("arguments")
            kids = [c for c in args.named_children] if args is not None else []
            line = n.start_point[0] + 1
            if name in _WRAPPERS and kids:
                for c in kids:
                    self._walk_expr(c, st)
                for k in self._keys:
                    st.kill(k, f"call to {name}", line)
                return
            for c in n.named_children:
                self._walk_expr(c, st)
            if name in _MACROS and len(kids) >= 2:
                for k in self._keys:
                    st.kill(k, f"call to {name}", line)
                self._refine(kids[1], True, st)
                return
            for k in self._keys:
                st.kill(k, "a call may rewrite d", line)
            return

        if t == "conditional_expression":
            named = [c for c in n.children if c.is_named]
            if len(named) >= 3:
                self._walk_expr(named[0], st)
                st_a = st.copy()
                self._refine(named[0], True, st_a)
                self._walk_expr(named[1], st_a)
                st_b = st.copy()
                self._refine(named[0], False, st_b)
                self._walk_expr(named[2], st_b)
                st.join_with(st_a).join_with(st_b)
                return

        if t == "update_expression":
            for c in n.named_children:
                self._walk_expr(c, st)
            operand = n.child_by_field_name("argument") or \
                (n.named_children[0] if n.named_children else None)
            if operand is not None:
                self._kill_for_lhs(operand, st, "increment/decrement")
            return

        for c in n.named_children:
            self._walk_expr(c, st)


    def _affected_keys(self, key) -> set:
        out = set()
        for k in self._keys:
            if k == key or k.startswith(key + "->") or \
                    k.startswith(key + ".") or k.startswith(key + "["):
                out.add(k)
        return out

    def _kill_for_lhs(self, lhs, st, why):
        if lhs is None:
            return
        key = _node_canon(lhs)
        hit = self._affected_keys(key)
        lhs_ids = _identifiers(lhs)
        for k in hit:
            st.kill(k, why)
        for k in self._keys:
            if k in hit:
                continue
            node = self._key_node(k)
            if node is not None and lhs_ids & _identifiers(node):
                st.kill(k, why)

    def _assign_event(self, lhs, rhs, st, op="="):
        if lhs is None:
            return
        key = _node_canon(lhs)
        line = lhs.start_point[0] + 1
        rhs_c = _const_value(rhs)
        hit = self._affected_keys(key)
        lhs_ids = _identifiers(lhs)
        for k in hit:
            if op != "=":
                st.kill(k, f"compound assignment (`{key} {op}= ...`)", line)
            elif k != key:
                st.kill(k, f"base path assigned (`{key}`)", line)
            elif rhs_c is None:
                st.kill(k, "assigned (non-constant right-hand side)", line)
            else:
                st.set_fact(k, _ZERO if rhs_c == 0 else _NZ, line,
                            f"assignment `{key} = constant`", "assign")
        addr = _addr_operand(rhs)
        addr_ids = _identifiers(addr) if addr is not None else set()
        rhs_c = _node_canon(rhs) if rhs is not None else ""
        for k in self._keys:
            if k in hit:
                continue
            node = self._key_node(k)
            if node is None:
                continue
            k_ids = _identifiers(node)
            if lhs_ids & k_ids:
                if op != "=":
                    st.kill(k, f"component of an expression key compound-assigned (`{key} {op}= ...`)", line)
                else:
                    st.kill(k, f"component of an expression key assigned (`{key} = ...`)", line)
                continue
            if op != "=" or not _is_path_key(k):
                continue
            if addr_ids & k_ids:
                st.kill(k, "may be rewritten through its address (`&...`)", line)
            elif rhs_c and _path_prefix(rhs_c, k) and rhs_c != k \
                    and rhs_c != key:
                st.kill(k, f"alias assignment (`{key} = {rhs_c}`)", line)

    def _key_node(self, k):
        for i, node in self._sink_nodes.items():
            if self._sink_keys.get(i) == k:
                return node
        return None

    def _record_sink(self, node, st):
        i = self._node_sink.get((node.start_byte, node.end_byte))
        if i is not None:
            cur = self._records.get(i)
            if cur is None:
                self._records[i] = st.copy()
            else:
                cur.join_with(st.copy())

    def _refine(self, n, truth, st):
        for leaf, ltruth in leaves(n, truth, wrappers=_WRAPPERS):
            t = leaf.type
            if t == "binary_expression":
                op = self._operator(leaf)
                if op in _REL:
                    named = [c for c in leaf.children if c.is_named]
                    if len(named) >= 2:
                        self._refine_cmp(
                            named[0], op, named[-1], ltruth, st,
                            leaf.start_point[0] + 1)
                continue
            if t == "call_expression":
                continue
            key = _node_canon(leaf)
            if key in self._keys:
                st.set_fact(key, _NZ if ltruth else _ZERO,
                            leaf.start_point[0] + 1,
                            f"`{key}` used as a truth value (same as `{key} != 0`)",
                            "truthy")

    def _refine_cmp(self, left, op, right, truth, st, line):
        txt = (f"`{left.text.decode('utf8', 'replace').strip()} {op} "
               f"{right.text.decode('utf8', 'replace').strip()}`")
        lk, rk = _node_canon(left), _node_canon(right)
        lc, rc = _const_value(left), _const_value(right)
        if lk in self._keys and rc is not None:
            dom = _cmp_domain(op, rc, truth)
            if dom != _TOP:
                st.set_fact(lk, dom, line, f"comparison {txt}", "cmp")
        if rk in self._keys and lc is not None:
            dom = _cmp_domain(_MIRROR[op], lc, truth)
            if dom != _TOP:
                st.set_fact(rk, dom, line, f"comparison {txt}", "cmp")
