from typing import List, Tuple, Dict
from analysis.evidence_collector import Evidence
from code_facts.c_facts import is_identifier
from analysis.guard_analyzer import report_for_sink, sink_key
from security_rules.repository import allocator_apis

TRUSTED_SAFE_RULES = {
    "B2",
    "L2",
    "T3",
    "T4",
}
CONFIRMED_VULN_RULES = ("T1", "T2")

def _alloc_sink_names() -> set:
    try:
        return set(allocator_apis())
    except Exception:
        return set()


ALLOC_SINK_NAMES = _alloc_sink_names()

_TS_PARSER = None


def _ts_parser():
    global _TS_PARSER
    if _TS_PARSER is None:
        try:
            from tree_sitter import Language, Parser
            import tree_sitter_cpp
            _TS_PARSER = Parser(Language(tree_sitter_cpp.language()))
        except Exception:
            _TS_PARSER = False
    return _TS_PARSER or None


class SafetyFilter:
    def __init__(self):
        self.filter_stats: Dict[str, int] = {}
        self.removed_audit: Dict[str, str] = {}

    def filter(self, evidences: List[Evidence],
               guard_reports: Dict,
               func_code: str) -> Tuple[List[Evidence], dict]:
        kept = []
        removed = {}
        self.filter_stats = {}

        for ev in evidences:
            reason = self._check_safety(ev, func_code)
            if reason:
                key = sink_key(ev.sink.sink_name, ev.sink.sink_line,
                               ev.sink.raw_text)
                self._route_removal(key, reason, removed)
                self.filter_stats[reason] = self.filter_stats.get(reason, 0) + 1
            else:
                kept.append(ev)

        return kept, removed


    @staticmethod
    def _reason_rule(reason: str) -> str:
        return (reason or "").split(":", 1)[0].strip()

    def _ok_to_drop(self, reason: str) -> bool:
        rule = self._reason_rule(reason)
        if rule.split(":")[0] in CONFIRMED_VULN_RULES:
            return False
        return rule in TRUSTED_SAFE_RULES

    def _route_removal(self, key: str, reason: str, removed: dict) -> None:
        if self._ok_to_drop(reason):
            removed[key] = reason
        else:
            self.removed_audit[key] = reason


    def _check_safety(self, ev: Evidence, func_code: str) -> str:
        cat = ev.category

        if cat == "bounds_violation":
            return self._check_bounds_safety(ev)
        elif cat == "lifetime_violation":
            return self._check_lifetime_safety(ev, func_code)
        elif cat == "invalid_deref":
            return self._check_deref_safety(ev)
        elif cat == "untrusted_input":
            return self._check_input_safety(ev)

        return ""


    @staticmethod
    def _unwrap_parens(node):
        while node is not None and node.type == "parenthesized_expression":
            inner = list(node.named_children)
            if len(inner) != 1:
                return node
            node = inner[0]
        return node

    def _sizeof_of_object(self, size_expr: str, obj: str) -> bool:
        parser = _ts_parser()
        if parser is None or not size_expr or not obj:
            return False
        try:
            root = parser.parse(
                f"void __f(void) {{ int __v = {size_expr}; }}".encode()).root_node
        except Exception:
            return False
        val = None
        stack = [root]
        while stack:
            n = stack.pop()
            if n.type == "init_declarator":
                val = n.child_by_field_name("value")
                break
            stack.extend(n.named_children)
        if val is None:
            return False
        node = self._unwrap_parens(val)
        if node.type != "sizeof_expression":
            return False
        operand = node.child_by_field_name("value")
        if operand is None:
            return False
        operand = self._unwrap_parens(operand)
        if operand.type != "identifier":
            return False
        return operand.text.decode("utf8", "replace") == obj

    def _check_bounds_safety(self, ev: Evidence) -> str:
        suspicious = ev.sink.suspicious_arg

        if not suspicious or suspicious.startswith("(implicit"):
            if suspicious and "gets" in ev.sink.sink_name.lower():
                return ""
            return ""


        cap = (ev.sink.dst_capacity or "").strip()
        name, bracket, _ = cap.partition("[")
        dst_norm = self._norm_expr(getattr(ev.sink, "dst_expr", ""))
        if ("sizeof" in suspicious and bracket and is_identifier(name)
                and dst_norm == name
                and self._sizeof_of_object(suspicious, name)):
            return (f"B2: size is sizeof({name}) — matches buffer "
                    f"declaration")

        return ""


    @staticmethod
    def _norm_expr(txt: str) -> str:
        return "".join((txt or "").split())

    @staticmethod
    def _expr_text(node) -> str:
        try:
            return node.text.decode("utf8", "replace")
        except Exception:
            return ""

    @staticmethod
    def _tree_walk(node):
        stack = [node]
        while stack:
            n = stack.pop()
            yield n
            stack.extend(n.named_children)

    def _strip_casts_parens(self, node):
        while node is not None:
            if node.type == "parenthesized_expression":
                inner = list(node.named_children)
                if len(inner) != 1:
                    return node
                node = inner[0]
            elif node.type == "cast_expression":
                v = node.child_by_field_name("value")
                if v is None:
                    return node
                node = v
            else:
                return node
        return node

    @staticmethod
    def _subscript_base(node):
        if node is not None and node.type == "subscript_expression":
            return node.child_by_field_name("argument") or node
        return node

    def _decl_name(self, node) -> str:
        wrap = ("pointer_declarator", "array_declarator",
                "parenthesized_declarator")
        while node is not None and node.type in wrap:
            inner = node.child_by_field_name("declarator")
            if inner is None:
                break
            node = inner
        return self._norm_expr(self._expr_text(node)) if node is not None else ""

    def _aliases_ptr(self, node, live) -> bool:
        node = self._strip_casts_parens(node)
        if node is None:
            return False
        t = node.type
        if t in ("identifier", "field_expression"):
            return self._norm_expr(self._expr_text(node)) in live
        if t == "binary_expression":
            op = node.child_by_field_name("operator")
            if op is not None and self._expr_text(op) in ("+", "-"):
                return (self._aliases_ptr(node.child_by_field_name("left"), live)
                        or self._aliases_ptr(node.child_by_field_name("right"),
                                             live))
            return False
        if t in ("unary_expression", "pointer_expression"):
            op = node.child_by_field_name("operator")
            if op is not None and self._expr_text(op) == "&":
                return self._aliases_ptr(
                    self._subscript_base(node.child_by_field_name("argument")),
                    live)
            return False
        return False

    def _alias_keys(self, node) -> set:
        node = self._strip_casts_parens(node)
        if node is None:
            return set()
        t = node.type
        if t in ("identifier", "field_expression", "subscript_expression"):
            return {self._norm_expr(self._expr_text(node))}
        if t in ("pointer_expression", "unary_expression"):
            op = node.child_by_field_name("operator")
            if op is None:
                op = next((c for c in node.children if not c.is_named), None)
            opt = self._expr_text(op) if op is not None else ""
            if opt == "&":
                arg = node.child_by_field_name("argument")
                if arg is None:
                    arg = node.named_children[0] if node.named_children else None
                base = self._subscript_base(arg) if arg is not None else None
                return self._alias_keys(base)
            if t == "pointer_expression" and opt == "*":
                return {self._norm_expr(self._expr_text(node))}
            return set()
        if t == "binary_expression":
            op = node.child_by_field_name("operator")
            opt = self._expr_text(op) if op is not None else ""
            if opt in ("+", "-"):
                return (self._alias_keys(node.child_by_field_name("left")) |
                        self._alias_keys(node.child_by_field_name("right")))
            return set()
        if t == "conditional_expression":
            kids = [c for c in node.named_children if c.type != "comment"]
            if len(kids) >= 3:
                return self._alias_keys(kids[1]) | self._alias_keys(kids[2])
        return set()

    def _inside_sizeof(self, node) -> bool:
        p = node.parent
        while p is not None and p.type not in ("compound_statement",
                                               "function_definition"):
            if p.type == "sizeof_expression":
                return True
            p = p.parent
        return False

    def _inside_call(self, node, callee: str) -> bool:
        p = node.parent
        while p is not None and p.type not in ("compound_statement",
                                               "function_definition"):
            if p.type == "call_expression":
                fn = p.child_by_field_name("function")
                if fn is not None and self._expr_text(fn) == callee:
                    return True
            p = p.parent
        return False

    @staticmethod
    def _is_bare_rebind(node) -> bool:
        if node.type != "identifier":
            return False
        p = node.parent
        if p is None:
            return False
        if p.type == "assignment_expression":
            left = p.child_by_field_name("left")
            return left is not None and left.id == node.id
        if p.type == "init_declarator":
            d = p.child_by_field_name("declarator")
            return d is not None and d.id == node.id
        if p.type == "binary_expression":
            op = p.child_by_field_name("operator")
            left = p.child_by_field_name("left")
            return (op is not None and SafetyFilter._expr_text(op) == "="
                    and left is not None and left.id == node.id)
        return False

    def _lifetime_scan(self, func_code: str, free_line: int, sink_name: str,
                       freed_expr: str):
        parser = _ts_parser()
        if parser is None:
            return "?"
        try:
            root = parser.parse(func_code.encode()).root_node
        except Exception:
            return "?"
        live = {self._norm_expr(freed_expr)}
        if not live - {""}:
            return "?"
        parent = {}
        def find(k):
            parent.setdefault(k, k)
            while parent[k] != k:
                parent[k] = parent[parent[k]]
                k = parent[k]
            return k
        def union(a, b):
            ra, rb = find(a), find(b)
            if ra != rb:
                parent[rb] = ra
        free_arg = None
        free_pos = None
        events = []
        edges = []

        def _conditional_context(node):
            p = node.parent
            while p is not None and p.type not in ("function_definition",):
                if p.type in ("if_statement", "for_statement", "while_statement",
                              "do_statement", "switch_statement", "case_statement",
                              "conditional_expression", "labeled_statement"):
                    return True
                if p.type == "binary_expression" and any(
                        c.type in ("&&", "||") for c in p.children):
                    return True
                p = p.parent
            return False

        for n in self._tree_walk(root):
            line = n.start_point[0] + 1
            col = n.start_point[1]
            if n.type in ("assignment_expression", "binary_expression",
                          "init_declarator"):
                lhs = rhs = None
                is_plain = True
                if n.type == "binary_expression":
                    op = n.child_by_field_name("operator")
                    if op is not None and self._expr_text(op) == "=":
                        lhs = n.child_by_field_name("left")
                        rhs = n.child_by_field_name("right")
                    else:
                        is_plain = False
                elif n.type == "init_declarator":
                    lhs = n.child_by_field_name("declarator")
                    rhs = n.child_by_field_name("value")
                else:
                    op = next((c for c in n.children if not c.is_named), None)
                    is_plain = op is None or self._expr_text(op) == "="
                    lhs = n.child_by_field_name("left")
                    rhs = n.child_by_field_name("right")
                if lhs is not None and rhs is not None:
                    wname = (self._decl_name(lhs)
                             if n.type == "init_declarator"
                             else self._norm_expr(self._expr_text(lhs)))
                    events.append((line, 1, col, "write", wname, rhs,
                                   _conditional_context(n)))
                    if is_plain:
                        edges.append((line, col, lhs, rhs, n.type))
            if n.type == "call_expression" and line == free_line and free_arg is None:
                fn = n.child_by_field_name("function")
                if fn is not None and self._expr_text(fn) == sink_name:
                    args = n.child_by_field_name("arguments")
                    if args is not None and args.named_children:
                        free_arg = next(
                            (a for a in args.named_children
                             if self._norm_expr(self._expr_text(a)) ==
                             self._norm_expr(freed_expr)),
                            args.named_children[0])
                        free_pos = (line, col)
            if n.type in ("identifier", "field_expression",
                          "subscript_expression", "pointer_expression"):
                if n.type == "pointer_expression":
                    op = n.child_by_field_name("operator")
                    if op is None or self._expr_text(op) != "*":
                        continue
                if self._is_bare_rebind(n):
                    continue
                if self._inside_sizeof(n):
                    continue
                if line == free_line and self._inside_call(n, sink_name):
                    continue
                events.append((line, 0, col, "read", n, None, False))
        if free_arg is not None and free_pos is not None:
            for line, col, lhs, rhs, typ in edges:
                if (line, col) >= free_pos:
                    continue
                if typ == "init_declarator":
                    name = self._decl_name(lhs)
                    lk = {self._norm_expr(name)} if name else set()
                else:
                    lk = self._alias_keys(lhs)
                rk = self._alias_keys(rhs)
                for a in lk:
                    for b in rk:
                        union(a, b)
            fkeys = self._alias_keys(free_arg)
            if fkeys:
                roots = {find(k) for k in fkeys}
                for k in list(parent):
                    if find(k) in roots:
                        live.add(k)
                live.update(fkeys)
        events.sort(key=lambda e: (e[0], e[1], e[2]))
        for line, _, _, kind, node, rhs, conditional in events:
            if kind == "read":
                if line < free_line:
                    continue
                if self._norm_expr(self._expr_text(node)) in live:
                    return f"read at L{line}: {self._expr_text(node).strip()[:44]}"
            else:
                name = node if isinstance(node, str) else \
                    self._norm_expr(self._expr_text(node))
                if not name:
                    continue
                if self._aliases_ptr(rhs, live):
                    live.add(name)
                elif line >= free_line and not conditional:
                    live.discard(name)
        return None

    def _check_lifetime_safety(self, ev: Evidence, func_code: str) -> str:
        suspicious = ev.sink.suspicious_arg
        if not suspicious:
            return ""
        sink_id = getattr(ev.sink, "matched_sink", "") or ev.sink.sink_name
        if sink_id in ALLOC_SINK_NAMES:
            return ""
        hit = self._lifetime_scan(func_code, ev.sink.sink_line,
                                  ev.sink.sink_name, suspicious)
        if hit == "?" or hit is not None:
            return ""
        return (f"L2: freed object `{suspicious[:40]}` not read after "
                f"L{ev.sink.sink_line} in this function")


    def filter_temporal(self, evidences: List[Evidence],
                        temporal_reports: Dict[int, object]) -> Tuple[List[Evidence], dict]:
        kept = []
        removed = {}

        for ev in evidences:
            if ev.category != "lifetime_violation":
                kept.append(ev)
                continue

            treport = report_for_sink(temporal_reports, ev.sink.sink_name,
                                      ev.sink.sink_line, ev.sink.raw_text)
            reason = self._check_temporal_safety(treport)
            if reason:
                self._route_removal(
                    sink_key(ev.sink.sink_name, ev.sink.sink_line,
                             ev.sink.raw_text),
                    reason, removed)
            else:
                kept.append(ev)

        return kept, removed

    def filter_div_zero(self, reports: List[Dict]) -> Tuple[List[Dict], List[Dict]]:
        kept = []
        removed = []
        for r in reports:
            if r.get("protected"):
                removed.append(r)
            else:
                kept.append(r)
        return kept, removed

    def _check_temporal_safety(self, treport) -> str:
        if treport is None:
            return ""

        sink_canon = getattr(treport, "canonical_name", "") or treport.sink_name
        if treport.has_df_signal and sink_canon != "realloc":
            for f in treport.second_frees:
                if f.get("same_def_as_sink") and not f.get("intermediate_reassignment"):
                    return (f"T1: Direct Double-Free — second free at L{f['line']} "
                            f"traces to same allocation as first free at L{treport.sink_line}, "
                            f"no intermediate reassignment")

        if treport.has_uaf_signal and sink_canon != "realloc":
            for u in treport.uses_after_sink:
                if u.get("same_def_as_sink") and not u.get("has_reassignment"):
                    use_type = u.get("use_type", "use")
                    return (f"T2: Direct Use-After-Free — {use_type} at L{u['line']} "
                            f"traces to same allocation as free at L{treport.sink_line}, "
                            f"no intermediate reassignment")

        for f in treport.second_frees:
            if not f.get("same_def_as_sink") and f.get("intermediate_reassignment"):
                return (f"T3: Verified safe — second free at L{f['line']} "
                        f"has different definition source and confirmed reassignment")

        all_safe = all(
            not u.get("same_def_as_sink") and u.get("has_reassignment")
            for u in treport.uses_after_sink
        )
        if treport.uses_after_sink and all_safe:
            return (f"T4: Verified safe — all {len(treport.uses_after_sink)} uses after free "
                    f"have different definition sources with confirmed reassignment")

        return ""


    def _check_deref_safety(self, ev: Evidence) -> str:
        raw = ev.sink.raw_text.strip()

        if raw.startswith("&"):
            return "D1: address-of operation, not a dereference"

        return ""


    def _check_input_safety(self, ev: Evidence) -> str:
        suspicious = ev.sink.suspicious_arg
        if not suspicious:
            return ""

        if suspicious.startswith('"') or suspicious.startswith("'"):
            return "I1: command is a string literal, not attacker-controllable"

        return ""
