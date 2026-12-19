import re
from typing import List, Dict, Optional, Set, Tuple
from dataclasses import dataclass, field

from analysis.evidence_collector import Evidence
from code_facts import c_facts
from code_facts.line_layout import brace_depth, enclosing_chains, chain_prefix
from code_facts.cond_facts import op_of, leaves, NEGATE
from code_facts import atlas_graph
from analysis.guard_model import (_FlowGraph, _NoFlowGraph, _exit_kinds, _PREPROC_CONDS,
                                  _PREPROC_CONTAINERS, _key as _flow_key)
from analysis.semantic.ast import callee_name as _callee_name
from security_rules.repository import copy_apis


_RELATIONAL = ("<", "<=", ">", ">=", "==", "!=")
_NEGATION = dict(NEGATE, **{"==": "!=", "!=": "=="})


def _plain_text(text: str) -> str:
    return "".join(text.split())


def _unparenthesized(text: str) -> str:
    t = text.strip()
    while t.startswith("(") and t.endswith(")"):
        depth, whole = 0, True
        for i, ch in enumerate(t):
            depth += (ch == "(") - (ch == ")")
            if depth == 0 and i < len(t) - 1:
                whole = False
                break
        if not whole:
            break
        t = t[1:-1].strip()
    return t


def _operand_text(node) -> str:
    while node is not None and node.type in ("parenthesized_expression", "cast_expression"):
        inner = [c for c in node.named_children if c.type != "type_descriptor"]
        if len(inner) != 1:
            break
        node = inner[0]
    return "" if node is None else _plain_text(node.text.decode("utf-8", "replace"))


def _binds(operand: str, used: str) -> bool:
    return bool(operand) and (operand == used or used.startswith(operand + "->")
                              or used.startswith(operand + "."))


def _bound_direction(op: str, side: str) -> str:
    if op in ("==", "!="):
        return "equality"
    upper = (op in ("<", "<=")) == (side == "left")
    return "upper_bound" if upper else "lower_bound"


@dataclass
class GuardInfo:
    line: int
    condition_text: str
    branch_to_sink: str
    dominates_sink: bool
    guard_vars: List[str]
    comparison_op: str
    threshold: Optional[str]
    direction: str
    failure_action: str
    failure_line: Optional[int]
    is_same_var_as_sink: bool
    expression_risk: str
    is_df_connected: bool = False
    df_connect_source: str = ""
    relates_to_arg: Optional[int] = None


def sink_key(sink_name: str, sink_line: int, raw_text: str = "") -> str:
    base = f"{sink_name}@{sink_line}"
    t = "".join((raw_text or "").split())[:48]
    return f"{base}:{t}" if t else base


def report_for_sink(reports: dict, sink_name: str, sink_line: int,
                    raw_text: str = ""):
    if not reports:
        return None
    r = reports.get(sink_key(sink_name, sink_line, raw_text))
    if r is not None:
        return r
    r = reports.get(f"{sink_name}@{sink_line}")
    if r is not None:
        return r
    if all(isinstance(k, int) for k in reports):
        return reports.get(sink_line)
    return None


def reports_at_line(reports: dict, sink_line: int) -> list:
    return [g for g in (reports or {}).values()
            if getattr(g, "sink_line", None) == sink_line]


_BLOCK_PARENTS = ("compound_statement", "translation_unit", "else_clause",
                  "case_statement", "if_statement", "while_statement",
                  "do_statement", "for_statement") + _PREPROC_CONDS + _PREPROC_CONTAINERS
_CONDITION_STATEMENTS = ("if_statement", "while_statement", "for_statement")


def _statement_of(node):
    while node is not None:
        parent = node.parent
        if parent is None or parent.type in _BLOCK_PARENTS:
            if node.type.endswith("_statement") or node.type == "declaration":
                return node
            return None
        node = parent
    return None


def _encloses(outer, inner) -> bool:
    return outer is not None and inner is not None and \
        outer.start_byte <= inner.start_byte and inner.end_byte <= outer.end_byte


def _tests_the_sink(node, byte: int) -> bool:
    fields = ("condition", "initializer", "update") \
        if node.type == "for_statement" else ("condition",)
    return any(part.start_byte <= byte < part.end_byte
               for part in (node.child_by_field_name(f) for f in fields)
               if part is not None)


@dataclass
class GuardReport:
    sink_line: int
    sink_name: str
    sink_category: str
    sink_suspicious_arg: Optional[str]
    guards: List[GuardInfo] = field(default_factory=list)
    guards_check_sink_var: int = 0
    guards_df_connected: int = 0
    all_paths_guarded: bool = False
    flow_known: bool = True
    missing_guard_type: str = ""
    negative_size_note: str = ""
    missing_validation_note: str = ""
    summary: str = ""


class GuardAnalyzer:
    def __init__(self):
        self._flows = {}
        try:
            from tree_sitter import Language, Parser
            import tree_sitter_cpp
            self._ts_lang = Language(tree_sitter_cpp.language())
            self._ts_parser = Parser(self._ts_lang)
        except Exception:
            self._ts_parser = None

    def analyze(self, evidence: Evidence, func_code: str,
                cfg: Dict, dfg: Dict) -> GuardReport:
        report = GuardReport(
            sink_line=evidence.sink.sink_line,
            sink_name=evidence.sink.sink_name,
            sink_category=evidence.category,
            sink_suspicious_arg=evidence.sink.suspicious_arg,
        )

        tree_root = self._ts_parser.parse(func_code.encode()).root_node \
            if (func_code and self._ts_parser is not None) else None
        found = self._find_guards(evidence, func_code, tree_root)
        report.flow_known = found["flow_known"]
        guards = [g for g in found["guards"]
                  if not self._is_own_evaluation_guard(g, evidence, tree_root)]

        same_line_guard = self._find_same_line_guard(cfg, evidence, func_code,
                                                     tree_root)
        if same_line_guard:
            guards.append(same_line_guard)

        fg = self._flow_of(func_code, tree_root)[0] if tree_root is not None else None
        for g_raw in guards:
            gi = self._analyze_guard(g_raw, evidence, fg, tree_root)
            if gi:
                report.guards.append(gi)
                if gi.is_same_var_as_sink:
                    report.guards_check_sink_var += 1
                if gi.is_df_connected:
                    report.guards_df_connected += 1

        self._dfg_connect_guards(report, evidence, dfg)

        report.all_paths_guarded = any(g.dominates_sink for g in report.guards)

        report.missing_guard_type = self._diagnose_missing_guard(report, evidence)

        report.negative_size_note = self._negative_size_note(evidence, func_code)

        report.missing_validation_note = self._missing_validation_note(
            evidence, func_code)


        report.summary = self._summarize(report)

        return report


    def _is_own_evaluation_guard(self, g_raw: Dict, evidence,
                                 tree_root=None) -> bool:
        if g_raw.get("same_line"):
            return False
        if tree_root is None:
            return False
        if_stmt = self._if_stmt_covering_line(
            tree_root, self._extract_line(g_raw["label"]))
        if if_stmt is None:
            return False
        cond = if_stmt.child_by_field_name("condition")
        if cond is None:
            return False
        if not (cond.start_point[0] <= evidence.sink.sink_line - 1
                <= cond.end_point[0]):
            return False
        ckids = cond.named_children
        cond_expr = ckids[0] if len(ckids) == 1 else cond
        e = (evidence.sink.raw_text or "").strip()
        return bool(e) and self._locate_in_condition(
            cond_expr, evidence.sink.sink_line, e) is not None

    def _flow_of(self, func_code: str, tree_root):
        cached = self._flows.get(func_code)
        if cached is None:
            try:
                fg = _FlowGraph(tree_root)
            except RecursionError:
                fg = _NoFlowGraph()
            lines, starts, off = func_code.split("\n"), [], 0
            for part in lines:
                starts.append(off)
                off += len(part.encode()) + 1
            cached = (fg, lines, starts,
                      [n for n in c_facts.walk_nodes(tree_root)
                       if n.type in _CONDITION_STATEMENTS])
            if len(self._flows) >= 4:
                self._flows.clear()
            self._flows[func_code] = cached
        return cached

    def _find_guards(self, evidence: Evidence, func_code: str, tree_root) -> Dict:
        none = {"guards": [], "flow_known": False}
        if tree_root is None:
            return none
        fg, lines, starts, conditions = self._flow_of(func_code, tree_root)
        if not fg.ok or not 0 < evidence.sink.sink_line <= len(starts):
            return none
        byte = self._sink_byte(evidence.sink, lines, starts)
        stmt = self._statement_at(tree_root, byte)
        s_id = fg.entry_of.get(_flow_key(stmt)) if stmt is not None else None
        if s_id is None or not (fg._dom[s_id] >> fg.entry) & 1:
            return none
        leading = fg.leading_to(s_id)
        guards = []
        for node in reversed(conditions):
            if len(guards) >= 10:
                break
            g_id = fg.entry_of.get(_flow_key(node))
            if g_id is None or _tests_the_sink(node, byte):
                continue
            dominates = bool((fg._dom[s_id] >> g_id) & 1)
            if not dominates and g_id not in leading:
                continue
            branch = self._branch_to(fg, node, g_id, stmt, leading) \
                if dominates else None
            guards.append({
                "node": node,
                "label": f"{node.start_point[0] + 1}_ "
                         f"{node.text.decode('utf-8', 'replace')[:80]}",
                "line": node.start_point[0] + 1,
                "branch_to_sink": branch or "",
                "decisive": bool(branch),
            })
        return {"guards": guards, "flow_known": True}

    @staticmethod
    def _sink_byte(sink, lines, starts) -> int:
        row = sink.sink_line - 1
        raw = (sink.raw_text or "").strip().split("\n")[0].strip()
        col = lines[row].find(raw) if raw else -1
        return starts[row] + (len(lines[row][:col].encode()) if col >= 0 else 0)

    @staticmethod
    def _statement_at(tree_root, byte: int):
        node = tree_root
        while True:
            inner = next((c for c in node.children
                          if c.start_byte <= byte < c.end_byte), None)
            if inner is None:
                break
            node = inner
        return _statement_of(node)

    @staticmethod
    def _branch_to(fg, node, g_id, stmt, leading) -> Optional[str]:
        if node.type == "if_statement":
            anchors = fg.if_anchor.get(_flow_key(node)) or {}
            consequence = node.child_by_field_name("consequence")
            alt = node.child_by_field_name("alternative")
            if _encloses(consequence, stmt):
                return "TRUE"
            if _encloses(alt, stmt):
                return "FALSE"
            through_then = anchors.get("then") in leading
            if alt is None:
                return None if through_then else "FALSE"
            through_else = anchors.get("else") in leading
            if through_then == through_else:
                return None
            return "TRUE" if through_then else "FALSE"
        if _encloses(node.child_by_field_name("body"), stmt):
            return "TRUE"
        leave = fg.loop_anchor.get(_flow_key(node)) or {}
        leave = leave.get("exit")
        if node.child_by_field_name("condition") is None or leave is None:
            return None
        left_at = [u for u, vs in enumerate(fg.succ) if leave in vs]
        return "FALSE" if left_at == [g_id] else None

    def _find_same_line_guard(self, cfg: Dict, evidence,
                              func_code: str = "",
                              tree_root=None) -> Optional[Dict]:
        suspicious = evidence.sink.suspicious_arg
        if not suspicious or suspicious.startswith("(implicit"):
            return None
        if tree_root is None and (not func_code or self._ts_parser is None):
            return None
        sink_line = evidence.sink.sink_line
        sink_id = self._find_node_by_line(cfg or {}, sink_line)
        label = self._get_node_label(cfg or {}, sink_id) if sink_id is not None else ""

        if tree_root is None:
            tree_root = self._ts_parser.parse(func_code.encode()).root_node
        if_stmt = self._if_stmt_covering_line(tree_root, sink_line)
        if if_stmt is None:
            return None
        cond = if_stmt.child_by_field_name("condition")
        ckids = cond.named_children if cond is not None else []
        cond_expr = ckids[0] if len(ckids) == 1 else cond
        if cond_expr is None:
            return None
        sink_node = self._locate_in_condition(cond_expr, sink_line, suspicious)
        if sink_node is None:
            return None
        sink_root = self._extract_root_var(suspicious.strip())
        if not sink_root:
            return None

        def _key(n):
            return (n.start_byte, n.end_byte, n.type)
        preconds = []
        n = sink_node
        while n is not None and _key(n) != _key(cond_expr):
            par = n.parent
            if par is not None and par.type == "binary_expression" and \
                    op_of(par) == "&&":
                pkids = par.named_children
                if pkids and _key(pkids[-1]) == _key(n):
                    preconds.append(pkids[0])
            n = par
        for pre in preconds:
            if self._implies_root_truthy(pre, sink_root):
                return self._build_same_line_guard(label, if_stmt)
        return None

    def _if_stmt_covering_line(self, node, sink_line: int):
        if node is None:
            return None
        if node.type == "if_statement":
            cond = node.child_by_field_name("condition")
            if cond is not None and \
                    cond.start_point[0] <= sink_line - 1 <= cond.end_point[0]:
                return node
        for c in node.named_children:
            r = self._if_stmt_covering_line(c, sink_line)
            if r is not None:
                return r
        return None

    def _locate_in_condition(self, cond_expr, sink_line: int, suspicious: str):
        want = suspicious.strip().replace(" ", "")

        def walk(n):
            if n.start_point[0] == sink_line - 1 and \
                    n.text.decode(errors="replace").replace(" ", "") == want:
                return n
            for c in n.named_children:
                r = walk(c)
                if r is not None:
                    return r
            return None
        return walk(cond_expr)

    def _implies_root_truthy(self, n, root: str) -> bool:
        if n is None:
            return False
        t = n.type
        if t == "parenthesized_expression":
            kids = n.named_children
            return len(kids) == 1 and self._implies_root_truthy(kids[0], root)
        if t == "call_expression":
            fn = n.child_by_field_name("function")
            if fn is not None and fn.text.decode() in (
                    "likely", "unlikely", "__builtin_expect"):
                args = n.child_by_field_name("arguments")
                first = args.named_children[0] if args is not None \
                    and args.named_children else None
                return self._implies_root_truthy(first, root)
            return False
        if t == "identifier":
            return n.text.decode() == root
        if t == "binary_expression":
            op = op_of(n)
            kids = n.named_children
            if op == "&&":
                return any(self._implies_root_truthy(c, root) for c in kids)
            if op == "!=" and len(kids) == 2:
                a, b = kids
                if a.type == "identifier" and a.text.decode() == root:
                    return self._is_nullish(b)
                if b.type == "identifier" and b.text.decode() == root:
                    return self._is_nullish(a)
        return False

    @staticmethod
    def _is_nullish(n) -> bool:
        if n is None:
            return False
        if n.type == "null":
            return True
        if n.type == "number_literal":
            return n.text in (b"0", b"0L", b"0l")
        return n.type == "identifier" and n.text == b"NULL"

    @staticmethod
    def _build_same_line_guard(label: str, if_stmt) -> Dict:
        return {
            "node": if_stmt,
            "label": label,
            "line": if_stmt.start_point[0] + 1,
            "branch_to_sink": "TRUE",
            "same_line": True,
        }

    @staticmethod
    def _walk_children(n):
        return c_facts.walk_nodes(n)

    def _analyze_guard(self, g_raw: Dict, evidence: Evidence, fg, tree_root
                       ) -> Optional[GuardInfo]:
        label = g_raw.get("label") or ""
        node = g_raw.get("node")
        line = g_raw.get("line") or self._extract_line(label)
        code = self._extract_code(label)

        cond = node.child_by_field_name("condition") if node is not None else None
        condition = _unparenthesized(cond.text.decode("utf-8", "replace")) \
            if cond is not None else (self._extract_condition(code) or "")
        if not condition:
            return None

        guard_vars = self._extract_variables(condition)

        if g_raw.get("same_line"):
            return GuardInfo(
                line=line,
                condition_text=condition[:120],
                branch_to_sink="TRUE",
                dominates_sink=True,
                guard_vars=guard_vars,
                comparison_op="other",
                threshold=None,
                direction="equality",
                failure_action="skip_sink",
                failure_line=None,
                is_same_var_as_sink=True,
                expression_risk="safe",
            )

        branch = g_raw.get("branch_to_sink") or ""
        comp_op, direction = \
            self._binding(cond, self._used_expression(evidence.sink), branch) \
            if cond is not None else ("other", "unknown")

        failure_action, failure_line = self._failure_action(g_raw, fg, tree_root)

        return GuardInfo(
            line=line,
            condition_text=condition[:120],
            branch_to_sink=branch,
            dominates_sink=bool(g_raw.get("decisive")),
            guard_vars=guard_vars,
            comparison_op=comp_op,
            threshold=self._extract_threshold(condition),
            direction=direction,
            failure_action=failure_action,
            failure_line=failure_line,
            is_same_var_as_sink=comp_op != "unbound",
            expression_risk=self._check_expression_safety(condition),
            relates_to_arg=self._relates_to_arg(guard_vars, condition,
                                                evidence.sink.sink_args),
        )

    def _used_expression(self, sink) -> str:
        suspicious = (getattr(sink, "suspicious_arg", None) or "").strip()
        if not suspicious or suspicious.startswith("(implicit"):
            return ""
        if suspicious.startswith("*"):
            suspicious = suspicious.lstrip("*")
        return re.sub(r"\[[^\]]*\]$", "", _plain_text(suspicious))

    def _binding(self, cond, used: str, branch: str) -> Tuple[str, str]:
        if not used:
            return "unbound", "unknown"
        bound = []
        for leaf, holds_true in leaves(self._unwrap(cond), branch != "FALSE"):
            op = op_of(leaf)
            operands = [_operand_text(c) for c in leaf.named_children[:2]]
            if op in _RELATIONAL and len(operands) == 2:
                side = "left" if _binds(operands[0], used) \
                    else "right" if _binds(operands[1], used) else ""
                if not side:
                    continue
                bound.append((op, _bound_direction(
                    op if holds_true else _NEGATION[op], side)))
            elif op is None and _binds(_operand_text(leaf), used):
                bound.append(("other", "unknown"))
        if not bound:
            return "unbound", "unknown"
        for want in ("upper_bound", "lower_bound", "equality", "unknown"):
            for op, direction in bound:
                if direction == want:
                    return op, direction
        return bound[0]

    def _relates_to_arg(self, guard_vars: List[str], condition: str,
                        sink_args: List[str]) -> Optional[int]:
        for i, arg in enumerate(sink_args):
            if not arg:
                continue
            root = self._extract_root_var(arg)
            if not root:
                continue
            for gv in guard_vars:
                if gv and (gv == root or
                           gv.startswith((root + "->", root + "."))):
                    return i
        return None

    _EXIT_ACTIONS = (("return_statement", "return"), ("goto_statement", "goto_error"),
                     ("noreturn", "exit"), ("break_statement", "break"),
                     ("continue_statement", "continue"))

    @classmethod
    def _action_of(cls, block) -> Optional[str]:
        kinds = _exit_kinds(block, True)
        if "fall" in kinds:
            return None
        for kind, action in cls._EXIT_ACTIONS:
            if kind in kinds:
                return action
        return None

    @staticmethod
    def _node_by_key(root, key):
        if key is None:
            return None
        node = root
        while node is not None and _flow_key(node) != key:
            node = next((c for c in node.children
                         if c.start_byte <= key[0] < c.end_byte), None)
        return node

    def _failure_action(self, g_raw: Dict, fg, tree_root) -> Tuple[str, Optional[int]]:
        if g_raw.get("same_line"):
            return "skip_sink", None
        node = g_raw.get("node")
        branch = g_raw.get("branch_to_sink") or ""
        if node is None or branch not in ("TRUE", "FALSE"):
            return "unknown", None
        if node.type == "if_statement":
            other = node.child_by_field_name(
                "alternative" if branch == "TRUE" else "consequence")
            if other is not None:
                action = self._action_of(other)
                if action:
                    return action, other.start_point[0] + 1
        elif branch != "TRUE":
            return "unknown", None
        if fg is None or not fg.ok or tree_root is None:
            return "unknown", None
        an = fg.if_anchor.get(_flow_key(node)) or \
            fg.loop_anchor.get(_flow_key(node)) or {}
        v = an.get("exit")
        while v is not None and v not in fg.key_of:
            if v == fg.exit:
                return "return", None
            if len(fg.succ[v]) != 1:
                return "unknown", None
            v = fg.succ[v][0]
        if v is None:
            return "unknown", None
        action = self._action_of(self._node_by_key(tree_root, fg.key_of[v]))
        return (action or "fallthrough"), (fg.span[v][0] if action else None)


    def _negative_size_note(self, evidence: Evidence, func_code: str) -> str:
        if evidence.category != "bounds_violation":
            return ""
        size_pos = evidence.sink.suspicious_arg_index
        args = evidence.sink.sink_args or []
        if size_pos is None or size_pos >= len(args):
            return ""
        m = re.match(r'^\s*([A-Z][A-Z0-9_]*|[0-9]+)\s*-\s*([A-Za-z_]\w*)\s*$',
                     args[size_pos])
        if not m:
            return ""
        K, var = m.group(1), m.group(2)
        lines = func_code.split("\n")
        sink_idx = evidence.sink.sink_line - 1

        accum_lines = [i + 1 for i in range(sink_idx)
                       if re.search(r'\b' + var + r'\s*(\+\+|--)|'
                                    r'\b' + var + r'\s*\+=', lines[i])]
        if not accum_lines:
            return ""

        sd, ed = brace_depth(lines)
        chains = enclosing_chains(lines, sd, ed)
        for i in range(sink_idx):
            if re.search(r'\b' + var + r'\s*<\s*' + K + r'\b', lines[i]) \
                    and chain_prefix(chains, i, sink_idx):
                return ""

        tail = ""
        read_accums = self._dest_read_accum_lines(func_code, var)
        if read_accums:
            tail = (f"; moreover `{var}` is advanced by reading the destination "
                    f"(`{var} += strlen-family(... {var} ...)` first at "
                    f"L{read_accums[0]}): once `{var}` reaches {K} the size is 0 "
                    f"and nothing, not even a NUL, is written at that position, "
                    f"so the read has no terminator and can advance `{var}` "
                    f"past {K} — at later sites of this same append sequence "
                    f"the size `{K} - {var}` is then NEGATIVE (as size_t: huge), "
                    f"making those writes unbounded")

        return (f"size `{K} - {var}` may be <= 0: `{var}` has no upper bound "
                f"and is accumulated (first at L{accum_lines[0]}); a negative "
                f"size converts to a huge size_t -> overflow{tail}")

    def _dest_read_accum_lines(self, func_code: str, var: str) -> List[int]:
        if self._ts_parser is None:
            return []
        tree = self._ts_parser.parse(bytes(func_code, "utf8"))
        out: List[int] = []

        def has_ident(node, name: str) -> bool:
            if node.type == "identifier":
                return node.text.decode() == name
            return any(has_ident(c, name) for c in node.children)

        def strlen_reads_var(node) -> bool:
            if node.type == "call_expression":
                fn = node.child_by_field_name("function")
                args = node.child_by_field_name("arguments")
                callee = fn.text.decode().strip().lower().lstrip("_") if fn else ""
                if callee == "strlen" and args and has_ident(args, var):
                    return True
            return any(strlen_reads_var(c) for c in node.children)

        def visit(node) -> None:
            if node.type == "assignment_expression":
                lhs = node.child_by_field_name("left")
                op = node.child_by_field_name("operator")
                rhs = node.child_by_field_name("right")
                if lhs and lhs.type == "identifier" \
                        and lhs.text.decode() == var and op is not None \
                        and op.text == b"+=" and rhs is not None \
                        and strlen_reads_var(rhs):
                    out.append(node.start_point[0] + 1)
                    return
            for c in node.children:
                visit(c)

        visit(tree.root_node)
        return sorted(set(out))

    @staticmethod
    def _first_ident(node) -> str:
        for c in GuardAnalyzer._walk_children(node):
            if c.type == "identifier":
                return c.text.decode()
        return ""

    @staticmethod
    def _decl_name(node) -> str:
        for c in GuardAnalyzer._walk_children(node):
            if c.type == "identifier":
                return c.text.decode()
        return ""

    def _missing_validation_note(self, evidence, func_code: str) -> str:
        if evidence.category != "bounds_violation" or \
                self._ts_parser is None:
            return ""
        tree = self._ts_parser.parse(bytes(func_code, "utf8"))
        root = tree.root_node
        sink_line = evidence.sink.sink_line
        args = evidence.sink.sink_args or []
        sus_idx = evidence.sink.suspicious_arg_index
        try:
            copy_map = copy_apis()
        except Exception:
            copy_map = {}

        local_names, param_names = set(), set()
        for n in GuardAnalyzer._walk_children(root):
            if n.type == "declaration":
                for d in n.named_children:
                    if d.type in ("init_declarator", "declarator",
                                  "pointer_declarator", "array_declarator",
                                  "identifier"):
                        dec = d.child_by_field_name("declarator") \
                            if d.type == "init_declarator" else d
                        if dec is not None:
                            nm = self._decl_name(dec)
                            if nm:
                                local_names.add(nm)
            elif n.type == "parameter_declaration":
                nm = self._decl_name(n)
                if nm:
                    param_names.add(nm)

        for i, arg_text in enumerate(args):
            if i == sus_idx:
                continue
            arg_root = self._extract_root_var(arg_text)
            if not arg_root:
                continue
            for n in GuardAnalyzer._walk_children(root):
                if n.type != "call_expression":
                    continue
                fn = n.child_by_field_name("function")
                callee = _callee_name(fn)
                entry = copy_map.get(callee)
                if entry is None:
                    continue
                a = n.child_by_field_name("arguments")
                arglist = a.named_children if a is not None else []
                ka = entry.get("key_args") or {}
                dst_idx = ka.get("dst_arg", 0)
                src_idx = ka.get("src_arg", 1)
                if max(dst_idx, src_idx) >= len(arglist):
                    continue
                dst, src = arglist[dst_idx], arglist[src_idx]
                if self._first_ident(dst) != arg_root:
                    continue
                src_id = self._first_ident(src)
                if not src_id or src_id in local_names or \
                        src_id in param_names:
                    continue
                if n.start_point[0] + 1 >= sink_line:
                    continue
                return (f"src data `{arg_text[:40]}` is copied from external "
                        f"buffer `{src_id}` (L{n.start_point[0] + 1}) with no "
                        f"validation before this sink — unvalidated "
                        f"external data reaches a name/path consumer")
        return ""


    def _diagnose_missing_guard(self, report: GuardReport,
                                 evidence: Evidence) -> str:
        if not report.guards:
            if not report.flow_known:
                return ("control flow of this function could not be built for the "
                        "sink, so its guards were not assessed")
            if evidence.category == "bounds_violation":
                return "NO checks at all before bounds-sensitive operation"
            elif evidence.category == "lifetime_violation":
                return "NO validity check before deallocation"
            elif evidence.category == "invalid_deref":
                return "NO NULL check before pointer dereference"
            elif evidence.category == "untrusted_input":
                return "NO input sanitization before command execution"
            return "no guards found"

        relevant = [g for g in report.guards if g.is_same_var_as_sink]
        all_dirs = set(g.direction for g in report.guards)

        if evidence.category == "bounds_violation":
            bounds_relevant = [g for g in report.guards
                              if g.is_same_var_as_sink or g.is_df_connected
                              or g.direction in ("upper_bound", "pointer_bound")]
            bounds_dirs = set(g.direction for g in bounds_relevant)

            if "upper_bound" in bounds_dirs or "pointer_bound" in bounds_dirs:
                good = [g for g in bounds_relevant if g.dominates_sink]
                if good:
                    return ("Bounds guard holds on every path to the sink "
                            "(the other branch cannot reach it)")
                bad = [g for g in bounds_relevant
                       if g.direction in ("upper_bound", "pointer_bound")]
                if bad:
                    return "Bounds guard EXISTS but does not cover every path to the sink"

            if "upper_bound" in all_dirs or "pointer_bound" in all_dirs:
                if report.guards_df_connected > 0:
                    return ("Bounds guard DFG-connected to sink variable "
                            "but not directly on same var")
                return (f"Bounds check EXISTS but on DIFFERENT variable "
                        f"({[g.guard_vars[:3] for g in report.guards if g.direction in ('upper_bound','pointer_bound')]}), "
                        f"not on sink arg '{evidence.sink.suspicious_arg[:40]}'")

            return "No bounds check — guards exist but none check size/limit/pointer"

        if evidence.category == "invalid_deref":
            if relevant:
                if not any(g.dominates_sink for g in relevant):
                    return "NULL check exists but does NOT cover all paths"
                return "NULL check appears sufficient"
            else:
                guard_vars = set()
                for g in report.guards:
                    guard_vars.update(g.guard_vars)
                return f"Guards check {guard_vars} but NOT the dereferenced pointer"

        if evidence.category == "lifetime_violation":
            if relevant:
                return "NULL/validity check exists before deallocation"
            return "No check on pointer validity before deallocation"

        if relevant and report.all_paths_guarded:
            return f"{len(relevant)} guard(s) on sink variable, all paths covered"
        elif relevant:
            return f"{len(relevant)} guard(s) on sink variable, but some paths unguarded"
        return f"{len(report.guards)} guard(s) found, relevance unclear"


    def _summarize(self, report: GuardReport) -> str:
        if not report.guards:
            return f"⚠️ {report.missing_guard_type}"

        parts = []
        for g in report.guards:
            match = "✓same var" if g.is_same_var_as_sink else "△diff var"
            parts.append(
                f"line{g.line}: {g.direction} check on {g.guard_vars} "
                f"[{match}, fail→{g.failure_action}, dominate={g.dominates_sink}]"
            )

        summary = f"{len(report.guards)} guard(s): " + "; ".join(parts)
        if report.missing_guard_type:
            summary += f"\n  Issue: {report.missing_guard_type}"
        return summary


    @staticmethod
    def _dfg_var_edge_index(dfg: Dict) -> Dict:
        idx: Dict = {}
        for e in dfg.get("links", []):
            if e.get("dataflow_type") == "comesFrom" and e.get("used_def"):
                idx.setdefault((e["target"], e["used_def"]), set()).add(
                    e["source"])
        return idx

    @staticmethod
    def _dfg_var_sources(idx: Dict, node_id: Optional[int], var: str) -> Set[int]:
        if node_id is None:
            return set()
        return idx.get((node_id, var), set())

    def _is_signature_node(self, dfg: Dict, node_id: int) -> bool:
        for n in dfg.get("nodes", []):
            if n.get("id") == node_id:
                return n.get("type_label") == "function_definition"
        return False

    def _dfg_relation(self, dfg: Dict, guard: GuardInfo, sink_id: Optional[int],
                      sink_var: str, idx: Optional[Dict] = None) -> Tuple[str, str]:
        if not dfg or not dfg.get("links") or sink_id is None:
            return "nodata", "no-dfg-or-sink-node"
        if idx is None:
            idx = self._dfg_var_edge_index(dfg)
        guard_id = self._find_node_by_line(dfg, guard.line)
        if guard_id is None:
            return "nodata", "no-guard-node"

        found_any = False
        for gv in guard.guard_vars:
            if len(gv) <= 1 or gv == sink_var:
                continue
            g_srcs = self._dfg_var_sources(idx, guard_id, gv)
            s_srcs = self._dfg_var_sources(idx, sink_id, sink_var)
            if not g_srcs or not s_srcs:
                continue
            found_any = True
            common = g_srcs & s_srcs
            stmt_common = [n for n in common if not self._is_signature_node(dfg, n)]
            if stmt_common:
                return "flow", f"shared={sorted(stmt_common)}"
            for n in s_srcs:
                if self._dfg_var_sources(idx, n, gv) & g_srcs:
                    return "flow", f"1hop via node {n}"
        if found_any:
            return "none", "diff-sources"
        return "nodata", "no-var-edges"

    def _dfg_connect_guards(self, report: GuardReport, evidence: Evidence,
                             dfg: Dict):
        unmatched = [g for g in report.guards if not g.is_same_var_as_sink]
        if not unmatched:
            return

        suspicious = evidence.sink.suspicious_arg
        if not suspicious or suspicious.startswith("(implicit"):
            return

        suspicious_root = self._extract_root_var(suspicious)
        sink_line = evidence.sink.sink_line
        sink_id = self._find_node_by_line(dfg, sink_line) if dfg else None
        idx = self._dfg_var_edge_index(dfg) if dfg else {}

        for guard in unmatched:
            verdict, detail = self._dfg_relation(dfg, guard, sink_id,
                                                 suspicious_root, idx=idx)
            if verdict == "flow":
                guard.is_df_connected = True
                guard.df_connect_source = "dfg"
                report.guards_df_connected += 1

    def _trace_dfg_sources(self, dfg: Dict, start_id: int, max_depth: int = 5) -> List[str]:
        return atlas_graph.trace_dfg_sources(dfg, start_id, max_depth)

    def _find_node_by_line(self, graph: Dict, line: int, hint: str = "") -> Optional[int]:
        return atlas_graph.find_node_by_line(graph, line, hint)

    def _get_node_label(self, graph: Dict, node_id: int) -> str:
        return atlas_graph.get_node_label(graph, node_id)

    @staticmethod
    def _extract_line(label: str) -> int:
        return atlas_graph.extract_line(label)

    @staticmethod
    def _extract_code(label: str) -> str:
        return atlas_graph.extract_code(label)

    @staticmethod
    def _extract_condition(code: str) -> Optional[str]:
        for prefix in ["if(", "if (", "else if(", "else if ("]:
            if prefix in code:
                start = code.index(prefix) + len(prefix)
                depth = 1
                in_ch = None
                for i, c in enumerate(code[start:], start):
                    if in_ch:
                        if c == in_ch:
                            in_ch = None
                        continue
                    if c in "\"'":
                        in_ch = c
                    elif c == "(":
                        depth += 1
                    elif c == ")":
                        depth -= 1
                        if depth == 0:
                            return code[start:i]
                return code[start:]
        return None

    @staticmethod
    def _extract_root_var(expr: str) -> str:
        ast_root = GuardAnalyzer._parse_expr_fragment(expr)
        if ast_root is not None:
            n = ast_root
            while n is not None:
                nxt = GuardAnalyzer._base_child(n)
                if nxt is None:
                    break
                n = nxt
            if n is not None and n.type == "identifier":
                return n.text.decode()
            return ""
        if not expr:
            return ""
        while True:
            m = re.match(r'^\(\s*[A-Za-z_][A-Za-z_0-9\s]*\)\s*(.+)$', expr)
            if not m:
                break
            expr = m.group(1).strip()
        expr = expr.strip().lstrip("*&(").strip()
        if "->" in expr:
            return expr.split("->")[0].strip()
        if "." in expr:
            return expr.split(".")[0].strip()
        if "[" in expr:
            return expr.split("[")[0].strip()
        return expr.strip()

    _FRAG_PARSER = None

    @staticmethod
    def _parse_expr_fragment(expr: str):
        if not expr or not expr.strip():
            return None
        try:
            if GuardAnalyzer._FRAG_PARSER is None:
                from tree_sitter import Language, Parser
                import tree_sitter_cpp
                GuardAnalyzer._FRAG_PARSER = Parser(
                    Language(tree_sitter_cpp.language()))
            tree = GuardAnalyzer._FRAG_PARSER.parse(
                (expr.strip() + ";").encode()).root_node
            for c in tree.named_children:
                if c.type in ("expression_statement", "declaration",
                              "init_declarator"):
                    return c
            return tree
        except Exception:
            return None

    @staticmethod
    def _base_child(n):
        t = n.type
        if t == "cast_expression":
            return n.child_by_field_name("value")
        if t in ("field_expression", "subscript_expression",
                 "pointer_expression", "unary_expression"):
            c = n.child_by_field_name("argument")
            return c if c is not None else \
                (n.named_children[0] if n.named_children else None)
        if t == "call_expression":
            return n.child_by_field_name("function")
        if t == "parenthesized_expression":
            inner = [c for c in n.named_children if c.type != "comment"]
            return inner[0] if len(inner) == 1 else None
        return n.named_children[0] if n.named_children else None

    @staticmethod
    def _extract_variables(condition: str) -> List[str]:
        if not condition:
            return []
        keywords = {"if", "else", "return", "sizeof", "true", "false", "NULL",
                     "nullptr", "unlikely", "likely"}
        tokens = re.findall(r'\b([a-zA-Z_]\w*)\b', condition)
        return [t for t in tokens if t not in keywords]


    WRAPPER_NODES = ("parenthesized_expression", "condition_clause")

    @classmethod
    def _unwrap(cls, node):
        while node is not None and node.type in cls.WRAPPER_NODES:
            inner = list(node.named_children)
            if len(inner) != 1:
                return node
            node = inner[0]
        return node

    def _node_text(node) -> str:
        try:
            return node.text.decode("utf8", "replace")
        except Exception:
            return ""

    @staticmethod
    def _extract_threshold(condition: str) -> Optional[str]:
        if not condition:
            return None

        masked = condition.replace("->", "\x00")
        for op in ["<=", ">=", "!=", "==", "<", ">"]:
            if op in masked:
                parts = masked.split(op, 1)
                if len(parts) == 2:
                    rhs = parts[1].strip().replace("\x00", "->")
                    while rhs.endswith(")") and rhs.count(")") > rhs.count("("):
                        rhs = rhs[:-1].rstrip()
                    if "&&" in rhs:
                        rhs = rhs.split("&&")[0].strip()
                    if "||" in rhs:
                        rhs = rhs.split("||")[0].strip()
                    if rhs:
                        return rhs[:60]

        nums = re.findall(r'\b(\d+)\b', condition)
        if nums:
            return nums[0]

        if "NULL" in condition or "nullptr" in condition:
            return "NULL"

        return None

    @staticmethod
    def _check_expression_safety(condition: str) -> str:
        risks = []
        if "+" in condition:
            risks.append("addition")
        if "-" in condition:
            risks.append("subtraction")
        if "*" in condition:
            risks.append("multiplication")
        if risks:
            return f"possible overflow in guard: {', '.join(risks)}"
        return "safe"
