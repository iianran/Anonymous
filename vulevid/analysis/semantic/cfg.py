from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple


PREPROC_CONDS = ("preproc_ifdef", "preproc_if", "preproc_elif")
PREPROC_CONTAINERS = ("preproc_ifdef_in_else", "preproc_else", "preproc_call")
_DIRECTIVE_FIELDS = ("name", "value", "condition", "path",
                     "argument", "arguments", "parameters")


def named_children(n):
    if n is None:
        return []
    return [c for c in n.named_children if c.type != "comment"]


def is_cfg_stmt(n) -> bool:
    t = n.type
    if t == "comment":
        return False
    return (t.endswith("_statement") or t == "declaration"
            or t == "ERROR" or t in PREPROC_CONDS)


def expand_seq(kids):
    out = []
    for c in kids:
        t = c.type
        if t in PREPROC_CONDS:
            out.append(c)
        elif t in PREPROC_CONTAINERS:
            out.extend(expand_seq(c.named_children))
        elif is_cfg_stmt(c):
            out.append(c)
    return out


def condition_expr(cond):
    n = cond
    while n is not None and n.type in ("condition_clause",
                                       "parenthesized_expression"):
        kids = named_children(n)
        if len(kids) != 1:
            break
        n = kids[0]
    return n


def else_body(alt):
    if alt is None:
        return None
    if alt.type == "else_clause":
        kids = named_children(alt)
        return kids[0] if kids else None
    return alt


def node_key(n):
    return (n.start_byte, n.end_byte, n.type)


def _node_key(n):
    return (n.type, n.start_byte, n.end_byte)


def _same_node(a, b) -> bool:
    return a is not None and b is not None and _node_key(a) == _node_key(b)


def _preproc_alt(n):
    return next((c for c in n.named_children
                 if c.type in ("preproc_elif", "preproc_else")), None)


def _cases_depend_on_it(n) -> bool:
    p = n.parent
    if p is None or p.type != "compound_statement" or p.parent is None \
            or p.parent.type != "switch_statement":
        return False
    stack = [n]
    while stack:
        x = stack.pop()
        if x.type == "case_statement":
            return True
        stack.extend(x.children)
    return False


@dataclass
class CFGEdge:
    src: int
    dst: int
    cond: Optional[Tuple[Any, bool]] = None


@dataclass
class CFGNode:
    id: int
    kind: str
    ast: Any = None
    phase: str = ""


class CFG:
    def __init__(self):
        self.nodes: Dict[int, CFGNode] = {}
        self.out: Dict[int, List[CFGEdge]] = {}
        self.in_edges: Dict[int, List[CFGEdge]] = {}
        self.entry: Optional[int] = None
        self.exit: Optional[int] = None
        self.ok = True
        self.root = None
        self.entry_of: Dict[tuple, int] = {}
        self.key_of: Dict[int, tuple] = {}
        self.span: List[Optional[Tuple[int, int]]] = [None]
        self.succ: List[List[int]] = [[]]
        self.if_anchor: Dict[tuple, Dict[str, Optional[int]]] = {}
        self.loop_anchor: Dict[tuple, Dict[str, Optional[int]]] = {}
        self.preproc_anchor: Dict[tuple, Optional[int]] = {}
        self.label_nodes: Dict[str, int] = {}
        self._dom: List[int] = []
        self._reach_cache: Dict[int, frozenset] = {}
        self._lead_cache: Dict[int, frozenset] = {}

    def new_node(self, kind: str, ast=None, phase: str = "") -> int:
        nid = len(self.nodes) + 1
        self.nodes[nid] = CFGNode(nid, kind, ast, phase)
        self.out[nid] = []
        self.in_edges[nid] = []
        self.span.append(None)
        self.succ.append([])
        return nid

    def add_edge(self, src: Optional[int], dst: Optional[int], cond=None):
        if src is None or dst is None:
            return None
        edge = CFGEdge(src, dst, cond)
        self.out[src].append(edge)
        self.in_edges[dst].append(edge)
        self.succ[src].append(dst)
        return edge

    def register(self, nid: int, ast) -> None:
        key = node_key(ast)
        self.entry_of.setdefault(key, nid)
        self.key_of[nid] = key
        self.span[nid] = (ast.start_point[0] + 1, ast.end_point[0] + 1)

    def successors(self, nid: int):
        return [e.dst for e in self.out.get(nid, ())]

    def predecessors(self, nid: int):
        return [e.src for e in self.in_edges.get(nid, ())]

    def finalize(self):
        n = len(self.nodes) + 1
        preds = [[] for _ in range(n)]
        for u, edges in self.out.items():
            for e in edges:
                preds[e.dst].append(u)
        full = (1 << n) - 1
        dom = [0] * n
        for v in range(n):
            if v != self.entry and preds[v]:
                dom[v] = full
        if self.entry is not None:
            dom[self.entry] = 1 << self.entry
        changed = True
        while changed:
            changed = False
            for v in range(n):
                if v == self.entry or not preds[v]:
                    continue
                new = full
                for p in preds[v]:
                    new &= dom[p]
                new |= 1 << v
                if new != dom[v]:
                    dom[v] = new
                    changed = True
        self._dom = dom

    def scope(self, anchor_nid):
        if anchor_nid is None or anchor_nid >= len(self._dom):
            return frozenset(), None
        memo = getattr(self, "_scope_memo", None)
        if memo is None:
            memo = {}
            self._scope_memo = memo
        if anchor_nid in memo:
            return memo[anchor_nid]
        abit = 1 << anchor_nid
        lines = set()
        for v, d in enumerate(self._dom):
            if d & abit:
                sp = self.span[v] if v < len(self.span) else None
                if sp:
                    lines.update(range(sp[0], sp[1] + 1))
        out = (frozenset(lines), (max(lines) if lines else None))
        memo[anchor_nid] = out
        return out

    def stmt_at(self, row: int):
        m = getattr(self, "_stmt_rows", None)
        if m is None:
            m = {}

            def w(n, in_stmt):
                t = n.type
                is_stmt = (t.endswith("_statement") or t == "declaration") \
                    and t != "compound_statement"
                if is_stmt and not in_stmt:
                    r = n.start_point[0] + 1
                    if r not in m:
                        m[r] = n
                nxt = (in_stmt or is_stmt) and t != "compound_statement"
                for c in n.children:
                    w(c, nxt)
            if self.root is not None:
                w(self.root, False)
            self._stmt_rows = m
        return m.get(row)

    def dominates_row(self, fact_row: int, target_row: int) -> bool:
        if not self.ok:
            return False
        stmt = self.stmt_at(fact_row)
        if stmt is None:
            return False
        nid = self.entry_of.get(node_key(stmt))
        if nid is None:
            return False
        lines, _ = self.scope(nid)
        return target_row in lines

    def reaches(self, src_row: int, target_row: int) -> bool:
        if not self.ok:
            return True
        cached = self._reach_cache
        if src_row in cached:
            return target_row in cached[src_row]
        stmt = self.stmt_at(src_row)
        if stmt is None:
            cached[src_row] = frozenset()
            return False
        nid = self.entry_of.get(node_key(stmt))
        if nid is None:
            cached[src_row] = frozenset()
            return False
        seen = {nid}
        q = [nid]
        lines = set()
        while q:
            v = q.pop()
            sp = self.span[v] if v < len(self.span) else None
            if sp:
                lines.update(range(sp[0], sp[1] + 1))
            for u in self.succ[v]:
                if u not in seen:
                    seen.add(u)
                    q.append(u)
        cached[src_row] = frozenset(lines)
        return target_row in lines

    def leading_to(self, target: int) -> frozenset:
        cached = self._lead_cache
        if target in cached:
            return cached[target]
        preds = getattr(self, "_preds_cache", None)
        if preds is None:
            preds = [[] for _ in self.succ]
            for u, vs in enumerate(self.succ):
                for v in vs:
                    if v < len(preds):
                        preds[v].append(u)
            self._preds_cache = preds
        seen, stack = set(), [target]
        while stack:
            v = stack.pop()
            if v in seen:
                continue
            seen.add(v)
            stack.extend(preds[v])
        cached[target] = frozenset(seen)
        return cached[target]


class CFGBuilder:
    def __init__(self, root, cfg=None):
        self.root = root
        self.cfg = cfg if cfg is not None else CFG()
        self.cfg.root = root
        self.labels: Dict[str, int] = {}
        self.gotos: List[Tuple[int, str]] = []
        self.break_stack: List[int] = []
        self.continue_stack: List[int] = []

    def _new(self, kind, ast=None, phase="", register=False):
        nid = self.cfg.new_node(kind, ast, phase)
        if register and ast is not None:
            self.cfg.register(nid, ast)
        return nid

    def build(self):
        cfg = self.cfg
        start = self._new("start")
        cfg.entry = start
        exit_id = self._new("exit")
        cfg.exit = exit_id
        n = self.root
        if n is not None and n.type == "translation_unit":
            fds = [c for c in n.named_children
                   if c.type == "function_definition"]
            n = fds[0] if fds else None
        body = None
        if n is not None:
            if n.type == "function_definition":
                body = n.child_by_field_name("body")
            elif n.type == "compound_statement":
                body = n
        if body is None or body.type != "compound_statement":
            items = expand_seq(self.root.named_children) \
                if self.root is not None else []
            if items:
                cfg.ok = False
                tail = self._build_seq(items, start, None)
                if tail is not None:
                    cfg.add_edge(tail, exit_id)
            else:
                cfg.ok = False
                cfg.add_edge(start, exit_id)
            self._resolve_gotos()
            cfg.finalize()
            return cfg
        tail = self.build_stmt(body, start, None)
        if tail is not None:
            cfg.add_edge(tail, exit_id)
        self._resolve_gotos()
        cfg.finalize()
        return cfg

    def _resolve_gotos(self):
        for src, label in self.gotos:
            tgt = self.labels.get(label)
            if tgt is None:
                self.cfg.ok = False
                continue
            self.cfg.add_edge(src, tgt)

    def _preproc_items(self, n):
        alt = _preproc_alt(n)
        items = []
        for i, c in enumerate(n.children):
            if n.field_name_for_child(i) in _DIRECTIVE_FIELDS:
                continue
            if _same_node(c, alt):
                continue
            if c.type in ("preproc_elif", "preproc_else"):
                continue
            if is_cfg_stmt(c):
                items.append(c)
        return items, alt

    def _build_seq(self, kids, pred, edge_cond=None):
        cur = pred
        cond = edge_cond
        for c in kids:
            cur = self.build_stmt(c, cur, cond)
            cond = None
        return cur

    def _build_preproc_cond(self, n, pred, after):
        if _cases_depend_on_it(n):
            self.cfg.ok = False
        pc = self._new("preproc_cond", n, register=True)
        self.cfg.preproc_anchor[node_key(n)] = after
        self.cfg.add_edge(pred, pc)
        items, alt = self._preproc_items(n)
        tail = self._build_seq(items, pc, None)
        if tail is not None:
            self.cfg.add_edge(tail, after)
        if alt is None:
            self.cfg.add_edge(pc, after)
        elif alt.type == "preproc_elif":
            self._build_preproc_cond(alt, pc, after)
        else:
            tail2 = self._build_seq(expand_seq(alt.named_children), pc, None)
            if tail2 is not None:
                self.cfg.add_edge(tail2, after)
        return pc

    def build_stmt(self, n, pred, edge_cond=None):
        if n is None:
            return pred
        t = n.type
        if t == "compound_statement":
            node = self._new("join", n, register=True)
            self.cfg.add_edge(pred, node, edge_cond)
            return self._build_seq(expand_seq(n.named_children), node, None)
        if t == "translation_unit":
            return self._build_seq(expand_seq(n.named_children), pred, edge_cond)
        if t == "else_clause":
            return self._build_seq(expand_seq(n.named_children), pred, edge_cond)
        if t in PREPROC_CONTAINERS:
            return self._build_seq(expand_seq(n.named_children), pred, edge_cond)
        if t == "ERROR":
            node = self._new("join", n, register=True)
            self.cfg.add_edge(pred, node, edge_cond)
            return self._build_seq(expand_seq(n.named_children), node, None)
        if t in PREPROC_CONDS:
            after = self._new("join")
            self._build_preproc_cond(n, pred, after)
            return after
        if t == "if_statement":
            cnode = self._new("if_cond", n, register=True)
            self.cfg.add_edge(pred, cnode, edge_cond)
            join = self._new("join")
            ce = condition_expr(n.child_by_field_name("condition"))
            c_true = (ce, True) if ce is not None else None
            c_false = (ce, False) if ce is not None else None
            then = n.child_by_field_name("consequence")
            eb = else_body(n.child_by_field_name("alternative"))
            then_anchor = self._new("join") if then is not None else None
            else_anchor = self._new("join") if eb is not None else None
            self.cfg.if_anchor[node_key(n)] = {
                "then": then_anchor, "else": else_anchor, "exit": join}
            if then is not None and then_anchor is not None:
                self.cfg.add_edge(cnode, then_anchor, c_true)
                te = self.build_stmt(then, then_anchor, None)
                if te is not None:
                    self.cfg.add_edge(te, join)
            if eb is not None and else_anchor is not None:
                self.cfg.add_edge(cnode, else_anchor, c_false)
                ee = self.build_stmt(eb, else_anchor, None)
                if ee is not None:
                    self.cfg.add_edge(ee, join)
            else:
                self.cfg.add_edge(cnode, join, c_false)
            return join
        if t in ("while_statement", "for_statement"):
            if t == "while_statement":
                cnode = self._new("while_cond", n, register=True)
                self.cfg.add_edge(pred, cnode, edge_cond)
                after = self._new("join")
                ce = condition_expr(n.child_by_field_name("condition"))
                update_target = cnode
            else:
                init = n.child_by_field_name("initializer")
                entry_pred = pred
                entry_cond = edge_cond
                if init is not None:
                    inode = self._new("for_init", n)
                    self.cfg.add_edge(pred, inode, entry_cond)
                    entry_pred = inode
                    entry_cond = None
                cnode = self._new("for_cond", n, register=True)
                self.cfg.add_edge(entry_pred, cnode, entry_cond)
                after = self._new("join")
                ce = condition_expr(n.child_by_field_name("condition"))
                upd = n.child_by_field_name("update")
                if upd is not None:
                    unode = self._new("for_update", n)
                    self.cfg.add_edge(unode, cnode)
                    update_target = unode
                else:
                    update_target = cnode
            body = n.child_by_field_name("body")
            body_anchor = self._new("join") if body is not None else None
            self.cfg.loop_anchor[node_key(n)] = {
                "body": body_anchor, "exit": after}
            c_true = (ce, True) if ce is not None else None
            c_false = (ce, False) if ce is not None else None
            self.break_stack.append(after)
            self.continue_stack.append(update_target)
            if body is not None and body_anchor is not None:
                self.cfg.add_edge(cnode, body_anchor, c_true)
                be = self.build_stmt(body, body_anchor, None)
                if be is not None:
                    self.cfg.add_edge(be, update_target)
            self.continue_stack.pop()
            self.break_stack.pop()
            self.cfg.add_edge(cnode, after, c_false)
            return after
        if t == "do_statement":
            body_start = self._new("join")
            self.cfg.add_edge(pred, body_start, edge_cond)
            after = self._new("join")
            cnode = self._new("do_cond", n, register=True)
            body = n.child_by_field_name("body")
            body_anchor = self._new("join") if body is not None else None
            self.cfg.loop_anchor[node_key(n)] = {
                "body": body_anchor, "exit": after}
            self.break_stack.append(after)
            self.continue_stack.append(cnode)
            if body is not None and body_anchor is not None:
                self.cfg.add_edge(body_start, body_anchor)
                be = self.build_stmt(body, body_anchor, None)
                if be is not None:
                    self.cfg.add_edge(be, cnode)
            else:
                self.cfg.add_edge(body_start, cnode)
            self.continue_stack.pop()
            self.break_stack.pop()
            ce = condition_expr(n.child_by_field_name("condition"))
            c_true = (ce, True) if ce is not None else None
            c_false = (ce, False) if ce is not None else None
            if body_anchor is not None:
                self.cfg.add_edge(cnode, body_anchor, c_true)
            else:
                self.cfg.add_edge(cnode, body_start, c_true)
            self.cfg.add_edge(cnode, after, c_false)
            return after
        if t == "switch_statement":
            sw = self._new("switch_cond", n, register=True)
            self.cfg.add_edge(pred, sw, edge_cond)
            after = self._new("top", n, phase="switch join")
            self.cfg.loop_anchor[node_key(n)] = {"body": None, "exit": after}
            self.break_stack.append(after)
            body = n.child_by_field_name("body")
            items = expand_seq(body.named_children) if body is not None else []
            pre = [c for c in items if c.type != "case_statement"]
            cases = [c for c in items if c.type == "case_statement"]
            tail = self._build_seq(pre, sw, None)
            prev_tail = tail if tail is not None else sw
            if not cases:
                self.cfg.add_edge(prev_tail, after)
            for idx, c in enumerate(cases):
                node = self._new("join", c, register=True)
                self.cfg.add_edge(sw, node)
                if idx > 0 and prev_tail is not None:
                    self.cfg.add_edge(prev_tail, node)
                elif idx == 0 and tail is not None:
                    self.cfg.add_edge(tail, node)
                ctail = self._build_seq(expand_seq(c.named_children), node, None)
                prev_tail = ctail
            if cases and prev_tail is not None:
                self.cfg.add_edge(prev_tail, after)
            self.break_stack.pop()
            return after
        if t == "for_range_loop":
            header = self._new("range_for", n, phase="range-for loop header",
                               register=True)
            self.cfg.add_edge(pred, header, edge_cond)
            after = self._new("top", n, phase="range-for exit")
            self.break_stack.append(after)
            self.continue_stack.append(header)
            body = n.child_by_field_name("body")
            if body is not None:
                body_anchor = self._new("join")
                self.cfg.add_edge(header, body_anchor)
                be = self.build_stmt(body, body_anchor, None)
                if be is not None:
                    self.cfg.add_edge(be, header)
            self.continue_stack.pop()
            self.break_stack.pop()
            self.cfg.add_edge(header, after)
            return after
        if t == "try_statement":
            return self._build_seq(expand_seq(n.named_children), pred, edge_cond)
        if t in ("catch_clause", "finally_clause"):
            return self._build_seq(expand_seq(n.named_children), pred, edge_cond)
        if t == "labeled_statement":
            lnode = self._new("label", n, phase="goto label entry", register=True)
            self.cfg.add_edge(pred, lnode, edge_cond)
            kids = named_children(n)
            lbl = next((c for c in kids if c.type == "statement_identifier"),
                       None)
            if lbl is not None:
                name = lbl.text.decode("utf-8", "replace")
                self.labels[name] = lnode
                self.cfg.label_nodes[name] = lnode
            inner = kids[-1] if kids else None
            if inner is not None and inner is not lbl:
                return self.build_stmt(inner, lnode, None)
            return lnode
        if t == "case_statement":
            node = self._new("join", n, register=True)
            self.cfg.add_edge(pred, node, edge_cond)
            return self._build_seq(expand_seq(n.named_children), node, None)
        if t == "return_statement":
            node = self._new("stmt", n, register=True)
            self.cfg.add_edge(pred, node, edge_cond)
            return None
        if t in ("break_statement", "continue_statement", "goto_statement"):
            node = self._new("stmt", n, register=True)
            self.cfg.add_edge(pred, node, edge_cond)
            if t == "break_statement":
                if self.break_stack:
                    self.cfg.add_edge(node, self.break_stack[-1])
                else:
                    self.cfg.ok = False
            elif t == "continue_statement":
                if self.continue_stack:
                    self.cfg.add_edge(node, self.continue_stack[-1])
                else:
                    self.cfg.ok = False
            else:
                lbl = next((c for c in named_children(n)
                            if c.type == "statement_identifier"), None)
                if lbl is not None:
                    self.gotos.append(
                        (node, lbl.text.decode("utf-8", "replace")))
                else:
                    self.cfg.ok = False
            return None
        node = self._new("stmt", n, register=True)
        self.cfg.add_edge(pred, node, edge_cond)
        return node


class FlowGraph(CFG):

    def __init__(self, root):
        super().__init__()
        self.root = root
        CFGBuilder(root, self).build()


def build_cfg(root) -> CFG:
    return CFGBuilder(root).build()
