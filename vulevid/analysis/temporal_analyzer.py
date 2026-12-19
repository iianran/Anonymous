import sys
from typing import List, Dict, Optional, Set
from dataclasses import dataclass, field

try:
    from tree_sitter import Language, Parser
    import tree_sitter_cpp
    _LANG = Language(tree_sitter_cpp.language())
    _PARSER = Parser(_LANG)
except Exception:
    _LANG = None
    _PARSER = None

from analysis.evidence_collector import Evidence
from code_facts import atlas_graph
from security_rules.repository import (RULES_PATH, allocator_apis,
                                       deallocator_apis)
from analysis.semantic.ast import (callee_name as _callee_name, compact as _compact,
                                   parse_snippet as _parse_snippet,
                                   walk_nodes as _walk_ast)

_PARSE_CACHE: Dict[str, object] = {}

try:
    _ALLOC_APIS = allocator_apis()
    _DEALLOC_APIS = deallocator_apis()
except Exception as _e:
    print(f"[temporal] rule library unreadable ({type(_e).__name__}: {_e})",
          file=sys.stderr)
    _ALLOC_APIS, _DEALLOC_APIS = {}, {}


def _parse(func_code: str):
    if _PARSER is None:
        return None
    if func_code not in _PARSE_CACHE:
        if len(_PARSE_CACHE) >= 2:
            _PARSE_CACHE.clear()
        _PARSE_CACHE[func_code] = _PARSER.parse(func_code.encode()).root_node
    return _PARSE_CACHE[func_code]


def _norm(text: str) -> str:
    return text.replace(" ", "")






def _lhs_root_name(node) -> str:
    if node is None:
        return ""
    t = node.type
    if t == "identifier":
        return node.text.decode("utf-8", "replace")
    if t in ("pointer_declarator", "reference_declarator",
             "init_declarator", "parenthesized_declarator",
             "array_declarator"):
        d = node.child_by_field_name("declarator")
        if d is None:
            kids = [c for c in node.named_children if c.type != "comment"]
            d = kids[0] if kids else None
        return _lhs_root_name(d)
    if t == "field_expression":
        return _lhs_root_name(node.child_by_field_name("argument"))
    if t == "subscript_expression":
        return _lhs_root_name(node.child_by_field_name("argument"))
    if t in ("pointer_expression", "unary_expression"):
        arg = node.child_by_field_name("argument")
        if arg is None:
            kids = [c for c in node.named_children if c.type != "comment"]
            arg = kids[0] if kids else None
        return _lhs_root_name(arg)
    return ""


def _expr_alloc_call(node) -> bool:
    if node is None:
        return False
    t = node.type
    if t == "new_expression":
        return True
    if t == "call_expression":
        return _callee_name(node.child_by_field_name("function")) in _ALLOC_APIS
    if t == "cast_expression":
        return _expr_alloc_call(node.child_by_field_name("value"))
    if t == "parenthesized_expression":
        kids = [c for c in node.named_children if c.type != "comment"]
        return _expr_alloc_call(kids[0]) if kids else False
    return False


def _has_alloc_call(code: str) -> bool:
    root = _parse_snippet(code)
    if root is None:
        return False
    for n in _walk_ast(root):
        if n.type == "new_expression" or \
                (n.type == "call_expression"
                 and _callee_name(n.child_by_field_name("function")) in _ALLOC_APIS):
            return True
    return False


def _line_binds_alloc(line: str, ptr_root: str) -> bool:
    root = _parse_snippet(line)
    if root is None:
        return False
    for n in _walk_ast(root):
        if n.type == "assignment_expression":
            lhs = n.child_by_field_name("left")
            rhs = n.child_by_field_name("right")
        elif n.type == "init_declarator":
            lhs = n.child_by_field_name("declarator")
            rhs = n.child_by_field_name("value")
        else:
            continue
        if _lhs_root_name(lhs) == ptr_root and _expr_alloc_call(rhs):
            return True
    return False


def _lhs_whole_match(lhs, root: str) -> bool:
    if lhs is None:
        return False
    if lhs.type == "identifier":
        return lhs.text.decode() == root
    if lhs.type == "field_expression":
        return _norm(lhs.text.decode()) == _norm(root)
    return False


def _real_assign_index(text: str):
    for i, ch in enumerate(text):
        if ch != "=":
            continue
        if i + 1 < len(text) and text[i + 1] == "=":
            continue
        if i and text[i - 1] in "!<=>":
            if i >= 2 and text[i - 2] in "<>":
                return i - 2
            continue
        if i and text[i - 1] in "+-*/%&|^":
            return i - 1
        return i
    return None


def _has_real_assign_op(text: str) -> bool:
    return _real_assign_index(text) is not None


def _decl_var(node):
    while node is not None and node.type in (
            "pointer_declarator", "init_declarator", "identifier"):
        if node.type == "identifier":
            return node.text.decode()
        node = node.named_children[0] if node.named_children else None
    return None


def _lhs_text_whole_match(lhs: str, root: str, decl_ok: bool) -> bool:
    t = lhs.strip()
    if not t.endswith(root):
        return False
    pre = t[:-len(root)].rstrip()
    if not pre:
        return True
    if pre[-1] not in "* \t":
        return False
    toks = pre.replace("*", " * ").split()
    if not all(w == "*" or w.isidentifier() for w in toks):
        return False
    return decl_ok and any(w != "*" for w in toks)


def _label_defines(code: str, root: str, decl_ok: bool = False) -> bool:
    txt = code.strip()
    if not txt or not root:
        return False
    if _PARSER is not None:
        try:
            tree = _PARSER.parse((txt + ";").encode()).root_node
            if not tree.has_error:
                hit = False

                def _w(n):
                    nonlocal hit
                    t = n.type
                    if t == "assignment_expression" or \
                            (decl_ok and t == "init_declarator"):
                        kids = n.named_children
                        if t == "init_declarator":
                            var = _decl_var(kids[0]) if kids else None
                            if var == root:
                                hit = True
                        elif kids and _lhs_whole_match(kids[0], root):
                            hit = True
                    for c in n.named_children:
                        _w(c)
                _w(tree)
                return hit
        except Exception:
            pass
    idx = _real_assign_index(txt)
    if idx is None:
        return False
    return _lhs_text_whole_match(txt[:idx], root, decl_ok)


def _root_var_ast(expr: str):
    if _PARSER is None or not expr or not expr.strip():
        return None
    try:
        tree = _PARSER.parse((expr.strip() + ";").encode()).root_node
        n = None
        for c in tree.named_children:
            if c.type in ("expression_statement", "declaration"):
                n = c
                break
        if n is None:
            n = tree

        def _base(x):
            t = x.type
            if t == "cast_expression":
                return x.child_by_field_name("value")
            if t in ("field_expression", "subscript_expression",
                     "pointer_expression", "unary_expression"):
                c2 = x.child_by_field_name("argument")
                return c2 if c2 is not None else \
                    (x.named_children[0] if x.named_children else None)
            if t == "call_expression":
                return x.child_by_field_name("function")
            if t == "parenthesized_expression":
                inner = [y for y in x.named_children if y.type != "comment"]
                return inner[0] if len(inner) == 1 else None
            return x.named_children[0] if x.named_children else None

        while n is not None:
            nxt = _base(n)
            if nxt is None:
                break
            n = nxt
        if n is not None and n.type == "identifier":
            return n.text.decode()
        return None
    except Exception:
        return None


def _derive_dealloc_sinks(rules_path=None) -> Set[str]:
    try:
        return set(deallocator_apis(rules_path or RULES_PATH))
    except Exception as e:
        print(f"[temporal] rule library unreadable ({type(e).__name__}: {e})",
              file=sys.stderr)
        return set()


@dataclass
class TemporalReport:
    sink_line: int
    sink_name: str
    ptr_name: str
    ptr_root: str
    canonical_name: str = ""

    alloc_site: Optional[Dict] = None

    sink_def_node: Optional[int] = None

    uses_after_sink: List[Dict] = field(default_factory=list)
    has_uaf_signal: bool = False

    second_frees: List[Dict] = field(default_factory=list)
    has_df_signal: bool = False

    leak_paths: List[Dict] = field(default_factory=list)
    has_leak_signal: bool = False

    aliases: List[Dict] = field(default_factory=list)

    forward_paths: List[List[int]] = field(default_factory=list)


    summary: str = ""


class TemporalAnalyzer:
    DEALLOC_SINKS = _derive_dealloc_sinks()

    @classmethod
    def _is_realloc_with_reassign(cls, code: str, ptr_root: str,
                                  api_name: str = "") -> bool:
        root = _parse_snippet(code)
        if root is None:
            return False
        entry = _DEALLOC_APIS.get(api_name) or {}
        ptr_pos = (entry.get("key_args") or {}).get("ptr_arg", 0)
        for n in _walk_ast(root):
            if n.type != "assignment_expression":
                continue
            op = next((c.text for c in n.children if not c.is_named), b"")
            if op != b"=":
                continue
            lhs = n.child_by_field_name("left")
            rhs = n.child_by_field_name("right")
            if _lhs_root_name(lhs) != ptr_root:
                continue
            inner = rhs
            while inner is not None and inner.type in (
                    "parenthesized_expression", "cast_expression"):
                if inner.type == "cast_expression":
                    inner = inner.child_by_field_name("value")
                else:
                    kids = [c for c in inner.named_children
                            if c.type != "comment"]
                    inner = kids[0] if kids else None
            if inner is None or inner.type != "call_expression":
                continue
            if _callee_name(inner.child_by_field_name("function")) != api_name:
                continue
            args = inner.child_by_field_name("arguments")
            arglist = args.named_children if args is not None else []
            if ptr_pos < len(arglist) and _compact(
                    arglist[ptr_pos].text.decode("utf-8", "replace")) == _compact(ptr_root):
                return True
        return False


    def analyze(self, evidence: Evidence, func_code: str,
                cfg: Dict, dfg: Dict) -> Optional[TemporalReport]:
        if evidence.category != "lifetime_violation":
            return None

        sink_base = (getattr(evidence.sink, "matched_sink", "")
                     or evidence.sink.sink_name)
        if sink_base not in self.DEALLOC_SINKS:
            return None

        ptr_name = self._extract_ptr_from_sink(evidence)
        if not ptr_name:
            return None

        ptr_root = self._extract_root_var(ptr_name)

        sink_code = evidence.sink.raw_text
        sink_entry = _DEALLOC_APIS.get(sink_base) or {}
        if "size_arg" in (sink_entry.get("key_args") or {}) and \
                self._is_realloc_with_reassign(sink_code, ptr_root, sink_base):
            return TemporalReport(
                sink_line=evidence.sink.sink_line,
                sink_name=evidence.sink.sink_name,
                ptr_name=ptr_name,
                ptr_root=ptr_root,
                canonical_name=sink_base,
                summary=f"safe: ptr = {sink_base}(ptr, ...) reassign pattern",
            )


        report = TemporalReport(
            sink_line=evidence.sink.sink_line,
            sink_name=evidence.sink.sink_name,
            ptr_name=ptr_name,
            ptr_root=ptr_root,
            canonical_name=sink_base,
        )

        sink_dfg_id = self._find_node_by_line(dfg, evidence.sink.sink_line)
        if sink_dfg_id is not None:
            sink_def = self._trace_single_def(dfg, sink_dfg_id, ptr_root)
            report.sink_def_node = sink_def

        report.alloc_site = self._find_alloc_site(evidence, dfg, func_code, ptr_root)

        report.aliases = self._find_aliases(dfg, func_code, ptr_root, report.sink_def_node)

        report.uses_after_sink = self._find_uses_after_sink(
            cfg, dfg, func_code, evidence.sink.sink_line,
            ptr_root, report.sink_def_node, report.aliases
        )
        report.has_uaf_signal = any(
            u.get("same_def_as_sink") for u in report.uses_after_sink
        )

        report.second_frees = self._find_second_frees(
            cfg, dfg, func_code, evidence.sink.sink_line,
            ptr_root, report.sink_def_node, report.aliases
        )
        report.has_df_signal = any(
            f.get("same_def_as_sink") and not f.get("intermediate_reassignment")
            for f in report.second_frees
        )

        report.forward_paths = self._collect_forward_paths(
            cfg, evidence.sink.sink_line
        )


        report.summary = self._summarize(report)

        return report


    @staticmethod
    def _extract_ptr_from_sink(evidence: Evidence) -> Optional[str]:
        suspicious = evidence.sink.suspicious_arg
        if not suspicious or suspicious.startswith("(implicit"):
            args = evidence.sink.sink_args
            if args:
                suspicious = args[0]
            else:
                return None
        return suspicious.strip()

    @staticmethod
    def _extract_root_var(expr: str) -> str:
        _r = _root_var_ast(expr)
        if _r is not None:
            return _r
        if not expr:
            return ""
        expr = expr.strip().lstrip("*&(").strip()
        if "->" in expr:
            return expr.split("->")[0].strip()
        if "." in expr:
            return expr.split(".")[0].strip()
        if "[" in expr:
            return expr.split("[")[0].strip()
        return expr.strip()


    def _find_alloc_site(self, evidence: Evidence, dfg: Dict,
                          func_code: str, ptr_root: str) -> Optional[Dict]:
        sink_line = evidence.sink.sink_line
        dfg_id = self._find_node_by_line(dfg, sink_line)
        if dfg_id is None:
            return None

        sources = self._trace_dfg_sources(dfg, dfg_id, max_depth=8)
        for src_label in sources:
            src_line = self._extract_line(src_label)
            src_code = self._extract_code(src_label)
            if _has_alloc_call(src_code):
                return {
                    "line": src_line,
                    "code": src_code.strip()[:120],
                    "def_node": self._find_node_by_line(dfg, src_line),
                }

        lines = func_code.split("\n")
        for i in range(max(0, sink_line - 30), sink_line):
            line = lines[i].strip()
            if _line_binds_alloc(line, ptr_root):
                return {"line": i + 1, "code": line[:120], "def_node": None}

        return None

    def _find_aliases(self, dfg: Dict, func_code: str,
                       ptr_root: str, sink_def: Optional[int]) -> List[Dict]:
        if sink_def is None:
            return []

        aliases = []

        def _rhs_has_root(n) -> bool:
            if n.type == "identifier":
                return n.text.decode() == ptr_root
            if n.type == "field_expression":
                t = _norm(n.text.decode())
                r = _norm(ptr_root)
                return t == r or t.startswith(r + "->") or t.startswith(r + ".")
            return any(_rhs_has_root(c) for c in n.named_children)

        cands = []

        def collect(n):
            if n.type in ("assignment_expression", "init_declarator"):
                kids = n.named_children
                if len(kids) >= 2:
                    lhs = kids[0]
                    var = lhs.text.decode() if lhs.type == "identifier" \
                        else _decl_var(lhs)
                    if var and var != ptr_root and _rhs_has_root(kids[-1]):
                        cands.append((n.start_point[0], var,
                                      n.text.decode()[:120]))
            for c in n.named_children:
                collect(c)

        _troot = _parse(func_code)
        if _troot is not None:
            collect(_troot)

        for line0, var_name, code_txt in cands:
            alias_dfn = self._find_node_by_line(dfg, line0 + 1)
            if alias_dfn is not None:
                alias_sources = self._trace_dfg_sources(dfg, alias_dfn, max_depth=3)
                for src in alias_sources:
                    if ptr_root in src:
                        aliases.append({
                            "name": var_name,
                            "line": line0 + 1,
                            "def_node": alias_dfn,
                            "code": code_txt,
                        })
                        break

        seen = set()
        unique = []
        for a in aliases:
            if a["name"] not in seen:
                seen.add(a["name"])
                unique.append(a)
        return unique


    def _find_uses_after_sink(self, cfg: Dict, dfg: Dict, func_code: str,
                               sink_line: int, ptr_root: str,
                               sink_def: Optional[int],
                               aliases: List[Dict]) -> List[Dict]:
        sink_cfg_id = self._find_node_by_line(cfg, sink_line)
        if sink_cfg_id is None:
            return []

        adj = self._build_cfg_forward_adjacency(cfg)

        tracked_names = {ptr_root}
        for a in aliases:
            tracked_names.add(a["name"])

        visited = set()
        queue = [sink_cfg_id]
        uses = []

        while queue and len(uses) < 20:
            node_id = queue.pop(0)
            if node_id in visited:
                continue
            visited.add(node_id)

            label = self._get_node_label(cfg, node_id)
            node_line = self._extract_line(label)

            if node_id != sink_cfg_id and node_line > sink_line:
                code = self._extract_code(label)
                for name in tracked_names:
                    if self._is_ptr_use(code, name):
                        dfg_id = self._find_node_by_line(dfg, node_line)
                        use_def = None
                        if dfg_id is not None:
                            use_def = self._trace_single_def(dfg, dfg_id, name)

                        same_def = (sink_def is not None and use_def is not None
                                    and sink_def == use_def)

                        if not same_def and sink_def is not None and use_def is not None:
                            ult_sink = self._trace_ultimate_def(dfg, sink_def)
                            ult_use = self._trace_ultimate_def(dfg, use_def)
                            same_def = (ult_sink == ult_use)

                        has_reassign = self._has_reassignment_between(
                            dfg, func_code, ptr_root, sink_line, node_line
                        )

                        uses.append({
                            "line": node_line,
                            "code": code.strip()[:120],
                            "matched_name": name,
                            "def_node": use_def,
                            "same_def_as_sink": same_def and not has_reassign,
                            "has_reassignment": has_reassign,
                            "use_type": self._classify_use(code, name),
                        })
                        break

            for neighbor in adj.get(node_id, []):
                if neighbor not in visited:
                    queue.append(neighbor)

        return uses

    @staticmethod
    def _is_declarator_name(n) -> bool:
        p = n.parent
        while p is not None:
            t = p.type
            if t in ("init_declarator", "function_declarator"):
                d = p.child_by_field_name("declarator")
                return d is not None and d.start_byte <= n.start_byte \
                    and n.end_byte <= d.end_byte
            if t in ("pointer_declarator", "array_declarator",
                     "reference_declarator", "parenthesized_declarator"):
                d = p.child_by_field_name("declarator")
                if d is None:
                    kids = [c for c in p.named_children if c.type != "comment"]
                    d = kids[0] if kids else None
                if d is not None and d.start_byte <= n.start_byte \
                        and n.end_byte <= d.end_byte:
                    p = p.parent
                    continue
                return False
            if t == "declaration":
                return True
            if t == "parameter_declaration":
                return True
            if t.endswith("_statement") or t.endswith("_expression") \
                    or t == "compound_statement":
                return False
            p = p.parent
        return False

    @staticmethod
    def _is_plain_reassignment(n) -> bool:
        p = n.parent
        while p is not None and p.type == "parenthesized_expression":
            p = p.parent
        if p is None or p.type != "assignment_expression":
            return False
        op = next((c for c in p.children if not c.is_named), None)
        if op is None or op.text != b"=":
            return False
        left = p.child_by_field_name("left")
        return left is not None and left.start_byte <= n.start_byte \
            and n.end_byte <= left.end_byte

    def _is_ptr_use(self, code: str, name: str) -> bool:
        root = _parse_snippet(code)
        if root is None:
            return False
        for n in _walk_ast(root):
            if n.type != "identifier" or \
                    n.text.decode("utf-8", "replace") != name:
                continue
            if self._is_declarator_name(n) or self._is_plain_reassignment(n):
                continue
            return True
        return False

    @staticmethod
    def _classify_use(code: str, name: str) -> str:
        root = _parse_snippet(code)
        if root is None:
            return "other_use"
        found = set()
        for n in _walk_ast(root):
            if n.type != "identifier" or \
                    n.text.decode("utf-8", "replace") != name:
                continue
            p = n.parent
            if p is not None and p.type == "pointer_expression":
                op = p.child_by_field_name("operator")
                arg = p.child_by_field_name("argument")
                if op is not None and op.text == b"*" and arg is not None \
                        and arg.start_byte <= n.start_byte \
                        and n.end_byte <= arg.end_byte:
                    found.add("dereference")
            if p is not None and p.type == "subscript_expression":
                arg = p.child_by_field_name("argument")
                if arg is not None and arg.start_byte <= n.start_byte \
                        and n.end_byte <= arg.end_byte:
                    found.add("subscript")
            if p is not None and p.type == "field_expression":
                arg = p.child_by_field_name("argument")
                op = p.child_by_field_name("operator")
                if arg is not None and op is not None and op.text == b"->" \
                        and arg.start_byte <= n.start_byte \
                        and n.end_byte <= arg.end_byte:
                    found.add("field_access")
            anc = p
            while anc is not None and anc.type not in (
                    "function_definition", "translation_unit"):
                if anc.type == "if_statement":
                    found.add("comparison")
                if anc.type == "return_statement":
                    found.add("returned")
                if anc.type == "delete_expression":
                    found.add("deallocation")
                if anc.type == "call_expression":
                    if _callee_name(anc.child_by_field_name("function")) \
                            in _DEALLOC_APIS:
                        found.add("deallocation")
                anc = anc.parent
        for cat in ("dereference", "subscript", "field_access",
                    "comparison", "returned", "deallocation"):
            if cat in found:
                return cat
        return "other_use"


    def _find_second_frees(self, cfg: Dict, dfg: Dict, func_code: str,
                            sink_line: int, ptr_root: str,
                            sink_def: Optional[int],
                            aliases: List[Dict]) -> List[Dict]:
        sink_cfg_id = self._find_node_by_line(cfg, sink_line)
        if sink_cfg_id is None:
            return []

        adj = self._build_cfg_forward_adjacency(cfg)
        tracked_names = {ptr_root}
        for a in aliases:
            tracked_names.add(a["name"])

        visited = set()
        queue = [sink_cfg_id]
        second_frees = []

        while queue and len(second_frees) < 10:
            node_id = queue.pop(0)
            if node_id in visited:
                continue
            visited.add(node_id)

            label = self._get_node_label(cfg, node_id)
            node_line = self._extract_line(label)
            code = self._extract_code(label)

            if node_id != sink_cfg_id and node_line > sink_line:
                for name in tracked_names:
                    if self._is_deallocation(code, name):
                        dfg_id = self._find_node_by_line(dfg, node_line)
                        free_def = None
                        if dfg_id is not None:
                            free_def = self._trace_single_def(dfg, dfg_id, name)

                        same_def = (sink_def is not None and free_def is not None
                                    and sink_def == free_def)

                        if not same_def and sink_def is not None and free_def is not None:
                            ult_sink = self._trace_ultimate_def(dfg, sink_def)
                            ult_free = self._trace_ultimate_def(dfg, free_def)
                            same_def = (ult_sink == ult_free)

                        has_reassign = self._has_reassignment_between(
                            dfg, func_code, ptr_root, sink_line, node_line
                        )

                        second_frees.append({
                            "line": node_line,
                            "code": code.strip()[:120],
                            "matched_name": name,
                            "def_node": free_def,
                            "same_def_as_sink": same_def,
                            "intermediate_reassignment": has_reassign,
                        })
                        break

            for neighbor in adj.get(node_id, []):
                if neighbor not in visited:
                    queue.append(neighbor)

        return second_frees

    @staticmethod
    def _is_deallocation(code: str, name: str) -> bool:
        root = _parse_snippet(code)
        if root is None:
            return False
        target = _compact(name)
        for n in _walk_ast(root):
            if n.type == "delete_expression":
                args = [c for c in n.named_children if c.type != "comment"]
                if args and _compact(
                        args[-1].text.decode("utf-8", "replace")) == target:
                    return True
            elif n.type == "call_expression":
                callee = _callee_name(n.child_by_field_name("function"))
                entry = _DEALLOC_APIS.get(callee)
                if entry is None:
                    continue
                ptr_pos = (entry.get("key_args") or {}).get("ptr_arg", 0)
                args = n.child_by_field_name("arguments")
                arglist = args.named_children if args is not None else []
                if ptr_pos < len(arglist) and _compact(
                        arglist[ptr_pos].text.decode("utf-8", "replace")) == target:
                    return True
        return False


    def _collect_forward_paths(self, cfg: Dict, sink_line: int) -> List[List[int]]:
        sink_id = self._find_node_by_line(cfg, sink_line)
        if sink_id is None:
            return []

        adj = self._build_cfg_forward_adjacency(cfg)

        exit_ids = set()
        for node in cfg.get("nodes", []):
            label = node.get("label", "")
            if "return" in label.lower() or "}" in label:
                if label.strip().startswith(str(self._extract_line(label)) + "_"):
                    code = self._extract_code(label)
                    if "return" in code or code.strip() == "}":
                        exit_ids.add(node["id"])

        paths = []
        queue = [(sink_id, [sink_id])]
        seen_nodes = 0
        MAX_NODES = 2000
        if not exit_ids:
            exit_ids = set(n for n in adj if not adj.get(n))
        while queue and len(paths) < 5 and seen_nodes < MAX_NODES:
            node, path = queue.pop(0)
            seen_nodes += 1
            if node in exit_ids:
                paths.append(path)
                continue
            has_successor = False
            for neighbor in adj.get(node, []):
                if neighbor not in path:
                    has_successor = True
                    queue.append((neighbor, path + [neighbor]))
            if not has_successor and len(path) > 1:
                paths.append(path)

        return paths


    def _summarize(self, report: TemporalReport) -> str:
        parts = []

        if report.has_uaf_signal:
            uaf_count = sum(1 for u in report.uses_after_sink if u.get("same_def_as_sink"))
            parts.append(f"⚠️ UAF signal: {uaf_count} use(s) after free with same definition source")

        if report.has_df_signal:
            df_count = sum(1 for f in report.second_frees
                          if f.get("same_def_as_sink") and not f.get("intermediate_reassignment"))
            parts.append(f"⚠️ Double-Free signal: {df_count} second free(s) with same definition source")

        if not parts:
            if report.uses_after_sink:
                safe_uses = len(report.uses_after_sink)
                parts.append(f"No UAF/DF signal — {safe_uses} use(s) after sink but different definition source (reassigned)")
            elif report.alloc_site and not report.forward_paths:
                parts.append("Pointer allocated and freed, no further uses found in function")
            else:
                parts.append("No temporal vulnerability signal detected")


        if report.aliases:
            alias_names = [a["name"] for a in report.aliases]
            parts.append(f"Aliases: {alias_names}")

        return " | ".join(parts)


    def _build_cfg_forward_adjacency(self, cfg: Dict) -> Dict[int, List[int]]:
        adj = {}
        for edge in cfg.get("links", []):
            if edge.get("edge_type") == "CFG_edge":
                src = edge["source"]
                tgt = edge["target"]
                if src not in adj:
                    adj[src] = []
                adj[src].append(tgt)
        return adj

    def _has_reassignment_between(self, dfg: Dict, func_code: str,
                                    ptr_root: str, from_line: int,
                                    to_line: int) -> bool:
        dfg_id = self._find_node_by_line(dfg, to_line)
        if dfg_id is None:
            return self._text_scan_reassignment(func_code, ptr_root, from_line, to_line)

        def_node = self._trace_single_def(dfg, dfg_id, ptr_root)
        if def_node is not None:
            def_label = self._get_node_label(dfg, def_node)
            def_line = self._extract_line(def_label)
            if def_line > from_line and "free" not in def_label:
                def_code = self._extract_code(def_label)
                if _label_defines(def_code, ptr_root):
                    return True

        return self._text_scan_reassignment(func_code, ptr_root, from_line, to_line)

    @staticmethod
    def _text_scan_reassignment(func_code: str, ptr_root: str,
                                  from_line: int, to_line: int) -> bool:
        def walk(n):
            if n.type == "assignment_expression" and \
                    from_line <= n.start_point[0] < to_line:
                kids = n.named_children
                if kids and _lhs_whole_match(kids[0], ptr_root):
                    return True
            return any(walk(c) for c in n.named_children)
        _troot = _parse(func_code)
        if _troot is None:
            return False
        return walk(_troot)

    def _trace_single_def(self, dfg: Dict, node_id: int, var_name: str) -> Optional[int]:
        incoming = atlas_graph.comesfrom_index(dfg)

        visited = set()
        queue = [(node_id, 0)]
        best_def = None

        while queue and not best_def:
            current, depth = queue.pop(0)
            if current in visited or depth > 8:
                continue
            visited.add(current)

            if current in incoming:
                for src, used_def in incoming[current]:
                    if used_def == var_name or not used_def:
                        src_label = self._get_node_label(dfg, src)
                        src_code = self._extract_code(src_label)
                        if _label_defines(src_code, var_name, decl_ok=True):
                            return src
                        if src not in visited:
                            queue.append((src, depth + 1))

        return None

    def _trace_ultimate_def(self, dfg: Dict, def_node: int,
                             max_depth: int = 5) -> int:
        current = def_node
        visited = set()
        incoming = atlas_graph.comesfrom_index(dfg)

        for _ in range(max_depth):
            if current in visited:
                break
            visited.add(current)

            label = self._get_node_label(dfg, current)
            code = self._extract_code(label)

            if _has_alloc_call(code):
                return current

            if current in incoming:
                for src, used_def in incoming[current]:
                    if used_def and used_def in code:
                        current = src
                        break
                else:
                    break
            else:
                break

        return current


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

    def _trace_dfg_sources(self, dfg: Dict, start_id: int, max_depth: int = 5) -> List[str]:
        return atlas_graph.trace_dfg_sources(dfg, start_id, max_depth)
