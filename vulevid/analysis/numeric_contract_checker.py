import re
from fractions import Fraction
from dataclasses import dataclass
from typing import List, Dict, Optional, Tuple

from tree_sitter import Language, Parser
import tree_sitter_cpp

from code_facts.cond_facts import leaves, NEGATE, MIRROR, top_junctive, op_of
from code_facts.c_facts import c_words, int_literal, has_word
from code_facts import c_facts
from analysis.guard_model import _FlowGraph
from analysis.guard_model import _no_fallthrough as _gm_no_fallthrough
from analysis.semantic.symbols import FunctionModel
from analysis.semantic.ast import callee_name as _callee_name, parse_snippet
try:
    from security_rules.repository import (size_role_positions,
                                           sized_call_positions,
                                           memory_api_roles)
    _SIZE_ROLE_POSITIONS = size_role_positions()
    _READ_SIZE_DEFAULT = sized_call_positions("num-read-size")
    _SNPRINTF_SIZE_DEFAULT = sized_call_positions("num-snprintf-size")
    _API_ROLES = memory_api_roles()
except Exception:
    _SIZE_ROLE_POSITIONS = {}
    _READ_SIZE_DEFAULT = {}
    _SNPRINTF_SIZE_DEFAULT = {}
    _API_ROLES = {}
from code_facts.line_layout import (brace_depth, enclosing_chains, chain_prefix,
                                    join_macro_call, second_arg, if_condition,
                                    BOUNDARY_L, BOUNDARY_R)


def _c_int_literal(txt: str) -> Optional[int]:
    return int_literal(txt)


def _cdiv(x: int, y: int) -> int:
    q = abs(x) // abs(y)
    return q if (x >= 0) == (y >= 0) else -q


def _exact_int_eval(expr_str: str) -> Optional[int]:
    try:
        fsub = re.sub(r"\d+", r"Fraction(\g<0>)", expr_str)
        return int(eval(fsub, {"Fraction": Fraction, "__builtins__": {}}))
    except Exception:
        return None

I32_LO, I32_HI = -(2 ** 31), 2 ** 31 - 1


def _walk_nodes(n):
    return c_facts.walk_nodes(n)


U32_HI = 2 ** 32 - 1
U64_HI = 2 ** 64 - 1
INT64_LO, INT64_HI = -(2 ** 63), 2 ** 63 - 1

ALLOC_SIZES = {}
ALLOC_MULTI = {}

DECL_TYPES = {
    "int": (I32_LO, I32_HI), "unsigned": (0, U32_HI), "unsignedint": (0, U32_HI),
    "uint32_t": (0, U32_HI), "UINT32": (0, U32_HI), "uint16_t": (0, 65535),
    "ushort": (0, 65535), "unsignedshort": (0, 65535), "short": (-32768, 32767),
    "size_t": (0, U64_HI), "ssize_t": (INT64_LO, INT64_HI), "long": (INT64_LO, INT64_HI),
    "unsignedlong": (0, U64_HI), "int64_t": (INT64_LO, INT64_HI),
    "char": (-128, 127), "unsignedchar": (0, 255), "uchar": (0, 255),
}

CONST_MACROS = {"INT_MAX": I32_HI, "INT32_MAX": I32_HI, "UINT_MAX": U32_HI,
                "UINT32_MAX": U32_HI, "INT_MIN": I32_LO, "SIZE_MAX": U64_HI}


@dataclass
class Sink:
    kind: str
    line: int
    expr: str
    node: Optional[object] = None
    result_type: Tuple[int, int] = (I32_LO, I32_HI)
    array: str = ""
    index_key: str = ""
    bound_expr: str = ""
    extra: str = ""
    domain_lo: Optional[int] = None
    factors: tuple = ()


_FRAG_TS_PARSER = None
_FRAG_TS_CACHE: Dict[str, object] = {}


def if_body_stops(func_code: str, line_1based: int) -> bool:
    try:
        global _FRAG_TS_PARSER
        if _FRAG_TS_PARSER is None:
            from tree_sitter import Language, Parser
            import tree_sitter_cpp
            _FRAG_TS_PARSER = Parser(Language(tree_sitter_cpp.language()))
        root = _FRAG_TS_CACHE.get(func_code)
        if root is None:
            if len(_FRAG_TS_CACHE) >= 8:
                _FRAG_TS_CACHE.clear()
            root = _FRAG_TS_PARSER.parse(func_code.encode()).root_node
            _FRAG_TS_CACHE[func_code] = root
        row = line_1based - 1
        stack = [root]
        while stack:
            n = stack.pop(0)
            if n.type == "if_statement" and n.start_point[0] == row:
                cons = n.child_by_field_name("consequence")
                return cons is not None and \
                    NumericContractChecker._no_fallthrough(cons)
            stack.extend(n.named_children)
        return False
    except Exception:
        return False


class NumericContractChecker:
    def __init__(self):
        self.lang = Language(tree_sitter_cpp.language())
        self.parser = Parser(self.lang)
        self._model = None

    def analyze(self, func_code: str) -> List[Dict]:
        self.src = func_code
        self.lines = func_code.split("\n")
        self.sd, self.ed = brace_depth(self.lines)
        self.chains = enclosing_chains(self.lines, self.sd, self.ed)
        root = self.parser.parse(func_code.encode()).root_node
        self._ast_root = root
        self._model = FunctionModel(func_code, parser=self.parser, root=root)
        self.type_facts = self._decl_type_facts()
        self.param_names = getattr(self, 'param_names', set())
        self.fact_cache: Dict[Tuple[int, str], Tuple[int, int]] = {}
        self._if_by_line = None
        self._arm_cache = {}
        self._node_cache = {}
        self._dom_cache = {}
        self._rhs_nodes = {}
        self._assign_events = {}
        self._assign_ends = {}
        self._assign_lns = {}
        off = 0
        self._line_starts = []
        for ln in self.lines:
            self._line_starts.append(off)
            off += len(ln.encode()) + 1
        self._for_by_line = None
        self._flow = None
        self._ev_cache = {}
        self._consumed_cache = {}
        self._if_heads = None
        self._write_end_cache = {}
        self._if_list = None
        self._decl_dims = None
        self._sink_byte = 0
        self._nonplain_lns = {}
        self._size_use_idents = {}
        for _n in _walk_nodes(root):
            if _n.type != "call_expression":
                continue
            _callee = _callee_name(_n.child_by_field_name("function"))
            _roles = _SIZE_ROLE_POSITIONS.get(_callee)
            if not _roles:
                continue
            _args = _n.child_by_field_name("arguments")
            _arglist = _args.named_children if _args is not None else []
            _line = _n.start_point[0] + 1
            for _idx in _roles:
                if _idx < len(_arglist):
                    for _w in c_words(_arglist[_idx].text.decode("utf-8", "replace")):
                        self._size_use_idents.setdefault(_w, set()).add(_line)
        def unwrap_key(node):
            if node.type == "pointer_declarator":
                for ch in node.named_children:
                    if ch.type == "identifier":
                        return ch.text.decode()
            return self._plain_key(node.text.decode())

        def collect(n):
            if n.type in ("assignment_expression", "init_declarator"):
                kids = n.named_children
                if len(kids) >= 2:
                    key = unwrap_key(kids[0])
                    if key:
                        self._assign_ends.setdefault(key, []).append(
                            (n.start_byte, n.end_byte))
                        self._assign_lns.setdefault(key, []).append(
                            n.start_point[0] + 1)
                        rhs_plain = True
                        if n.type == "assignment_expression":
                            op_tok = next((c for c in n.children
                                           if not c.is_named), None)
                            rhs_plain = op_tok is not None and \
                                op_tok.text == b"="
                        line = n.start_point[0] + 1
                        if not rhs_plain:
                            self._nonplain_lns.setdefault(key, []).append(line)
                        rhs_node = None
                        if rhs_plain and kids[-1].type in (
                                "binary_expression",
                                "conditional_expression",
                                "string_literal",
                                "number_literal",
                                "identifier"):
                            rhs_node = kids[-1]
                            self._rhs_nodes[(line, key)] = rhs_node
                        self._assign_events.setdefault(key, []).append(
                            (line, n.start_byte, rhs_node))
            elif n.type == "update_expression" and n.named_children:
                key = n.named_children[0].text.decode()
                self._assign_ends.setdefault(key, []).append(
                    (n.start_byte, n.end_byte))
                self._assign_lns.setdefault(key, []).append(
                    n.start_point[0] + 1)
                self._nonplain_lns.setdefault(key, []).append(
                    n.start_point[0] + 1)
                self._assign_events.setdefault(key, []).append(
                    (n.start_point[0] + 1, n.start_byte, None))
            for ch in n.children:
                collect(ch)
        collect(root)
        reports = []
        for sink in self._find_sinks(root):
            self._sink_byte = (sink.node.start_byte if sink.node is not None
                               else self._line_starts[sink.line - 1])
            self.fact_cache.clear()
            self._arm_cache.clear()
            self._node_cache.clear()
            self._dom_cache.clear()
            reports.append(self._check_sink(sink))
        return reports

    def _find_sinks(self, root) -> List[Sink]:
        sinks: List[Sink] = []

        def walk(n):
            if n.type == "call_expression":
                self._alloc_sink(n, sinks)
                self._snprintf_sink(n, sinks)
                self._read_size_sink(n, sinks)
            elif n.type == "subscript_expression":
                self._index_sink(n, sinks)
            elif n.type == "binary_expression" and self._op(n) in ("<<", ">>"):
                self._shift_sink(n, sinks)
            elif n.type == "assignment_expression":
                self._assign_sink(n, sinks)
                self._alloc_write_sink(n, sinks)
            elif n.type == "init_declarator":
                self._init_sink(n, sinks)
            elif n.type == "cast_expression":
                self._cast_sink(n, sinks)
            for c in n.children:
                walk(c)

        walk(root)
        for i, ln in enumerate(self.lines):
            for m in re.finditer(r'\bnew\s+\w[\w:<>]*\s*\[\s*([^;\]]+?)\s*\]', ln):
                if any(ch in m.group(1) for ch in "+-*"):
                    sinks.append(Sink("alloc", i + 1, m.group(1).strip(),
                                      extra="new[]", domain_lo=0))
        return sinks

    _READ_SIZE_POS = dict(_READ_SIZE_DEFAULT)

    def _read_size_sink(self, n, sinks):
        fn = n.child_by_field_name("function")
        if fn is None:
            return
        base = _callee_name(fn)
        pos = self._READ_SIZE_POS.get(base)
        if pos is None:
            return
        args = n.child_by_field_name("arguments")
        if args is None:
            return
        arglist = args.named_children
        if len(arglist) <= pos:
            return
        size_node = arglist[pos]
        size_txt = " ".join(size_node.text.decode().split())
        if self._has_subtraction(size_node):
            sinks.append(Sink("sub_size", n.start_point[0] + 1, size_txt,
                              node=size_node, result_type=(0, U64_HI),
                              extra=f"{base} size", domain_lo=0))

    def _alloc_sink(self, n, sinks):
        fn = n.child_by_field_name("function")
        if fn is None:
            return
        name = fn.text.decode()
        base = _callee_name(fn) or name.rsplit("::", 1)[-1]
        if base not in ALLOC_SIZES and \
                not re.search(r'(?<!de)(?:alloc|malloc)$', base, re.I):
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
        pos = ALLOC_SIZES.get(base, 0)
        if pos < len(arglist):
            a = arglist[pos]
            if a.type == "binary_expression" and self._op(a) in "+-*/":
                self._add_arith_sink(sinks, "alloc", n, a.text.decode(), node=a)
            elif a.type in ("identifier", "parenthesized_expression"):
                self._add_arith_sink(sinks, "alloc", n, a.text.decode(), node=a)

    def _add_arith_sink(self, sinks, kind, n, expr, node=None, factors=None):
        line = n.start_point[0] + 1
        clean = re.sub(r'/\*.*?\*/', ' ', expr)
        clean = re.sub(r'//[^\n]*', ' ', clean)
        nodes = tuple(factors) if factors else ((node,) if node is not None else ())
        sinks.append(Sink(kind, line, " ".join(clean.split()), node=node,
                          result_type=self._expr_result_type_nodes(nodes),
                          domain_lo=0 if kind == "alloc" else None,
                          factors=tuple(factors or ())))

    def _expr_result_type(self, node) -> Tuple[int, int]:
        return self._expr_result_type_nodes((node,) if node is not None else ())

    def _expr_result_type_nodes(self, nodes) -> Tuple[int, int]:
        lo, hi = I32_LO, I32_HI
        unsigned = False
        for root in nodes:
            if root is None:
                continue
            for c in _walk_nodes(root):
                tlo, thi, tu = None, None, False
                if c.type == "sizeof_expression":
                    tlo, thi, tu = 0, U64_HI, True
                elif c.type == "identifier":
                    name = c.text.decode()
                    tf = getattr(self, "type_facts", {}) or {}
                    if name in tf:
                        tlo, thi = tf[name]
                        tu = tlo == 0
                    else:
                        ty = self._declared_type(name)
                        if ty in DECL_TYPES:
                            tlo, thi = DECL_TYPES[ty]
                            tu = tlo == 0
                elif c.type == "number_literal":
                    v = self._literal(c.text.decode())
                    if v is None:
                        continue
                    if v > I32_HI:
                        tlo, thi, tu = 0, U64_HI, True
                    else:
                        tlo, thi, tu = I32_LO, I32_HI, False
                if tlo is None:
                    continue
                if tu:
                    unsigned = True
                lo = min(lo, tlo)
                hi = max(hi, thi)
        return (0 if unsigned else lo, hi)

    def _alloc_write_sink(self, n, sinks):
        lhs = n.children[0]
        if lhs.type != "subscript_expression":
            return
        kids = lhs.named_children
        if len(kids) < 2:
            return
        base = kids[0].text.decode().strip()
        if not re.fullmatch(r"[A-Za-z_]\w*", base):
            return
        idx = kids[-1]
        line = n.start_point[0] + 1
        before = n.start_byte
        best = None
        for node in _walk_nodes(self._ast_root):
            if node.type not in ("assignment_expression", "init_declarator") \
                    or node.end_byte > before:
                continue
            if node.type == "assignment_expression":
                nlhs = node.child_by_field_name("left")
                val = node.child_by_field_name("right")
                if nlhs is None or nlhs.type != "identifier" \
                        or nlhs.text.decode() != base:
                    continue
            else:
                nlhs = node.child_by_field_name("declarator")
                val = node.child_by_field_name("value")
                m = nlhs
                while m is not None and m.type in (
                        "pointer_declarator", "init_declarator",
                        "reference_declarator", "parenthesized_declarator"):
                    m = m.child_by_field_name("declarator") or \
                        (m.named_children[0] if m.named_children else None)
                if m is None or m.type != "identifier" \
                        or m.text.decode() != base:
                    continue
            if val is None or val.type != "call_expression":
                continue
            fn = val.child_by_field_name("function")
            if fn is None:
                continue
            short = fn.text.decode().rsplit("::", 1)[-1] \
                .rsplit("->", 1)[-1].rsplit(".", 1)[-1]
            if short not in ALLOC_SIZES:
                continue
            args = val.child_by_field_name("arguments")
            if args is None:
                continue
            arglist = args.named_children
            if short in ALLOC_MULTI:
                i, j = ALLOC_MULTI[short]
                if i >= len(arglist) or j >= len(arglist):
                    continue
                expr = (f"{arglist[i].text.decode()} * "
                        f"{arglist[j].text.decode()}")
            else:
                pos = ALLOC_SIZES[short]
                if pos >= len(arglist):
                    continue
                expr = arglist[pos].text.decode()
            if best is None or node.start_byte >= best[0]:
                best = (node.start_byte, expr)
        if best is not None:
            sinks.append(Sink("alloc_write", line,
                              " ".join(idx.text.decode().split()).strip('[]'),
                              node=idx, array=base,
                              bound_expr=" ".join(best[1].split())))
            return

    def _snprintf_sink(self, n, sinks):
        fn = n.child_by_field_name("function")
        callee = _callee_name(fn)
        pos = _SNPRINTF_SIZE_DEFAULT.get(callee)
        if pos is None:
            return
        args = n.child_by_field_name("arguments")
        if args is None or pos >= len(args.named_children):
            return
        size_arg = args.named_children[pos]
        if size_arg.type != "binary_expression":
            return
        sinks.append(Sink("snprint_size", n.start_point[0] + 1,
                          " ".join(size_arg.text.decode().split()), node=size_arg,
                          result_type=(I32_LO, I32_HI), domain_lo=0))

    def _index_sink(self, n, sinks):
        kids = n.named_children
        if len(kids) < 2:
            return
        arr, idx = kids[0], kids[-1]
        itxt = " ".join(idx.text.decode().split())
        key = self._plain_key(itxt)
        if key is None:
            key = self._candidate_key(itxt)
        if key == "":
            return
        if not any(ch in itxt for ch in "+-*%") and self._evidence_score(key) == 0:
            return
        sinks.append(Sink("index", n.start_point[0] + 1, itxt,
                          array=arr.text.decode(), index_key=key, node=idx))

    def _candidate_key(self, itxt: str) -> str:
        keys = [self._plain_key(k) for k in re.findall(r'[A-Za-z_]\w*(?:\s*->\s*[A-Za-z_]\w*)*', itxt)]
        keys = [k for k in keys if k]
        if not keys:
            return ""
        return max(keys, key=self._evidence_score)

    def _evidence_score(self, k: str) -> int:
        m = getattr(self, "_ev_cache", None)
        if m is None:
            m = {}
            self._ev_cache = m
        if k in m:
            return m[k]
        s = 0
        kp = BOUNDARY_L + re.escape(k) + BOUNDARY_R
        for ln in self.lines:
            if re.search(kp + r'\s*=\s*-\d', ln.replace(" ", "")):
                s += 2
            if re.search(r'if\s*\([^)]*' + re.escape(k) + r'\s*(<|>|<=|>=)', ln):
                s += 1
        m[k] = s
        return s

    def _shift_sink(self, n, sinks):
        left, right = n.children[0], n.children[-1]
        if right.type == "parenthesized_expression":
            right = right.named_children[0] if right.named_children else right
        if right.type == "string_literal":
            return
        ltxt = left.text.decode().strip()
        if left.type == "call_expression" or \
                has_word(ltxt, "cout", "cerr", "clog", "stream", "LOG", "VLOG",
                         "ostringstream", "CHECK", "DCHECK"):
            return
        if right.type != "string_literal" and \
                any(c.type == "string_literal"
                    for c in _walk_nodes(left) if c is not left):
            return
        rt = right.text.decode()
        if rt.strip().removeprefix("-").isdecimal():
            return
        if right.type == "identifier" or c_facts.has_identifier(rt):
            sinks.append(Sink("shift", n.start_point[0] + 1,
                              " ".join(n.text.decode().split()), node=right,
                              domain_lo=0))

    def _assign_sink(self, n, sinks):
        lhs, rhs = n.children[0], n.children[-1]
        op = n.children[-2].text.decode() if len(n.children) >= 3 else ""
        if op not in ("=", "+=", "-=", "*=", "/="):
            return
        lhs_txt = lhs.text.decode().strip()
        rhs_txt = " ".join(rhs.text.decode().split())
        if self._has_sizeof(rhs):
            if self._declared_type(lhs_txt) == "int":
                sinks.append(Sink("narrow", n.start_point[0] + 1, rhs_txt,
                                  node=rhs, result_type=(I32_LO, I32_HI),
                                  extra=f"narrowed into int {lhs_txt}"))
                return
        if self._has_subtraction(rhs) and self._is_size_like(
                lhs_txt, n.start_point[0] + 1):
            sinks.append(Sink("sub_size", n.start_point[0] + 1, rhs_txt, node=rhs,
                              result_type=self._result_type_of(lhs_txt),
                              extra=lhs_txt, domain_lo=0))
            return
        key = self._plain_key(lhs_txt)
        site = self._consumed_site(key, n.start_point[0] + 1) if key else None
        if key and re.search(BOUNDARY_L + re.escape(key) + BOUNDARY_R, rhs_txt) \
                and site:
            cl, nonneg = site
            sinks.append(Sink("accum", n.start_point[0] + 1, rhs_txt, node=rhs,
                              result_type=self._result_type_of(lhs_txt),
                              extra=lhs_txt,
                              domain_lo=0 if nonneg else None))
            return
        if key and rhs.type == "binary_expression" and \
                self._op(rhs) in ("+", "-", "*", "<<") and \
                any(ch.isalpha() for ch in rhs_txt) and \
                self._result_type_of(lhs_txt)[0] == 0:
            sinks.append(Sink("uwrap", n.start_point[0] + 1, rhs_txt, node=rhs,
                              result_type=self._result_type_of(lhs_txt),
                              extra=lhs_txt))
            return
        if key and site and \
                rhs.type in ("binary_expression", "conditional_expression"):
            cl, nonneg = site
            sinks.append(Sink("arith", cl or n.start_point[0] + 1, rhs_txt, node=rhs,
                              result_type=self._result_type_of(lhs_txt),
                              extra=lhs_txt,
                              domain_lo=0 if nonneg else None))

    def _init_sink(self, n, sinks):
        lhs = n.child_by_field_name("declarator")
        rhs = n.child_by_field_name("value")
        if lhs is None or rhs is None:
            return
        lhs_txt = lhs.text.decode().strip()
        rhs_txt = " ".join(rhs.text.decode().split())
        key = self._plain_key(lhs_txt)
        if key is None:
            return
        if rhs.type == "binary_expression" and \
                self._op(rhs) in ("+", "-", "*", "<<") and \
                any(ch.isalpha() for ch in rhs_txt) and \
                self._result_type_of(lhs_txt)[0] == 0:
            sinks.append(Sink("uwrap", n.start_point[0] + 1, rhs_txt, node=rhs,
                              result_type=self._result_type_of(lhs_txt),
                              extra=lhs_txt))
            return
        site = self._consumed_site(key, n.start_point[0] + 1)
        if not site:
            return
        if rhs.type not in ("binary_expression", "conditional_expression"):
            return
        if self._has_sizeof(rhs) and self._declared_type(lhs_txt) == "int":
            sinks.append(Sink("narrow", n.start_point[0] + 1, rhs_txt, node=rhs,
                              extra=f"narrowed into int {lhs_txt}"))
            return
        cl, nonneg = site
        sinks.append(Sink("arith", cl or n.start_point[0] + 1, rhs_txt, node=rhs,
                          result_type=self._result_type_of(lhs_txt), extra=lhs_txt,
                          domain_lo=0 if nonneg else None))

    def _cast_sink(self, n, sinks):
        ty = n.child_by_field_name("type")
        if ty is None or ty.text.decode() not in ("int", "unsigned", "size_t",
                                                  "unsigned int", "long"):
            return
        val = n.child_by_field_name("value")
        if val is None or "floor" not in val.text.decode():
            return
        sinks.append(Sink("cast", n.start_point[0] + 1,
                          " ".join(n.text.decode().split()), node=val))

    @staticmethod
    def _op(node) -> str:
        for c in node.children:
            if c.type in ("+", "-", "*", "/", "<<", ">>", "|", "&", "%",
                          "<", ">", "<=", ">=", "==", "!="):
                return c.text.decode()
        return "?"

    @staticmethod
    def _plain_key(txt: str) -> str:
        m = re.fullmatch(r'([A-Za-z_]\w*)(\s*(?:->|\.)\s*[A-Za-z_]\w*)*', txt.strip())
        return "".join(m.group(0).split()) if m else None

    def _consumed_later(self, key: str, line: int) -> bool:
        return self._consumed_site(key, line) is not None

    @staticmethod
    def _has_subtraction(node) -> bool:
        for x in _walk_nodes(node):
            if x.type == "binary_expression" and \
                    any(c.type == "-" for c in x.children):
                return True
        return False

    @staticmethod
    def _has_sizeof(node) -> bool:
        return any(x.type == "sizeof_expression" for x in _walk_nodes(node))

    def _is_size_like(self, lhs_txt: str, line: int) -> bool:
        for ident in set(c_words(lhs_txt)):
            if any(l > line for l in self._size_use_idents.get(ident, ())):
                return True
        key = self._plain_key(lhs_txt)
        ty = self._declared_type(key or lhs_txt)
        if ty and DECL_TYPES.get(ty, (1, 2))[0] == 0:
            return True
        return False

    @staticmethod
    def _line_use_facts(ln: str, key: str):
        root = parse_snippet(ln)
        if root is None:
            return False, False
        key_ids = set(c_words(key))
        if not key_ids:
            return False, False
        nonneg = False
        compared = False
        for n in _walk_nodes(root):
            if n.type == "call_expression":
                callee = _callee_name(n.child_by_field_name("function"))
                roles = _SIZE_ROLE_POSITIONS.get(callee)
                if not roles:
                    continue
                args = n.child_by_field_name("arguments")
                arglist = args.named_children if args is not None else []
                for idx in roles:
                    if idx < len(arglist):
                        arg_ids = set(c_words(
                            arglist[idx].text.decode("utf-8", "replace")))
                        if key_ids <= arg_ids:
                            nonneg = True
            elif n.type == "binary_expression":
                if any(c.type in ("<", "<=", ">", ">=") for c in n.children):
                    ids = set(c_words(n.text.decode("utf-8", "replace")))
                    if key_ids <= ids:
                        compared = True
        return nonneg, compared

    def _consumed_site(self, key: str, line: int):
        cm = getattr(self, "_consumed_cache", None)
        if cm is None:
            cm = {}
            self._consumed_cache = cm
        if (key, line) in cm:
            return cm[(key, line)]
        kp = BOUNDARY_L + re.escape(key) + BOUNDARY_R
        for i, ln in enumerate(self.lines[line:], start=line + 1):
            if re.search(r'^\s*\{?\s*if\s*\([^)]*' + re.escape(key) + r'[^)]*\)', ln):
                continue
            if not re.search(kp, ln):
                continue
            nonneg, compared = self._line_use_facts(ln, key)
            if nonneg or compared:
                cm[(key, line)] = (i, nonneg)
                return cm[(key, line)]
        cm[(key, line)] = None
        return None

    def _consumed_line(self, key: str, line: int):
        site = self._consumed_site(key, line)
        return site[0] if site else None

    def _declared_type(self, var: str) -> Optional[str]:
        model = getattr(self, "_model", None)
        if model is None or not var:
            return None
        sym = model.symbols.get(var.strip())
        if sym is None or sym.pointer_depth:
            return None
        ty = "".join(c_words(sym.type_text))
        for q in ("const", "volatile", "static", "extern", "register",
                  "restrict"):
            if ty.startswith(q):
                ty = ty[len(q):]
        return ty or None

    def _result_type_of(self, var: str) -> Tuple[int, int]:
        ty = self._declared_type(var)
        return DECL_TYPES.get(ty, (I32_LO, I32_HI))

    def _decl_type_facts(self) -> Dict[str, Tuple[int, int]]:
        facts: Dict[str, Tuple[int, int]] = {}
        self.param_names = set()
        model = getattr(self, "_model", None)
        if model is None:
            return facts
        for name, sym in model.symbols.symbols.items():
            if sym.is_param:
                self.param_names.add(name)
            if sym.pointer_depth:
                continue
            ty = "".join(c_words(sym.type_text))
            for q in ("const", "volatile", "static", "extern", "register",
                      "restrict"):
                if ty.startswith(q):
                    ty = ty[len(q):]
            if ty in DECL_TYPES:
                facts[name] = DECL_TYPES[ty]
        return facts

    def _check_sink(self, sink: Sink) -> Dict:
        r = {"line": sink.line, "kind": sink.kind, "expr": sink.expr,
             "verdict": "gray", "reason": "", "extra": sink.extra}
        if sink.kind == "index":
            return self._check_index(sink, r)
        if sink.kind == "alloc_write":
            return self._check_alloc_write(sink, r)
        bound_note = ""
        if sink.kind == "shift":
            amt = "".join(sink.node.text.decode().split()) if sink.node else \
                "".join(sink.expr.split('<<')[-1].split('>>')[-1].strip('()').split())
            ak = self._plain_key(amt)
            if ak:
                bound = None
                for i in range(sink.line - 2, -1, -1):
                    ln = self.lines[i].replace(" ", "")
                    if re.search(BOUNDARY_L + re.escape(ak) + BOUNDARY_R + r'\+\+|\+\+' +
                                 BOUNDARY_L + re.escape(ak) + BOUNDARY_R, ln):
                        for j in range(max(0, i - 2), min(i + 3, len(self.lines))):
                            jl = self.lines[j].replace(" ", "")
                            m = re.search(r'if\([^)]*' + BOUNDARY_L + re.escape(ak) +
                                          BOUNDARY_R + r'==([A-Za-z_]\w*)', jl)
                            if m:
                                bound = m.group(1)
                                break
                    if bound:
                        break
                if bound:
                    blo, bhi, bnote, bbacked = self._key_interval(bound, sink.line)
                    if bbacked and bhi < 32:
                        r["verdict"] = "safe"
                        r["reason"] = (f"shift amount {ak} ≤ {bound} ≤ {bhi} "
                                       f"(loop-carried increment with equality stop) — "
                                       f"within int width")
                        return r
                    if bnote:
                        bound_note = f"{ak} ≤ {bound} ({bnote})"
        if sink.kind == "cast":
            r["verdict"] = "gray"
            r["reason"] = "float->int cast with no local range guard (LLM: clamps like CastDoubleToLong are safe)"
            return r
        if getattr(sink, "factors", ()):
            lo, hi, note, backed = self._interval_factors(sink.factors, sink.line)
        elif sink.node is not None and sink.node.type == "conditional_expression":
            k = self._plain_key(sink.extra)
            if k:
                lo, hi, note, backed = self._key_interval(k, sink.line)
            else:
                lo, hi, note, backed = I32_LO, I32_HI, "", False
        else:
            lo, hi, note, backed = self._interval(sink.node, sink.line) if sink.node else \
                self._interval_text(sink.expr, sink.line)
        if bound_note:
            note = self._join_note(note, bound_note)
        rk = self._plain_key(sink.extra)
        if rk:
            klo, khi, knote, kbacked = self._key_interval(rk, sink.line)
            if any(m in knote for m in ("guard-holds", "early-exit", "clamp",
                                        "macro", "cap")):
                lo, hi = max(lo, klo), min(hi, khi)
                note = self._join_note(note, knote)
            if lo < 0:
                for j in range(sink.line, min(sink.line + 4, len(self.lines))):
                    seg = "".join("".join(self.lines[j:j + 2]).split())
                    if f"if({rk}<0){rk}=0;" in seg:
                        lo = 0
                        note = self._join_note(note, f"L{j + 1}:clamp {rk}=0 (forward)")
                        break
        gline = self._sub_expr_guard(sink)
        if gline:
            lo = max(lo, 0)
            note = self._join_note(note, f"L{gline}:early-exit A<B ⟹ expr >= 0")
        op_keys = [k for k in re.findall(
            r'[A-Za-z_]\w*(?:\s*->\s*[A-Za-z_]\w*)*', sink.expr)
            if k not in ("sizeof", "struct", "unsigned", "int", "size_t")]
        r["missing"] = [k for k in op_keys if k and k not in note]
        neg = []
        for k in op_keys:
            if k and re.search(BOUNDARY_L + re.escape(k) + BOUNDARY_R +
                               r'\s*=\s*-[1-9]\d*', self.src.replace(" ", "")):
                neg.append(k)
        if neg:
            r["neg_assigned"] = neg
        r["interval"] = f"[{lo}, {hi}]"
        r["facts"] = note
        rt_lo, rt_hi = sink.result_type
        rt_unsigned = (sink.result_type[0] == 0)
        r["result_type"] = sink.result_type
        domain_lo = sink.domain_lo
        type_in_range = lo >= rt_lo and hi <= rt_hi
        domain_ok = domain_lo is None or lo >= domain_lo
        if sink.kind in ("alloc", "arith", "uwrap") and self._post_validated(sink):
            r["verdict"] = "safe"
            r["reason"] = f"S4 post-validation: `X / a != b` bail covers the product at L{sink.line}"
            return r
        if sink.kind in ("alloc", "arith", "uwrap"):
            wc_line = self._sum_wrap_checked(sink)
            if wc_line:
                r["verdict"] = "safe"
                r["reason"] = (f"L{wc_line}: macro checks `{sink.expr} > operand` — "
                               f"the sum provably does not wrap")
                return r
        c_lo = 0 if (rt_unsigned and lo < 0) else lo
        c_hi = (rt_hi if rt_unsigned and lo < 0 else hi)
        if c_lo >= 0:
            ok, why = self._consumer_size_contract(sink, c_hi)
            if ok:
                r["verdict"] = "safe"
                r["reason"] = why
                return r
        if rt_hi == 65535 and rt_unsigned and self._has_facts(note):
            r["verdict"] = "gray"
            r["reason"] = (f"ushort wrap: [{lo}, {hi}] truncated to 0..65535 — "
                           f"consumer buffer fit needs the LLM")
            return r
        if type_in_range and domain_ok and backed and self._has_facts(note):
            r["verdict"] = "safe"
            r["reason"] = f"result provably in {rt_lo}..{rt_hi}"
            return r
        if sink.kind == "accum" and "isdigit" in note and hi <= rt_hi and domain_ok:
            r["verdict"] = "safe"
            r["reason"] = "digit accumulator under isdigit guard and cap stays in range"
            return r
        if rt_unsigned and lo < 0 and hi <= rt_hi and backed:
            r["verdict"] = "gray"
            r["reason"] = (f"negative value wraps into unsigned result "
                           f"([{lo}, {hi}] → 0..{rt_hi}) — consumer fit needs the LLM")
            return r
        if (lo < rt_lo or hi > rt_hi) and backed:
            r["verdict"] = "violation"
            r["reason"] = f"result interval [{lo}, {hi}] escapes result type {rt_lo}..{rt_hi}"
            ce, cert = self._violation_counterexample(sink, rt_lo, rt_hi)
            if ce:
                r["reason"] += f" | {'counterexample' if cert else 'type-endpoint substitution'}: {ce}"
            return r
        if (not rt_unsigned and domain_lo is not None
                and lo < domain_lo and backed):
            r["verdict"] = "gray"
            r["reason"] = (
                f"negative value at non-negative consumer "
                f"(size/count/shift): interval [{lo}, {hi}] — "
                f"consumer fit needs the LLM")
            return r
        if sink.kind == "uwrap":
            r["verdict"] = "gray"
            r["reason"] = (
                f"unsigned production-site wrap (ISO C 6.2.5p9): target "
                f"`{sink.extra}` is `{self._declared_type(sink.extra)}` — a "
                f"mathematically negative result wraps to a huge value and "
                f"defeats later `<` guards; can the expression go negative "
                f"here (e.g. minuend < subtrahend)?"
                + (f" facts: {note}" if note else ""))
            return r
        r["verdict"] = "gray"
        r["reason"] = "operand ranges unknown — LLM decides with facts: " + (note or "none")
        return r

    def _consumer_size_contract(self, sink: Sink, c_hi: int):
        var = self._plain_key(sink.extra or "")
        if not var:
            return False, ""
        model = getattr(self, "_model", None)
        for i in range(sink.line - 1, min(sink.line + 4, len(self.lines))):
            root = parse_snippet(self.lines[i])
            if root is None:
                continue
            for n in _walk_nodes(root):
                if n.type != "call_expression":
                    continue
                callee = _callee_name(n.child_by_field_name("function"))
                ka = _API_ROLES.get(callee)
                if not ka:
                    continue
                dst_pos = ka.get("dst_arg")
                if dst_pos is None:
                    continue
                args_node = n.child_by_field_name("arguments")
                arglist = args_node.named_children if args_node is not None else []
                if dst_pos >= len(arglist):
                    continue
                dst_node = arglist[dst_pos]
                if dst_node.type != "identifier":
                    continue
                buf = dst_node.text.decode()
                role_positions = [ka[k] for k in ("size_arg", "count_arg")
                                  if k in ka]
                if not role_positions or any(p >= len(arglist)
                                             for p in role_positions):
                    continue
                factor = 1
                saw_var = False
                valid = True
                for p in role_positions:
                    a = arglist[p]
                    if a.type == "number_literal":
                        v = _c_int_literal(a.text.decode())
                        if v is None or v <= 0:
                            valid = False
                            break
                        factor *= v
                    elif self._plain_key(a.text.decode()) == var:
                        if saw_var:
                            valid = False
                            break
                        saw_var = True
                    else:
                        valid = False
                        break
                if not valid or not saw_var:
                    continue
                size = None
                sym = model.symbols.get(buf) if model is not None else None
                if sym is not None and sym.array_dims:
                    size = _c_int_literal(sym.array_dims[0])
                if size is None:
                    for decl in self.lines:
                        dm = re.match(r'^\s*(?:const\s+)?[A-Za-z_]\w*\s*\**\s*' +
                                      re.escape(buf) + r'\s*\[\s*(0[xX][0-9a-fA-F]+|\d+)\s*\]', decl)
                        if dm:
                            size = _c_int_literal(dm.group(1))
                            break
                if size is not None and c_hi * factor <= size:
                    return True, (f"consumer safety condition: {factor}×{var} ≤ {buf}[{size}] "
                                  f"and the value ≤ {c_hi} — fits the buffer")
        return False, ""

    def _sum_wrap_checked(self, sink: Sink) -> int:
        exp_n = "".join(sink.expr.split())
        op_keys = c_facts.c_words(
            re.sub(r'sizeof\s*\([^)]*\)', ' ', sink.expr))
        if not op_keys:
            return 0
        for i in range(sink.line - 2, -1, -1):
            buf = join_macro_call(self.lines, i)
            if buf is None:
                continue
            cond = second_arg(buf) or buf
            cn = "".join(cond.split()).rstrip(';)')
            for k in op_keys:
                if cn.endswith(k) and '>' + k in cn:
                    lhs = cn.rsplit('>', 1)[0].strip('()')
                    if lhs == exp_n and self._dominates(i, sink.line):
                        return i + 1
        return 0

    def _term_set(self, node, sign=1) -> Dict[str, int]:
        t = node.type
        if t == "binary_expression":
            op = self._op(node)
            if op in ("+", "-"):
                d = {}
                for k, v in self._term_set(node.children[0], sign).items():
                    d[k] = d.get(k, 0) + v
                rs = sign if op == "+" else -sign
                for k, v in self._term_set(node.children[-1], rs).items():
                    d[k] = d.get(k, 0) + v
                return d
        if t == "cast_expression":
            v = node.child_by_field_name("value")
            if v is not None:
                return self._term_set(v, sign)
        if t in ("parenthesized_expression", "unary_expression"):
            kids = [c for c in node.named_children]
            if kids:
                neg = (t == "unary_expression" and
                       node.text.decode().lstrip().startswith("-"))
                return self._term_set(kids[0], -sign if neg else sign)
        return {"".join(node.text.decode().split()): sign}

    def _sub_expr_guard(self, sink: Sink) -> int:
        node = sink.node
        if node is None:
            return 0
        terms = self._term_set(node)
        if not terms:
            return 0
        stmt = node
        while stmt.parent is not None and stmt.parent.type != "compound_statement":
            stmt = stmt.parent
        parent = stmt.parent
        if parent is None:
            return 0
        for ch in parent.named_children:
            if ch.start_point >= stmt.start_point:
                break
            if ch.type != "if_statement":
                continue
            cond = ch.child_by_field_name("condition")
            if cond is None:
                continue
            if cond.type == "condition_clause":
                inner = [c for c in cond.named_children]
                cond = inner[0] if len(inner) == 1 else None
            if cond is None or cond.type != "binary_expression" or \
                    self._op(cond) != "<":
                continue
            gterms = {}
            for k, v in self._term_set(cond.children[0]).items():
                gterms[k] = gterms.get(k, 0) + v
            for k, v in self._term_set(cond.children[-1], -1).items():
                gterms[k] = gterms.get(k, 0) + v
            if gterms != terms:
                continue
            cons = ch.child_by_field_name("consequence")
            if cons is not None and self._no_fallthrough(cons):
                return cond.start_point[0] + 1
        return 0

    def _post_validated(self, sink: Sink) -> bool:
        for node in self._all_if_nodes():
            i = node.start_point[0]
            cons = node.child_by_field_name("consequence")
            arm = self._sink_arm_map(sink.line).get(i)
            exits = (cons is not None and self._no_fallthrough(cons)) or \
                self._macro_stops(self.lines, i)
            if arm != "else" and not (
                    exits and self._if_dominates_sink(i, sink.line)):
                continue
            s4 = self._s4_check_node(node)
            if s4 is None:
                continue
            x, a, b, cond_start = s4
            ev = self._last_plain_event(x, sink.line)
            if ev is None:
                continue
            last, rhs = ev[0] - 1, ev[1]
            if not self._dominates(last, sink.line):
                continue
            if op_of(rhs) != "*":
                continue
            rl, rr = rhs.named_children[0], rhs.named_children[-1]
            if rl.type != "identifier" or rr.type != "identifier":
                continue
            if {rl.text.decode(), rr.text.decode()} != {a, b}:
                continue
            if cond_start <= self._write_end_byte(last, x):
                continue
            return True
        return False

    def _all_if_nodes(self):
        if getattr(self, "_if_list", None) is None:
            out = []

            def w(n):
                if n.type == "if_statement":
                    out.append(n)
                for c in n.children:
                    w(c)
            w(self._ast_root)
            self._if_list = out
        return self._if_list

    def _s4_check_node(self, node):
        n = node.child_by_field_name("condition")

        def _unwrap(nd):
            while nd is not None and nd.type in (
                    "parenthesized_expression", "condition_clause"):
                kids = [c for c in nd.named_children
                        if c.type != "comment"]
                nd = kids[0] if len(kids) == 1 else None
            return nd

        n = _unwrap(n)
        if n is None:
            return None
        op = op_of(n)
        if op != "!=":
            return None
        l = _unwrap(n.named_children[0])
        r = _unwrap(n.named_children[-1])
        if r is None or r.type != "identifier":
            return None
        op2 = op_of(l)
        if op2 != "/":
            return None
        xl = _unwrap(l.named_children[0])
        al = _unwrap(l.named_children[-1])
        if xl is None or xl.type != "identifier" \
                or al is None or al.type != "identifier":
            return None
        return xl.text.decode(), al.text.decode(), r.text.decode(), n.start_byte

    def _macro_stops(self, lines, head_idx: int) -> bool:
        tail = lines[head_idx + 1:head_idx + 4]
        return any(re.search(r'\b(?:RETURN|EXIT|FAIL|ERROR)\s*\(', ln) for ln in tail)

    def _last_plain_event(self, key: str, sink_line: int):
        events = [e for e in getattr(self, "_assign_events", {}).get(key, ())
                  if e[0] < sink_line]
        if not events:
            return None
        line, _byte, rhs = max(events, key=lambda e: (e[0], e[1]))
        if rhs is None:
            return None
        return line, rhs

    def _last_plain_assign(self, key: str, sink_line: int):
        best = None
        for ln in getattr(self, "_assign_lns", {}).get(key, []):
            if ln < sink_line and (best is None or ln > best):
                best = ln
        return None if best is None else best - 1

    @staticmethod
    def _has_facts(note: str) -> bool:
        return bool(note)

    def _interval_factors(self, nodes, sink_line):
        lo, hi = 1, 1
        notes = []
        backed = True
        for node in nodes:
            flo, fhi, fnote, fbacked = self._interval(node, sink_line)
            cands = [x * y for x in (lo, hi) for y in (flo, fhi)]
            lo, hi = min(cands), max(cands)
            if fnote:
                notes.append(fnote)
            backed = backed and fbacked
        return lo, hi, "; ".join(notes), backed

    def _interval(self, node, sink_line):
        if node is None:
            return I32_LO, I32_HI, "", False
        t = node.type
        if t == "binary_expression":
            left, right = node.children[0], node.children[-1]
            a_lo, a_hi, na, ab = self._interval(left, sink_line)
            b_lo, b_hi, nb, bb = self._interval(right, sink_line)
            note = self._join_note(na, nb)
            backed = ab and bb
            op = self._op(node)
            if op == "+":
                return a_lo + b_lo, a_hi + b_hi, note, backed
            if op == "-":
                return a_lo - b_hi, a_hi - b_lo, note, backed
            if op == "*":
                cands = [x * y for x in (a_lo, a_hi) for y in (b_lo, b_hi)]
                return min(cands), max(cands), note, backed
            if op == "/":
                if 0 not in (b_lo, b_hi) and not (b_lo < 0 < b_hi):
                    cands = [_cdiv(x, y)
                             for x in (a_lo, a_hi) for y in (b_lo, b_hi)]
                    return min(cands), max(cands), note, backed
                return I32_LO, I32_HI, note, False
            if op in ("<<", ">>") and b_lo == b_hi and b_lo >= 0:
                if op == "<<":
                    return a_lo << b_lo, a_hi << b_lo, note, backed
                return a_lo >> b_lo, a_hi >> b_lo, note, backed
            if op == "|" and a_lo >= 0 and b_lo >= 0:
                return 0, a_hi + b_hi, note, backed
            if op == "&" and b_lo == b_hi and b_lo >= 0:
                return 0, b_hi, note, backed
            if op == "&" and a_lo >= 0 and b_lo >= 0:
                return 0, min(a_hi, b_hi), note, backed
            if op == "%" and b_lo == b_hi and b_lo > 0:
                if a_lo >= 0:
                    return 0, b_hi - 1, note, backed
                return -(b_hi - 1), b_hi - 1, note, backed
            return I32_LO, I32_HI, note, False
        if t in ("identifier", "field_expression"):
            key = "".join(node.text.decode().split())
            return self._key_interval(key, sink_line)
        if t == "subscript_expression":
            kids = node.named_children
            if kids and kids[0].type == "identifier":
                atxt = kids[0].text.decode()
                for decl in self.lines:
                    mm = re.match(r'^\s*(?:const\s+)?([A-Za-z_]\w*)\s*\**\s*' +
                                  re.escape(atxt) + r'\s*\[', decl)
                    if mm and DECL_TYPES.get(mm.group(1)) == (0, 255):
                        return 0, 255, f"{atxt}[]:uchar", True
            return I32_LO, I32_HI, "", False
        if t == "subscript_argument_list" and node.named_children:
            return self._interval(node.named_children[0], sink_line)
        if t == "number_literal":
            v = self._literal(node.text.decode())
            if v is None:
                return I32_LO, I32_HI, "", False
            return v, v, "", True
        if t == "char_literal":
            s = node.text.decode("utf8", "replace").strip()
            if len(s) == 3 and s[0] == "'" and s[2] == "'":
                return ord(s[1]), ord(s[1]), "", True
            return I32_LO, I32_HI, "", False
        if t == "sizeof_expression":
            return 1, I32_HI, "sizeof>=1", True
        if t == "parenthesized_expression":
            return self._interval(node.named_children[0], sink_line) \
                if node.named_children else (I32_LO, I32_HI, "", False)
        if t == "unary_expression":
            inner = node.named_children[-1] if node.named_children else None
            if inner is not None:
                lo, hi, note, backed = self._interval(inner, sink_line)
                if node.text.decode().lstrip().startswith("-"):
                    return -hi, -lo, note, backed
                return lo, hi, note, backed
        if t == "cast_expression":
            val = node.child_by_field_name("value")
            return self._interval(val, sink_line) if val else (I32_LO, I32_HI, "", False)
        if t == "call_expression":
            fn = node.child_by_field_name("function")
            fname = fn.text.decode() if fn is not None else ""
            if fname in ("strlen", "strnlen"):
                args = node.child_by_field_name("arguments")
                if args is not None and args.named_children:
                    a0 = args.named_children[0]
                    if a0.type == "string_literal":
                        lit = a0.text.decode().strip('"')
                        return len(lit), len(lit), "strlen literal", True
                    k2 = self._plain_key(a0.text.decode())
                    if k2:
                        ev = self._last_plain_event(k2, sink_line)
                        la = ev[0] - 1 if ev is not None else None
                        if la is not None and not self._dominates(la, sink_line):
                            la = None
                        lit_node = ev[1] if la is not None else None
                        if lit_node is not None and lit_node.type == "string_literal":
                            lit = lit_node.text.decode().strip('"')
                            return len(lit), len(lit), f"strlen literal via {k2}", True
                key = "".join(node.text.decode().split())
                lo, hi, note, backed = self._key_interval(key, sink_line)
                if note:
                    return lo, hi, note, backed
        return I32_LO, I32_HI, "", False

    def _interval_text(self, expr: str, sink_line: int):
        parts = re.split(r'(\+|\-|\*)', expr)
        total_lo, total_hi, notes = 0, 0, []
        backed = True
        acc = "+"
        for p in parts:
            p = p.strip()
            if p in "+-*":
                acc = p
                continue
            if not p:
                continue
            if p.removeprefix("-").rstrip("uUlL").isdecimal():
                lo, hi, pb = self._literal(p), self._literal(p), True
            else:
                key = self._plain_key(p)
                lo, hi, pb = I32_LO, I32_HI, False
                if key:
                    klo, khi, knote, kbacked = self._key_interval(key, sink_line)
                    if klo != I32_LO or khi != I32_HI or knote:
                        lo, hi, pb = klo, khi, kbacked
                    if knote:
                        notes.append(knote)
            backed = backed and pb
            if acc == "+":
                total_lo += lo; total_hi += hi
            elif acc == "-":
                total_lo -= hi; total_hi -= lo
            else:
                cands = [x * y for x in (total_lo, total_hi) for y in (lo, hi)]
                total_lo, total_hi = min(cands), max(cands)
        return total_lo, total_hi, "; ".join(n for n in notes if n), backed

    @staticmethod
    def _join_note(a: str, b: str) -> str:
        return "; ".join(x for x in (a, b) if x)

    @staticmethod
    def _literal(txt: str) -> Optional[int]:
        return _c_int_literal(txt)

    def _is_if_head(self, i: int) -> bool:
        hs = getattr(self, "_if_heads", None)
        if hs is None:
            hs = frozenset(j for j in range(len(self.lines))
                           if if_condition(self.lines, j) is not None)
            self._if_heads = hs
        return i in hs

    def _has_nonplain_write(self, key: str, sink_line: int) -> bool:
        return any(ln < sink_line
                   for ln in getattr(self, "_nonplain_lns", {}).get(key, ()))

    def _key_interval(self, key: str, sink_line: int):
        if (sink_line, key) in self.fact_cache:
            return self.fact_cache[(sink_line, key)]
        if key in CONST_MACROS:
            v = CONST_MACROS[key]
            out = (v, v, f"{key}={v}", True)
            self.fact_cache[(sink_line, key)] = out
            return out
        lo, hi = self.type_facts.get(key, (I32_LO, I32_HI))
        notes = []
        if key in self.type_facts:
            notes.append(f"{key}:{self.type_facts[key]}")
        type_backed = key in self.type_facts and not \
            self._has_nonplain_write(key, sink_line)
        explicit = False
        prop_backed = False
        for i in range(sink_line - 1, -1, -1):
            f = self._line_fact(i, key, sink_line)
            if f:
                flo, fhi, fnote = f
                if flo is not None:
                    lo = max(lo, flo)
                if fhi is not None:
                    hi = min(hi, fhi)
                notes.append(fnote)
                explicit = True
        if not getattr(self, '_propagating', set()).isdisjoint({key}):
            note = "; ".join(notes)
            out = (lo, hi, note, explicit or type_backed)
            self.fact_cache[(sink_line, key)] = out
            return out
        ev = self._last_plain_event(key, sink_line)
        last = ev[0] - 1 if ev is not None else None
        if last is not None and not self._dominates(last, sink_line):
            last = None
        rhs = ev[1] if last is not None else None
        if rhs is not None and key not in rhs.text.decode().replace(" ", ""):
            getattr(self, '_propagating', None) or setattr(self, '_propagating', set())
            self._propagating.add(key)
            try:
                plo, phi, pnote, pbacked = self._interval(rhs, last + 1)
            finally:
                self._propagating.discard(key)
            if plo < 0 and lo == 0 and pbacked:
                lo = plo
                pnote = self._join_note(pnote, f"negative pre-wrap values possible (assigned into unsigned {key})")
            else:
                lo = max(lo, plo)
            hi = min(hi, phi)
            prop_backed = pbacked
            if pnote:
                notes.append(f"L{last + 1}:propagated from `{rhs.text.decode()[:40]}` ({pnote})")
        note = "; ".join(notes)
        out = (lo, hi, note, explicit or prop_backed or type_backed)
        self.fact_cache[(sink_line, key)] = out
        return out

    def _line_fact(self, i: int, key: str, sink_line: int):
        line = self.lines[i]
        kp = BOUNDARY_L + re.escape(key) + BOUNDARY_R

        buf = join_macro_call(self.lines, i)
        if buf is not None and self._dominates(i, sink_line) and \
                not self._plain_assign_between(self._stmt_end_byte(i), key):
            mlo = mhi = None
            mnotes = []
            for clause in self._conjuncts(second_arg(buf)):
                f = self._clause_fact(clause, kp)
                if not f:
                    continue
                op, lit = f
                if not isinstance(lit, int):
                    continue
                flo, fhi, _ = self._apply(op, lit, "")
                if flo is not None:
                    mlo = flo if mlo is None else max(mlo, flo)
                    mnotes.append(clause.strip())
                if fhi is not None:
                    mhi = fhi if mhi is None else min(mhi, fhi)
                    if flo is None:
                        mnotes.append(clause.strip())
            if mlo is not None or mhi is not None:
                return mlo, mhi, f"L{i+1}:macro {'; '.join(mnotes)}"
        mfor = re.match(r'^\s*for\s*\(\s*([^;]*);\s*([^;]*);\s*([^)]*)\)', line)
        if mfor and self._sink_arm_map(sink_line).get(i) == "then" and \
                not self._plain_assign_between(
                    self._for_body_start_byte(i), key):
            init_txt, cond_txt, step_txt = mfor.group(1), mfor.group(2), mfor.group(3)
            lo_init = None
            m_init = re.search(r'\b' + re.escape(key) + r'\s*=\s*(-?\d+)', init_txt)
            if m_init and re.search(r'\+\+|(?<![+\-])\+=', step_txt) and \
                    not re.search(r'--|(?<![+\-])-=', step_txt):
                lo_init = _c_int_literal(m_init.group(1))
            for clause in self._conjuncts(cond_txt):
                f = self._clause_fact(clause, kp)
                if f:
                    op, lit = f
                    clo, chi, cnote = self._apply(op, lit,
                                                  f"L{i+1}:loop-bound {clause.strip()}")
                    if lo_init is not None:
                        clo = max(clo, lo_init) if clo is not None else lo_init
                        cnote += f" (init {key}={lo_init})"
                    return clo, chi, cnote
                c = clause.replace(" ", "")
                mb = re.search(r'^' + kp + r'<\s*([A-Za-z_]\w*(?:->\w+)*)$', c)
                if mb:
                    blo, bhi, bnote, bbacked = self._key_interval(mb.group(1),
                                                                  sink_line)
                    if bbacked and bhi < I32_HI:
                        chi = bhi - 1
                        note = f"L{i+1}:loop-bound {key} < {mb.group(1)} ≤ {bhi}"
                        if lo_init is not None:
                            note += f" (init {key}={lo_init})"
                        return (lo_init if lo_init is not None else I32_LO), chi, note
                mb = re.search(r'^' + kp + r'<=\s*([A-Za-z_]\w*(?:->\w+)*)$', c)
                if mb:
                    blo, bhi, bnote, bbacked = self._key_interval(mb.group(1),
                                                                  sink_line)
                    if bbacked and bhi < I32_HI:
                        chi = bhi
                        note = f"L{i+1}:loop-bound {key} ≤ {mb.group(1)} ≤ {bhi}"
                        if lo_init is not None:
                            note += f" (init {key}={lo_init})"
                            return lo_init, chi, note
                        return None, chi, note
        readings = self._line_if_readings(i, sink_line, key)
        if readings is None:
            return None
        cond, node, truth, origin = readings
        if truth and re.search(r'\bisdigit\s*\(\s*' + re.escape(key) + r'\s*\)', cond):
            return 48, 57, f"L{i+1}:isdigit guard"
        lo = hi = None
        notes = []
        for op, bound, fact_origin, leaf_txt in self._sink_cmp_facts(
                i, sink_line, key):
            if not isinstance(bound, int):
                continue
            tag = ("guard-holds" if truth else
                   ("else-branch !" if origin == "else" else "early-exit !"))
            flo, fhi, _ = self._apply(op, bound, "")
            if flo is not None:
                lo = flo if lo is None else max(lo, flo)
                notes.append(f"L{i+1}:{tag} {leaf_txt}")
            if fhi is not None:
                hi = fhi if hi is None else min(hi, fhi)
                if flo is None:
                    notes.append(f"L{i+1}:{tag} {leaf_txt}")
        if lo is None and hi is None:
            return None
        return lo, hi, "; ".join(notes)

    @staticmethod
    def _apply(op, lit, note):
        return {"<=": (None, lit), "<": (None, lit - 1),
                ">=": (lit, None), ">": (lit + 1, None)}[op] + (note,)

    @staticmethod
    def _conjuncts(cond: str):
        depth, parts, cur = 0, [], ""
        for ch in cond:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            if ch == "&" and depth == 0:
                parts.append(cur); cur = ""
                continue
            cur += ch
        parts.append(cur)
        return [p for p in parts if p.strip()]

    def _line_if_readings(self, i: int, sink_line: int, key: str = ""):
        if not self._is_if_head(i):
            return None
        node = self._if_cond_node(i)
        if node is None:
            return None
        cond = if_condition(self.lines, i)
        arm = self._sink_arm_map(sink_line).get(i)
        if arm == "then" or arm == "else":
            anchor = node.end_byte
            origin = "block" if arm == "then" else "else"
            truth = arm == "then"
        elif self._if_stops(i) and \
                self._if_dominates_sink(i, sink_line):
            anchor = self._if_stmt_end_byte(i)
            origin = "exit"
            truth = False
        else:
            return None
        if key and self._plain_assign_between(anchor, key):
            return None
        return (cond, node, truth, origin)

    def _sink_cmp_facts(self, i: int, sink_line: int, key: str = ""):
        r = self._line_if_readings(i, sink_line, key)
        if r is None or not key:
            return []
        _cond, node, truth, origin = r
        if top_junctive(node) == "mixed":
            return []
        facts = []
        for leaf, ltruth in leaves(node, truth):
            f = self._seg_cmp_fact(leaf, key)
            if f is None:
                continue
            op, bound = f
            if truth:
                lab = "block"
            elif origin == "else":
                lab = "else_neg" if ltruth else "else"
            else:
                lab = "exit_neg" if ltruth else "exit"
            facts.append((op if ltruth else NEGATE[op], bound, lab,
                          leaf.text.decode(errors="replace").strip()))
        return facts

    _SWAP = MIRROR


    def _if_cond_node(self, i: int):
        if getattr(self, "_if_by_line", None) is None:
            m = {}

            def walk(n):
                if n.type == "if_statement":
                    ln = n.start_point[0]
                    if ln not in m or n.start_point < m[ln].start_point:
                        m[ln] = n
                for c in n.children:
                    walk(c)
            walk(self._ast_root)
            self._if_by_line = m
        node = self._if_by_line.get(i)
        if node is None:
            return None
        cond = node.child_by_field_name("condition")
        if cond is None:
            return None
        inner = [c for c in cond.named_children]
        return inner[0] if len(inner) == 1 else cond

    @staticmethod
    def _unwrap_node(n):
        while n is not None and n.type in ("parenthesized_expression",
                                           "cast_expression"):
            kids = [c for c in n.named_children if c.type != "type_descriptor"]
            n = kids[-1] if kids else None
        return n

    @staticmethod
    def _is_ident_chain(n) -> bool:
        if n is None:
            return False
        if n.type in ("identifier", "field_identifier"):
            return True
        if n.type == "field_expression":
            inner = [c for c in n.named_children]
            return (len(inner) == 2 and
                    NumericContractChecker._is_ident_chain(inner[0]) and
                    inner[1].type == "field_identifier")
        return False

    def _bound_of_node(self, n):
        n = self._unwrap_node(n)
        if n is None:
            return None
        if n.type == "number_literal":
            return self._lit_val(n.text.decode())
        if n.type == "identifier":
            t = n.text.decode()
            return CONST_MACROS.get(t, t)
        if n.type == "sizeof_expression":
            arg = n.named_children[-1] if n.named_children else None
            if arg is not None and arg.type == "string_literal":
                txt = arg.text.decode()[1:-1]
                return len(txt.encode().decode("unicode_escape")) + 1
            return 1
        if self._is_ident_chain(n):
            return n.text.decode()
        return None

    def _seg_cmp_fact(self, seg, key: str):
        n = self._unwrap_node(seg)
        if n is None or n.type != "binary_expression":
            return None
        op = self._op(n)
        if op not in ("<", "<=", ">", ">="):
            return None
        left = self._unwrap_node(n.children[0])
        right = self._unwrap_node(n.children[-1])
        if left is None or right is None:
            return None
        lkey = left.type in ("identifier", "field_expression") and \
            left.text.decode().replace(" ", "") == key
        rkey = right.type in ("identifier", "field_expression") and \
            right.text.decode().replace(" ", "") == key
        if lkey:
            b = self._bound_of_node(right)
            return (op, b) if b is not None else None
        if rkey:
            b = self._bound_of_node(left)
            return (self._SWAP[op], b) if b is not None else None
        return None

    def _clause_fact(self, clause: str, kp: str):
        c = clause.replace(" ", "")
        c = re.sub(r'^(?:\((?:unsigned|int|size_t|unsignedint|uint32_t)\))+', '', c)
        c = re.sub(r'sizeof\("([^"]*)"\)', lambda m: str(len(m.group(1)) + 1), c)
        c = re.sub(r'sizeof\([^()]*\)', '1', c)
        lit_re = r'(?:-?\d+[uUlL]*|(?:' + \
                 '|'.join(re.escape(k) for k in CONST_MACROS) + r'))'
        m = re.search(r'^' + kp + r'(<=|>=|<|>)(' + lit_re + r')$', c)
        if m:
            lit = self._lit_val(m.group(2))
            return (m.group(1), lit) if lit is not None else None
        m = re.search(r'^(' + lit_re + r')(<=|>=|<|>)' + kp + r'$', c)
        if m:
            lit = self._lit_val(m.group(1))
            if lit is None:
                return None
            flip = {"<=": ">=", "<": ">", ">=": "<=", ">": "<"}[m.group(2)]
            return flip, lit
        return None

    @staticmethod
    def _lit_val(tok: str) -> Optional[int]:
        t = tok.rstrip("uUlL")
        if t in CONST_MACROS:
            return CONST_MACROS[t]
        return _c_int_literal(t)

    def _sink_arm_map(self, sink_line: int) -> Dict[int, str]:
        hit = self._arm_cache.get(sink_line)
        if hit is not None:
            return hit
        m: Dict[int, str] = {}
        si = sink_line - 1
        if 0 <= si < len(self.lines):
            line_starts, off = [], 0
            for ln in self.lines:
                line_starts.append(off)
                off += len(ln.encode()) + 1
            txt = self.lines[si]
            cols = [k for k, ch in enumerate(txt) if not ch.isspace()]
            if cols:
                sb = getattr(self, "_sink_byte", 0)
                if line_starts[si] <= sb <= line_starts[si] + len(txt.encode()):
                    b0 = b1 = sb
                else:
                    b0 = line_starts[si] + len(txt[:cols[0]].encode())
                    b1 = line_starts[si] + len(txt[:cols[-1]].encode())
                node = self._sink_node(sink_line)
                n = node
                while n is not None:
                    if n.type in ("if_statement", "for_statement",
                                  "while_statement", "do_statement"):
                        arm0 = self._arm_of(n, b0)
                        arm1 = self._arm_of(n, b1)
                        if arm0 is not None and arm0 == arm1:
                            m.setdefault(n.start_point[0], arm0)
                    n = n.parent
        self._arm_cache[sink_line] = m
        return m

    def _sink_node(self, sink_line: int):
        if sink_line in self._node_cache:
            return self._node_cache[sink_line]
        node = None
        si = sink_line - 1
        if 0 <= si < len(self.lines):
            line_starts, off = [], 0
            for ln in self.lines:
                line_starts.append(off)
                off += len(ln.encode()) + 1
            txt = self.lines[si]
            line_end = line_starts[si] + len(txt.encode())
            sb = getattr(self, "_sink_byte", 0)
            b0 = sb if line_starts[si] <= sb <= line_end else None
            if b0 is None:
                cols = [k for k, ch in enumerate(txt) if not ch.isspace()]
                if cols:
                    b0 = line_starts[si] + len(txt[:cols[0]].encode())
            if b0 is not None:
                node = self._ast_root
                while True:
                    nxt = next((c for c in node.named_children
                                if c.start_byte <= b0 < c.end_byte), None)
                    if nxt is None:
                        break
                    node = nxt
        self._node_cache[sink_line] = node
        return node

    def _if_dominates_sink(self, if_line: int, sink_line: int) -> bool:
        if self._if_by_line is None:
            self._if_cond_node(0)
        k = (if_line, sink_line)
        if k in self._dom_cache:
            return self._dom_cache[k]
        res = False
        if self._if_by_line is not None:
            n_if = self._if_by_line.get(if_line)
            node = self._sink_node(sink_line)
            if n_if is not None and node is not None:
                def _key(n):
                    return (n.start_byte, n.end_byte, n.type)
                p = node
                while p is not None:
                    par = p.parent
                    if par is not None and n_if.parent is not None and \
                            _key(n_if.parent) == _key(par):
                        kids = list(par.children)
                        i_if = next((j for j, c in enumerate(kids)
                                     if _key(c) == _key(n_if)), -1)
                        i_p = next((j for j, c in enumerate(kids)
                                    if _key(c) == _key(p)), -1)
                        if 0 <= i_if < i_p and not any(
                                c.type == "case_statement"
                                for c in kids[i_if + 1:i_p + 1]):
                            res = True
                            break
                    p = par
        self._dom_cache[k] = res
        return res

    @staticmethod
    def _arm_of(stmt, byte_off: int):
        def _stmt_kids(n):
            return [c for c in n.children
                    if c.type.endswith("_statement") or
                    c.type == "declaration"]
        if stmt.type == "if_statement":
            else_clause = next((c for c in stmt.children
                                if c.type == "else_clause"), None)
            if else_clause is not None and \
                    else_clause.start_byte <= byte_off < else_clause.end_byte:
                return "else"
            kids = _stmt_kids(stmt)
            body = kids[0] if kids else None
        else:
            kids = _stmt_kids(stmt)
            body = kids[-1] if kids else None
        if body is not None and body.start_byte <= byte_off < body.end_byte:
            return "then"
        return None

    @staticmethod
    def _no_fallthrough(node) -> bool:
        return _gm_no_fallthrough(node)

    def _if_stops(self, i: int) -> bool:
        if self._if_cond_node(i) is None:
            return False
        n_if = self._if_by_line.get(i)
        cons = n_if.child_by_field_name("consequence") if n_if else None
        return cons is not None and self._no_fallthrough(cons)

    def _flow_graph(self):
        if getattr(self, "_flow", None) is None:
            try:
                fg = _FlowGraph(self._ast_root)
                self._flow = fg if fg.ok else None
            except Exception:
                self._flow = None
        return self._flow

    def _dominates(self, line_idx: int, sink_line: int) -> bool:
        fg = self._flow_graph()
        if fg is not None:
            return fg.dominates_row(line_idx + 1, sink_line)
        return chain_prefix(self.chains, line_idx, sink_line - 1)

    def _plain_assign_between(self, anchor: int, key: str) -> bool:
        sb = getattr(self, "_sink_byte", 0)
        import bisect
        fg = self._flow_graph()
        sink_row = bisect.bisect_right(self._line_starts, sb) - 1 + 1
        for start_b, e in self._assign_ends.get(key, []):
            if anchor < e <= sb:
                if fg is None:
                    return True
                wrow = bisect.bisect_right(self._line_starts, start_b) - 1 + 1
                if fg.reaches(wrow, sink_row):
                    return True
        return False

    def _line_end(self, i: int) -> int:
        return self._line_starts[i] + len(self.lines[i].encode())

    def _write_end_byte(self, i: int, key: str) -> int:
        k = (i, key)
        if k in self._write_end_cache:
            return self._write_end_cache[k]

        def _unwrap(node):
            if node.type == "pointer_declarator":
                for ch in node.named_children:
                    if ch.type == "identifier":
                        return ch.text.decode()
            return self._plain_key(node.text.decode())

        found = []

        def walk(n):
            if n.start_point[0] == i:
                if n.type in ("assignment_expression", "init_declarator"):
                    kids = n.named_children
                    if len(kids) >= 2 and _unwrap(kids[0]) == key:
                        found.append(n.end_byte)
                elif n.type == "update_expression" and n.named_children and \
                        n.named_children[0].text.decode() == key:
                    found.append(n.end_byte)
            for c in n.children:
                walk(c)
        walk(self._ast_root)
        end = max(found) if found else self._line_end(i)
        self._write_end_cache[k] = end
        return end

    def _if_stmt_end_byte(self, i: int) -> int:
        self._if_cond_node(i)
        n = (self._if_by_line or {}).get(i)
        return n.end_byte if n is not None else self._line_end(i)

    def _for_body_start_byte(self, i: int) -> int:
        if self._for_by_line is None:
            m = {}

            def walk(n):
                if n.type == "for_statement":
                    m.setdefault(n.start_point[0], n)
                for c in n.children:
                    walk(c)
            walk(self._ast_root)
            self._for_by_line = m
        n = self._for_by_line.get(i)
        if n is not None:
            body = n.child_by_field_name("body")
            if body is not None:
                return body.start_byte
            return n.end_byte
        return self._line_end(i)

    def _stmt_end_byte(self, i: int) -> int:
        best = None

        def walk(n):
            nonlocal best
            if n.start_point[0] == i and n.type.endswith("_statement"):
                if best is None or n.end_byte > best:
                    best = n.end_byte
            for c in n.children:
                walk(c)
        walk(self._ast_root)
        return best if best is not None else self._line_end(i)

    def _check_alloc_write(self, sink: Sink, r: Dict) -> Dict:
        base, size_expr = sink.array, sink.bound_expr
        slo, shi, snote, sbacked = self._interval_text(size_expr, sink.line)
        ilo, ihi, inote, ibacked = (self._interval(sink.node, sink.line)
                                    if sink.node is not None else
                                    (I32_LO, I32_HI, "", False))
        idx_vars = c_facts.c_words(sink.expr)
        loop_note = ""
        for v in idx_vars:
            for i in range(sink.line - 2, -1, -1):
                if re.match(r'^\s*for\s*\(', self.lines[i]) and \
                        re.search(r'\b' + v + r'\b\s*[<>=]', self.lines[i]):
                    loop_note = f"{v} driven by for loop: {self.lines[i].strip()[:60]}"
                    break
            if loop_note:
                break
        ce, cert = self._write_counterexample(sink, size_expr, slo, shi)
        if ce:
            r["verdict"] = "violation"
            r["reason"] = (f"{'counterexample' if cert else 'type-endpoint substitution'}: {ce} — "
                           f"out-of-bounds write reachable at {base}[{sink.expr}]")
            return r
        size_vars = set(c_facts.c_words(size_expr))
        idx_vars = set(c_facts.c_words(sink.expr))
        shared = size_vars & idx_vars
        shared_note = ""
        if shared:
            shared_note = ("⚠️ allocation size and write index share variable(s) {" + ", ".join(sorted(shared)) +
                           "} — check each value of that variable (especially boundary values): "
                           "can the index be >= the allocation size?")
        r["interval"] = f"write index [{ilo},{ihi}] vs allocation size [{slo},{shi}]"
        r["facts"] = "; ".join(x for x in (snote, inote, loop_note, shared_note) if x)
        if ibacked and ilo >= shi:
            r["verdict"] = "violation"
            r["reason"] = (f"write index [{ilo},{ihi}] is always >= allocation size upper bound {shi} — "
                           f"out-of-bounds write to {base} is guaranteed")
            return r
        r["verdict"] = "gray"
        r["reason"] = (f"relationship between write index for {base}[{sink.expr}] and allocation size "
                       f"{size_expr} in [{slo},{shi}] is undetermined")
        return r

    def _violation_counterexample(self, sink: Sink, rt_lo: int, rt_hi: int):
        expr = "".join(sink.expr.split())
        keys = re.findall(r'[A-Za-z_]\w*(?:(?:->|\.)[A-Za-z_]\w*)*', expr)
        for k in keys:
            if k in ("sizeof", "struct", "unsigned", "int", "size_t"):
                continue
            klo, khi, knote, kbacked = self._key_interval(k, sink.line)
            if not knote:
                continue
            tlo, thi = self.type_facts.get(k, (I32_LO, I32_HI))
            for v in (khi, klo):
                sub = re.sub(r'sizeof\s*\([^()]*\)', '1', expr)
                sub = re.sub(r'\b' + re.escape(k) + r'\b', str(v), sub)
                if "**" in sub or not sub or not all(
                        c.isdecimal() or c.isspace() or c in "+-*/()"
                        for c in sub):
                    continue
                val = _exact_int_eval(sub)
                if val is None:
                    continue
                if val > rt_hi or val < rt_lo:
                    approx = "≥" if "sizeof" in expr else "="
                    certifiable = k in self.param_names or v not in (tlo, thi)
                    return (f"{k}={v} -> result {approx} {val} outside "
                            f"{rt_lo}..{rt_hi}", certifiable)
        return "", False

    def _write_counterexample(self, sink: Sink, size_expr: str,
                              slo: int, shi: int):
        idx_vars = set(c_facts.c_words(sink.expr))
        for i in range(sink.line - 2, -1, -1):
            lt = self.lines[i].replace(" ", "")
            m = re.search(r'for\((\w+)=(-?\d+);\1<(\w+);\1\+=(\d+)\)', lt)
            if not m or m.group(1) not in idx_vars:
                continue
            i0, k = _c_int_literal(m.group(2)), _c_int_literal(m.group(4))
            if i0 is None or k is None or k < 1:
                continue
            var, bound = m.group(1), m.group(3)
            rel = None
            if size_expr.replace(" ", "") == bound:
                rel = lambda s: s
            elif size_expr.replace(" ", "") in (bound + "+1", "1+" + bound):
                rel = lambda s: s - 1
            elif size_expr.replace(" ", "") in (bound + "-1",):
                rel = lambda s: s + 1
            if rel is None:
                continue
            _, _, bnote, _ = self._key_interval(bound, sink.line)
            cert = (bound in self.param_names or
                    bool(re.search(r'L\d+:|KB:', bnote)))
            for s in range(max(1, slo), min(slo + 8, shi) + 1):
                b = rel(s)
                if b < 0:
                    continue
                exit_v = i0 + ((b - i0 + k - 1) // k) * k
                expr_txt = sink.expr.replace(" ", "")
                expr_txt = re.sub(r'\b' + re.escape(var) + r'\b', str(exit_v), expr_txt)
                expr_txt = re.sub(r'\b' + re.escape(bound) + r'\b', str(b), expr_txt)
                if "**" in expr_txt or not expr_txt or not all(
                        c.isdecimal() or c.isspace() or c in "+-*/()"
                        for c in expr_txt):
                    return None, False
                idx_val = _exact_int_eval(expr_txt)
                if idx_val is None:
                    return None, False
                if idx_val >= s:
                    return (f"when {bound}={b}, loop exits with {var}={exit_v}, "
                            f"{sink.expr}={idx_val} >= allocation size {s}", cert)
            return None, False
        return None, False

    def _array_dims_index(self):
        if getattr(self, "_decl_dims", None) is not None:
            return self._decl_dims
        idx = {}

        def w(n):
            if n.type == "array_declarator":
                top = n
                while top.parent is not None and top.parent.type in (
                        "array_declarator", "pointer_declarator",
                        "init_declarator"):
                    top = top.parent
                name = None

                def c2(x):
                    nonlocal name
                    if x.type == "identifier" and name is None:
                        name = x.text.decode()
                    for y in x.named_children:
                        c2(y)
                c2(top)
                dims = []
                x = top
                while x is not None and x.type == "array_declarator":
                    kc = x.named_children
                    if len(kc) >= 2:
                        dims.append(kc[1])
                    x = kc[0] if kc else None
                if name and dims and name not in idx:
                    idx[name] = sorted(dims, key=lambda d: d.start_byte)
            for c in n.children:
                w(c)
        w(self._ast_root)
        self._decl_dims = idx
        return idx

    def _declared_array_size(self, sink):
        if sink.node is None:
            return None, ""
        par = sink.node.parent
        if par is None or par.type != "subscript_expression":
            return None, ""
        base = par.named_children[0] if par.named_children else None
        pos = 1
        while base is not None and base.type == "subscript_expression":
            pos += 1
            base = base.named_children[0] if base.named_children else None
        if base is None or base.type != "identifier":
            return None, ""
        name = base.text.decode()
        dims = self._array_dims_index().get(name)
        if not dims or len(dims) < pos:
            return None, ""
        d = dims[pos - 1]
        if d.type != "number_literal":
            return None, ""
        size = _c_int_literal(d.text.decode())
        if size is None:
            return None, ""
        all_dims = name + "".join(f"[{x.text.decode()}]" for x in dims)
        return size, f"{all_dims} dim #{pos}"

    def _check_index(self, sink: Sink, r: Dict) -> Dict:
        size, dim_desc = self._declared_array_size(sink)
        if size is not None and sink.node is not None:
            ilo, ihi, inote, ibacked = self._interval(sink.node, sink.line)
            r["interval"] = f"[{ilo}, {ihi}]"
            if inote:
                r["facts"] = inote
            if ilo >= 0 and ihi <= size - 1 and self._has_facts(inote):
                r["verdict"] = "safe"
                r["reason"] = (f"index provably in [0, {size-1}] "
                               f"(declared {dim_desc})")
                return r
            if (ilo < 0 or ihi >= size) and ibacked:
                r["verdict"] = "violation"
                r["reason"] = (f"index interval [{ilo}, {ihi}] escapes the "
                               f"declared {dim_desc}")
                return r
        key = sink.index_key
        if key is None:
            r["reason"] = "index expression too complex"
            return r
        kp = BOUNDARY_L + re.escape(key) + BOUNDARY_R
        upper_check = None
        lower_check = False
        gt_stop = None
        ge_stop = None
        neg_assigned = None
        for i in range(sink.line - 1, -1, -1):
            for op, bound, origin, _lf in self._sink_cmp_facts(i, sink.line, sink.index_key):
                if origin in ("block", "exit_neg", "else", "else_neg"):
                    if op == ">=" and isinstance(bound, int) and bound >= 0:
                        lower_check = True
                    if isinstance(bound, str) and upper_check is None and \
                            op in ("<", "<="):
                        upper_check = (i + 1, bound + ("+1" if op == "<=" else ""))
                elif origin == "exit":
                    if isinstance(bound, str):
                        if op == "<=" and gt_stop is None:
                            gt_stop = (i + 1, bound)
                        elif op == "<" and ge_stop is None:
                            ge_stop = (i + 1, bound)
                    elif op == ">=" and isinstance(bound, int) and bound >= 0:
                        lower_check = True
            if neg_assigned is None:
                m = re.search(kp + r'\s*=\s*-(\d+)\s*;', self.lines[i].replace(" ", ""))
                if m and (_c_int_literal(m.group(1)) or 0) > 0:
                    neg_assigned = i + 1
        if gt_stop and (sink.bound_expr == gt_stop[1] or
                        self._related_names(gt_stop[1], sink.array)):
            r["verdict"] = "violation"
            r["reason"] = (f"V1 off-by-one: check at L{gt_stop[0]} allows {key} == {gt_stop[1]} "
                           f"({key} > {gt_stop[1]} bails), but the index contract needs {key} < {gt_stop[1]}")
            return r
        if upper_check and not lower_check and neg_assigned:
            r["verdict"] = "violation"
            r["reason"] = (f"V2 missing lower bound: only {key} < {upper_check[1]} checked at "
                           f"L{upper_check[0]}, but {key} = -… at L{neg_assigned} — negative index possible")
            return r
        upper_est = upper_check or ge_stop
        if upper_est and not lower_check and neg_assigned is None and \
                self.type_facts.get(key, (0, 0))[0] < 0:
            src = upper_check or ge_stop
            r["verdict"] = "gray"
            r["reason"] = (f"only {key} < {src[1]} checked at L{src[0]} "
                           f"and {key} is signed — lower bound unverified")
            return r
        if lower_check and upper_est:
            src = upper_check or ge_stop
            r["verdict"] = "safe"
            r["reason"] = (f"both bounds checked: {key} >= 0 holds at sink, "
                           f"{key} < {src[1]} at L{src[0]}")
            return r
        if lower_check:
            r["verdict"] = "gray"
            r["reason"] = (f"only lower bound {key} >= 0 verified — "
                           f"upper bound unverified, LLM decides")
            return r
        r["reason"] = "index use with no provable bounds facts — LLM decides"
        return r

    @staticmethod
    def _related_names(bound: str, array: str) -> bool:
        def norm(s):
            s = s.split("[")[0].replace("->", "_").replace(".", "_").lower()
            return "".join(seg for seg in s.split("_")
                           if seg not in ("num", "nr", "n", "info", "ctx"))
        b, a = norm(bound), norm(array)
        if not b or not a:
            return False
        return (b in a or a in b) and len(b) >= 4
