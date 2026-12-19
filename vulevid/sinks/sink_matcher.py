import re
from dataclasses import dataclass, field
from typing import List, Optional, Dict
from tree_sitter import Language, Parser
import tree_sitter_cpp

from code_facts.c_facts import int_literal
from code_facts import c_facts


@dataclass
class SinkDef:
    name: str
    category: str
    key_arg_positions: Dict[str, int] = field(default_factory=dict)
    patterns: List[str] = field(default_factory=list)
    severity: str = "high"
    implicit_size: bool = False
    notes: str = ""

    def __post_init__(self):
        if not self.patterns:
            self.patterns = [self.name]


EXACT_MATCH_ONLY = set()
EXACT_ONLY_STRICT = set()

_PATTERN_WORDS: Dict[str, List[str]] = {}


def _pattern_words(pattern: str) -> List[str]:
    if pattern not in _PATTERN_WORDS:
        _PATTERN_WORDS[pattern] = SinkMatcher._words(pattern)
    return _PATTERN_WORDS[pattern]



ALL_SINKS: Dict[str, SinkDef] = {}


def _in_sizeof(node) -> bool:
    n = node.parent
    while n is not None:
        if n.type == "sizeof_expression":
            return True
        n = n.parent
    return False


def _is_ptr_arithmetic(star_node) -> bool:
    named = [c for c in star_node.named_children]
    if len(named) == 1 and named[0].type == "parenthesized_expression":
        stack = [named[0]]
        while stack:
            c = stack.pop()
            if c.type == "binary_expression":
                if any(x.type in ("+", "-") for x in c.children):
                    return True
            stack.extend(c.children)
    return False


@dataclass
class SinkMatch:
    func_name: str
    category: str
    line: int
    col: int
    args: List[str]
    raw_text: str
    severity: str
    confidence: str
    matched_sink: str
    key_arg_indices: Dict[str, int] = field(default_factory=dict)
    notes: str = ""
    base_expr: str = ""
    base_kind: str = ""
    base_kinds: tuple = ()
    base_guarded: bool = False
    guard_note: str = ""

    def __repr__(self):
        return (f"SinkMatch({self.category}, line={self.line}, "
                f"{self.func_name}({', '.join(self.args[:3])}), "
                f"confidence={self.confidence}, severity={self.severity})")


class SinkMatcher:
    def __init__(self):
        self.lang = Language(tree_sitter_cpp.language())
        self.parser = Parser(self.lang)

    def match(self, source_code: str) -> List[SinkMatch]:
        tree = self.parser.parse(bytes(source_code, "utf8"))
        root = tree.root_node

        call_exprs = self._collect_call_expressions(root)

        sinks = []
        for call in call_exprs:
            match = self._match_sink_db(call)
            if match:
                sinks.append(match)

        deref_sinks = self._detect_deref_patterns(root)
        sinks.extend(deref_sinks)

        delete_sinks = self._detect_delete_expressions(root)
        sinks.extend(delete_sinks)

        div_sinks = self._detect_div_zero_patterns(root)
        sinks.extend(div_sinks)

        call_index_sinks = self._detect_call_index_patterns(root)
        sinks.extend(call_index_sinks)

        sinks.sort(key=lambda s: s.line)
        return sinks

    @staticmethod
    def _walk_children(n):
        return c_facts.walk_nodes(n)


    def _collect_call_expressions(self, node) -> List[dict]:
        results = []
        if node.type == "call_expression":
            info = self._extract_call_info(node)
            if info:
                results.append(info)

        for child in node.children:
            results.extend(self._collect_call_expressions(child))
        return results

    def _extract_call_info(self, node) -> Optional[dict]:
        func_node = node.child_by_field_name("function")
        if func_node is None:
            return None

        func_name = None
        method_name = None
        if func_node.type == "identifier":
            func_name = func_node.text.decode("utf8")
        elif func_node.type == "field_expression":
            func_name = func_node.text.decode("utf8")
            field = func_node.child_by_field_name("field")
            if field is not None:
                method_name = field.text.decode("utf8")
        elif func_node.type == "qualified_identifier":
            func_name = func_node.text.decode("utf8")
            method_name = func_name.rsplit("::", 1)[-1]
        elif func_node.type == "template_function":
            inner = func_node.child_by_field_name("name")
            if inner:
                func_name = inner.text.decode("utf8")

        if func_name is None:
            return None

        args = []
        args_node = node.child_by_field_name("arguments")
        if args_node:
            for child in args_node.children:
                if child.is_named and child.type != "comment":
                    args.append(child.text.decode("utf8"))

        line = node.start_point[0] + 1
        col = node.start_point[1]
        raw = node.text.decode("utf8")

        return {
            "func_name": func_name,
            "method_name": method_name,
            "args": args,
            "line": line,
            "col": col,
            "raw_text": raw,
            "node": node,
        }


    def _match_sink_db(self, call: dict) -> Optional[SinkMatch]:
        func_name = call["func_name"]
        method_name = call.get("method_name")

        match_name = func_name
        if func_name not in ALL_SINKS and method_name and \
                method_name in ALL_SINKS:
            match_name = method_name
        if match_name in ALL_SINKS:
            sd = ALL_SINKS[match_name]
            return SinkMatch(
                func_name=func_name,
                category=sd.category,
                line=call["line"],
                col=call["col"],
                args=call["args"],
                raw_text=call["raw_text"],
                severity=sd.severity,
                confidence="exact",
                matched_sink=sd.name,
                notes=sd.notes,
                key_arg_indices=sd.key_arg_positions,
            )

        short_name = func_name
        for sep in ("->", ".", "::"):
            if sep in short_name:
                short_name = short_name.rsplit(sep, 1)[-1]
        names_to_try = [func_name]
        if short_name != func_name:
            names_to_try.append(short_name)

        for try_name in names_to_try:
            try_lower = try_name.lower()
            for sink_name, sd in ALL_SINKS.items():
                for pattern in sd.patterns:
                    want = _pattern_words(pattern)
                    if want and want[-1] in try_lower and self._is_word_match(try_name, pattern):
                        if sink_name in EXACT_ONLY_STRICT:
                            continue
                        if sink_name in EXACT_MATCH_ONLY:
                            nl = try_name.lower()
                            if "_" not in nl and "::" not in nl:
                                continue
                        return SinkMatch(
                            func_name=func_name,
                            category=sd.category,
                            line=call["line"],
                            col=call["col"],
                            args=call["args"],
                            raw_text=call["raw_text"],
                            severity=sd.severity,
                            confidence="fuzzy",
                            matched_sink=sd.name,
                            notes=f"Fuzzy match: '{func_name}' contains '{pattern}'. {sd.notes}",
                            key_arg_indices=sd.key_arg_positions,
                        )

        return None

    @classmethod
    def _words(cls, text: str) -> List[str]:
        out = []
        for segment in text.replace("::", "_").replace("->", "_").replace(".", "_").split("_"):
            if segment:
                out.extend(p.lower() for p in cls._split_camel_case(segment) if p)
        return out

    @classmethod
    def _is_word_match(cls, func_name: str, pattern: str) -> bool:
        want = _pattern_words(pattern)
        if not want:
            return False
        words = cls._words(func_name)
        if len(want) == 1:
            return pattern.lower() in words
        return any(words[i:i + len(want)] == want for i in range(len(words) - len(want) + 1))

    @staticmethod
    def _split_camel_case(s: str) -> List[str]:
        if not s:
            return [s]
        parts = []
        current = s[0]
        for i in range(1, len(s)):
            c = s[i]
            prev_lower = s[i-1].islower()
            curr_upper = c.isupper()
            prev_digit = s[i-1].isdigit()
            curr_letter = c.isalpha()

            if (prev_lower and curr_upper) or (prev_digit and curr_letter) or (s[i-1].isalpha() and c.isdigit()):
                if current:
                    parts.append(current)
                current = c
            else:
                current += c
        if current:
            parts.append(current)
        return [p.lower() for p in parts if p]


    def _detect_deref_patterns(self, root) -> List[SinkMatch]:
        results = []
        deref_nodes = self._collect_deref_nodes(root)

        for dn in deref_nodes:
            line = dn["line"]
            col = dn["col"]
            raw = dn["raw_text"]
            dtype = dn["type"]

            if dtype == "subscript_deref":
                is_var_index = dn.get("index_is_variable", True)
                if is_var_index:
                    index_text = dn.get("index_text", "")
                    results.append(SinkMatch(
                        func_name=f"<{dtype}>",
                        category="bounds_violation",
                        line=line, col=col,
                        args=[index_text] if index_text else [raw],
                        raw_text=raw,
                        severity="high",
                        confidence="exact",
                        matched_sink=dtype,
                        key_arg_indices={"size_arg": 0},
                        notes="Array/pointer subscript with variable index — potential OOB",
                    ))
                else:
                    pass

            elif dtype == "star_deref":
                is_ptr_arithmetic = dn.get("is_pointer_arithmetic", False)
                if is_ptr_arithmetic:
                    results.append(SinkMatch(
                        func_name=f"<{dtype}>",
                        category="bounds_violation",
                        line=line, col=col,
                        args=[raw],
                        raw_text=raw,
                        severity="high",
                        confidence="exact",
                        matched_sink=dtype,
                        notes="Pointer arithmetic dereference — potential OOB",
                    ))
                else:
                    results.append(SinkMatch(
                        func_name=f"<{dtype}>",
                        category="invalid_deref",
                        line=line, col=col,
                        args=[raw],
                        raw_text=raw,
                        severity="medium",
                        confidence="exact",
                        matched_sink=dtype,
                        notes="Pointer dereference — check NULL guard",
                    ))

            elif dtype == "arrow_deref":
                results.append(SinkMatch(
                    func_name=f"<{dtype}>",
                    category="invalid_deref",
                    line=line, col=col,
                    args=[raw],
                    raw_text=raw,
                    severity="medium",
                    confidence="exact",
                    matched_sink=dtype,
                    notes="Arrow dereference — check NULL guard",
                ))

        return results

    def _collect_deref_nodes(self, node) -> List[dict]:
        if _in_sizeof(node):
            return []
        results = []
        node_type = node.type

        if node_type == "field_expression":
            text = node.text.decode("utf8")
            if "->" in text:
                results.append({
                    "type": "arrow_deref",
                    "line": node.start_point[0] + 1,
                    "col": node.start_point[1],
                    "raw_text": text[:120],
                })

        elif node_type == "subscript_expression":
            text = node.text.decode("utf8")
            index_is_variable = True
            index_text = ""
            for child in node.children:
                if child.type == "subscript_argument_list":
                    raw_arg = child.text.decode("utf8").strip()
                    if raw_arg.startswith("[") and raw_arg.endswith("]"):
                        index_text = raw_arg[1:-1].strip()
                    else:
                        index_text = raw_arg
                    break

            if index_text:
                if index_text.isdigit():
                    index_is_variable = False
                elif "sizeof" in index_text:
                    index_is_variable = False

            results.append({
                "type": "subscript_deref",
                "line": node.start_point[0] + 1,
                "col": node.start_point[1],
                "raw_text": text[:120],
                "index_is_variable": index_is_variable,
                "index_text": index_text,
            })

        elif node_type in ("unary_expression", "pointer_expression"):
            text = node.text.decode("utf8")
            if text.startswith("*"):
                parent_type = node.parent.type if node.parent else ""
                if parent_type not in ("pointer_declarator", "parameter_declaration",
                                       "declaration", "init_declarator"):
                    is_arithmetic = _is_ptr_arithmetic(node)
                    results.append({
                        "type": "star_deref",
                        "line": node.start_point[0] + 1,
                        "col": node.start_point[1],
                        "raw_text": text[:120],
                        "is_pointer_arithmetic": is_arithmetic,
                    })

        for child in node.children:
            results.extend(self._collect_deref_nodes(child))

        return results


    def _detect_div_zero_patterns(self, root) -> List[SinkMatch]:
        results = []
        for dn in self._collect_div_nodes(root):
            denom = dn["denominator"].strip()
            stripped = denom.replace(" ", "")
            _dv = int_literal(stripped)
            if _dv is not None and _dv != 0:
                continue
            if re.fullmatch(r'\d*\.\d+([fF]|[eE][+-]?\d+)?', stripped):
                continue
            if "sizeof" in stripped:
                continue
            results.append(SinkMatch(
                func_name=f"<{dn['type']}>",
                category="div_zero",
                line=dn["line"], col=dn["col"],
                args=[denom],
                raw_text=dn["raw_text"],
                severity="high",
                confidence="exact",
                matched_sink=dn["type"],
                key_arg_indices={"size_arg": 0},
                notes="Division/modulo with variable denominator — potential divide-by-zero",
            ))
        return results

    def _collect_div_nodes(self, node) -> List[dict]:
        results = []
        node_type = node.type

        if node_type == "binary_expression":
            op_child = next((c for c in node.children if c.type in ("/", "%")), None)
            named = [c for c in node.children if c.is_named]
            if op_child and len(named) >= 2:
                right = named[-1]
                results.append({
                    "type": "div_op" if op_child.type == "/" else "mod_op",
                    "line": node.start_point[0] + 1,
                    "col": node.start_point[1],
                    "raw_text": node.text.decode("utf8")[:120],
                    "denominator": right.text.decode("utf8").strip(),
                })

        elif node_type == "assignment_expression":
            op_child = next((c for c in node.children if c.type in ("/=", "%=")), None)
            named = [c for c in node.children if c.is_named]
            if op_child and len(named) >= 2:
                right = named[-1]
                results.append({
                    "type": "div_op" if op_child.type == "/=" else "mod_op",
                    "line": node.start_point[0] + 1,
                    "col": node.start_point[1],
                    "raw_text": node.text.decode("utf8")[:120],
                    "denominator": right.text.decode("utf8").strip(),
                })

        for child in node.children:
            results.extend(self._collect_div_nodes(child))

        return results

    def _detect_delete_expressions(self, root) -> List[SinkMatch]:
        results = []
        delete_nodes = self._collect_delete_nodes(root)
        for dn in delete_nodes:
            results.append(SinkMatch(
                func_name="delete",
                category="lifetime_violation",
                line=dn["line"],
                col=dn["col"],
                args=[dn.get("ptr_name", "")],
                raw_text=dn["raw_text"],
                severity="high",
                confidence="exact",
                matched_sink="delete",
                key_arg_indices={"ptr_arg": 0},
                notes="C++ delete — UAF, double delete risk",
            ))
        return results

    def _collect_delete_nodes(self, node) -> List[dict]:
        results = []
        if node.type == "delete_expression":
            text = node.text.decode("utf8")
            line = node.start_point[0] + 1
            col = node.start_point[1]

            ptr_name = ""
            for child in node.children:
                if child.type not in ("delete", "delete[]", "[", "]", ";", " "):
                    ptr_name = child.text.decode("utf8")
                    break

            if not ptr_name:
                text_stripped = text.strip().rstrip(";")
                if text_stripped.startswith("delete[]"):
                    ptr_name = text_stripped[len("delete[]"):].strip()
                elif text_stripped.startswith("delete"):
                    ptr_name = text_stripped[len("delete"):].strip()

            results.append({
                "line": line,
                "col": col,
                "raw_text": text.strip()[:120],
                "ptr_name": ptr_name,
            })

        for child in node.children:
            results.extend(self._collect_delete_nodes(child))
        return results

    def _detect_call_index_patterns(self, root) -> List[SinkMatch]:
        declared = set()
        stack = [root]
        while stack:
            n = stack.pop()
            if n.type == "declaration":
                for d in n.children:
                    decl = None
                    if d.type == "init_declarator":
                        decl = d.child_by_field_name("declarator")
                    elif d.type == "declarator":
                        decl = d
                    while (decl is not None
                           and decl.type == "reference_declarator"
                           and decl.children):
                        decl = decl.children[-1]
                    if decl is not None and decl.type == "identifier":
                        declared.add(decl.text.decode("utf8"))
            stack.extend(n.children)

        results = []
        for call in self._collect_call_expressions(root):
            name = call["func_name"]
            if not name or not name.isidentifier():
                continue
            if name in ALL_SINKS:
                continue
            if call.get("method_name") or any(
                    sep in name for sep in ("::", "->", ".")):
                continue
            if name not in declared:
                continue
            args = call.get("args") or []
            if not (1 <= len(args) <= 4):
                continue
            if any('"' in a for a in args):
                continue
            if not any(c_facts.has_identifier(a) or a.strip().isdigit()
                       for a in args):
                continue
            results.append(SinkMatch(
                func_name=name,
                category="bounds_violation",
                line=call["line"], col=call["col"],
                args=args,
                raw_text=call["raw_text"],
                severity="high",
                confidence="exact",
                matched_sink="call_index",
                key_arg_indices={"size_arg": 0},
                notes="Call-syntax indexing on local object "
                      "(operator()/functor) — potential OOB",
            ))

        stack = [root]
        while stack:
            n = stack.pop()
            if n.type == "call_expression":
                outer_func = n.child_by_field_name("function")
                if outer_func is not None and outer_func.type == "call_expression":
                    inner_callee = outer_func.child_by_field_name("function")
                    if inner_callee is not None and inner_callee.type == "field_expression":
                        field = inner_callee.child_by_field_name("field")
                        if (field is not None
                                and field.type == "template_method"):
                            inner_name = field.child_by_field_name("name")
                            if inner_name is None:
                                cands = [c for c in field.children
                                         if c.type == "field_identifier"]
                                inner_name = cands[0] if cands else None
                            field = inner_name
                        head_method = (field.text.decode("utf8")
                                       if field is not None else "")
                        if head_method and head_method not in ALL_SINKS:
                            base_node = inner_callee
                            while (base_node.type not in ("identifier",)
                                   and base_node.children):
                                base_node = base_node.children[0]
                            base_name = (base_node.text.decode("utf8")
                                         if base_node.type == "identifier" else "")
                            if base_name in declared:
                                args_node = n.child_by_field_name("arguments")
                                c_args = [
                                    c.text.decode("utf8") for c in args_node.children
                                    if c.type not in ("(", ")", ",", "comment")
                                ] if args_node else []
                                if (1 <= len(c_args) <= 4
                                        and not any('"' in a for a in c_args)
                                        and any(c_facts.has_identifier(a)
                                                or a.strip().isdigit()
                                                for a in c_args)):
                                    results.append(SinkMatch(
                                        func_name=head_method,
                                        category="bounds_violation",
                                        line=n.start_point[0] + 1,
                                        col=n.start_point[1],
                                        args=c_args,
                                        raw_text=n.text.decode("utf8"),
                                        severity="high",
                                        confidence="exact",
                                        matched_sink="call_index",
                                        key_arg_indices={"size_arg": 0},
                                        notes=f"Chained call-index: {base_name}."
                                              f"{head_method}(...)({', '.join(c_args)}) "
                                              "— accessor view indexed via "
                                              "operator() — potential OOB",
                                    ))
            stack.extend(n.children)
        return results
