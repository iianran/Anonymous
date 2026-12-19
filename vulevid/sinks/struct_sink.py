from sinks.sink_matcher import SinkMatcher, SinkMatch
from code_facts.c_facts import has_identifier, int_literal, is_identifier
from analysis import guard_model


def _is_arrow(field_node):
    return any(not c.is_named and c.text is not None
               and c.text.decode() == "->" for c in field_node.children)

from sinks.sink_matcher import _is_ptr_arithmetic


_TYPE_ARG_NODES = ("type_identifier", "primitive_type", "sized_type_specifier",
                   "struct_specifier", "union_specifier", "enum_specifier")


def _in_error_region(node):
    if node.has_error:
        return True
    n = node.parent
    while n is not None:
        if n.type == "ERROR":
            return True
        n = n.parent
    return False


def _call_index_write(lhs):
    if lhs.has_error:
        return None
    args = lhs.child_by_field_name("arguments")
    arglist = args.named_children if args is not None else []
    if not arglist:
        return None
    if all(a.type in _TYPE_ARG_NODES for a in arglist):
        return None
    fn = lhs.child_by_field_name("function")
    name = fn.text.decode() if fn is not None else ""
    base = name
    for sep in ("::", "->", "."):
        if sep in base:
            base = base.rsplit(sep, 1)[-1]
    base = base.split("<")[0].strip()
    if base.isascii() and base == base.upper() and is_identifier(base):
        return None
    return {
        "type": "call_index_write",
        "line": lhs.start_point[0] + 1,
        "col": lhs.start_point[1],
        "raw_text": lhs.text.decode("utf8")[:120],
        "index_text": ", ".join(
            a.text.decode("utf8") for a in arglist)[:80],
    }


def _base_expr(node):
    named = node.named_children
    if named:
        return named[0].text.decode("utf8")[:120]
    return ""


def _is_call_receiver(node):
    p = node.parent
    if p is None or p.type != "call_expression":
        return False
    named = p.named_children
    return bool(named) and named[0].start_byte == node.start_byte \
        and named[0].end_byte == node.end_byte


def _in_call_callee(node) -> bool:
    n = node
    while n is not None:
        p = n.parent
        if p is not None and p.type == "call_expression":
            kids = p.named_children
            if kids and kids[0].start_byte <= n.start_byte \
                    and n.end_byte <= kids[0].end_byte:
                return True
        n = p
    return False


def _collect_deref_nodes_v2(self, node):
    from sinks.sink_matcher import _in_sizeof
    if _in_sizeof(node):
        return []
    results = []
    node_type = node.type

    if node_type == "field_expression":
        if _is_arrow(node) and not _is_call_receiver(node):
            results.append({
                "type": "arrow_deref",
                "line": node.start_point[0] + 1,
                "col": node.start_point[1],
                "raw_text": node.text.decode("utf8")[:120],
                "base_expr": _base_expr(node),
                "node": node,
            })

    elif node_type == "subscript_expression":
        text = node.text.decode("utf8")
        index_is_variable = True
        index_text = ""
        for child in node.children:
            if child.type == "subscript_argument_list":
                idx = child.named_children[0] if child.named_children else None
                if idx is not None:
                    index_text = idx.text.decode("utf8").strip()
                    if idx.type in ("number_literal", "sizeof_expression"):
                        index_is_variable = False
                break
        results.append({
            "type": "subscript_deref",
            "line": node.start_point[0] + 1,
            "col": node.start_point[1],
            "raw_text": text[:120],
            "base_expr": _base_expr(node),
            "index_is_variable": index_is_variable,
            "index_text": index_text,
            "node": node,
        })

    elif node_type in ("unary_expression", "pointer_expression"):
        text = node.text.decode("utf8")
        if text.startswith("*"):
            parent_type = node.parent.type if node.parent else ""
            if parent_type not in ("pointer_declarator", "parameter_declaration"):
                results.append({
                    "type": "star_deref",
                    "line": node.start_point[0] + 1,
                    "col": node.start_point[1],
                    "raw_text": text[:120],
                    "base_expr": _base_expr(node),
                    "is_pointer_arithmetic": _is_ptr_arithmetic(node),
                    "node": node,
                })

    elif node_type == "assignment_expression":
        lhs = node.children[0] if node.children else None
        if lhs is not None and lhs.type == "call_expression" and \
                not _in_error_region(lhs):
            dn = _call_index_write(lhs)
            if dn:
                results.append(dn)

    for child in node.children:
        results.extend(_collect_deref_nodes_v2(self, child))
    return results


def _denominator_safe(node):
    t = node.type
    if t == "number_literal":
        txt = node.text.decode().replace(" ", "")
        if "." in txt or any(ch in txt for ch in "eEfF"):
            return True
        v = int_literal(txt)
        return v is not None and v != 0
    if t == "sizeof_expression":
        return True
    return False


def _collect_div_nodes_v2(self, node):
    results = []
    node_type = node.type

    if node_type in ("binary_expression", "augmented_assignment_expression",
                     "assignment_expression"):
        ops = ("/", "%") if node_type == "binary_expression" else ("/=", "%=")
        op_child = next((c for c in node.children if c.type in ops), None)
        named = [c for c in node.children if c.is_named]
        if op_child and len(named) >= 2:
            right = named[-1]
            results.append({
                "type": "div_op" if op_child.type in ("/", "/=") else "mod_op",
                "line": node.start_point[0] + 1,
                "col": node.start_point[1],
                "raw_text": node.text.decode("utf8")[:120],
                "denominator": right.text.decode("utf8").strip(),
                "denominator_node": right,
            })

    for child in node.children:
        results.extend(_collect_div_nodes_v2(self, child))
    return results


def _detect_div_zero_patterns_v2(self, root):
    results = []
    for dn in self._collect_div_nodes(root):
        den_node = dn.get("denominator_node")
        if den_node is None or _denominator_safe(den_node):
            continue
        results.append(SinkMatch(
            func_name=f"<{dn['type']}>",
            category="div_zero",
            line=dn["line"], col=dn["col"],
            args=[dn["denominator"]],
            raw_text=dn["raw_text"],
            severity="high",
            confidence="exact",
            matched_sink=dn["type"],
            key_arg_indices={"size_arg": 0},
            notes="Division/modulo with variable denominator — potential divide-by-zero",
        ))
    return results


def _has_call(node) -> bool:
    stack = [node]
    while stack:
        n = stack.pop()
        if n.type == "call_expression":
            return True
        stack.extend(n.children)
    return False


_CAST_FNS = ("reinterpret_cast", "const_cast", "static_cast", "dynamic_cast")


def _walk(node):
    yield node
    for c in node.named_children:
        yield from _walk(c)


def _declared_name(node):
    if node.type == "parameter_declaration":
        ids = [d for d in _walk(node) if d.type == "identifier"]
        return ids[-1].text.decode() if ids else None
    for d in _walk(node):
        if d.type == "pointer_declarator":
            inner = d.named_children[0] if d.named_children else None
            if inner is not None and inner.type == "identifier":
                return inner.text.decode()
    if node.type == "declaration":
        ids = [d for d in _walk(node) if d.type == "identifier"]
        return ids[-1].text.decode() if ids else None
    return None


def _lhs_identifier(node):
    if node.type in ("assignment_expression", "init_declarator"):
        lhs = node.named_children[0] if node.named_children else None
        while lhs is not None and lhs.type == "pointer_declarator":
            lhs = lhs.named_children[0] if lhs.named_children else None
        if lhs is not None and lhs.type == "identifier":
            return lhs.text.decode()
    return None


_KIND_ORDER = ("null", "field_value", "api_return", "conditional",
               "param", "out_param", "unknown", "constant", "local_addr")


def _primary_kind(kinds):
    if not kinds:
        return "unknown"
    for kind in _KIND_ORDER:
        if kind in kinds:
            return kind
    return sorted(kinds)[0]


def _base_kinds(bases, name):
    value = bases.get(name) if bases else None
    if not value:
        return {"unknown"}
    if isinstance(value, str):
        return {value}
    return set(value)


def _expr_kinds(node, bases, depth=0):
    if depth > 4 or node is None:
        return set()
    t = node.type
    if t == "identifier":
        return _base_kinds(bases, node.text.decode())
    if t == "call_expression":
        callee = node.named_children[0] if node.named_children else None
        name = callee.text.decode() if callee else ""
        if callee is not None and callee.type == "template_function":
            name = callee.named_children[0].text.decode() if callee.named_children else ""
        if name in _CAST_FNS:
            args = [c for c in node.named_children if c.type == "argument_list"]
            if args and args[0].named_children:
                return _expr_kinds(args[0].named_children[0], bases, depth + 1)
            return {"unknown"}
        return {"api_return"}
    if t == "cast_expression":
        inner = node.named_children[-1] if node.named_children else None
        return _expr_kinds(inner, bases, depth + 1)
    if t in ("field_expression", "subscript_expression"):
        return {"field_value"}
    if t in ("pointer_expression", "unary_expression"):
        op = node.child_by_field_name("operator")
        opt = op.text if op is not None else b""
        if t == "pointer_expression" and opt == b"*":
            return {"field_value"}
        if opt == b"&":
            arg = node.child_by_field_name("argument")
            if arg is not None and arg.type == "pointer_expression":
                inner_op = arg.child_by_field_name("operator")
                if inner_op is not None and inner_op.text == b"*":
                    inner = arg.child_by_field_name("argument")
                    if inner is not None:
                        return _expr_kinds(inner, bases, depth + 1)
            return {"local_addr"}
        return set()
    if t == "number_literal":
        value = int_literal(node.text.decode())
        return {"null"} if value == 0 else {"constant"}
    if t == "null" or t == "false":
        return {"null"}
    if t in ("true", "string_literal"):
        return {"constant"}
    if t == "conditional_expression":
        return {"conditional"}
    if t == "parenthesized_expression":
        inner = node.named_children[0] if node.named_children else None
        return _expr_kinds(inner, bases, depth + 1)
    return set()


def _expr_kind(node, bases, depth=0):
    kinds = _expr_kinds(node, bases, depth)
    if not kinds:
        return None
    return _primary_kind(kinds)


def _var_capacity_names(root):
    src_names = set()
    stack = [root]
    while stack:
        n = stack.pop()
        if n.type == "subscript_expression" and n.children:
            b = n.children[0]
            if b.type == "identifier":
                src_names.add(b.text.decode("utf8"))
        stack.extend(n.children)
    out = set()
    stack = [root]
    while stack:
        n = stack.pop()
        if n.type == "declaration":
            for d in n.children:
                cand = None
                if d.type == "array_declarator":
                    cand = d
                elif d.type == "init_declarator":
                    inner = d.child_by_field_name("declarator")
                    if inner is not None and inner.type == "array_declarator":
                        cand = inner
                elif d.type == "function_declarator":
                    ident = d.child_by_field_name("declarator")
                    params = d.child_by_field_name("parameters")
                    if (ident is not None and ident.type == "identifier"
                            and params is not None):
                        name = ident.text.decode("utf8")
                        if name in src_names:
                            ptxt = params.text.decode("utf8")[1:-1]
                            if has_identifier(ptxt):
                                out.add(name)
                if cand is not None:
                    ident = cand.children[0] if cand.children else None
                    if ident is not None and ident.type == "identifier":
                        size = "".join(c.text.decode("utf8")
                                       for c in cand.children[2:-1])
                        if has_identifier(size):
                            out.add(ident.text.decode("utf8"))
        stack.extend(n.children)
    return out


def _classify_bases_ast(root):
    bases = {}
    bases_rhs = {}
    params = set()
    out_cands = set()
    assignments = []

    for node in _walk(root):
        t = node.type
        if t == "parameter_declaration":
            name = _declared_name(node)
            if name:
                params.add(name)
        elif t in ("assignment_expression", "init_declarator"):
            name = _lhs_identifier(node)
            if not name:
                continue
            rhs = node.named_children[-1] if node.named_children else None
            assignments.append((name, rhs))
        elif t == "argument_list":
            for c in node.named_children:
                if c.type == "pointer_expression":
                    inner = c.named_children[0] if c.named_children else None
                    if inner is not None and inner.type == "identifier":
                        out_cands.add(inner.text.decode())

    for name in params:
        bases.setdefault(name, set()).add("param")
    for name in out_cands:
        bases.setdefault(name, set()).add("out_param")
    for name, rhs in assignments:
        bases.setdefault(name, set())
        bases_rhs[name] = rhs
    for _ in range(8):
        changed = False
        for name, rhs in assignments:
            kinds = _expr_kinds(rhs, bases) if rhs is not None else set()
            if not kinds:
                kinds = {"unknown"}
            if not kinds <= bases[name]:
                bases[name] |= kinds
                changed = True
        if not changed:
            break
    for name in list(bases):
        if not bases[name]:
            bases[name] = {"unknown"}
    return bases, bases_rhs


def _detect_deref_patterns_v2(self, root):
    bases, _ = _classify_bases_ast(root)
    var_cap = _var_capacity_names(root)
    guards = guard_model.extract_guards(root)
    out = []

    def _annotate(dn):
        bexpr = (dn.get("base_expr") or "").strip()
        if not bexpr:
            return "", False, "", ()
        if bexpr.isidentifier():
            kinds = set(bases.get(bexpr) or ())
            if not kinds:
                kinds = {"unknown"}
        else:
            kinds = {"field_value"}
        kind = _primary_kind(kinds)
        guarded, _ = guard_model.dissolve(guards, bexpr, dn["line"],
                                          dn.get("col"))
        note = guard_model.guard_note(guards, bexpr, dn["line"], dn.get("col"))
        return kind, guarded, note, tuple(sorted(kinds))

    for dn in self._collect_deref_nodes(root):
        kind, guarded, note, base_kinds = _annotate(dn)
        t = dn["type"]
        if t == "call_index_write":
            idx_text = dn.get("index_text", "")
            out.append(SinkMatch(
                func_name="<call_index_write>",
                category="bounds_violation",
                line=dn["line"], col=dn["col"],
                args=[idx_text] if idx_text else [dn["raw_text"]],
                raw_text=dn["raw_text"],
                severity="high",
                confidence="exact",
                matched_sink="call_index_write",
                key_arg_indices={"size_arg": 0},
                base_expr=dn.get("base_expr", ""),
                notes="Call-form indexed write (operator() overloading) — "
                      "potential OOB",
            ))
        elif t == "subscript_deref":
            if not dn.get("index_is_variable", True):
                bexpr_c = (dn.get("base_expr") or "").strip()
                if bexpr_c not in var_cap:
                    continue
            index_text = dn.get("index_text", "")
            out.append(SinkMatch(
                func_name=f"<{t}>",
                category="bounds_violation",
                line=dn["line"], col=dn["col"],
                args=[index_text] if index_text else [dn["raw_text"]],
                raw_text=dn["raw_text"],
                severity="high",
                confidence="exact",
                matched_sink=t,
                key_arg_indices={"size_arg": 0},
                base_expr=dn.get("base_expr", ""),
                base_kind=kind, base_kinds=base_kinds,
                base_guarded=guarded,
                guard_note=note,
                notes="Array/pointer subscript with variable index — "
                      "potential OOB",
            ))
            if any(k in ("field_value", "api_return", "conditional")
                   for k in base_kinds):
                bexpr = dn.get("base_expr", "")
                out.append(SinkMatch(
                    func_name="<subscript_base_null>",
                    category="invalid_deref",
                    line=dn["line"], col=dn["col"],
                    args=[bexpr], raw_text=bexpr[:120],
                    severity="medium", confidence="exact",
                    matched_sink="subscript_base_null",
                    base_expr=bexpr, base_kind=kind,
                    base_kinds=base_kinds,
                    base_guarded=guarded, guard_note=note,
                    notes="Subscript base is a runtime pointer value — "
                          "NULL risk (p[i] ≡ *(p+i))",
                ))
        elif t == "star_deref":
            if dn.get("is_pointer_arithmetic", False):
                out.append(SinkMatch(
                    func_name=f"<{t}>",
                    category="bounds_violation",
                    line=dn["line"], col=dn["col"],
                    args=[dn["raw_text"]],
                    raw_text=dn["raw_text"],
                    severity="high",
                    confidence="exact",
                    matched_sink=t,
                    base_expr=dn.get("base_expr", ""),
                    base_kind=kind, base_kinds=base_kinds,
                    base_guarded=guarded,
                    guard_note=note,
                    notes="Pointer arithmetic dereference — potential OOB",
                ))
            else:
                out.append(SinkMatch(
                    func_name=f"<{t}>",
                    category="invalid_deref",
                    line=dn["line"], col=dn["col"],
                    args=[dn["raw_text"]],
                    raw_text=dn["raw_text"],
                    severity="medium",
                    confidence="exact",
                    matched_sink=t,
                    base_expr=dn.get("base_expr", ""),
                    base_kind=kind, base_kinds=base_kinds,
                    base_guarded=guarded,
                    guard_note=note,
                    notes="Pointer dereference — check NULL guard",
                ))
        else:
            out.append(SinkMatch(
                func_name=f"<{t}>",
                category="invalid_deref",
                line=dn["line"], col=dn["col"],
                args=[dn["raw_text"]],
                raw_text=dn["raw_text"],
                severity="medium",
                confidence="exact",
                matched_sink=t,
                base_expr=dn.get("base_expr", ""),
                base_kind=kind, base_kinds=base_kinds,
                base_guarded=guarded,
                guard_note=note,
                notes="Arrow dereference — check NULL guard",
            ))
    return out


def install():
    SinkMatcher._collect_deref_nodes = _collect_deref_nodes_v2
    SinkMatcher._collect_div_nodes = _collect_div_nodes_v2
    SinkMatcher._detect_div_zero_patterns = _detect_div_zero_patterns_v2
    SinkMatcher._detect_deref_patterns = _detect_deref_patterns_v2
