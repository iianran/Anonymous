NEGATE = {"<": ">=", "<=": ">", ">": "<=", ">=": "<"}
MIRROR = {"<": ">", "<=": ">=", ">": "<", ">=": "<="}


def _op_token(node):
    return next((c for c in node.children if not c.is_named), None)


def op_of(node):
    if node is None or node.type != "binary_expression":
        return None
    op = _op_token(node)
    return op.text.decode() if op is not None else None


def leaves(node, truth, wrappers=()):
    out = []
    stack = [(node, bool(truth))]
    while stack:
        n, t = stack.pop()
        if n is None:
            continue
        nt = n.type
        if nt in ("parenthesized_expression", "condition_clause"):
            inner = [c for c in n.named_children]
            if len(inner) == 1:
                stack.append((inner[0], t))
                continue
        elif nt == "unary_expression":
            op = _op_token(n)
            if op is not None and op.text == b"!" and n.named_children:
                stack.append((n.named_children[0], not t))
                continue
        elif nt == "binary_expression":
            op = _op_token(n)
            opb = op.text if op is not None else b""
            kids = n.named_children
            if len(kids) >= 2 and opb == b"&&":
                if t:
                    stack.extend([(kids[-1], t), (kids[0], t)])
                continue
            if len(kids) >= 2 and opb == b"||":
                if not t:
                    stack.extend([(kids[-1], t), (kids[0], t)])
                continue
        elif nt == "call_expression" and wrappers:
            fn = n.child_by_field_name("function")
            if fn is not None and fn.text.decode() in wrappers:
                args = n.child_by_field_name("arguments")
                if args is not None and args.named_children:
                    stack.append((args.named_children[0], t))
                    continue
        out.append((n, t))
    return out


def top_junctive(node):
    juns = set()

    def spine(n):
        if n is None:
            return
        if n.type == "binary_expression" and \
                any(c.type in ("&&", "||") for c in n.children):
            juns.add(next(c.type for c in n.children
                          if c.type in ("&&", "||")))
            spine(n.children[0])
    spine(node)
    if not juns:
        return None
    if len(juns) > 1:
        return "mixed"
    return "and" if "&&" in juns else "or"
