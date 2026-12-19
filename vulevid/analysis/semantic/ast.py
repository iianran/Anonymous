from functools import lru_cache

try:
    from tree_sitter import Language, Parser
    import tree_sitter_cpp
    _PARSER = Parser(Language(tree_sitter_cpp.language()))
except Exception:
    _PARSER = None


def walk_nodes(node):
    stack = [node]
    while stack:
        x = stack.pop()
        yield x
        stack.extend(x.children)


def node_text(node) -> str:
    if node is None:
        return ""
    try:
        return node.text.decode("utf-8", "replace")
    except Exception:
        return ""


def compact(text: str) -> str:
    return "".join((text or "").split())


def callee_name(node) -> str:
    if node is None:
        return ""
    t = node.type
    if t in ("identifier", "field_identifier", "type_identifier",
             "destructor_name", "operator_name"):
        return node_text(node)
    if t == "field_expression":
        return callee_name(node.child_by_field_name("field"))
    if t == "qualified_identifier":
        for c in reversed(node.named_children):
            name = callee_name(c)
            if name:
                return name
        return ""
    if t == "template_function":
        name = node.child_by_field_name("name")
        if name is not None:
            return callee_name(name)
        kids = [c for c in node.named_children if c.type != "comment"]
        return callee_name(kids[0]) if kids else ""
    return ""


@lru_cache(maxsize=1024)
def parse_snippet(code: str):
    if _PARSER is None:
        return None
    text = (code or "").strip()
    if not text:
        return None
    if not text.endswith((";", "}")):
        text += ";"
    try:
        return _PARSER.parse(text.encode()).root_node
    except Exception:
        return None
