from dataclasses import dataclass
from typing import Dict, Optional, Tuple

from tree_sitter import Language, Parser
import tree_sitter_cpp


@dataclass
class Symbol:
    name: str
    type_text: str = ""
    pointer_depth: int = 0
    array_dims: Tuple[str, ...] = ()
    is_param: bool = False
    decl_line: int = 0
    is_function: bool = False


class SymbolTable:
    def __init__(self):
        self.symbols: Dict[str, Symbol] = {}
        self.type_aliases: Dict[str, str] = {}
        self.tags: Dict[str, str] = {}

    def declare(self, sym: Symbol):
        prev = self.symbols.get(sym.name)
        if prev is None or (sym.is_param and not prev.is_param):
            self.symbols[sym.name] = sym

    def get(self, name: str) -> Optional[Symbol]:
        return self.symbols.get(name)


def _walk(n):
    stack = [n]
    while stack:
        x = stack.pop()
        yield x
        stack.extend(x.children)


_TYPE_NODE_KINDS = (
    "primitive_type", "sized_type_specifier", "type_identifier",
    "struct_specifier", "union_specifier", "enum_specifier",
    "qualified_identifier", "template_type", "type_descriptor",
)
_DECLARATOR_KINDS = (
    "init_declarator", "pointer_declarator", "reference_declarator",
    "array_declarator", "function_declarator", "parenthesized_declarator",
    "identifier",
)


class FunctionModel:

    def __init__(self, func_code: str, parser=None, root=None):
        self.code = func_code
        if root is None:
            if parser is None:
                parser = Parser(Language(tree_sitter_cpp.language()))
            root = parser.parse(func_code.encode()).root_node
        self.root = root
        self.symbols = SymbolTable()
        self._collect()

    def _type_text(self, node) -> str:
        t = node.child_by_field_name("type")
        if t is not None:
            return t.text.decode("utf-8", "replace").strip()
        for c in node.named_children:
            if c.type in _TYPE_NODE_KINDS:
                return c.text.decode("utf-8", "replace").strip()
        return ""

    @staticmethod
    def _declarator_info(node):
        ptr = 0
        dims = []
        cur = node
        while cur is not None:
            t = cur.type
            if t == "identifier":
                dims.reverse()
                return cur.text.decode("utf-8", "replace"), ptr, tuple(dims)
            if t == "pointer_declarator":
                ptr += 1
                d = cur.child_by_field_name("declarator")
                if d is None:
                    kids = [c for c in cur.named_children if c.type != "comment"]
                    d = kids[0] if kids else None
                cur = d
                continue
            if t == "reference_declarator":
                ptr += 1
                d = cur.child_by_field_name("declarator")
                if d is None:
                    kids = [c for c in cur.named_children if c.type != "comment"]
                    d = kids[0] if kids else None
                cur = d
                continue
            if t == "array_declarator":
                d = cur.child_by_field_name("declarator")
                if d is None:
                    kids = [c for c in cur.named_children if c.type != "comment"]
                    d = kids[0] if kids else None
                d_key = (d.start_byte, d.end_byte) if d is not None else None
                others = [c for c in cur.named_children
                          if c.type != "comment"
                          and (d_key is None
                               or (c.start_byte, c.end_byte) != d_key)]
                if others:
                    sz = "".join(c.text.decode("utf-8", "replace")
                                 for c in others).strip()
                    if sz:
                        dims.append(sz)
                cur = d
                continue
            if t in ("init_declarator", "function_declarator",
                     "parenthesized_declarator"):
                d = cur.child_by_field_name("declarator")
                if d is None:
                    kids = [c for c in cur.named_children if c.type != "comment"]
                    d = kids[0] if kids else None
                cur = d
                continue
            dims.reverse()
            return None, ptr, tuple(dims)
        dims.reverse()
        return None, ptr, tuple(dims)

    def _collect(self):
        for n in _walk(self.root):
            t = n.type
            if t == "parameter_declaration":
                d = n.child_by_field_name("declarator")
                if d is None:
                    cand = [c for c in n.named_children
                            if c.type in _DECLARATOR_KINDS]
                    d = cand[-1] if cand else None
                name, ptr, dims = self._declarator_info(d)
                if name:
                    self.symbols.declare(Symbol(
                        name=name, type_text=self._type_text(n),
                        pointer_depth=ptr, array_dims=dims, is_param=True,
                        decl_line=n.start_point[0] + 1))
            elif t == "declaration":
                ty = self._type_text(n)
                for c in n.named_children:
                    if c.type not in _DECLARATOR_KINDS:
                        continue
                    name, ptr, dims = self._declarator_info(c)
                    if name:
                        self.symbols.declare(Symbol(
                            name=name, type_text=ty, pointer_depth=ptr,
                            array_dims=dims, decl_line=c.start_point[0] + 1,
                            is_function=(c.type == "function_declarator")))
            elif t == "type_definition":
                names = [c.text.decode("utf-8", "replace")
                         for c in n.named_children
                         if c.type in ("type_identifier", "identifier")]
                if names:
                    self.symbols.type_aliases[names[-1]] = n.text.decode(
                        "utf-8", "replace").strip()
            elif t in ("struct_specifier", "union_specifier",
                       "enum_specifier", "class_specifier"):
                nm = n.child_by_field_name("name")
                if nm is not None:
                    self.symbols.tags[nm.text.decode("utf-8", "replace")] = \
                        n.text.decode("utf-8", "replace")

    def symbol(self, name: str) -> Optional[Symbol]:
        return self.symbols.get(name)

    def type_of_name(self, name: str) -> str:
        sym = self.symbols.get(name)
        if sym is not None:
            return sym.type_text
        return ""
