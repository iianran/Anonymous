import bisect
import re

from sinks.sink_matcher import SinkMatcher
from code_facts.c_facts import c_words, is_decimal_or_hex, is_identifier

_EXIT_STMTS = {"return_statement": "return", "goto_statement": "goto",
               "break_statement": "break", "continue_statement": "continue"}
_ABORT_RE = re.compile(r"\b(?:abort|_exit|exit|panic|BUG_ON)\s*\(")
_BASE_SEPARATORS = str.maketrans("[->", "...")


def _is_const_literal(text):
    return is_decimal_or_hex(text.strip().removeprefix("-"))


def _mentions(lhs, name):
    return bool(re.search(r"(?<![A-Za-z0-9_])" + re.escape(name) +
                          r"(?![A-Za-z0-9_])", lhs))


class FunctionIndex:
    def __init__(self, func_code):
        self.code = func_code
        self.decls = {}
        self.conditions = []
        self.uses = {}
        self.assigns = []
        root = SinkMatcher().parser.parse(func_code.encode()).root_node
        self._walk(root, None)
        for lst in self.uses.values():
            lst.sort()


    def _walk(self, node, block):
        t = node.type
        if t == "compound_statement" and block is not None:
            block = node
        if t == "declaration":
            self._collect_decl(node, block)
        elif t == "function_definition":
            self._collect_params(node)
            for ch in node.children:
                if ch.type == "compound_statement":
                    self._walk(ch, ch)
                else:
                    self._walk(ch, block)
            return
        elif t in ("if_statement", "while_statement", "for_statement",
                   "do_statement"):
            self._collect_condition(node)
        elif t == "identifier":
            self.uses.setdefault(node.text.decode(),
                                  []).append(node.start_point[0] + 1)
        elif t in ("assignment_expression", "augmented_assignment_expression"):
            self._collect_assign(node)
        for ch in node.children:
            self._walk(ch, block)

    def _declarator_info(self, d):
        size = ""
        while d is not None:
            t = d.type
            if t == "identifier":
                return d.text.decode(), size
            if t == "array_declarator":
                s = d.child_by_field_name("size")
                if size == "" and s is not None:
                    size = s.text.decode()
                d = d.child_by_field_name("declarator")
            elif t in ("pointer_declarator", "parenthesized_declarator",
                       "init_declarator", "function_declarator"):
                d = d.child_by_field_name("declarator")
            else:
                break
        return None, size

    def _collect_decl(self, node, block):
        for ch in node.children:
            if ch.type == "identifier" or "declarator" in ch.type:
                name, size = self._declarator_info(ch)
                if name:
                    self.decls.setdefault(name, []).append(
                        {"line": ch.start_point[0] + 1, "size": size,
                         "block": block})
                v = ch.child_by_field_name("value")
                if v is not None and name:
                    rtext = " ".join(v.text.decode().split())[:80]
                    self.assigns.append({
                        "line": ch.start_point[0] + 1, "lhs": name, "op": "=",
                        "rhs": rtext,
                        "const": _is_const_literal(rtext),
                    })

    @staticmethod
    def _function_declarator(decl):
        last = None
        while decl is not None:
            if decl.type == "function_declarator":
                last = decl
            decl = decl.child_by_field_name("declarator") or \
                (decl.named_children[0] if decl.named_children else None)
        return last

    def _collect_params(self, fdef):
        d = self._function_declarator(fdef.child_by_field_name("declarator"))
        plist = d.child_by_field_name("parameters") if d is not None else None
        if plist is None:
            return
        for p in plist.children:
            if p.type != "parameter_declaration":
                continue
            for ch in p.children:
                name, size = self._declarator_info(ch)
                if name:
                    self.decls.setdefault(name, []).append(
                        {"line": ch.start_point[0] + 1, "size": size,
                         "block": None})

    def _collect_condition(self, node):
        kind = node.type.removesuffix("_statement")
        cond = node.child_by_field_name("condition")
        body = node.child_by_field_name("body") or \
            node.child_by_field_name("consequence")
        if cond is None or body is None:
            return
        self.conditions.append({
            "kind": kind,
            "line": node.start_point[0] + 1,
            "idents": set(c_words(cond.text.decode())),
            "body": (body.start_point[0], body.end_point[0]),
            "exit": self._exit_action(body),
        })

    def _exit_action(self, body):
        if body.type in _EXIT_STMTS:
            return _EXIT_STMTS[body.type]
        stack = [body]
        seen = 0
        while stack and seen < 50:
            n = stack.pop(0)
            seen += 1
            for ch in n.children:
                if ch.type in _EXIT_STMTS:
                    return _EXIT_STMTS[ch.type]
                if _ABORT_RE.search(ch.text.decode()[:80]):
                    return "abort"
                if ch.type == "compound_statement":
                    stack.append(ch)
        return None

    def _collect_assign(self, node):
        lhs = node.child_by_field_name("left")
        rhs = node.child_by_field_name("right")
        if lhs is None or rhs is None:
            return
        op = next((c.text.decode() for c in node.children
                   if not c.is_named and c.text), "=")
        rtext = " ".join(rhs.text.decode().split())[:80]
        self.assigns.append({
            "line": node.start_point[0] + 1,
            "lhs": lhs.text.decode(),
            "op": op,
            "rhs": rtext,
            "const": _is_const_literal(rtext),
        })


    def capacity(self, arg_expr, call_line):
        base = arg_expr.translate(_BASE_SEPARATORS).partition(".")[0].strip()
        if not is_identifier(base):
            return ""
        best_key, best = None, None
        for d in self.decls.get(base, []):
            if not d["size"] or d["line"] > call_line:
                continue
            blk = d["block"]
            contains = blk is None or (
                blk.start_point[0] + 1 <= call_line <= blk.end_point[0] + 1)
            key = (contains, d["line"])
            if best_key is None or key > best_key:
                best_key, best = key, d
        return best["size"] if best else ""

    def guard_lines(self, idents, call_line):
        out = []
        for c in self.conditions:
            if c["kind"] != "if" or not (c["idents"] & idents):
                continue
            s, e = c["body"]
            in_body = s + 1 <= call_line <= e + 1
            bailed = c["line"] < call_line and c["exit"] and e + 1 < call_line
            if in_body or bailed:
                out.append(c["line"])
        return sorted(out)[-3:]

    def first_use(self, idents, call_line):
        best = None
        for i in idents:
            lst = self.uses.get(i)
            if not lst:
                continue
            j = bisect.bisect_left(lst, call_line + 1)
            if j < len(lst) and (best is None or lst[j] < best):
                best = lst[j]
        return best

    def check_lines(self, idents, lo, hi):
        return [c["line"] for c in self.conditions
                if c["kind"] == "if" and lo < c["line"] < hi
                and (c["idents"] & idents)]

    def assignments(self, arg_expr, call_line, limit=2):
        chains = re.findall(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+", arg_expr)
        plains = c_words(arg_expr) if not chains else []
        cands = []
        for a in self.assigns:
            if a["line"] > call_line:
                continue
            if any(_mentions(a["lhs"], ch) for ch in chains) or \
                    any(_mentions(a["lhs"], p) for p in plains):
                cands.append(a)
        cands.sort(key=lambda a: -a["line"])
        out, seen = [], set()
        for a in cands:
            if a["line"] in seen:
                continue
            seen.add(a["line"])
            out.append(a)
            if len(out) >= limit:
                break
        return list(reversed(out))
