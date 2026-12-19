import json
import os
import re
import time
from collections import Counter

import config
from code_facts.c_facts import identifier_prefix
from knowledge_base import dependencies, lookup, repository

RANKED_CAP = 8
FUNC_BUDGET_S = 600
CALL_SITE_MAX = 240
KB_FIELDS = ("commit_id", "commit_url", "project_url", "file_name")

NOISE_TOKENS = {"NULL", "sizeof", "if", "for", "while", "return", "const",
                "int", "char", "void", "unsigned", "size_t", "struct", "true",
                "false", "FILE", "uint8_t", "uint32_t"}

LEX_EXCLUDE_TOKENS = {
    "print", "log", "debug", "trace", "assert", "dump", "cast",
    "lock", "unlock", "mutex", "spin", "atomic", "semaphore",
    "strcmp", "strncmp", "memcmp", "strcasecmp", "strncasecmp",
    "isspace", "isalpha", "isdigit", "isupper", "islower", "isblank",
    "ispunct", "isxdigit", "iscntrl", "isgraph", "isprint", "isalnum",
}
LEX_EXCLUDE_SUBSTR = {"printf", "debug", "dbg"}

ISO_STD_LIB = set("""
assert
cabs cacos cacosh carg casin casinh catan catanh ccos ccosh cexp cimag clog conj cpow cproj creal csin csinh csqrt ctan ctanh
isalnum isalpha isblank iscntrl isdigit isgraph islower isprint ispunct isspace isupper isxdigit tolower toupper
feclearexcept fegetenv fegetexceptflag fegetround feholdexcept feraiseexcept fesetenv fesetexceptflag fesetround fetestexcept feupdateenv
imaxabs imaxdiv strtoimax strtoumax setlocale localeconv
acos asin atan atan2 cos sin tan cosh sinh tanh acosh asinh atanh exp exp2 expm1 frexp ldexp log log10 log1p log2 logb ilogb modf
scalbn scalbln cbrt fabs hypot pow sqrt erf erfc lgamma tgamma ceil floor nearbyint rint lrint llrint round lround llround trunc
fmod remainder remquo copysign nan nextafter nexttoward fdim fmax fmin fma
isgreater isgreaterequal isless islessequal islessgreater isunordered isfinite isinf isnan isnormal signbit
longjmp setjmp signal raise va_arg va_copy va_end va_start
remove rename tmpfile tmpnam fclose fflush fopen freopen setbuf setvbuf
fprintf fscanf printf scanf snprintf sprintf sscanf vfprintf vfscanf vprintf vscanf vsnprintf vsprintf vsscanf
fgetc fgets fputc fputs getc getchar gets putc putchar puts ungetc fread fwrite fseek ftell rewind fgetpos fsetpos clearerr feof ferror perror
atof atoi atol atoll strtod strtof strtold strtol strtoll strtoul strtoull rand srand _Exit abort exit atexit quick_exit at_quick_exit
calloc malloc realloc free getenv system bsearch qsort abs labs llabs div ldiv lldiv mblen mbtowc wctomb mbstowcs wcstombs
memcpy memmove memset memcmp memchr strcpy strncpy strcat strncat strcmp strncmp strcoll strchr strrchr strspn strcspn strpbrk strstr
strtok strerror strlen
clock difftime mktime time asctime ctime gmtime localtime strftime
fwprintf fwscanf swprintf swscanf vfwprintf vfwscanf vswprintf vswscanf vwprintf vwscanf wprintf wscanf
fgetwc getwc getwchar fgetws fputwc putwc putwchar fputws ungetwc fwide wcstod wcstof wcstol wcstold wcstoll wcstoul wcstoull wcsftime
wcschr wcsrchr wcscspn wcspbrk wcsspn wcsstr wcstok wmemchr wmemcmp wmemcpy wmemmove wmemset wcscat wcsncat wcscmp wcsncmp wcscoll wcsxfrm wcslen
btowc wctob mbsinit mbrlen mbrtowc wcsrtombs mbsrtowcs wcrtomb
iswalnum iswalpha iswblank iswcntrl iswdigit iswgraph iswlower iswprint iswpunct iswspace iswupper iswxdigit iswctype towlower towupper wctype towctrans wctrans
push_back pop_back push_front pop_front resize reserve emplace_back emplace_front shrink_to_fit substr
size begin end cbegin cend rbegin rend data empty front back at c_str length capacity swap move
""".split())


def _lex_class(name):
    toks = set(name.replace("_", " ").lower().split())
    low = name.lower()
    if toks & LEX_EXCLUDE_TOKENS or any(s in low for s in LEX_EXCLUDE_SUBSTR):
        return -1
    return 0


def _short_name(full):
    short = full
    for sep in ("::", "->", "."):
        if sep in short:
            short = short.rsplit(sep, 1)[-1]
    return short


def _recv_root(func_name):
    recv = func_name
    cut = False
    for sep in ("::", "->", "."):
        if sep in recv:
            recv = recv.rsplit(sep, 1)[0]
            cut = True
    if not cut:
        return ""
    return identifier_prefix(recv.lstrip())


def _declared_types(matcher, func_code):
    types = {}
    root = matcher.parser.parse(func_code.encode()).root_node

    def first_ident(n):
        if n.type == "identifier":
            return n.text.decode()
        for c in n.children:
            r = first_ident(c)
            if r:
                return r
        return None

    stack = [root]
    while stack:
        n = stack.pop()
        if n.type in ("parameter_declaration", "declaration"):
            tnode = n.child_by_field_name("type")
            if tnode is not None:
                ttxt = tnode.text.decode().strip()
                for c in n.children:
                    if c.type in ("identifier", "pointer_declarator",
                                  "reference_declarator", "init_declarator"):
                        name = first_ident(c)
                        if name and ttxt:
                            types.setdefault(name, ttxt)
                        break
        stack.extend(n.children)
    return types


def _operand_calls(matcher, texts):
    out = []
    for t in texts:
        t = (t or "").strip()
        if not t or "(" not in t:
            continue
        try:
            root = matcher.parser.parse(t.encode()).root_node
        except Exception:
            continue
        idents = {n.text.decode() for n in lookup.walk(root) if n.type == "identifier"}
        for call in matcher._collect_call_expressions(root):
            if call["raw_text"].strip() == t:
                continue
            name = call.get("method_name") or call["func_name"]
            out.append((name, idents, _recv_root(call["func_name"])))
    return out


def _in_rule_vocab(name):
    for entry in _load_lib().values():
        triggers = entry["triggers"]
        if (name in triggers.get("apis", [])
                or any(name.startswith(p) for p in triggers.get("prefixes", []))
                or _alg_match(name, triggers.get("name_contains", []))):
            return True
    return False


_LIB = None


def _load_lib():
    global _LIB
    if _LIB is None:
        from security_rules import render as rule_renderer
        _LIB = rule_renderer.load_lib()
    return _LIB


def _alg_match(api, algs):
    from security_rules import render as rule_renderer
    return rule_renderer._alg_match(api, algs)


def _known():
    from security_rules.repository import memory_apis
    return set(memory_apis()) | set(ISO_STD_LIB)


def _must_candidates(matcher, sinks, func, known, sink_vars):
    from analysis.evidence_collector import EvidenceCollector
    col = EvidenceCollector(lang="c", dfg_backend="atlas")
    decl_types = _declared_types(matcher, func)
    must, seen = [], set()
    for sk in sinks:
        if sk.category == "invalid_deref":
            try:
                if not col._passes_deref_filter(sk, func, {}, {}):
                    continue
                if not col._passes_cpp_deref_filter(sk, func):
                    continue
            except Exception:
                pass
        texts = list(sk.args or []) + [sk.raw_text]
        for short, idents, recv in _operand_calls(matcher, texts):
            short = _short_name(short)
            if len(short) < 2 or not short.isidentifier():
                continue
            if short in known or _in_rule_vocab(short) or _lex_class(short) < 0 or short in seen:
                continue
            seen.add(short)
            hit = sorted(idents & set(sink_vars)) or [short]
            rt = decl_types.get(recv, "") if recv else ""
            must.append((short, sum(sink_vars[v] for v in hit if v in sink_vars),
                         sk.line, hit, texts[0][:60], rt))
    return must, seen


def defined_in_snippet(func):
    data = func.encode("utf-8", "replace")
    root = lookup.parser().parse(data).root_node
    names = set()
    for node in lookup.walk(root):
        if node.type == "function_declarator":
            nm = lookup.function_name(node.child_by_field_name("declarator"), data)
            if nm:
                names.add(nm)
        elif node.type in ("preproc_function_def", "preproc_def"):
            nm = node.child_by_field_name("name")
            if nm is not None:
                names.add(lookup.node_text(data, nm))
        elif node.type == "init_declarator" and node.child_by_field_name("declarator") is not None:
            d = node.child_by_field_name("declarator")
            val = node.child_by_field_name("value")
            if d.type == "identifier" and val is not None and \
                    any(c.type == "lambda_expression" for c in lookup.walk(val)):
                names.add(lookup.node_text(data, d))
    return names


def nominate(func, tiers=False):
    from code_facts.c_facts import c_words
    from sinks import ensure_installed
    from sinks.sink_matcher import SinkMatcher
    ensure_installed()
    matcher = SinkMatcher()
    sinks = matcher.match(func)
    known = _known()
    sink_vars = {}
    for sk in sinks:
        for v in c_words(" ".join(sk.args) + " " + sk.raw_text):
            if v not in NOISE_TOKENS:
                sink_vars[v] = sink_vars.get(v, 0) + 1
    if not sink_vars:
        return ([], []) if tiers else []
    hit_vars = set(sink_vars)
    calls = []
    root = matcher.parser.parse(func.encode()).root_node
    for call in matcher._collect_call_expressions(root):
        short = _short_name(call["func_name"])
        if short in known or call["func_name"] in known:
            continue
        if _in_rule_vocab(short) or _lex_class(short) < 0:
            continue
        hit = set(c_words(" ".join(call["args"]))) & hit_vars
        if not hit:
            continue
        calls.append((short, sum(sink_vars.get(v, 1) for v in hit), call["line"],
                      sorted(hit), ", ".join(call["args"])))
    must, must_seen = _must_candidates(matcher, sinks, func, known, sink_vars)
    inside = defined_in_snippet(func)
    must = [m for m in must if m[0] not in inside]
    best = {}
    for short, score, line, hit, args_text in calls:
        if short not in best or score > best[short][0]:
            best[short] = (score, line, hit, args_text)
    ranked = [(a, s, l, h, at, "") for a, (s, l, h, at) in
              sorted(best.items(), key=lambda kv: -kv[1][0])
              if a not in must_seen and a not in inside]
    return (must, ranked) if tiers else must + ranked


ASPECTS = ("meaning", "nullability", "failure")
MAX_MATERIAL = 12000
MAX_TYPES = 8
MAX_TYPE_CHARS = 2500
MAX_MACROS = 12
MAX_MACRO_CHARS = 1500
MAX_COMMENT_LINES = 30
MAX_INCLUDE_DEPTH = 2
MAX_FILES = 40
MAX_CLASS_CHARS = 2500

_CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
_HEX40 = re.compile(r"\b[0-9a-f]{40}\b", re.I)
_PRIMITIVE = {"int", "char", "void", "unsigned", "signed", "long", "short", "float", "double",
              "const", "static", "struct", "union", "enum", "bool", "size_t", "ssize_t", "auto"}


def _norm(s):
    return " ".join((s or "").split())


def redact(text):
    return _HEX40.sub("[redacted]", _CVE.sub("[redacted]", text))


def _definition_node(data, root, hit):
    for node in lookup.walk(root):
        if (node.type in ("function_definition", "declaration", "field_declaration",
                          "preproc_function_def", "preproc_def")
                and node.start_point[0] + 1 == hit["start"] and node.end_point[0] + 1 == hit["end"]):
            return node
    return None


def _clean_comment(text):
    out = []
    for line in text.splitlines():
        s = line.strip()
        while True:
            t = s
            for mark in ("/**", "/*!", "/*", "*/", "*", "//", "%", "##"):
                if s.startswith(mark):
                    s = s[len(mark):].lstrip()
            if s == t:
                break
        if s:
            out.append(s)
    return "\n".join(out)


def _leading_comment(data, root, node):
    lines = []
    cur = node
    while True:
        prev = cur.prev_named_sibling
        if prev is None or prev.type != "comment" or cur.start_point[0] - prev.end_point[0] > 1:
            break
        lines.insert(0, lookup.node_text(data, prev))
        cur = prev
        if len(lines) >= MAX_COMMENT_LINES:
            break
    return _clean_comment("\n".join(lines))


_SPECIFIER_TYPES = ("struct_specifier", "union_specifier", "enum_specifier",
                    "class_specifier")


def _type_definitions(data, root, names):
    specs, typedefs = {}, {}
    for node in lookup.walk(root):
        if node.type in _SPECIFIER_TYPES:
            nm = node.child_by_field_name("name")
            if nm is not None:
                tag = lookup.node_text(data, nm)
                if tag not in specs or \
                        specs[tag].child_by_field_name("body") is None:
                    specs[tag] = node
        elif node.type == "type_definition":
            for c in node.children:
                if c.type == "type_identifier" and lookup.node_text(data, c) in names:
                    typedefs[lookup.node_text(data, c)] = node
    out = {}
    for n in names:
        if n in specs and specs[n].child_by_field_name("body") is not None:
            out[n] = lookup.node_text(data, specs[n])
        elif n in typedefs:
            text = lookup.node_text(data, typedefs[n])
            for c in typedefs[n].children:
                nm = c.child_by_field_name("name") \
                    if c.type in _SPECIFIER_TYPES else None
                if (nm is not None and c.child_by_field_name("body") is None
                        and lookup.node_text(data, nm) in specs):
                    tag = lookup.node_text(data, nm)
                    if specs[tag].child_by_field_name("body") is not None:
                        text = lookup.node_text(data, specs[tag]) + "\n" + text
            out[n] = text
    return out


def _macro_definitions(data, root, names):
    out = {}
    for node in lookup.walk(root):
        if node.type in ("preproc_function_def", "preproc_def"):
            nm = node.child_by_field_name("name")
            if nm is not None and lookup.node_text(data, nm) in names:
                out[lookup.node_text(data, nm)] = lookup.node_text(data, node)
    return out


def _enclosing_class(data, node):
    cur = node.parent if node is not None else None
    while cur is not None:
        if cur.type in ("class_specifier", "struct_specifier") and cur.child_by_field_name("body") is not None:
            return lookup.node_text(data, cur)[:MAX_CLASS_CHARS]
        cur = cur.parent
    return None


def signature_of(body):
    lines = []
    for line in body.splitlines():
        if "{" in line:
            break
        lines.append(line.rstrip())
    return " ".join(" ".join(lines).split()) if lines else body.splitlines()[0].strip()


def build_material(view, path, hit, name, doc=("", ""), alias=""):
    from code_facts.c_facts import c_words
    texts = {path: view.read(path) or ""}
    data = texts[path].encode("utf-8", "replace")
    root = lookup.parser().parse(data).root_node
    node = _definition_node(data, root, hit)
    body = lookup.node_text(data, node) if node is not None else hit.get("text", "")
    types, idents = set(), set(c_words(body))
    if node is not None:
        for sub in lookup.walk(node):
            if sub.type == "type_identifier":
                t = lookup.node_text(data, sub)
                if t not in _PRIMITIVE and t != name:
                    types.add(t)
    idents.discard(name)
    type_defs = _type_definitions(data, root, types)
    macro_defs = _macro_definitions(data, root, idents)
    frontier = [path]
    depth = 0
    while frontier and depth < MAX_INCLUDE_DEPTH and len(texts) < MAX_FILES:
        nxt = []
        for p in frontier:
            local, system = [], []
            for quoted, target in lookup.includes(texts[p]):
                (local if quoted else system).extend(view.resolve_include(p, target, quoted))
            nxt.extend(local + system)
        nxt = [p for p in dict.fromkeys(nxt) if p not in texts][:MAX_FILES - len(texts)]
        missing = types - set(type_defs)
        if not nxt or (not missing and len(macro_defs) >= MAX_MACROS):
            break
        texts.update(view.read_many(nxt))
        for p in nxt:
            if not texts[p]:
                continue
            d = texts[p].encode("utf-8", "replace")
            r = lookup.parser().parse(d).root_node
            for k, v in _type_definitions(d, r, missing).items():
                type_defs.setdefault(k, v)
            for k, v in _macro_definitions(d, r, idents).items():
                macro_defs.setdefault(k, v)
        frontier = nxt
        depth += 1
    parts = [f"=== definition ({path}, lines {hit['start']}-{hit['end']}) ==="]
    if node is not None:
        comment = _leading_comment(data, root, node)
        if comment:
            parts.append(comment)
    parts.append(body)
    cls = _enclosing_class(data, node)
    if cls:
        parts.append("=== enclosing class (excerpt) ===\n" + cls)
    if type_defs:
        parts.append("=== type definitions ===\n" + "\n\n".join(
            v[:MAX_TYPE_CHARS] for _, v in sorted(type_defs.items())[:MAX_TYPES]))
    if macro_defs:
        parts.append("=== macro definitions ===\n" + "\n\n".join(
            v[:MAX_MACRO_CHARS] for _, v in sorted(macro_defs.items())[:MAX_MACROS]))
    if alias:
        parts.append("=== wrapper macro ===\n" + alias)
    if doc[0]:
        parts.append(f"=== manual page ({doc[0]}) ===\n" + doc[1])
    material = redact("\n\n".join(parts))
    if len(material) > MAX_MATERIAL:
        material = material[:MAX_MATERIAL] + "\n..."
    return material, {"types": len(type_defs), "macros": len(macro_defs), "files": len(texts),
                      "signature": signature_of(body)}


def build_focus(triggers, arg_index=None, call=""):
    from pipeline.prompt_templates import (KB_FOCUS_ARGUMENT, KB_FOCUS_CALL_SITE, KB_FOCUS_SUPPLEMENT,
                                           KB_FOCUS_RETURN)
    parts = []
    if "argument" in triggers:
        parts.append(KB_FOCUS_ARGUMENT.format(i=arg_index))
    if "return" in triggers:
        parts.append(KB_FOCUS_RETURN)
    if "supplement" in triggers:
        parts.append(KB_FOCUS_SUPPLEMENT)
    if call:
        parts.append(KB_FOCUS_CALL_SITE.format(call=call))
    return " ".join(parts)


def call_extract(name, focus, material):
    from openai import OpenAI
    from pipeline.prompt_templates import KB_EXTRACT_SYSTEM, KB_EXTRACT_USER
    backend = config.backend_for("kb")
    client = OpenAI(api_key=config.api_key(backend),
                    base_url=config.base_url(backend),
                    timeout=300.0, max_retries=2)
    r = client.chat.completions.create(
        model=config.model_for("kb"),
        messages=[{"role": "system", "content": KB_EXTRACT_SYSTEM},
                  {"role": "user", "content": KB_EXTRACT_USER.format(name=name, focus=focus, material=material)}],
        temperature=0, max_tokens=2048,
        extra_body=config.chat_thinking_body("kb"))
    choice = r.choices[0]
    text = choice.message.content if getattr(choice, "finish_reason", "stop") == "stop" else None
    return text, getattr(r, "usage", None)


def parse_json(text):
    if not isinstance(text, str):
        return None
    t = text.strip()
    if t.startswith("```"):
        lines = t.splitlines()
        if (len(lines) < 3 or lines[0].strip().lower() not in ("```", "```json")
                or lines[-1].strip() != "```"):
            return None
        t = "\n".join(lines[1:-1])
    try:
        obj = json.loads(t)
    except (ValueError, RecursionError):
        return None
    return obj if isinstance(obj, dict) else None


def _valid_response(raw):
    def statement(item):
        return isinstance(item, dict) and all(
            isinstance(item.get(k), str) and item[k].strip() for k in ("text", "evidence"))

    if not isinstance(raw, dict) or not {"behavior", "question", "violation"} <= raw.keys():
        return False
    for field in ("behavior", "violation"):
        if raw[field] is not None and not statement(raw[field]):
            return False
    question = raw["question"]
    if question is not None and not (isinstance(question, str) and question.strip()):
        return False
    for field in ("parameters", "return_value", "preconditions"):
        if not isinstance(raw.get(field), list):
            return False
        for item in raw[field]:
            if not statement(item):
                return False
            if field == "return_value":
                if item.get("aspect") not in ASPECTS:
                    return False
            elif "index" not in item or (
                    item["index"] is not None and type(item["index"]) is not int):
                return False
    return True


def _explicit_empty(raw, fields):
    if not fields["behavior"] or raw["question"] is not None or raw["violation"] is not None:
        return False
    return all(len(fields[k]) == len(raw[k]) for k in ("parameters", "return_value", "preconditions"))


def _supported(item, material_norm):
    if not isinstance(item, dict):
        return None, "shape"
    text = item.get("text")
    evidence = item.get("evidence")
    if not isinstance(text, str) or not _norm(text) or not isinstance(evidence, str) or not _norm(evidence):
        return None, "missing"
    if _norm(evidence) not in material_norm:
        return None, "evidence"
    if _CVE.search(text) or _HEX40.search(text):
        return None, "cve"
    return {"text": _norm(text), "evidence": _norm(evidence)}, None


def _valid_index(index, n_params, allow_null=False):
    if index is None:
        return allow_null
    if isinstance(index, bool) or not isinstance(index, int) or index < 0:
        return False
    return n_params is None or index < n_params


def check_fields(raw, material, n_params=None):
    drops = []
    out = {"behavior": None, "parameters": [], "return_value": [], "preconditions": [],
           "violation": None, "question": ""}
    if not _valid_response(raw):
        return out, ["invalid_response"], False
    material_norm = _norm(material)
    behavior, why = _supported(raw.get("behavior"), material_norm)
    if behavior:
        out["behavior"] = behavior["text"]
    else:
        drops.append(f"behavior:{why}")
    for item in raw.get("parameters") or []:
        got, why = _supported(item, material_norm)
        index = item.get("index") if isinstance(item, dict) else None
        if got is None:
            drops.append(f"parameters:{why}")
        elif not _valid_index(index, n_params):
            drops.append(f"parameters[{index}]:index")
        else:
            out["parameters"].append({"index": index, "text": got["text"], "evidence": got["evidence"]})
    for item in raw.get("return_value") or []:
        got, why = _supported(item, material_norm)
        if got is None:
            drops.append(f"return_value:{why}")
        else:
            aspect = item.get("aspect") if isinstance(item, dict) else None
            out["return_value"].append({"aspect": aspect if aspect in ASPECTS else "meaning",
                                        "text": got["text"], "evidence": got["evidence"]})
    for item in raw.get("preconditions") or []:
        got, why = _supported(item, material_norm)
        index = item.get("index") if isinstance(item, dict) else None
        if got is None:
            drops.append(f"preconditions:{why}")
        elif not _valid_index(index, n_params, allow_null=True):
            drops.append(f"preconditions[{index}]:index")
        else:
            out["preconditions"].append({"index": index, "text": got["text"], "evidence": got["evidence"]})
    violation, why = _supported(raw.get("violation"), material_norm)
    if violation is None:
        drops.append(f"violation:{why}")
    elif not (out["preconditions"] or out["return_value"]):
        drops.append("violation:unfounded")
    else:
        out["violation"] = violation["text"]
    question = raw.get("question")
    if (isinstance(question, str) and _norm(question)
            and not _CVE.search(question) and not _HEX40.search(question)):
        out["question"] = _norm(question)
    else:
        drops.append("question:missing")
    usable = bool(out["behavior"] and out["question"]
                  and (out["preconditions"] or out["return_value"] or out["violation"]))
    return out, drops, usable


def kb_fields(row):
    return {k: row.get(k) for k in KB_FIELDS}


def call_sites(func):
    from sinks.sink_matcher import SinkMatcher
    lines = func.splitlines()
    matcher = SinkMatcher()
    root = matcher.parser.parse(func.encode("utf-8", "replace")).root_node
    out = {}
    for call in matcher._collect_call_expressions(root):
        line = call["line"]
        text = lines[line - 1].strip() if 0 < line <= len(lines) else ""
        if text:
            out.setdefault(_short_name(call["func_name"]), f"L{line}: {text[:CALL_SITE_MAX]}")
    return out


def plan(func):
    from code_facts.c_facts import c_words
    from sinks.sink_matcher import SinkMatcher
    must, ranked = nominate(func, tiers=True)
    sites = call_sites(func)
    out = {}
    for short, score, line, hit, args_text, recv in must:
        out[short] = {"triggers": ["return"], "arg": None, "recv": recv,
                      "call": sites.get(short, "")}
    matcher = SinkMatcher()
    calls = matcher._collect_call_expressions(matcher.parser.parse(func.encode("utf-8", "replace")).root_node)
    for short, score, line, hit, args_text, recv in ranked[:RANKED_CAP]:
        info = out.setdefault(short, {"triggers": [], "arg": 0, "recv": recv,
                                      "call": sites.get(short, "")})
        info["triggers"].append("argument")
        for call in calls:
            if _short_name(call["func_name"]) == short and call["line"] == line:
                for i, a in enumerate(call["args"]):
                    if set(c_words(a)) & set(hit):
                        info["arg"] = i
                        break
                break
    return out


def _entry_from_reply(text, material, res, stats):
    raw = parse_json(text)
    fields, drops, usable = check_fields(raw, material, res["n_params"])
    if not usable and not _explicit_empty(raw, fields):
        return None
    if usable:
        return dict(fields, arity=res["n_params"], signature=stats["signature"],
                    type="macro" if res["kind"] == "macro" else "api")
    entry = dict(type="none", behavior=fields["behavior"], drops=drops,
                 reason="no_safety_question")
    for field in ("parameters", "return_value", "preconditions"):
        if fields[field]:
            entry[field] = fields[field]
    return entry


def _build_entry(name, info, view, res, usage, *, dependency=None):
    try:
        extra = {"alias": res.get("alias_macro", "")}
        if dependency is not None:
            extra["doc"] = (dependency["doc_path"], dependency["doc_text"])
            extra["alias"] = dependency["alias"]
        material, stats = build_material(view, res["path"], res, name, **extra)
        focus = build_focus(info["triggers"], info["arg"], info.get("call", ""))
        text, used = call_extract(name, focus, material)
    except Exception as e:
        print(f"  [kb] {name}: extraction not completed ({type(e).__name__}); skipped this time", flush=True)
        return None

    usage.append(used)
    entry = _entry_from_reply(text, material, res, stats)
    if entry is None:
        print(f"  [kb] {name}: reply failed the format or content check; not cached", flush=True)
        return None

    entry.update(repo=view.url, parent=view.parent, path=res["path"],
                 lines=[res["start"], res["end"]],
                 step="dep" if dependency is not None else res["step"],
                 trigger=info["triggers"])
    if dependency is not None:
        entry.update(library=dependency["library"], release=dependency["release"])
    return entry


def _from_dependencies(src, absent, wanted, t0, usage, entries):
    if not absent:
        return set()
    reused, todo = set(), {}
    try:
        libs = dependencies.plan(src)
    except Exception as e:
        print(f"  [kb] external-library lookup failed ({type(e).__name__}); "
              f"{len(absent)} name(s) not looked up this time", flush=True)
        return set()
    doc = repository.load()
    for name, trace in absent.items():
        for lib, _ in libs:
            entry = repository.get(doc, repository.key_of(f"dep:{lib['name']}", "-", name))
            if entry and entry.get("type") in (*repository.CARD_TYPES, "none"):
                entries[name] = entry
                reused.add(name)
                break
        else:
            todo[name] = trace
    if not todo:
        return reused
    try:
        found, unfinished, trail = dependencies.resolve(src, list(todo))
    except Exception as e:
        print(f"  [kb] external-library lookup failed ({type(e).__name__}); "
              f"{len(todo)} name(s) not looked up this time", flush=True)
        return reused

    for name, trace in todo.items():
        if time.time() - t0 > FUNC_BUDGET_S:
            continue
        dep = found.get(name)
        if dep:
            entry = _build_entry(name, wanted[name], dep["view"], dep["res"], usage,
                                 dependency=dep)
            if entry is not None:
                entries[name] = entry
        elif name not in unfinished:
            entries[name] = {"type": "unknown", "reason": "not_found",
                             "trace": trace, "dependencies": trail}
    return reused


def ensure_entries(func, project, commit_id=None, commit_url=None, project_url=None,
                   file_name=None, names=None):
    usage = []
    if os.environ.get("KB") == "off" or not (commit_id and commit_url) \
            or not lookup._is_commit_id(commit_id):
        return {}, usage
    t0 = time.time()
    if names:
        sites = call_sites(func)
        wanted = {n: {"triggers": ["supplement"], "arg": None, "recv": "",
                      "call": sites.get(n, "")} for n in names}
    else:
        wanted = plan(func)
    if not wanted:
        return {}, usage
    repo_url = lookup.clone_url_of(commit_url) or commit_url
    cards, pending = repository.cached_cards(repo_url, commit_id, wanted)
    have = len(wanted) - len(pending)
    cached_none = have - len(cards)
    if not pending:
        print(f"  [kb] {'supplement' if names else 'nominate'} {len(wanted)}: all in the store "
              f"({len(cards)} card(s)"
              f"{f', {cached_none} recorded as having no card' if cached_none else ''})", flush=True)
        return cards, usage
    src = lookup.Source(commit_url, project_url, project, commit_id, file_name, func)
    if src.open() != "ok":
        print(f"  [kb] repository not opened ({src.status}); no entry built this time", flush=True)
        return cards, usage

    entries, absent = {}, {}
    for name in pending:
        if time.time() - t0 > FUNC_BUDGET_S:
            break
        res = src.locate(name)
        if res["status"] == "found":
            entry = _build_entry(name, wanted[name], src.view, res, usage)
            if entry is not None:
                entries[name] = entry
        elif res["status"] == "absent":
            absent[name] = res["trace"]
        else:
            print(f"  [kb] {name}: lookup not completed ({res['status']}); not cached", flush=True)

    reused = _from_dependencies(src, absent, wanted, t0, usage, entries)
    repository.store_batch(repo_url, commit_id, entries, source_url=src.view.url,
                           parent=src.view.parent, complete=not src.view.failed)
    have += len(reused)

    new_cards = {name: repository.card_view(entry) for name, entry in entries.items()
                 if entry["type"] in repository.CARD_TYPES and name not in reused}
    cards.update(new_cards)
    cards.update({name: repository.card_view(entries[name]) for name in reused
                  if entries[name]["type"] in repository.CARD_TYPES})
    counts = Counter(entry["type"] for name, entry in entries.items() if name not in reused)
    unknown = 0 if src.view.failed else counts["unknown"]
    skipped = len(pending) - len(reused) - len(new_cards) - counts["none"] - unknown
    external = sum("library" in entry for entry in entries.values())
    outside = f", of which external libraries {external}" if external else ""
    print(f"  [kb] {'supplement' if names else 'nominate'} {len(wanted)}: in the store {have}"
          f"{f' ({cached_none} recorded as having no card)' if cached_none else ''}, "
          f"built {len(new_cards)}, nothing to report {counts['none']}, "
          f"not found {unknown}, skipped this time {skipped}{outside}"
          f" ({time.time() - t0:.0f}s)", flush=True)
    return cards, usage
