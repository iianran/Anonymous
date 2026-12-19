import json
import os
import re
import shutil
import subprocess
import tempfile
from functools import lru_cache

from code_facts.c_facts import c_words, identifier_prefix
from code_facts import atlas_graph
from typing import List, Dict, Optional, Tuple
from dataclasses import dataclass, field

from sinks.sink_matcher import SinkMatch
from security_rules.repository import allocator_apis
import config
from analysis.semantic.ast import (callee_name as _call_name,
                                   node_text, parse_snippet, walk_nodes)
from analysis.semantic.symbols import FunctionModel


@lru_cache(maxsize=4)
def _function_model(func_code):
    return FunctionModel(func_code)



@dataclass
class SinkEvidence:
    sink_line: int
    sink_name: str
    sink_args: List[str]
    raw_text: str
    suspicious_arg: Optional[str] = None
    suspicious_arg_index: Optional[int] = None
    why_suspicious: str = ""
    dst_capacity: str = "unknown"
    base_expr: str = ""
    guard_note: str = ""
    dst_expr: str = ""
    matched_sink: str = ""

@dataclass
class SourceEvidence:
    def_use_chain: List[str] = field(default_factory=list)
    controllability: str = "unknown"
    transformations: List[str] = field(default_factory=list)
    num_assignments: int = 0
    last_assignment: str = ""

@dataclass
class PathEvidence:
    path_conditions: List[str] = field(default_factory=list)
    early_exit: Optional[str] = None

@dataclass
class GuardEvidence:
    guards: List[Dict] = field(default_factory=list)
    summary: str = "No guards found"

@dataclass
class Evidence:
    sink: SinkEvidence
    source: SourceEvidence
    path: PathEvidence
    guard: GuardEvidence
    category: str
    deref_risk: str = ""


ATLAS_TIMEOUT = int(os.environ.get("ATLAS_TIMEOUT", "240"))

_JOERN_WARNED = set()


def _tool_env():
    return {key: value for key, value in os.environ.items()
            if key not in config.PRIVATE_ENV_KEYS}


class EvidenceCollector:
    def __init__(self, atlas_bin: str = "atlas", lang: str = "c",
                 dfg_backend: str = "atlas"):
        if dfg_backend != "atlas":
            raise ValueError("Only the ATLAS DFG backend is supported")
        self.atlas_bin = atlas_bin
        self.lang = lang
        self._cache: Dict[str, Tuple[Dict, Dict]] = {}
        self._views: Dict[Tuple[str, str], Optional[Dict]] = {}

    def collect(self, func_code: str, sinks: List[SinkMatch],
                use_joern_cfg: bool = False) -> List[Evidence]:
        if not sinks:
            return []

        cfg, dfg = self._run_atlas(func_code, use_joern_cfg=use_joern_cfg)
        if cfg is None:
            return []
        dfg = dfg or {}

        results = []
        for sink in sinks:
            ev = self._collect_one(sink, func_code, cfg, dfg)
            if ev is not None:
                results.append(ev)

        return results


    def _run_atlas(self, func_code: str, use_joern_cfg: bool = False
                    ) -> Tuple[Optional[Dict], Optional[Dict]]:
        code_hash = str(hash(func_code))
        cache_key = code_hash + ("_joern" if use_joern_cfg else "")
        if cache_key in self._cache:
            return self._cache[cache_key]

        cfg_data = self._atlas_view(func_code, "cfg")
        dfg_data = self._atlas_view(func_code, "dfg")

        if use_joern_cfg:
            joern_cfg = self._run_joern_cfg(func_code)
            if joern_cfg:
                cfg_data = joern_cfg

        self._cache[cache_key] = (cfg_data, dfg_data)
        return cfg_data, dfg_data

    def _atlas_view(self, func_code: str, view: str) -> Optional[Dict]:
        key = (func_code, view)
        if key not in self._views:
            self._views[key] = self._build_view(func_code, view)
        return self._views[key]

    def _build_view(self, func_code: str, view: str) -> Optional[Dict]:
        work = None
        try:
            work = tempfile.mkdtemp(prefix="atlas_")
            tmp_path = os.path.join(work, "input.c")
            with open(tmp_path, "w", encoding="utf-8") as f:
                f.write(func_code)

            proc = subprocess.run(
                [self.atlas_bin, "--lang", self.lang,
                 "--code-file", tmp_path,
                 "--graphs", view, "--output", "json"],
                capture_output=True, text=True, timeout=ATLAS_TIMEOUT,
                cwd=work, env=_tool_env(),
            )

            output_file = os.path.join(work, "output", "input.json")
            if os.path.exists(output_file):
                with open(output_file, encoding="utf-8") as f:
                    data = json.load(f)
                if isinstance(data, dict) and "links" not in data \
                        and "edges" in data:
                    data["links"] = data["edges"]
                return data
            tail = (proc.stderr or proc.stdout or "").strip()
            print(f"  [atlas] {view} graph not produced: atlas exit code {proc.returncode}, "
                  f"no output file (this function will have no graph evidence)"
                  f"{('; ' + tail[-200:]) if tail else ''}", flush=True)
            return None

        except Exception as e:
            print(f"  [atlas] {view} graph collection failed {type(e).__name__}: "
                  f"{str(e)[:120]}", flush=True)
            return None
        finally:
            if work:
                shutil.rmtree(work, ignore_errors=True)

    def _run_joern_cfg(self, func_code: str) -> Optional[Dict]:
        work = None
        try:
            work = tempfile.mkdtemp(prefix="joern_cfg_")
            tmp_path = os.path.join(work, "input.c")
            with open(tmp_path, "w", encoding="utf-8") as f:
                f.write(func_code)
            cpg_path = os.path.join(work, "cpg.bin")
            dot_dir = os.path.join(work, "dot")

            result = subprocess.run(
                ["joern-parse", tmp_path, "-o", cpg_path],
                capture_output=True, text=True, timeout=300, env=_tool_env(),
            )
            if result.returncode != 0 and not os.path.exists(cpg_path):
                return None

            result = subprocess.run(
                ["joern-export", cpg_path, "--repr", "cfg",
                 "--format", "dot", "-o", dot_dir],
                capture_output=True, text=True, timeout=600, env=_tool_env(),
            )
            if result.returncode != 0 and not os.path.exists(dot_dir):
                return None

            dot_files = sorted([
                f for f in os.listdir(dot_dir) if f.endswith(".dot")
            ]) if os.path.exists(dot_dir) else []

            return self._parse_joern_dot(dot_dir, dot_files)

        except Exception as e:
            key = type(e).__name__
            if key not in _JOERN_WARNED:
                _JOERN_WARNED.add(key)
                print(f"  [joern] CFG collection failed ({key}: {str(e)[:120]}) -- "
                      f"the same failure is not reported again in this process; "
                      f"lifetime signals fall back to the ATLAS CFG", flush=True)
            return None
        finally:
            if work:
                shutil.rmtree(work, ignore_errors=True)

    def _parse_joern_dot(self, dot_dir: str, dot_files: list) -> Optional[Dict]:
        nodes = []
        links = []
        node_id_map = {}
        next_id = 1

        all_nodes = {}
        all_edges = []

        for dot_file in dot_files:
            dot_path = os.path.join(dot_dir, dot_file)
            with open(dot_path, encoding="utf-8") as f:
                content = f.read()

            for m in re.finditer(
                r'"(\d+)"\s*\[label\s*=\s*<(.+?)>\s*\]',
                content
            ):
                joern_id = m.group(1)
                label_html = m.group(2)

                label_html = label_html.replace("&lt;", "<").replace("&gt;", ">")

                sub_m = re.search(r"<SUB>(\d+)</SUB>\s*$", label_html)
                if sub_m:
                    line = int(sub_m.group(1))
                    _t = label_html[:sub_m.start()].strip()
                    while _t.startswith("(") and _t.endswith(")") and \
                            _t.count("(") == _t.count(")"):
                        _t = _t[1:-1].strip()
                    inner = _t
                    op_type, _, code_text = inner.partition(",")
                    op_type = op_type.strip()
                    code_text = code_text.strip()
                    all_nodes[joern_id] = {
                        "line": line,
                        "op_type": op_type,
                        "code": code_text,
                    }
                    continue

                parts = label_html.split("<BR/>", 1)
                header = parts[0].strip()
                code_text = parts[1].strip() if len(parts) > 1 else ""

                header = header.strip("<>")
                line = 0
                line_match = re.search(r',\s*(\d+)$', header)
                if line_match:
                    line = int(line_match.group(1))

                op_type = header.split(",")[0].strip() if "," in header else header
                op_type = op_type.strip("<>")

                all_nodes[joern_id] = {
                    "line": line,
                    "op_type": op_type,
                    "code": code_text,
                }

            for m in re.finditer(r'"(\d+)"\s*->\s*"(\d+)"', content):
                all_edges.append((m.group(1), m.group(2)))

        if not all_nodes:
            return None

        def is_statement_node(op_type: str) -> bool:
            op_clean = op_type.replace("&lt;", "<").replace("&gt;", ">")

            skip_prefixes = (
                "<operator>", "FIELD_IDENTIFIER", "TYPE_REF",
                "<operators>", "IDENTIFIER",
            )
            if op_clean.startswith(skip_prefixes):
                return False
            return True

        seen_lines = set()
        for joern_id, nd in sorted(all_nodes.items(),
                                    key=lambda x: (x[1]["line"], x[0])):
            line = nd["line"]
            if line == 0:
                continue

            if is_statement_node(nd["op_type"]) or line not in seen_lines:
                if line not in seen_lines:
                    seen_lines.add(line)

                label = f"{line}_ {nd['code']}" if nd["code"] else f"{line}_ {nd['op_type']}"
                node_id_map[joern_id] = next_id
                nodes.append({
                    "id": next_id,
                    "label": label,
                    "type_label": nd["op_type"],
                })
                next_id += 1

        seen_edge_pairs = set()
        for src_joern, tgt_joern in all_edges:
            if src_joern not in node_id_map or tgt_joern not in node_id_map:
                src_mapped = self._map_through_joern_nodes(
                    src_joern, node_id_map, all_edges, forward=True
                )
                tgt_mapped = self._map_through_joern_nodes(
                    tgt_joern, node_id_map, all_edges, forward=False
                )
                if src_mapped and tgt_mapped and src_mapped != tgt_mapped:
                    edge_key = (src_mapped, tgt_mapped)
                    if edge_key not in seen_edge_pairs:
                        seen_edge_pairs.add(edge_key)
                        links.append({
                            "source": src_mapped,
                            "target": tgt_mapped,
                            "controlflow_type": "next_line",
                            "edge_type": "CFG_edge",
                        })
            else:
                src_id = node_id_map[src_joern]
                tgt_id = node_id_map[tgt_joern]
                edge_key = (src_id, tgt_id)
                if edge_key not in seen_edge_pairs:
                    seen_edge_pairs.add(edge_key)
                    links.append({
                        "source": src_id,
                        "target": tgt_id,
                        "controlflow_type": "next_line",
                        "edge_type": "CFG_edge",
                    })

        if nodes:
            entry_node = min(nodes, key=lambda n: n["id"])
            nodes.insert(0, {
                "id": 1,
                "label": "1_ start_node",
                "type_label": "start",
            })
            links.insert(0, {
                "source": 1,
                "target": entry_node["id"] + 1,
                "controlflow_type": "next",
                "edge_type": "CFG_edge",
            })
            for node in nodes[1:]:
                node["id"] += 1
            for link in links[1:]:
                link["source"] += 1
                link["target"] += 1

        return {
            "directed": True,
            "multigraph": True,
            "graph": {},
            "nodes": nodes,
            "links": links,
        }

    @staticmethod
    def _map_through_joern_nodes(joern_id: str, node_id_map: dict,
                                   all_edges: list,
                                   forward: bool, max_hops: int = 3) -> int:
        adj = {}
        rev_adj = {}
        for src, tgt in all_edges:
            adj.setdefault(src, []).append(tgt)
            rev_adj.setdefault(tgt, []).append(src)

        visited = set()
        queue = [(joern_id, 0)]
        while queue:
            current, depth = queue.pop(0)
            if depth > max_hops:
                continue
            if current in visited:
                continue
            visited.add(current)

            if current in node_id_map:
                return node_id_map[current]

            neighbors = adj.get(current, []) if forward else rev_adj.get(current, [])
            for neighbor in neighbors:
                if neighbor not in visited:
                    queue.append((neighbor, depth + 1))

        return 0


    def _collect_one(self, sink: SinkMatch, func_code: str,
                     cfg: Dict, dfg: Dict) -> Optional[Evidence]:
        cfg_node_id = self._find_node_by_line(cfg, sink.line, sink.func_name)
        if cfg_node_id is None:
            cfg_node_id = self._find_node_by_line(cfg, sink.line)

        if cfg_node_id is None:
            cfg_node_id = self._nearest_node_before(cfg, sink.line)

        if cfg_node_id is None:
            return None

        if sink.category == "invalid_deref":
            if not self._passes_deref_filter(sink, func_code, cfg, dfg):
                return None
            if self._is_cpp(func_code) and not self._passes_cpp_deref_filter(sink, func_code):
                return None

        if (sink.category == "bounds_violation"
                and sink.matched_sink in ("subscript_deref", "star_deref")
                and self._is_cpp(func_code)):
            if not self._passes_cpp_deref_filter(sink, func_code):
                return None

        if sink.category == "bounds_violation":
            evidence = self._collect_bounds(sink, func_code, cfg, dfg, cfg_node_id)
        elif sink.category == "lifetime_violation":
            evidence = self._collect_lifetime(sink, func_code, cfg, dfg, cfg_node_id)
        elif sink.category == "invalid_deref":
            evidence = self._collect_deref(sink, func_code, cfg, dfg, cfg_node_id)
            if evidence is not None:
                evidence.deref_risk = self._deref_risk(sink)
        elif sink.category == "untrusted_input":
            evidence = self._collect_input(sink, func_code, cfg, dfg, cfg_node_id)
        else:
            return None

        return evidence


    def _nearest_node_before(self, graph: Dict, line: int) -> Optional[int]:
        best_id, best_line = None, -1
        for node in graph.get("nodes", []):
            label = node.get("label", "")
            number, sep, _ = label.partition("_")
            if sep and number.isdecimal():
                nl = int(number)
                if best_line < nl <= line:
                    best_id, best_line = node["id"], nl
        return best_id

    def _find_node_by_line(self, graph: Dict, line: int, hint: str = "") -> Optional[int]:
        return atlas_graph.find_node_by_line(graph, line, hint, hint_fallback=True)

    def _get_node_label(self, graph: Dict, node_id: int) -> str:
        return atlas_graph.get_node_label(graph, node_id)

    def _passes_deref_filter(self, sink: SinkMatch, func_code: str,
                              cfg: Dict, dfg: Dict) -> bool:
        raw = sink.raw_text.strip()

        if raw.startswith("&"):
            return False

        base = (sink.base_expr or "").strip()
        if not base:
            base = self._extract_base_pointer(raw)
        if base is None:
            return True

        kinds = (tuple(sink.base_kinds) if getattr(sink, "base_kinds", None)
                 else ((sink.base_kind,) if sink.base_kind else ()))
        if not kinds:
            return True
        if sink.base_guarded:
            return False
        return not all(k in ("local_addr", "constant") for k in kinds)

    def _deref_risk(self, sink: SinkMatch) -> str:
        kinds = (tuple(sink.base_kinds) if getattr(sink, "base_kinds", None)
                 else ((sink.base_kind,) if sink.base_kind else ()))
        if any(k in ("field_value", "api_return", "conditional", "null")
               for k in kinds):
            return "high"
        return "low"

    def _trace_dfg_sources(self, dfg: Dict, start_id: int, max_depth: int = 5) -> List[str]:
        return atlas_graph.trace_dfg_sources(dfg, start_id, max_depth)


    _CPP_NODE_TYPES = frozenset((
        "class_specifier",
        "new_expression",
        "delete_expression",
        "template_declaration", "template_function", "template_class",
        "template_type", "template_argument_list", "template_parameter_list",
        "using_declaration", "using_namespace", "namespace_definition",
        "namespace_alias_definition", "alias_declaration",
        "try_statement", "catch_clause", "lambda_expression",
        "reference_declarator", "reference_type",
    ))

    @staticmethod
    def _is_cpp(func_code: str) -> bool:
        cache = getattr(EvidenceCollector, "_TS_CPP_CACHE", None)
        if cache is None:
            cache = {}
            EvidenceCollector._TS_CPP_CACHE = cache
        if func_code in cache:
            return cache[func_code]
        verdict = False
        try:
            if getattr(EvidenceCollector, "_TS_PARSER", None) is None:
                from tree_sitter import Language, Parser
                import tree_sitter_cpp
                EvidenceCollector._TS_PARSER = Parser(
                    Language(tree_sitter_cpp.language()))
            trees = getattr(EvidenceCollector, "_TS_TREE_CACHE", None)
            if trees is None:
                trees = {}
                EvidenceCollector._TS_TREE_CACHE = trees
            root = trees.get(func_code)
            if root is None:
                if len(trees) >= 8:
                    trees.clear()
                root = EvidenceCollector._TS_PARSER.parse(
                    func_code.encode()).root_node
                trees[func_code] = root
            wl = EvidenceCollector._CPP_NODE_TYPES
            stack = [root]
            while stack:
                n = stack.pop()
                if n.type in wl:
                    verdict = True
                    break
                stack.extend(n.children)
        except Exception:
            verdict = False
        cache[func_code] = verdict
        return verdict

    def _locate_sink_node(self, sink: SinkMatch, func_code: str):
        try:
            if getattr(EvidenceCollector, "_TS_PARSER", None) is None:
                from tree_sitter import Language, Parser
                import tree_sitter_cpp
                EvidenceCollector._TS_PARSER = Parser(
                    Language(tree_sitter_cpp.language()))
            cache = getattr(EvidenceCollector, "_TS_TREE_CACHE", None)
            if cache is None:
                cache = {}
                EvidenceCollector._TS_TREE_CACHE = cache
            root = cache.get(func_code)
            if root is None:
                if len(cache) >= 8:
                    cache.clear()
                root = EvidenceCollector._TS_PARSER.parse(
                    func_code.encode()).root_node
                cache[func_code] = root
            want_row = sink.line - 1
            want = (sink.raw_text or "").replace(" ", "")
            if not want:
                return None
            containers = ("call_expression", "argument_list",
                          "expression_statement", "declaration",
                          "init_declarator")
            exacts, prefs = [], []

            def walk(n):
                if n.start_point[0] == want_row and n.type not in containers:
                    txt = n.text.decode(errors="replace").replace(" ", "")
                    if txt == want:
                        exacts.append(n)
                    elif txt.startswith(want):
                        prefs.append(n)
                for c in n.named_children:
                    walk(c)
            walk(root)
            pool = exacts or prefs
            if not pool:
                return None
            col = getattr(sink, "col", None)
            if col is not None:
                for n in pool:
                    if n.start_point[1] == col:
                        return n
            return max(pool, key=lambda n: n.end_byte - n.start_byte)
        except Exception:
            return None

    def _passes_cpp_deref_filter(self, sink: SinkMatch, func_code: str) -> bool:
        node = self._locate_sink_node(sink, func_code)
        if node is None:
            return True
        from sinks.struct_sink import _in_call_callee
        return not _in_call_callee(node)

    @staticmethod
    def _extract_base_pointer(raw_text: str) -> str:
        raw = raw_text.strip()
        if "->" in raw:
            return raw.split("->")[0].strip()
        if "[" in raw:
            return raw.split("[")[0].strip()
        if raw.startswith("*"):
            return raw[1:].strip()
        return ""


    def _collect_bounds(self, sink: SinkMatch, func_code: str,
                        cfg: Dict, dfg: Dict, cfg_node_id: int) -> Evidence:
        size_idx = sink.key_arg_indices.get("size_arg")
        suspicious_arg = None
        if size_idx is not None and size_idx < len(sink.args):
            suspicious_arg = sink.args[size_idx]
        elif sink.category != "lifetime_violation" and sink.args:
            suspicious_arg = "(implicit: no explicit size limit)"

        size_is_constant = False
        if suspicious_arg and not suspicious_arg.startswith("(implicit"):
            stripped = suspicious_arg.strip()
            if stripped.isdigit() or stripped.startswith("sizeof"):
                size_is_constant = True

        why = "Write size may exceed destination capacity"
        if size_is_constant:
            why = (f"⚠️ SIZE IS CONSTANT ({suspicious_arg}), but DATA POINTER may be out of bounds. "
                   f"The vulnerability is about whether the source/destination pointer position "
                   f"is within valid memory, not about the copy size.")
        elif suspicious_arg and suspicious_arg.startswith("(implicit"):
            why = f"No explicit size bound — {sink.notes}"

        dst_idx = sink.key_arg_indices.get("dst_arg")
        dst_expr = (sink.args[dst_idx]
                    if dst_idx is not None and dst_idx < len(sink.args) else "")
        sink_ev = SinkEvidence(
            sink_line=sink.line,
            sink_name=sink.func_name,
            sink_args=sink.args,
            raw_text=sink.raw_text,
            suspicious_arg=suspicious_arg,
            suspicious_arg_index=size_idx,
            why_suspicious=why,
            dst_capacity=self._infer_dst_capacity(sink, func_code),
            dst_expr=dst_expr,
            matched_sink=sink.matched_sink or sink.func_name,
        )

        source_ev = self._trace_source(sink, dfg, func_code)

        path_ev = self._check_path(cfg, cfg_node_id)

        guard_ev = self._check_guards(cfg, cfg_node_id)

        return Evidence(
            sink=sink_ev, source=source_ev, path=path_ev,
            guard=guard_ev, category="bounds_violation"
        )

    def _collect_lifetime(self, sink: SinkMatch, func_code: str, cfg: Dict, dfg: Dict,
                          cfg_node_id: int) -> Evidence:
        ptr_idx = sink.key_arg_indices.get("ptr_arg", 0)
        suspicious = sink.args[ptr_idx] if ptr_idx < len(sink.args) else None

        sink_ev = SinkEvidence(
            sink_line=sink.line, sink_name=sink.func_name,
            sink_args=sink.args, raw_text=sink.raw_text,
            suspicious_arg=suspicious,
            suspicious_arg_index=ptr_idx,
            why_suspicious="Memory deallocation — check for UAF, double free, or leak",
            dst_capacity="N/A",
            matched_sink=sink.matched_sink or sink.func_name,
        )
        source_ev = self._trace_source(sink, dfg, func_code)
        path_ev = self._check_path(cfg, cfg_node_id)
        guard_ev = self._check_guards(cfg, cfg_node_id)
        return Evidence(
            sink=sink_ev, source=source_ev, path=path_ev,
            guard=guard_ev, category="lifetime_violation"
        )

    def _collect_deref(self, sink: SinkMatch, func_code: str, cfg: Dict, dfg: Dict,
                       cfg_node_id: int) -> Evidence:
        sink_ev = SinkEvidence(
            sink_line=sink.line, sink_name=sink.raw_text[:60],
            sink_args=sink.args, raw_text=sink.raw_text,
            suspicious_arg=sink.raw_text,
            suspicious_arg_index=None,
            why_suspicious="Pointer dereference without visible NULL check",
            dst_capacity="N/A",
            base_expr=sink.base_expr,
            guard_note=sink.guard_note,
            matched_sink=sink.matched_sink or sink.func_name,
        )
        source_ev = self._trace_source(sink, dfg, func_code)
        _kind_txt = {
            "field_value": "field value (struct member pointer) — may be "
                           "NULL unless the code checks it",
            "api_return": "function return value — may be NULL when the "
                          "caller does not check it",
            "conditional": "conditionally assigned — may be NULL on some "
                           "paths",
            "null": "NULL pointer value — the dereference is on NULL",
            "param": "function parameter pointer — the caller may pass NULL",
            "out_param": "variable passed by address to a call — may be "
                         "NULL after the call",
        }
        if sink.base_kind in _kind_txt and source_ev.controllability in (
                "unknown source", "unknown (DFG node not found)", ""):
            source_ev.controllability = _kind_txt[sink.base_kind]
        path_ev = self._check_path(cfg, cfg_node_id)
        guard_ev = self._check_guards(cfg, cfg_node_id)
        return Evidence(
            sink=sink_ev, source=source_ev, path=path_ev,
            guard=guard_ev, category="invalid_deref"
        )

    def _collect_input(self, sink: SinkMatch, func_code: str, cfg: Dict, dfg: Dict,
                       cfg_node_id: int) -> Evidence:
        if sink.func_name.startswith("fmt_"):
            why = ("Format string is a runtime variable, not a literal — if "
                   "attacker-controllable, format specifiers (%n/%s/%x) leak "
                   "or write memory (CWE-134 format-string)")
        else:
            why = "Command/input execution — attacker may control argument"
        sink_ev = SinkEvidence(
            sink_line=sink.line, sink_name=sink.func_name,
            sink_args=sink.args, raw_text=sink.raw_text,
            suspicious_arg=sink.args[0] if sink.args else None,
            suspicious_arg_index=0,
            why_suspicious=why,
            dst_capacity="N/A",
            matched_sink=sink.matched_sink or sink.func_name,
        )
        source_ev = self._trace_source(sink, dfg, func_code)
        path_ev = self._check_path(cfg, cfg_node_id)
        guard_ev = self._check_guards(cfg, cfg_node_id)
        return Evidence(
            sink=sink_ev, source=source_ev, path=path_ev,
            guard=guard_ev, category="untrusted_input"
        )


    def _trace_source(self, sink: SinkMatch, dfg: Dict,
                      func_code: str = "") -> SourceEvidence:
        source_ev = SourceEvidence()

        dfg_id = self._find_node_by_line(dfg, sink.line, sink.func_name[:20])
        if dfg_id is None:
            source_ev.controllability = "unknown (DFG node not found)"
            return source_ev

        sources = self._trace_dfg_sources(dfg, dfg_id, max_depth=5)

        source_ev.def_use_chain = sources
        source_ev.num_assignments = len([s for s in sources if "=" in s])

        if sources:
            source_ev.last_assignment = sources[0]

        ids = set()
        has_arith = False
        has_call = False
        has_assign = False
        parsed_any = False
        for label in sources:
            code = atlas_graph.extract_code(label)
            rt = parse_snippet(code)
            if rt is None:
                continue
            parsed_any = True
            for n in walk_nodes(rt):
                t = n.type
                if t == "identifier":
                    ids.add(node_text(n))
                elif t == "binary_expression":
                    if any(c.type in ("+", "-", "*", "/") for c in n.children):
                        has_arith = True
                elif t == "call_expression":
                    has_call = True
                elif t == "assignment_expression":
                    has_assign = True
        params = set()
        if func_code:
            try:
                model = _function_model(func_code)
                params = {name for name, sym in model.symbols.symbols.items()
                          if sym.is_param}
            except Exception:
                params = set()
        if params & ids:
            source_ev.controllability = "from function parameter — caller controlled"
        elif parsed_any and not ids:
            source_ev.controllability = "likely constant/controlled"
        else:
            source_ev.controllability = "unknown source"

        if has_arith:
            source_ev.transformations.append("arithmetic operations present (possible overflow)")
        if has_call and has_assign:
            source_ev.transformations.append("value passes through function calls")

        return source_ev


    def _check_path(self, cfg: Dict, cfg_node_id: int) -> PathEvidence:
        path_ev = PathEvidence()
        path_ev.path_conditions = self._collect_path_conditions(cfg, cfg_node_id)
        path_ev.early_exit = self._find_early_exit(cfg, cfg_node_id)
        return path_ev

    def _collect_path_conditions(self, cfg: Dict, target_id: int) -> List[str]:
        conditions = []

        preds = {}
        edge_labels = {}
        for edge in cfg.get("links", []):
            tgt = edge["target"]
            if tgt not in preds:
                preds[tgt] = []
            preds[tgt].append(edge)
            edge_labels[(edge["source"], edge["target"])] = edge.get("controlflow_type", "?")

        visited = set()
        queue = [target_id]
        while queue:
            node = queue.pop(0)
            if node in visited:
                continue
            visited.add(node)
            if node in preds:
                for edge in preds[node]:
                    ctype = edge.get("controlflow_type", "?")
                    src = edge["source"]
                    src_label = self._get_node_label(cfg, src)

                    if ctype in ("pos_next", "neg_next") and "if" in src_label.lower():
                        direction = "TRUE branch" if ctype == "pos_next" else "FALSE branch"
                        cond = src_label.split("if", 1)[-1].strip()
                        if cond:
                            conditions.append(
                                f"line {src_label.split('_')[0]}: if ({cond}) → {direction}"
                            )

                    if src not in visited and src > 1:
                        queue.append(src)

        return conditions[:5]

    def _find_early_exit(self, cfg: Dict, target_id: int) -> Optional[str]:
        preds = {}
        for edge in cfg.get("links", []):
            tgt = edge["target"]
            if tgt not in preds:
                preds[tgt] = []
            preds[tgt].append(edge)

        visited = set()
        queue = [target_id]
        while queue:
            node = queue.pop(0)
            if node in visited:
                continue
            visited.add(node)
            if node in preds:
                for edge in preds[node]:
                    src = edge["source"]
                    src_label = self._get_node_label(cfg, src)
                    if "return" in src_label.lower() and edge.get("controlflow_type") == "pos_next":
                        return f"Early return at {src_label}"
                    if src not in visited:
                        queue.append(src)
        return None


    def _check_guards(self, cfg: Dict, cfg_node_id: int) -> GuardEvidence:
        guards = []

        preds = {}
        for edge in cfg.get("links", []):
            tgt = edge["target"]
            if tgt not in preds:
                preds[tgt] = []
            preds[tgt].append(edge)

        visited = set()
        queue = [cfg_node_id]
        while queue and len(guards) < 8:
            node = queue.pop(0)
            if node in visited or node == 1:
                continue
            visited.add(node)

            if node in preds:
                for edge in preds[node]:
                    ctype = edge.get("controlflow_type", "?")
                    src = edge["source"]
                    src_label = self._get_node_label(cfg, src)

                    if ctype in ("pos_next", "neg_next"):
                        if "if" in src_label.lower() or "switch" in src_label.lower():
                            parts = src_label.split("_", 1)
                            line_no = parts[0]
                            code = parts[1] if len(parts) > 1 else ""
                            cond_text = code

                            guards.append({
                                "line": line_no,
                                "condition": cond_text[:120],
                                "branch_taken": "TRUE" if ctype == "pos_next" else "FALSE",
                                "guards_sink": True,
                            })

                    if src not in visited:
                        queue.append(src)

        guard_ev = GuardEvidence(guards=guards)
        if guards:
            guard_ev.summary = f"{len(guards)} guard(s) found before sink"
        return guard_ev


    def _infer_dst_capacity(self, sink: SinkMatch, func_code: str) -> str:
        table = self._capacity_table(func_code)
        if not table:
            return "unknown"
        if sink.key_arg_indices.get("dst_arg") is not None:
            dst_idx = sink.key_arg_indices["dst_arg"]
            dst_expr = (sink.args[dst_idx]
                        if dst_idx < len(sink.args) else "") or ""
        else:
            m = re.match(r"\s*([A-Za-z_]\w*)\s*\[", sink.raw_text or "")
            dst_expr = m.group(1) if m else ""
        dst_expr = "".join(dst_expr.split())
        if not re.fullmatch(r"[A-Za-z_]\w*", dst_expr):
            return "unknown"
        base = dst_expr
        seen = set()
        for _ in range(2):
            if base in seen:
                break
            seen.add(base)
            hits = [e for e in table.get(base, [])
                    if e[0] <= sink.line]
            if hits:
                return sorted(hits)[-1][1]
            nxt = [e for e in table.get(base + ":alias", [])
                   if e[0] <= sink.line]
            if not nxt or not nxt[-1][1]:
                break
            base = nxt[-1][1]
        return "unknown"

    _CAP_CACHE = None

    def _capacity_table(self, func_code: str):
        if getattr(self, "_CAP_CACHE", None) and \
                self._CAP_CACHE[0] == func_code:
            return self._CAP_CACHE[1]
        table = {}
        try:
            from tree_sitter import Language, Parser
            import tree_sitter_cpp
            lang = Language(tree_sitter_cpp.language())
            parser = Parser(lang)
            root = parser.parse(func_code.encode()).root_node
        except Exception:
            self._CAP_CACHE = (func_code, table)
            return table

        try:
            alloc_names = set(allocator_apis())
        except Exception:
            alloc_names = set()

        def add(name, line, cap):
            table.setdefault(name, []).append((line, cap))

        def walk(n):
            if n.type in ("declaration", "field_declaration"):
                line = n.start_point[0] + 1
                for name, size in _array_declarators(n):
                    add(name, line, f"{name}[{size}]")
                for nm in _declared_names(n):
                    init = _initializer_ident(n)
                    if init:
                        add(nm + ":alias", line, init)
            if n.type == "call_expression":
                fn = n.child_by_field_name("function")
                fname = _call_name(fn)
                if fname in alloc_names:
                    owner = _owner_of(n)
                    if owner:
                        args = n.child_by_field_name("arguments")
                        txt = args.text.decode()[1:-1].strip() \
                            if args else "?"
                        add(owner, n.start_point[0] + 1,
                            f"{fname}({txt})")
            for ch in n.children:
                walk(ch)

        def _array_declarators(decl):
            out, stack = [], [decl]
            while stack:
                x = stack.pop()
                for c in x.named_children:
                    if c.type == "array_declarator":
                        sz = _bracket_size(c)
                        nm = c.child_by_field_name("declarator")
                        ids = c_words(
                                         nm.text.decode() if nm is not None
                                         else "")
                        if sz and ids:
                            out.append((ids[0], sz))
                    else:
                        stack.append(c)
            return out

        def _bracket_size(arr):
            return "][".join(s.strip() for s in
                           re.findall(r"\[([^\]]+)\]", arr.text.decode()))

        def _initializer_ident(decl):
            txt = decl.text.decode()
            if "=" not in txt:
                return ""
            init = txt.split("=", 1)[1].strip()
            return identifier_prefix(init)

        def _declared_names(decl):
            txt = decl.text.decode().split("=", 1)[0]
            head = txt.rstrip(";").strip()
            ids = c_words(head)
            if not ids:
                return []
            return [ids[-1]] if "*" in head or len(ids) == 1 else [ids[-1]]

        def _owner_of(call):
            p = call.parent
            while p is not None:
                if p.type in ("init_declarator", "assignment_expression",
                              "declarator", "pointer_declarator"):
                    lhs = p.child_by_field_name("left") or \
                        p.child_by_field_name("declarator")
                    if lhs is not None:
                        ids = c_words(lhs.text.decode())
                        if ids:
                            return ids[0]
                if p.type in ("declaration", "expression_statement"):
                    break
                p = p.parent
            return ""

        walk(root)
        self._CAP_CACHE = (func_code, table)
        return table
