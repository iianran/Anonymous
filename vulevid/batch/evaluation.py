import json
import os
import urllib.request

import config
from sinks import ensure_installed
from sinks.sink_matcher import SinkMatcher
from analysis.evidence_collector import EvidenceCollector
from analysis.guard_analyzer import GuardAnalyzer, sink_key
from analysis.temporal_analyzer import TemporalAnalyzer
from analysis.safety_filter import SafetyFilter
from analysis.div_zero_domain import DivZeroAnalyzer

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load_repo_env():
    config.load_env()


DATASET = os.path.join(_ROOT, 'data', 'primevul_test_paired.jsonl')


class Tee:
    def __init__(self, *outs):
        self.outs = outs

    def write(self, s):
        for o in self.outs:
            try:
                o.write(s)
            except ValueError:
                pass

    def flush(self):
        for o in self.outs:
            try:
                o.flush()
            except ValueError:
                pass


def load_dataset(path=None):
    vulnerable, fixed = {}, {}
    path = DATASET if path is None else path
    if not os.path.isfile(path):
        raise ValueError(f"paired test set not found at {path}; pass its path with --dataset")
    with open(path, encoding="utf-8") as f:
        rows = [json.loads(line) for line in f]
    if not rows or len(rows) % 2:
        raise ValueError("the paired data must hold complete two-line pairs")
    for i in range(0, len(rows), 2):
        v, s = rows[i:i + 2]
        for offset, row in enumerate((v, s)):
            if not (isinstance(row, dict) and type(row.get("idx")) is int
                    and isinstance(row.get("func"), str) and row["func"].strip()
                    and row.get("target") == 1 - offset
                    and isinstance(row.get("cwe"), list) and row["cwe"]
                    and isinstance(row.get("project"), str)):
                raise ValueError(f"data line {i + offset + 1}: field missing or pair order wrong")
        idx = v["idx"]
        if idx in vulnerable or idx == s["idx"]:
            raise ValueError(f"pair ID clash at line {i + 1}: idx={idx}")
        vulnerable[idx], fixed[idx] = v, s
    return vulnerable, fixed


def atomic_json_dump(obj, path: str, **kw) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, **kw)
    with open(tmp, encoding="utf-8") as f:
        json.load(f)
    os.replace(tmp, path)


def run_pipeline(func_code, lang="c"):
    ensure_installed()
    matcher = SinkMatcher()
    sinks = matcher.match(func_code)
    safety = SafetyFilter()

    div_sinks = [s for s in sinks if s.category == "div_zero"]
    div_reports = DivZeroAnalyzer().analyze(func_code, div_sinks)
    div_kept, _ = safety.filter_div_zero(div_reports)

    collector = EvidenceCollector(lang=lang)

    cfg_atlas, dfg_atlas = collector._run_atlas(func_code, use_joern_cfg=False)
    cfg_joern = collector._run_atlas(func_code, use_joern_cfg=True)[0] \
        if any(s.category == "lifetime_violation" for s in sinks) else None

    all_evidences = collector.collect(func_code, sinks, use_joern_cfg=False)
    if not all_evidences:
        return [], {}, {}, {}, div_kept

    lifetime_sinks = [s for s in sinks if s.category == "lifetime_violation"]
    if lifetime_sinks and cfg_joern:
        joern_evs = collector.collect(func_code, lifetime_sinks, use_joern_cfg=True)
        existing_lines = {ev.sink.sink_line for ev in all_evidences}
        for ev in joern_evs:
            if ev.sink.sink_line not in existing_lines:
                all_evidences.append(ev)

    guard_analyzer = GuardAnalyzer()
    guard_reports = {}
    for ev in all_evidences:
        if ev.category in ("bounds_violation", "invalid_deref", "untrusted_input"):
            gr = guard_analyzer.analyze(ev, func_code, cfg_atlas or {}, dfg_atlas or {})
            if gr:
                guard_reports[sink_key(ev.sink.sink_name,
                                      ev.sink.sink_line,
                                      ev.sink.raw_text)] = gr

    temporal_analyzer = TemporalAnalyzer()
    temporal_reports = {}
    if cfg_joern:
        for ev in all_evidences:
            if ev.category == "lifetime_violation":
                tr = temporal_analyzer.analyze(ev, func_code, cfg_joern, dfg_atlas or {})
                if tr:
                    temporal_reports[sink_key(ev.sink.sink_name,
                                            ev.sink.sink_line,
                                            ev.sink.raw_text)] = tr

    _, temporal_removed = safety.filter_temporal(all_evidences, temporal_reports)

    guard_kept, guard_removed = safety.filter(all_evidences, guard_reports, func_code)

    removed = {}
    removed.update(guard_removed)
    removed.update(temporal_removed)

    return all_evidences, guard_reports, temporal_reports, removed, div_kept


def messages_request(system, prompt, max_tokens, model=None,
                     temperature=None, thinking=None, timeout=300,
                     role=None, backend=None):
    if model is None:
        model = config.model_for(role or "judge")
    if backend is None:
        backend = config.backend_for(role or "judge")
    if thinking is None and role is not None:
        thinking = config.messages_thinking(role)
    body_d = {"model": model, "max_tokens": max_tokens,
              "system": system,
              "messages": [{"role": "user", "content": prompt}]}
    if temperature is not None:
        body_d["temperature"] = temperature
    if thinking is not None:
        body_d["thinking"] = thinking
    headers = {"Content-Type": "application/json",
               "x-api-key": config.api_key(backend)}
    headers.update(config.headers_for(backend))
    req = urllib.request.Request(
        config.base_url(backend),
        data=json.dumps(body_d).encode(),
        headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = json.load(r)
    text = "\n".join(b.get("text", "") for b in data.get("content", [])
                     if b.get("type") == "text").strip()
    return text, data.get("usage")
