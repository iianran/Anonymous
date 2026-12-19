import json
import os
import re
import sys
import time

import config
from batch import evaluation
evaluation.load_repo_env()

from pipeline.prompt_templates import (build_contracts_prompt_v2, SYSTEM_PROMPT_V2,
                                       RESPONSE_RULES, VERIFIER_SYSTEM_PROMPT,
                                       VALIDATION_PROTOCOL, VALIDATION_RULE_INDEPENDENT,
                                       build_verifier_prompt, hypothesis_block)
from code_facts.c_facts import c_words
from pipeline.text_fields import block_starts, field_id, leading_id, line_numbers, numbered_ids
from batch.evaluation import run_pipeline
from knowledge_base.render import (render_kb_cards, inject_kb_signals,
                                   next_ocj_number)
from knowledge_base.generation import ensure_entries
from security_rules.render import render_rule_signals, inject_confirmed

from sinks import ensure_installed, numeric_sink
ensure_installed()
from code_facts import macro_expand

VERDICT_SECTION = RESPONSE_RULES

BATCH_SECTION_V2 = """This is one of {n_batches} judgment batches for this function — each batch
is judged independently. Respond only for the obligations listed below
(other batches cover the rest).
Respond in exactly this format (strict):

VERDICT: VULNERABLE | SAFE
RESPONSES:
R1:
  TYPE: hypothesis or not-violated (hypothesis = claims that the obligation is violated; not-violated = explains why it is not violated)
  OBLIGATION: <cited obligation id from THIS batch's list>
  CLAIM: <one sentence: which operation violates which safety condition under what trigger condition, or why the safety condition is not violated>
  TRIGGER: <for a hypothesis: the trigger condition — an input or initial program state that makes the claim hold, or a static fact directly checkable in the code>
  PATH:
    1. <for a hypothesis: one step of the candidate execution path — what actually happens on that line under the trigger condition, or a fact directly readable from that line, landing on L<line>>
    ...
R2:
  ...

- EVERY obligation in THIS batch's list MUST get its own R block (hypothesis
  or not-violated), in the order listed. A response that skips any listed
  obligation is invalid.
- Hypothesis rules (same as the main rules): a hypothesis carries the
  burden of proof — a trigger condition that you cannot establish is not
  reported; a path may also use what you know about an out-of-snippet
  function that this snippet calls, when no attached information covers
  that function, stated in the step for the call line as: function F is
  assumed to return NULL when its argument is negative; self-check it by
  substituting it into the code and walking from the entry to the claimed
  violation line; an early return or a guard interception means you must
  revise it or abandon the candidate. If you find one real violation,
  blocks for the remaining obligations may be brief not-violated blocks.
- Not-violated rules (same as the main rules): ground it either in a code
  line visible in this snippet that keeps the safety condition satisfied,
  or in the fact that no trigger condition can be established for it —
  look for one first; this second ground does not apply when the state
  would come from what a function called in this snippet does and no
  attached information covers that function, in which case write the
  hypothesis with the assumption instead so that the function is looked
  up. In a not-violated block, everything outside the snippet is unknown:
  do not invent behavior for it.
"""

BATCH_CAP = 15

VERIFY_BATCH_MAX = 10

REASK_SECTION = """This is a re-ask: the obligations below were left unanswered.

Your previous verdict was SAFE, but every OC-J obligation needs its own R block, and these were left unanswered:
{ids}.

Re-examine ONLY these obligations now. Respond in exactly this format (strict):

VERDICT: VULNERABLE | SAFE
RESPONSES:
R1:
  TYPE: hypothesis or not-violated
  OBLIGATION: <one of {ids}>
  CLAIM: <one sentence: which operation violates which safety condition under
  what trigger condition, or why the safety condition is not violated>
  TRIGGER: <for a hypothesis: the trigger condition that makes the claim hold>
  PATH:
    1. <for a hypothesis: one step of the candidate execution path, landing on
    L<line>>
    ...
R2:
  ...

- EVERY listed obligation MUST get its own R block (hypothesis or not-violated)
  — a response that skips any listed obligation is invalid.
- Hypothesis rules (same as the main rules): a hypothesis carries the
  burden of proof — a trigger condition that you cannot establish is not
  reported; a path may also use what you know about an out-of-snippet
  function that this snippet calls, when no attached information covers
  that function, stated in the step for the call line as: function F is
  assumed to return NULL when its argument is negative.
- Not-violated rules (same as the main rules): ground it either in a code
  line visible in this snippet that keeps the safety condition satisfied,
  or in the fact that no trigger condition can be established for it —
  look for one first; this second ground does not apply when the state
  would come from what a function called in this snippet does and no
  attached information covers that function, in which case write the
  hypothesis with the assumption instead so that the function is looked
  up. In a not-violated block, everything outside the snippet is unknown:
  do not invent behavior for it.
"""

REASON_RE = re.compile(
    r"R(\d+):\s*(?:TYPE:\s*([A-Za-z_-]+)[^\n]*\n)?\s*"
    r"OBLIGATION:\s*([^\n]*?)\s*CLAIM:\s*([^\n]*?)"
    r"(?:\s*TRIGGER:\s*([^\n]*?)\s*PATH:\s*(.*?))?"
    r"(?=\nR\d+:\s*(?:TYPE:|OBLIGATION:)|\Z)",
    re.S)


USAGE = {"judge": {"calls": 0, "in_tok": 0, "out_tok": 0},
         "verify": {"calls": 0, "in_tok": 0, "out_tok": 0},
         "kb": {"calls": 0, "in_tok": 0, "out_tok": 0}}


def _acc_usage(kind, usage_obj, in_key="prompt_tokens", out_key="completion_tokens"):
    if not usage_obj:
        return
    u = USAGE[kind]
    u["calls"] += 1
    u["in_tok"] += getattr(usage_obj, in_key, 0) or 0
    u["out_tok"] += getattr(usage_obj, out_key, 0) or 0


def _acc_usage_json(kind, usage_dict):
    if not usage_dict:
        return
    u = USAGE[kind]
    u["calls"] += 1
    u["in_tok"] += usage_dict.get("input_tokens", 0) or 0
    u["out_tok"] += usage_dict.get("output_tokens", 0) or 0


def _api_error_summary(exc):
    code = getattr(exc, "status_code", None) or getattr(exc, "code", None)
    status = f" HTTP {code}" if isinstance(code, int) else ""
    return type(exc).__name__ + status


def _call_judge_once(system, prompt, max_tokens=1536, err_out=None):
    backend = config.backend_for("judge")
    if backend == "chat":
        from openai import OpenAI
        client = OpenAI(api_key=config.api_key(backend),
                        base_url=config.base_url(backend), timeout=300.0)
        jm = config.model_for("judge")
        try:
            r = client.chat.completions.create(
                model=jm,
                messages=[{"role": "system", "content": system},
                          {"role": "user", "content": prompt}],
                temperature=0, max_tokens=max_tokens,
                extra_body=config.chat_thinking_body("judge"))
            _acc_usage("judge", getattr(r, "usage", None))
            return (r.choices[0].message.content or "").strip()
        except Exception as e:
            if err_out is not None:
                err_out.append(e)
            return f"API_ERROR: {_api_error_summary(e)}"
    try:
        text, usage = evaluation.messages_request(
            system, prompt, max_tokens, model=config.model_for("judge"),
            thinking=config.messages_thinking("judge"),
            role="judge", backend=backend)
        _acc_usage_json("judge", usage)
        return text
    except Exception as e:
        if err_out is not None:
            err_out.append(e)
        return f"API_ERROR: {_api_error_summary(e)}"


_RETRYABLE_API_RE = re.compile(
    r"\b(?:429|408|500|502|503|504)\b|rate.?limit|too many requests|"
    r"timed?[- ]?out|timeout|overloaded|temporarily|"
    r"connection (?:error|reset)|remote end closed", re.I)


def _retry_wait(err_text, attempt, exc=None):
    if not _RETRYABLE_API_RE.search(err_text or ""):
        return None
    hdr = getattr(exc, "headers", None)
    ra = str(hdr.get("Retry-After") or "").strip() if hdr else ""
    if ra.isdigit():
        return min(int(ra) + 1, 120)
    return min(3 * (3 ** attempt), 60)


def call_judge(system, prompt, max_tokens=1536, retries=2):
    last = "API_ERROR: unknown"
    for attempt in range(retries + 1):
        _err77 = []
        last = _call_judge_once(system, prompt, max_tokens, err_out=_err77)
        if not last.startswith("API_ERROR"):
            return last
        if attempt < retries:
            exc = _err77[0] if _err77 else None
            w = _retry_wait(str(exc) if exc else last, attempt, exc)
            if w is None:
                break
            time.sleep(w)
    return last


def _block_sig_ids(blk):
    return list(dict.fromkeys(
        token for b in blk if (token := leading_id(b.lstrip(), "OC-J"))))


def signal_sources(head, kb_meta=None):
    src = {}
    for m in re.finditer(r"(?m)^OC-(J|C)(\d+)\. \[([^\]]+)\]", head):
        sid, tier, tag = f"OC-{m.group(1)}{m.group(2)}", m.group(1), m.group(3)
        if tag.startswith("rule:"):
            src[sid] = (f"rule:{tag[5:]}" if tier == "J"
                        else f"rule-direct:{tag[5:]}")
        elif tag == "kb":
            api = next((x["api"] for x in kb_meta or [] if x["id"] == sid),
                       "?")
            src[sid] = f"kb:{api}"
        elif tier == "C":
            src[sid] = f"oc-c:{tag}"
        else:
            src[sid] = f"native:{tag}"
    return src


def judge_reasons(func, beta_cards=None, occ_short=True, project=None):
    func_x, macro_notes = macro_expand.expand_cached(func)
    all_ev, greps, treps, removed, div_kept = run_pipeline(func_x)
    nums = numeric_sink.collect_numeric_evidence(func_x)
    prompt = build_contracts_prompt_v2(
        func, all_ev, greps, treps, removed,
        div_kept=div_kept, numeric_reports=nums, macro_notes=macro_notes)
    head = prompt

    confirmed, rule_items, rule_ids = render_rule_signals(
        func_x, next_ocj_number(head))
    n_sigs = next_ocj_number(head) + len(rule_ids)
    cards_left = beta_cards or None
    kb_ids, kb_meta = [], []
    if cards_left:
        kb_items, kb_ids, kb_meta = render_kb_cards(
            func_x, cards_left, start_n=n_sigs, project=project)
    else:
        kb_items = []
    head = inject_confirmed(head, confirmed)
    head = inject_kb_signals(head, rule_items + kb_items)
    if occ_short:
        occ_hits = _occ_ids_sorted(head)
        if occ_hits:
            sig_src = signal_sources(head, kb_meta)
            tags = "+".join(f"{o}[{sig_src.get(o, '?')}]" for o in occ_hits)
            occ_lines = [line for line in head.split("\n")
                         if (token := leading_id(line, "OC-C", "."))
                         and len(line) > len(token) + 1]
            response = (f"[OC-C-SHORT] mechanically established {', '.join(occ_hits)} "
                        f"({tags}) -> VULNERABLE by the rule layer (no LLM call)"
                        f"\n[OC-C-CLAIMS]{json.dumps(occ_lines, ensure_ascii=False)}")
            return "VULNERABLE", [], response, all_ev, greps, False, \
                kb_ids, kb_meta, sig_src, [], False

    starts = [*block_starts(head, "OC-J"), len(head)]
    base_head = head[:starts[0]]
    blocks = [head[a:b] for a, b in zip(starts, starts[1:])]
    if not blocks:
        sig_src = signal_sources(head, kb_meta)
        return ("SAFE", [], "[no-signals] nothing to judge: the function has "
                "no obligations (no LLM call)",
                all_ev, greps, False, kb_ids, kb_meta, sig_src, [], False)
    batches = [blocks[i:i + BATCH_CAP]
               for i in range(0, len(blocks), BATCH_CAP)]

    def _verdict_of(resp):
        ms = re.findall(r"VERDICT:\s*(VULNERABLE|SAFE)", resp or "")
        if ms:
            return ms[-1]
        m = re.match(r"^\s*(VULNERABLE|SAFE)\b", (resp or "").strip(), re.I)
        return m.group(1).upper() if m else "?"

    batch_log, reasons_all = [], []
    for bi, blk in enumerate(batches, 1):
        section = VERDICT_SECTION if bi == 1 else BATCH_SECTION_V2.format(
            batch_no=bi, n_batches=len(batches))
        b_head = base_head.rstrip("\n") + "\n\n" + "\n\n".join(
            b.rstrip("\n") for b in blk)
        b_prompt = b_head.rstrip("\n") + "\n\n" + section
        b_sigs = _block_sig_ids(blk)
        b_anchor = {}
        for blk_text in blk:
            sig = leading_id(blk_text.lstrip(), "OC-J")
            if sig:
                b_anchor[sig] = sorted(set(line_numbers(blk_text, whole=True)))
        b_budget = min(8192, 1536 + 420 * max(1, len(b_sigs)))
        enf = []
        response = call_judge(SYSTEM_PROMPT_V2, b_prompt, max_tokens=b_budget)
        verdict = _verdict_of(response)
        reasons = parse_reasons(response) if verdict == "VULNERABLE" else []
        if verdict == "VULNERABLE" and not reasons:
            retry = call_judge(SYSTEM_PROMPT_V2, b_prompt, max_tokens=b_budget)
            v_r = _verdict_of(retry)
            if v_r in ("VULNERABLE", "SAFE"):
                verdict = v_r
                reasons = parse_reasons(retry) if verdict == "VULNERABLE" else []
            response = (response or "") + \
                "\n[retry: first response had no parseable R-blocks" \
                " — resampled round follows]\n" + (retry or "")
            enf.append("format_resample:1")
            if verdict == "VULNERABLE" and not reasons:
                verdict = "SAFE"
                enf.append("format_drop")
        if verdict == "VULNERABLE" and reasons and \
                all(r["stance"] == "reject" or attack_absent(r)
                    for r in reasons):
            rej = sorted({r["signal"] for r in reasons if r["signal"]})
            addendum = (
                "\n\nRECONCILE: your previous response ended with "
                "VERDICT: VULNERABLE but every R-block you wrote is of "
                "type not-violated or supplies no trigger condition "
                "(TRIGGER: None) — not one of them is a hypothesis. "
                "Per the rules the verdict must follow from your "
                "R-blocks: a VULNERABLE verdict without any hypothesis "
                "is self-contradictory. Recheck those blocks against "
                "your own PATH and output a consistent final answer.")
            retry5 = call_judge(SYSTEM_PROMPT_V2, b_prompt + addendum,
                                max_tokens=3072)
            m7v = _verdict_of(retry5)
            print(f"    [vul-reconcile] batch {bi}: VULNERABLE but every block "
                  f"rejected {rej} -> confronted re-judgment -> {m7v or '?'}", flush=True)
            enf.append(f"vul_reconcile:{rej}")
            if m7v == "SAFE":
                verdict, reasons = "SAFE", []
                response = (response or "") + \
                    "\n[vul-reconcile: VULNERABLE without attack support -> re-judged SAFE" \
                    " — re-judged round follows]\n" + (retry5 or "")
            elif m7v == "VULNERABLE":
                r5 = parse_reasons(retry5)
                if r5 and any(r["stance"] == "attack" for r in r5):
                    verdict, reasons = "VULNERABLE", r5
                    response = (response or "") + \
                        "\n[vul-reconcile: confronted re-judgment -> attack support given" \
                        " — re-judged round follows]\n" + (retry5 or "")
                else:
                    response = (response or "") + \
                        "\n[vul-reconcile: re-judgment kept the verdict or contradicted itself again; original verdict kept]"
        if verdict == "SAFE":
            mentioned = set(numbered_ids(_latest_round_text(response), "OC-J"))
            miss_now = set(b_sigs) - mentioned
            if miss_now:
                prompt2 = b_head.rstrip("\n") + "\n\n" + REASK_SECTION.format(
                    ids=", ".join(sorted(miss_now)))
                try:
                    rresp = call_judge(SYSTEM_PROMPT_V2, prompt2,
                                       max_tokens=4096)
                except Exception:
                    rresp = ""
                v3 = _verdict_of(rresp)
                print(f"    [reask] batch {bi}: {sorted(miss_now)} left unanswered "
                      f"-> focused re-ask -> {v3 or '?'} ({(rresp or '').count('TYPE:')} blocks)",
                      flush=True)
                enf.append(f"reask:{sorted(miss_now)}")
                if v3 == "VULNERABLE":
                    r3 = parse_reasons(rresp)
                    if r3:
                        verdict, reasons = "VULNERABLE", r3
                        response = (response or "") + \
                            f"\n[reask: {sorted(miss_now)} left unanswered; focused re-ask turned VULNERABLE — re-asked round follows]\n" + (rresp or "")
                    else:
                        response = (response or "") + \
                            "\n[reask: VULNERABLE but no parseable R-block; SAFE kept]"
                else:
                    response = (response or "") + \
                        f"\n[reask: {sorted(miss_now)} left unanswered; re-ask kept SAFE]"
        if verdict == "SAFE":
            atk = sorted({r["signal"] for r in parse_reasons(response or "")
                          if r["stance"] == "attack" and r["signal"]
                          and not attack_absent(r)})
            if atk:
                addendum = (
                    "\n\nRECONCILE: your previous response ended with "
                    "VERDICT: SAFE but contains R-block(s) of type "
                    "hypothesis for " + ", ".join(atk) + ". Per the rules "
                    "a hypothesis block entails VERDICT: VULNERABLE — a "
                    "SAFE containing any hypothesis block is "
                    "self-contradictory. Recheck those blocks against "
                    "your own PATH and output a consistent final answer.")
                retry3 = call_judge(SYSTEM_PROMPT_V2, b_prompt + addendum,
                                    max_tokens=3072)
                m5v = _verdict_of(retry3)
                enf.append(f"stance_reconcile:{atk}")
                if m5v == "VULNERABLE":
                    r3 = parse_reasons(retry3)
                    if r3:
                        verdict, reasons = "VULNERABLE", r3
                        response = (response or "") + \
                            "\n[stance-reconcile: SAFE contradicts its hypothesis blocks -> re-judged — re-judged round follows]\n" + (retry3 or "")
                if verdict == "SAFE":
                    response = (response or "") + \
                        "\n[stance-reconcile: re-judgment of the contradiction kept SAFE]"
        if verdict == "SAFE":
            from pipeline.guard_flip import falsify, reask_addendum, describe
            gf_hits = falsify(func_x, response or "", b_head, set(b_sigs))
            if gf_hits:
                print("    [guard-flip] cited guard falsified: "
                      + "; ".join(describe(h) for h in gf_hits), flush=True)
                enf.append(
                    f"guard_flip:{sorted(h['signal'] for h in gf_hits)}")
                retry2 = call_judge(SYSTEM_PROMPT_V2,
                                    b_prompt + reask_addendum(gf_hits),
                                    max_tokens=3072)
                m4v = _verdict_of(retry2)
                if m4v == "VULNERABLE":
                    r2 = parse_reasons(retry2)
                    if r2:
                        verdict, reasons = "VULNERABLE", r2
                        response = (response or "") + \
                            f"\n[guard-flip: {sorted(h['signal'] for h in gf_hits)}" \
                            f" rejected guard falsified -> re-judged — re-judged round follows]\n" \
                            + (retry2 or "")
                if verdict == "SAFE":
                    response = (response or "") + \
                        f"\n[guard-flip: falsified {sorted(h['signal'] for h in gf_hits)}" \
                        f"; re-judgment kept the original verdict]"
        b_rules = [it for it in rule_items
                   if it.split(".")[0] in set(b_sigs)]
        if verdict == "SAFE" and b_rules:
            rule_anchor = {}
            for it in b_rules:
                mi = re.match(r"(OC-J\d+)\..*?`([^`]*)`.*?at L(\d+)", it)
                if mi:
                    code = mi.group(2).split("<<")[0]
                    idents = {w for w in c_words(code)
                              if len(w) > 2}
                    rule_anchor[mi.group(1)] = (int(mi.group(3)), idents)
            lines_f = func_x.split("\n")
            ungrounded = []
            for r in parse_reasons(response or ""):
                if r["stance"] != "reject" or r["signal"] not in rule_anchor:
                    continue
                anchor_ln, idents = rule_anchor[r["signal"]]
                cited = set(line_numbers(r["claim"] + " " + (r.get("trace") or ""), whole=True))
                grounded = False
                for ln in cited:
                    if ln == anchor_ln or not (1 <= ln <= len(lines_f)):
                        continue
                    txt = lines_f[ln - 1]
                    is_cond = ("if" in txt or "CHECK" in txt
                               or "assert" in txt or "while" in txt
                               or any(op in txt for op in
                                      ("==", "!=", "<=", ">=",
                                       "&&", "||")))
                    if is_cond and any(re.search(r"\b" + re.escape(i) + r"\b",
                                                 txt) for i in idents):
                        grounded = True
                        break
                if not grounded:
                    ungrounded.append(r["signal"])
            if ungrounded:
                texts = [it for it in b_rules
                         if it.split(".")[0] in ungrounded]
                addendum = (
                    "\n\nREGROUND: in your previous response you marked "
                    + ", ".join(ungrounded) + " as not-violated without "
                    "citing any in-snippet line that can answer its "
                    "question. Per the rules a not-violated block is "
                    "grounded either in a line visible in this snippet "
                    "that keeps the safety condition satisfied, or in the "
                    "fact that no trigger condition can be established "
                    "for it. "
                    "Re-examine these obligations:\n\n"
                    + "\n\n".join(texts)
                    + "\n\nGive one of these two grounds, citing the line "
                    "or naming what is missing; report a hypothesis only "
                    "with a trigger condition you can establish.")
                retry4 = call_judge(SYSTEM_PROMPT_V2, b_prompt + addendum,
                                    max_tokens=3072)
                m6v = _verdict_of(retry4)
                print(f"    [reground] batch {bi}: rejected without a line citation "
                      f"{sorted(ungrounded)} -> confronted re-judgment", flush=True)
                enf.append(f"reground:{sorted(ungrounded)}")
                if m6v == "VULNERABLE":
                    r4 = parse_reasons(retry4)
                    if r4:
                        verdict, reasons = "VULNERABLE", r4
                        response = (response or "") + \
                            f"\n[reground: {sorted(ungrounded)} rejected without a line citation" \
                            f" -> re-judged — re-judged round follows]\n" + (retry4 or "")
                if verdict == "SAFE":
                    response = (response or "") + \
                        f"\n[reground: {sorted(ungrounded)} confronted re-judgment kept SAFE]"
        if verdict == "VULNERABLE":
            reasons_all.extend(reasons)
        batch_log.append({"batch": bi, "n_sig": len(b_sigs),
                          "signals": b_sigs, "verdict": verdict,
                          "raw": response or "", "enforcement": enf,
                          "anchors": b_anchor,
                          "reasons": (reasons if verdict == "VULNERABLE"
                                      else parse_reasons(response or ""))})
        print(f"    [batch {bi}/{len(batches)}] {len(b_sigs)} signals -> "
              f"{verdict} ({(response or '').count('TYPE:')} blocks)", flush=True)

    verdict, reasons = _aggregate_batches(batch_log, reasons_all)
    fmt_drop = (not reasons_all and
                any("format_drop" in (b["enforcement"] or [])
                    for b in batch_log))
    if len(batch_log) == 1:
        response = batch_log[0]["raw"]
    else:
        response = "\n\n".join(
            f"===== batch {b['batch']}/{len(batch_log)} "
            f"({b['n_sig']} signals) → {b['verdict']} =====\n{b['raw']}"
            for b in batch_log)
    sig_src = signal_sources(head, kb_meta)
    return verdict, reasons, response, all_ev, greps, False, \
        kb_ids, kb_meta, sig_src, batch_log, fmt_drop


def _aggregate_batches(batch_log, reasons_all):
    bad = [b for b in batch_log
           if b.get("verdict") not in ("VULNERABLE", "SAFE")]
    if batch_log and bad and not reasons_all:
        return "ERROR", []
    if reasons_all:
        return "VULNERABLE", reasons_all
    return "SAFE", []


def parse_reasons(response):
    from pipeline.guard_flip import norm_stance as _norm_stance
    reasons = []
    for m in REASON_RE.finditer(response or ""):
        reasons.append({
            "stance": _norm_stance(m.group(2)),
            "signal": m.group(3).strip(),
            "claim": m.group(4).strip(),
            "attack": (m.group(5) or "").strip(),
            "trace": (m.group(6) or "").strip()[:300],
        })
    best = {}
    for r in reasons:
        key = (r["signal"] or "").strip()
        cur = best.get(key)
        if cur is None:
            best[key] = r
        elif cur["stance"] != r["stance"]:
            best[key] = r
        elif len(r["trace"]) > len(cur["trace"]):
            best[key] = r
    return list(best.values())


def attack_absent(reason):
    a = (reason.get("attack") or "").strip()
    if not a:
        return False
    return a.split(None, 1)[0].strip(";,.-—:!?)\"'").lower() == "none"


def _occ_ids_sorted(text):
    return sorted({tok for line in (text or "").splitlines()
                   if (tok := leading_id(line, "OC-C", "."))},
                  key=lambda o: int(o[4:]))


_ROUND_MARK_PREFIXES = ("[retry:", "[vul-reconcile:", "[reask:")


def _latest_round_text(response):
    lines = (response or "").splitlines()
    last = -1
    for i, ln in enumerate(lines):
        if ln.lstrip().startswith(_ROUND_MARK_PREFIXES):
            last = i
    return "\n".join(lines[last + 1:])


def _cited_signal_ids(reason):
    return set(numbered_ids(reason.get("signal") or "", "OC-J"))


def _kb_cards_for(reason, kb_meta, cards):
    picked = []
    for m in kb_meta or []:
        if m["id"] in _cited_signal_ids(reason):
            card = (cards or {}).get(m["api"])
            if card and card.get("behavior"):
                picked.append((m, card))
                break
    body = " ".join(filter(None, (reason.get("claim"),
                                  reason.get("attack"))))
    refs = set(numbered_ids(body, "OC-J"))
    extra = 0
    for m in kb_meta or []:
        if extra >= 2:
            break
        if m["id"] not in refs or m["id"] in _cited_signal_ids(reason):
            continue
        card = (cards or {}).get(m["api"])
        if card and card.get("behavior"):
            picked.append((m, card))
            extra += 1
    return picked


def _card_line(m, card):
    if not (card and card.get("behavior")):
        return None
    parts = [card["behavior"]]
    for da in card.get("danger_args") or []:
        if da.get("role"):
            parts.append(f"danger arg {da.get('index')}: "
                         f"{da['role']}")
    if card.get("question"):
        parts.append(f"check question: {card['question']}")
    return f"[{m['api']}] " + " | ".join(parts)


def kb_facts_for(reason, kb_meta, cards):
    return "\n".join(_card_line(m, card)
                     for m, card in _kb_cards_for(reason, kb_meta, cards))


def ext_semantics_for(reason, kb_meta, cards):
    return [{"api": m["api"], "behavior": card["behavior"],
             "danger_args": [{"index": da.get("index"), "role": da.get("role")}
                             for da in card.get("danger_args") or []
                             if da.get("role")]}
            for m, card in _kb_cards_for(reason, kb_meta, cards)]


def supplement_functions(reason, func, cards):
    from knowledge_base.generation import _in_rule_vocab, _known
    from knowledge_base.render import _calls_by_name
    known = _known()
    text = " ".join(reason.get(f) or "" for f in ("claim", "attack", "trace"))
    out = []
    for name in _calls_by_name(func):
        if name in (cards or {}) or name in known or _in_rule_vocab(name):
            continue
        if re.search(r"(?<![A-Za-z0-9_])" + re.escape(name) + r"\s*\(", text):
            out.append(name)
    return out


def supplement_facts_for(names, cards):
    return "\n".join(line for line in (
        _card_line({"api": n}, (cards or {}).get(n)) for n in names or []) if line)


def supplement_sem_for(names, cards):
    return [{"api": n, "behavior": c["behavior"],
             "danger_args": [{"index": da.get("index"), "role": da.get("role")}
                             for da in c.get("danger_args") or [] if da.get("role")]}
            for n in names or [] for c in [(cards or {}).get(n)]
            if c and c.get("behavior")]


def _chat_verify(system, prompt, max_tokens):
    from openai import OpenAI
    backend = config.backend_for("verifier")
    client = OpenAI(api_key=config.api_key(backend),
                    base_url=config.base_url(backend), timeout=300.0)
    think = config.thinking_for("verifier")
    r = client.chat.completions.create(
        model=config.model_for("verifier"),
        messages=[{"role": "system", "content": system},
                  {"role": "user", "content": prompt}],
        temperature=0,
        max_tokens=max(16384, max_tokens) if think == "enabled" else max_tokens,
        extra_body=config.chat_thinking_body("verifier"))
    _acc_usage("verify", getattr(r, "usage", None))
    return (r.choices[0].message.content or "").strip()


_BARE_BLOCKED_RE = re.compile(r"\**\s*BLOCKED\s*\**\s*[:：][\s\dL,+-]*")
_BARE_CHECK_RE = re.compile(
    r"\**\s*CHECK\s*\**\s*[:：]\s*(?:trigger|reach|condition)?\s*[,，—-]?\s*"
    r"(?:the first check that failed)?", re.I)
_BARE_VERDICT_RE = re.compile(
    r"\**\s*VERDICT\s*\**\s*[:：]\s*(?:PASS|FAIL)\b")

_FOREIGN_CLAIM_HDR_RE = re.compile(
    r"(?m)^[\s\-*#>]*\*{0,2}\s*Hypothesis\s+(\d+)\b")


def _own_block(i, txt):
    for m in _FOREIGN_CLAIM_HDR_RE.finditer(txt or ""):
        if int(m.group(1)) != i:
            return txt[:m.start()]
    return txt


def _verify_resp_qualified(resp):
    body = []
    for ln in (resp or "").splitlines():
        s = ln.strip()
        if not s:
            continue
        if _BARE_BLOCKED_RE.fullmatch(s) or _BARE_CHECK_RE.fullmatch(s):
            continue
        s2 = _BARE_VERDICT_RE.sub("", s).strip()
        if s2:
            body.append(s2)
    return len(" ".join(body)) >= 40


_REP_CONTRA_RE = re.compile(r"cannot occur|safety conclusion", re.I)


_FIELD_LINE_RE = re.compile(r"^\s*\**\s*(?:PATH|VERDICT|CHECK|BLOCKED|R\d+)\b", re.I)


def _reason_text(resp):
    m = re.search(r"REASON[:：][ \t]*", resp or "")
    if not m:
        return ""
    out = []
    for ln in resp[m.end():].split("\n"):
        if not ln.strip() or _FIELD_LINE_RE.match(ln):
            break
        out.append(ln)
    return "\n".join(out)[:400]


def _pass_contradicted(resp):
    return bool(_REP_CONTRA_RE.search(_reason_text(resp)))


def _pick_last_verdict(matches):
    if not matches:
        return "UNPARSEABLE"
    not_spans = [(s, e) for s, e, v in matches if v == "FAIL"]
    kept = [(s, v) for s, e, v in matches
            if v == "FAIL"
            or not any(s < ne and ns < e for ns, ne in not_spans)]
    kept.sort()
    return kept[-1][1]


_VERDICT_EN_PATS = (
    (re.compile(r"\**\s*VERDICT\s*\**\s*[:：]\s*FAIL\b"), "FAIL"),
    (re.compile(r"\**\s*VERDICT\s*\**\s*[:：]\s*PASS\b"), "PASS"),
    (re.compile(r"(?m)^\s*\(?\s*FAIL\b"), "FAIL"),
    (re.compile(r"(?m)^\s*\(?\s*PASS\b"), "PASS"),
)


def scan_verdicts(text):
    t = text or ""
    out = []
    for pat, val in _VERDICT_EN_PATS:
        out.extend((m.start(), m.end(), val) for m in pat.finditer(t))
    return out


def aggregate_verify_verdicts(verds):
    if "PASS" in verds:
        return "VULNERABLE", "verifier_reproduced"
    if any(v == "FAIL" for v in verds):
        return "SAFE", "verifier_all_rejected"
    return "ERROR", ("verify_all_unparseable" if verds
                     else "verify_all_error")


VALIDATION_RULE_SINGLE = (
    "- Validate this one hypothesis only. Do not pivot to other vulnerabilities.")


def _line_numbered(func):
    return "\n".join(f"{i:>4}| {ln}"
                     for i, ln in enumerate(func.split("\n"), 1))


def guard_facts_for(reason, guard_reports):
    from analysis.guard_analyzer import reports_at_line
    text = (reason.get("claim") or "") + " " + (reason.get("attack") or "")
    lines = set(line_numbers(text, whole=True))
    out = []
    for ln in sorted(lines):
        for gr in reports_at_line(guard_reports, ln):
            if not getattr(gr, "guards", None):
                continue
            dom = [g for g in gr.guards if getattr(g, "dominates_sink", False)]
            who = getattr(gr, "sink_name", "") or "sink"
            arg = getattr(gr, "sink_suspicious_arg", "") or ""
            tag = f"sink {who}" + (f" (`{str(arg)[:32]}`)" if arg else "")
            if not getattr(gr, "flow_known", True):
                out.append(f"{tag} at L{ln} — control flow of this function could not "
                           f"be built; not assessed which checks lie on every path to it:")
                for g in gr.guards[:6]:
                    out.append(f"  L{g.line} {g.condition_text[:72]}")
                continue
            out.append(f"{tag} at L{ln} — guards on every path to it:")
            for g in dom[:6]:
                out.append(
                    f"  L{g.line} {g.condition_text[:72]}"
                    f"{' (exits on failure)' if g.failure_action == 'return' else ''}")
            if not dom:
                out.append("  (none)")
    return "\n".join(out)


def verify_reason(func, reason, guard_facts="", kb_facts="",
                  kb_facts_supplement=""):
    claim = reason["claim"]
    attack = reason.get("attack") or ""
    if not attack:
        attack = ("(none given — decide whether some trigger condition makes "
                  "the claim hold)")
    kb_facts = "\n".join(x for x in (kb_facts, kb_facts_supplement) if x)
    macro_notes = macro_expand.expand_cached(func)[1]
    prompt = build_verifier_prompt(
        _line_numbered(func),
        [hypothesis_block(1, claim, attack, guard_facts, kb_facts)],
        macro_notes,
        VALIDATION_PROTOCOL.replace(VALIDATION_RULE_INDEPENDENT,
                                    VALIDATION_RULE_SINGLE))

    def _fetch_verify_resp():
        backend = config.backend_for("verifier")
        if backend == "chat":
            return _chat_verify(VERIFIER_SYSTEM_PROMPT, prompt, 2048)
        text, usage = evaluation.messages_request(
            VERIFIER_SYSTEM_PROMPT, prompt, 16384,
            model=config.model_for("verifier"), temperature=0,
            thinking=config.messages_thinking("verifier"),
            role="verifier", backend=backend)
        _acc_usage_json("verify", usage)
        return text

    def _parse_verify_resp(resp):
        verdicts = scan_verdicts(resp)
        if not verdicts and re.match(r"\s*SAFE\b", resp or ""):
            verdicts.append((0, 1, "FAIL"))
        if not verdicts and re.match(r"\s*VULNERABLE\b", resp or ""):
            verdicts.append((0, 1, "PASS"))
        return _pick_last_verdict(verdicts)

    for _verify_attempt in (1, 2):
        if _verify_attempt == 2:
            time.sleep(2)
        try:
            resp = _fetch_verify_resp()
            _verify_err = None
        except Exception as e:
            _verify_err = _api_error_summary(e)
            _w = _retry_wait(str(e), _verify_attempt - 1, e)
            if _w is None:
                break
            time.sleep(_w)
            continue
        verdict = _parse_verify_resp(resp)
        if verdict != "UNPARSEABLE" and _verify_resp_qualified(resp):
            if verdict == "PASS" and _pass_contradicted(resp):
                continue
            return verdict, resp
    if _verify_err is not None:
        return "VERIFY_ERROR", _verify_err
    return "UNPARSEABLE", resp


def batch_verify_reasons(func, reasons, greps, kb_meta, beta_cards, supplement=None):
    blocks = []
    for i, r in enumerate(reasons, 1):
        gf = guard_facts_for(r, greps)
        kf = kb_facts_for(r, kb_meta, beta_cards)
        sf = supplement_facts_for((supplement or {}).get(r.get("claim_id")), beta_cards)
        kf = "\n".join(x for x in (kf, sf) if x)
        blocks.append(hypothesis_block(i, r["claim"], r.get("attack", ""), gf, kf))
    macro_notes = macro_expand.expand_cached(func)[1]
    prompt = build_verifier_prompt(_line_numbered(func), blocks, macro_notes)
    usage = None
    for _attempt in range(2):
        try:
            backend = config.backend_for("verifier")
            if backend == "chat":
                resp = _chat_verify(VERIFIER_SYSTEM_PROMPT,
                                    prompt, 8192)
                break
            resp, usage = evaluation.messages_request(
                VERIFIER_SYSTEM_PROMPT, prompt, 16384,
                model=config.model_for("verifier"), temperature=0, timeout=900,
                thinking=config.messages_thinking("verifier"),
                role="verifier", backend=backend)
            _acc_usage_json("verify", usage)
            break
        except Exception as e:
            _w = _retry_wait(str(e), _attempt, e)
            _what = ("giving up, falling back to single verification" if (_attempt or _w is None)
                     else f"one retry after a {_w}s backoff")
            print(f"  [batch-verify] merged call failed ({_api_error_summary(e)}) -> {_what}",
                  flush=True)
            if _attempt or _w is None:
                return None, None, None
            time.sleep(_w)
    parts = re.split(r"(?m)^[\s*#>-]*R\s*(\d+)\s*\**\s*[:：]", resp)
    sec = {}
    if len(parts) >= 3:
        for j in range(1, len(parts) - 1, 2):
            sec[int(parts[j])] = parts[j + 1]
    out = []
    for i in range(1, len(reasons) + 1):
        txt = _own_block(i, sec.get(i, ""))
        if not txt.strip():
            out.append(("UNPARSEABLE", ""))
            continue
        vd = _pick_last_verdict(scan_verdicts(txt))
        if vd != "UNPARSEABLE" and not _verify_resp_qualified(txt):
            vd = "UNPARSEABLE"
        if vd == "PASS" and _pass_contradicted(txt):
            vd = "UNPARSEABLE"
        out.append((vd, txt.strip()))
    return out, resp, usage


def run_side(func, side, exp, beta_cards=None, idx=None, log_path=None,
             project=None, pair_idx=None, meta=None, archive_path=None,
             return_rec=False, commit_id=None, commit_url=None,
             project_url=None, file_name=None, storage_errors=None):
    t0 = time.time()
    rec = {"sample_id": idx, "pair_id": pair_idx, "side": side,
           "label": (meta or {}).get("label"),
           "cwe": (meta or {}).get("cwe"),
           "project": (meta or {}).get("project"),
           "ts": time.strftime("%Y%m%d_%H%M%S")}
    verify_details = []
    final, eff, channel = "?", "?", ""
    _u0 = {k: dict(v) for k, v in USAGE.items()}
    if beta_cards is None and commit_id and commit_url:
        beta_cards, kb_usage = ensure_entries(func, project, commit_id, commit_url,
                                              project_url, file_name)
        for used in kb_usage:
            _acc_usage("kb", used)
    claim_seq = 0
    gen_log = []
    ver_log = []
    batch_log, reasons, sig_src = [], [], {}

    def result():
        return (final, rec) if return_rec else final

    processing_failed = False
    try:
        verdict, reasons, response, all_ev, greps, mech_flip, kb_ids, \
            kb_meta, sig_src, batch_log, fmt_drop = judge_reasons(
                func, beta_cards=beta_cards, project=project)
        rec.update({"judge_verdict": verdict, "mech_flip": mech_flip,
                    "kb_ids": kb_ids, "judge_response": (response or "")[:8000],
                    "judge_secs": round(time.time() - t0),
                    "signal_sources": sig_src})
        print(f"[{side}] judge: {verdict} (expected {exp}) "
              f"{time.time() - t0:.0f}s", flush=True)
        if (response or "").startswith("[OC-C-SHORT]"):
            occ_ids = _occ_ids_sorted(response)
            eff = "occ_short:" + "+".join(
                f"{o}[{sig_src.get(o, '?')}]" for o in occ_ids)
            occ_claims = []
            try:
                if "[OC-C-CLAIMS]" in (response or ""):
                    occ_claims = json.loads(
                        response.split("[OC-C-CLAIMS]", 1)[1])
            except Exception:
                occ_claims = []
            if occ_claims:
                cdicts = [{"signal": (occ_ids[i] if i < len(occ_ids)
                                      else f"OC-C{i + 1}"),
                           "claim": t, "attack": "", "stance": "attack",
                           "trace": ""} for i, t in enumerate(occ_claims)]
                print(f"    OC-C short circuit -> {len(cdicts)} claim(s) sent to "
                      f"verification symmetrically (sample labels not used)", flush=True)
                reps = 0
                errs = 0
                for cd in cdicts:
                    for _attempt in (1, 2):
                        try:
                            vd, resp_v = verify_reason(func, cd)
                        except Exception:
                            vd, resp_v = "ERROR", ""
                        if vd not in ("VERIFY_ERROR", "ERROR"):
                            break
                        time.sleep(2)
                    print(f"      {cd['signal']} verification: {(vd or '')[:22]}",
                          flush=True)
                    verify_details.append({"signal": cd["signal"], "vd": vd,
                                          "resp": (resp_v or "")[:600]})
                    ver_log.append({"claim_id": cd.get("claim_id"),
                                    "signal": cd.get("signal"),
                                    "mode": "per_claim", "verdict": vd,
                                    "raw": resp_v or "", "ext": []})
                    time.sleep(1)
                    if vd == "PASS":
                        reps += 1
                    elif vd in ("VERIFY_ERROR", "ERROR"):
                        errs += 1
                if reps:
                    print(f"    OC-C claim reachable {reps}/{len(cdicts)} -> "
                          f"VULNERABLE (verified)", flush=True)
                    final, eff = "VULNERABLE", eff + f"+verified:{reps}"
                    channel = "static_claim_verified"
                    return result()
                if errs and reps == 0 and errs == len(cdicts):
                    print("    every OC-C verification errored (no verdict) -> "
                          "short circuit kept in degraded mode", flush=True)
                    final, eff = "VULNERABLE", eff + "+sendverify_degraded"
                    channel = "static_confirmed_degraded"
                    return result()
                print("    no OC-C claim reachable -> short circuit withdrawn, full judgment follows",
                      flush=True)
                verdict, reasons, response, all_ev, greps, mech_flip, \
                    kb_ids, kb_meta, sig_src, batch_log, fmt_drop = \
                    judge_reasons(func, beta_cards=beta_cards,
                                  occ_short=False, project=project)
                rec.update({"judge_verdict": verdict,
                            "mech_flip": mech_flip,
                            "judge_response": (response or "")[:8000]})
            else:
                print("    [OC-C-SHORT] no structured claim entries -> full judgment follows",
                      flush=True)
                verdict, reasons, response, all_ev, greps, mech_flip, \
                    kb_ids, kb_meta, sig_src, batch_log, fmt_drop = \
                    judge_reasons(func, beta_cards=beta_cards,
                                  occ_short=False, project=project)
                rec.update({"judge_verdict": verdict,
                            "mech_flip": mech_flip,
                            "kb_ids": kb_ids,
                            "judge_response": (response or "")[:8000],
                            "signal_sources": sig_src})
        for b in batch_log:
            for r in b["reasons"]:
                claim_seq += 1
                r["claim_id"] = f"C-{idx}-{side}-{claim_seq:03d}"
                gen_log.append({
                    "claim_id": r.get("claim_id"), "signal": r.get("signal"),
                    "batch": b["batch"], "stance": r.get("stance"),
                    "claim": r.get("claim"), "attack": r.get("attack"),
                    "trace": r.get("trace"), "enforcement": b["enforcement"]})
        if verdict == "ERROR":
            print("    every judge API call failed (retries exhausted) -> side not completed",
                  flush=True)
            final, eff, channel = "ERROR", "judge:ERROR", "judge_api_error"
            return result()
        if verdict != "VULNERABLE":
            print(f"    judged {verdict}: no VULNERABLE report -> nothing to verify", flush=True)
            final, eff = verdict, f"judge:{verdict}"
            channel = ("format_drop" if (verdict == "SAFE" and fmt_drop)
                       else "all_rejected_no_claims" if verdict == "SAFE"
                       else "format_drop")
            return result()
        if not reasons:
            print("    answer not in the required format (free text) -> report dropped, "
          "not verified -> SAFE",
                  flush=True)
            final, eff = "SAFE", "format_drop"
            channel = "format_drop"
            return result()
        print(f"    {len(reasons)} claim(s) extracted:", flush=True)
        for i, r in enumerate(reasons, 1):
            print(f"      R{i}: [{r['signal']}] {r['claim'][:70]}", flush=True)
        confirmed = [r for r in reasons if r["signal"].startswith("OC-C")]
        judged = [r for r in reasons if not r["signal"].startswith("OC-C")]
        judged_all = judged
        judged = [r for r in judged if r.get("stance") != "reject"]
        if len(judged) != len(judged_all):
            print(f"    {len(judged_all) - len(judged)} not-violated block(s) not verified "
                  f"(TYPE marks them as no hypothesis)", flush=True)
        judged_none = [r for r in judged if attack_absent(r)]
        if judged_none:
            judged = [r for r in judged if not attack_absent(r)]
            print(f"    {len(judged_none)} block(s) without an attack not verified "
                  f"(TRIGGER:None; the judge reports no trigger condition)", flush=True)
        if confirmed:
            print(f"    {len(confirmed)} OC-C claim(s) -> sent to verification for reachability",
                  flush=True)
            occ_reps = 0
            for cd in confirmed:
                for _attempt in (1, 2):
                    try:
                        vd, resp_v = verify_reason(func, cd)
                    except Exception:
                        vd, resp_v = "ERROR", ""
                    if vd not in ("VERIFY_ERROR", "ERROR"):
                        break
                    time.sleep(2)
                print(f"      {cd['signal']} verification: {(vd or '')[:22]}",
                      flush=True)
                verify_details.append({"signal": cd["signal"], "vd": vd,
                                      "resp": (resp_v or "")[:600]})
                ver_log.append({"claim_id": cd.get("claim_id"),
                                "signal": cd.get("signal"),
                                "mode": "per_claim", "verdict": vd,
                                "raw": resp_v or "", "ext": []})
                time.sleep(1)
                if vd == "PASS":
                    occ_reps += 1
            if occ_reps:
                occ_ids = sorted({r["signal"] for r in confirmed})
                print(f"    OC-C claim reachable {occ_reps}/{len(confirmed)} -> "
                      f"VULNERABLE (verified)", flush=True)
                final, eff = "VULNERABLE", "occ:" + "+".join(
                    f"{s}[{sig_src.get(s, '?')}]" for s in occ_ids) \
                    + f"+verified:{occ_reps}"
                channel = "static_claim_verified"
                return result()
            print("    no OC-C claim reachable -> claims dropped, OC-J evaluation goes on",
                  flush=True)
        if not judged:
            all_rej = bool(reasons) and all(
                r.get("stance") == "reject" or attack_absent(r)
                for r in reasons)
            final = "SAFE"
            eff = channel = ("vul_no_attack_support" if all_rej
                             else "no_verifiable_claims")
            print(f"    no attack block left to verify -> {channel} -> SAFE", flush=True)
            return result()
        supplement = {r.get("claim_id"): supplement_functions(r, func, beta_cards)
                      for r in judged}
        supplement = {k: v for k, v in supplement.items() if v}
        if supplement:
            rec["kb_supplement"] = sorted({n for v in supplement.values() for n in v})
        if supplement and commit_id and commit_url:
            print(f"    hypotheses mention out-of-snippet functions without information "
                  f"{rec['kb_supplement']} -> supplementary lookup",
                  flush=True)
            extra, more = ensure_entries(func, project, commit_id, commit_url,
                                         project_url, file_name,
                                         names=rec["kb_supplement"])
            for used in more:
                _acc_usage("kb", used)
            beta_cards = {**(beta_cards or {}), **extra}
        verds, errors = [], 0
        merged = [None] * len(judged)
        ext_by_claim = {r.get("claim_id"): ext_semantics_for(r, kb_meta, beta_cards)
                        for r in judged}
        _vmax = max(1, int(os.environ.get("VERIFY_BATCH_MAX", str(VERIFY_BATCH_MAX))))
        for c0 in range(0, len(judged), _vmax):
            chunk = list(range(c0, min(c0 + _vmax, len(judged))))
            if len(chunk) < 2:
                continue
            batch_out, merged_raw, merged_usage = batch_verify_reasons(
                func, [judged[i] for i in chunk], greps, kb_meta, beta_cards,
                supplement)
            if batch_out is None:
                print(f"    [batch-verify] chunk {c0 // _vmax + 1}: {len(chunk)} claim(s) merged: "
                      f"whole call failed -> chunk falls back to single verification", flush=True)
                continue
            n_ok = sum(1 for vd, _ in batch_out
                       if vd != "UNPARSEABLE")
            print(f"    [batch-verify] chunk {c0 // _vmax + 1}: {len(chunk)} claim(s) in one call, "
                  f"{n_ok} segment(s) parsed, "
                  f"{len(chunk) - n_ok} fall back to single verification", flush=True)
            if n_ok != len(batch_out):
                rec.setdefault("verify_merged_debug", []).append({
                    "batch": c0 // _vmax + 1,
                    "claims": [judged[i].get("claim_id") for i in chunk],
                    "n_ok": n_ok, "n_total": len(batch_out),
                    "usage": merged_usage,
                    "raw_len": len(merged_raw or ""),
                    "raw_head": (merged_raw or "")[:2000]})
            for j, i in enumerate(chunk):
                if batch_out[j][0] != "UNPARSEABLE":
                    merged[i] = batch_out[j]
        for i, r in enumerate(judged, 1):
            vd = resp = None
            if merged[i - 1] is not None:
                vd, resp = merged[i - 1]
                mode = "batch_merged"
            else:
                vd, resp = verify_reason(func, r,
                                         guard_facts=guard_facts_for(r, greps),
                                         kb_facts=kb_facts_for(r, kb_meta,
                                                               beta_cards),
                                         kb_facts_supplement=supplement_facts_for(
                                             supplement.get(r.get("claim_id")), beta_cards))
                mode = "per_claim"
                time.sleep(1)
            verify_details.append({"signal": r.get("signal"), "vd": vd,
                                   "resp": (resp or "")[:600]})
            blocked_at = field_id(resp or "", "BLOCKED:", "L")
            blocked = f" blocked@{blocked_at}" if blocked_at else ""
            entry = {"claim_id": r.get("claim_id"),
                     "signal": r.get("signal"), "mode": mode,
                     "verdict": vd, "blocked_at": blocked_at,
                     "raw": resp or "",
                     "ext": ext_by_claim.get(r.get("claim_id"), [])}
            extra_sem = supplement_sem_for(supplement.get(r.get("claim_id")), beta_cards)
            if extra_sem:
                entry["ext_supplement"] = extra_sem
            ver_log.append(entry)
            if vd == "VERIFY_ERROR":
                errors += 1
                print(f"      R{i} verification: error, dropped — {resp[:80]}", flush=True)
            else:
                print(f"      R{i} verification: {vd}{blocked}", flush=True)
                verds.append(vd)
        repro_ids = [d["signal"] for d in verify_details
                     if d.get("vd") == "PASS"]
        final, channel = aggregate_verify_verdicts(verds)
        if final == "VULNERABLE":
            eff = "verify:" + "+".join(
                f"{s}[{sig_src.get(s, '?')}]" for s in repro_ids)
        elif final == "SAFE":
            eff = "verify_reject"
        else:
            eff = channel
        outcome = ("VULNERABLE kept" if final == "VULNERABLE"
                   else "downgraded to SAFE" if final == "SAFE"
                   else "recorded as ERROR (verification not completed; "
                        "left out of the confusion matrix)")
        print(f"    aggregate: {verds.count('PASS')}/{len(verds)} passed "
              f"({errors} dropped on error) -> {outcome}",
              flush=True)
        return result()
    except BaseException:
        processing_failed = True
        final = "ERROR"
        raise
    finally:
        usage = {}
        for k in USAGE:
            usage[k] = {f2: USAGE[k][f2] - _u0[k][f2] for f2 in USAGE[k]}
        usage["latency_s"] = round(time.time() - t0)
        if not channel:
            channel = "all_rejected_no_claims" if final == "SAFE" else channel
        rec["decision"] = {"verdict": final, "channel": channel or "?",
                           "effective": eff,
                           "n_vul_reconcile": sum(
                               1 for b in batch_log
                               if any(str(e).startswith("vul_reconcile")
                                      for e in (b.get("enforcement")
                                                or [])))}
        rec["generator"] = gen_log
        rec["verifier"] = ver_log
        rec["usage"] = usage
        sig_blocks = {}
        for b in batch_log:
            for s in b.get("signals") or []:
                sig_blocks[s] = (b["batch"],
                                 (b.get("anchors") or {}).get(s, []))
        blocks = [r for b in batch_log for r in (b.get("reasons") or [])]
        attacked = {sid for r in blocks if r.get("stance") == "attack" and not attack_absent(r)
                    for sid in _cited_signal_ids(r)}
        rejected = {sid for r in blocks if r.get("stance") == "reject" or attack_absent(r)
                    for sid in _cited_signal_ids(r)}
        repro_sigs = {d["signal"] for d in verify_details
                      if d.get("vd") == "PASS"}
        rec["signals"] = []
        for s, (bno, anc) in sig_blocks.items():
            if s in repro_sigs:
                tri = "confirmed"
            elif s in attacked:
                tri = "claimed_unverified"
            elif s in rejected:
                tri = "discharged"
            else:
                tri = "unresolved"
            rec["signals"].append({
                "id": s, "batch": bno, "source": sig_src.get(s, "?"),
                "triage": tri, "anchor_lines": anc})
        failures = []
        if log_path:
            rec["final"] = final
            rec["effective"] = eff
            rec["channel"] = channel
            rec["verify"] = verify_details
            try:
                with open(log_path, "a", encoding="utf-8") as f:
                    f.write(json.dumps(rec, ensure_ascii=False, default=str) + "\n")
            except Exception as e:
                failures.append(f"{log_path} (idx={idx}): {e}")
        if archive_path:
            try:
                os.makedirs(os.path.dirname(archive_path), exist_ok=True)
                rec["batches"] = [{"batch": b["batch"],
                                   "n_sig": b["n_sig"],
                                   "signals": b["signals"],
                                   "verdict": b["verdict"],
                                   "raw": b["raw"],
                                   "enforcement": b["enforcement"]}
                                  for b in batch_log]
                slim = {k: v for k, v in rec.items()
                        if k not in ("verify", "judge_response")}
                evaluation.atomic_json_dump(
                    slim, archive_path,
                    ensure_ascii=False, default=str, indent=1)
            except Exception as e:
                failures.append(f"{archive_path}: {e}")
        if failures:
            if storage_errors is not None:
                storage_errors.extend(failures)
            elif not processing_failed:
                raise OSError("; ".join(failures))
            else:
                print("archiving failed", *failures, file=sys.stderr)


def aggregate_metrics(results):
    tp = fn = fp = tn = v_err = s_err = 0
    correct = both_v = both_s = reverse = 0
    valid = ("VULNERABLE", "SAFE")
    for _, vf, sf, _ in results:
        if vf not in valid:
            v_err += 1
        elif vf == "VULNERABLE":
            tp += 1
        else:
            fn += 1
        if sf not in valid:
            s_err += 1
        elif sf == "VULNERABLE":
            fp += 1
        else:
            tn += 1
        if vf not in valid or sf not in valid:
            continue
        if vf == sf == "VULNERABLE":
            both_v += 1
        elif vf == sf == "SAFE":
            both_s += 1
        elif vf == "VULNERABLE":
            correct += 1
        else:
            reverse += 1

    def ratio(num, den):
        return num / den if den else 0.0

    done = correct + both_v + both_s + reverse
    recall = ratio(tp, tp + fn)
    return {
        "pairs": f"{correct}/{done}",
        "pair_acc": ratio(correct, done),
        "p_v": ratio(both_v, done), "p_b": ratio(both_s, done),
        "p_r": ratio(reverse, done),
        "accuracy": ratio(tp + tn, tp + tn + fp + fn),
        "incomplete": {"v": v_err, "s": s_err, "pairs": len(results) - done},
        "tp": tp, "fn": fn, "fp": fp, "tn": tn,
        "precision": ratio(tp, tp + fp), "recall": recall,
        "f1": ratio(2 * tp, 2 * tp + fp + fn),
        "v_recall": recall, "s_fpr": ratio(fp, fp + tn),
    }
