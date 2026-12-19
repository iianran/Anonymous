import argparse
import csv
import fcntl
import glob
import json
import os
import random
import sys
import tempfile
import time
import traceback
from contextlib import ExitStack, contextmanager, redirect_stderr, redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
RD = os.path.dirname(HERE)
RESULTS = os.path.join(RD, "results", "main")
RUNS = os.path.join(RESULTS, "runs")

if __package__ != "batch":
    sys.path.insert(0, RD)

import config
from pipeline import engine as E
from batch import evaluation
from knowledge_base.generation import kb_fields


SAMPLED_PATH = os.path.join(RUNS, "SAMPLED_IDXS.json")
CSV_COLS = ["sample_id", "pair_id", "side", "label", "cwe", "project",
            "pred", "channel", "judge_calls", "verify_calls", "in_tok",
            "out_tok", "latency_s", "pair_ok"]


def _done_idxs():
    done = set()
    for path in glob.iglob(os.path.join(RUNS, "attrib_*", "summary.json")):
        with open(path, encoding="utf-8") as f:
            summary = json.load(f)
        if summary.get("mode") == "explicit":
            continue
        if "completed_ids" in summary:
            done.update(summary["completed_ids"])
        else:
            done.update(r["idx"] for r in summary["results"]
                        if _finished(r["v"], r["s"]))
    return done


def _finished(vf, sf):
    return all(x in ("SAFE", "VULNERABLE") for x in (vf, sf))


def _error_fallback(vf, sf):
    done = "".join(s for s, val in (("V", vf), ("S", sf))
                   if val is not None)
    return (vf if vf is not None else "ERROR",
            sf if sf is not None else "ERROR",
            done)


def _csv_row(rec):
    decision = rec.get("decision") or {}
    usage = rec.get("usage") or {}
    judge = usage.get("judge") or {}
    verify = usage.get("verify") or {}
    return {
        "sample_id": rec["sample_id"], "pair_id": rec.get("pair_id"),
        "side": rec.get("side"), "label": rec.get("label"),
        "cwe": rec.get("cwe"), "project": rec.get("project"),
        "pred": decision.get("verdict"), "channel": decision.get("channel"),
        "judge_calls": judge.get("calls", 0), "verify_calls": verify.get("calls", 0),
        "in_tok": judge.get("in_tok", 0) + verify.get("in_tok", 0),
        "out_tok": judge.get("out_tok", 0) + verify.get("out_tok", 0),
        "latency_s": usage.get("latency_s", 0), "pair_ok": rec["pair_ok"],
    }


def _write_csv(recs, path):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_COLS)
        writer.writeheader()
        writer.writerows(_csv_row(rec) for rec in recs)
    os.replace(tmp, path)


def _ensure_runs_dir():
    os.makedirs(RUNS, exist_ok=True)


def _load_sampled():
    try:
        with open(SAMPLED_PATH, encoding="utf-8") as f:
            ids = json.load(f)
    except FileNotFoundError:
        return _done_idxs()
    if not isinstance(ids, list) or not all(type(i) is int for i in ids):
        raise ValueError(f"malformed sample registry {SAMPLED_PATH}")
    return set(ids)


@contextmanager
def _registry_lock():
    _ensure_runs_dir()
    with open(SAMPLED_PATH + ".lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def _mark_complete(idx):
    with _registry_lock():
        evaluation.atomic_json_dump(sorted(_load_sampled() | {idx}), SAMPLED_PATH)


def _reserved_ids():
    reserved = set()
    for path in glob.iglob(os.path.join(RUNS, "active-*.lock")):
        try:
            f = open(path, encoding="utf-8")
        except FileNotFoundError:
            continue
        with f:
            try:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                reserved.update(json.load(f))
    return reserved


def _choose(pool, n, seed, excluded):
    avail = [idx for idx in pool if idx not in excluded]
    if n > len(avail):
        raise ValueError(f"not enough sample pairs: {n} needed, {len(avail)} available")
    return sorted(random.Random(seed).sample(avail, n))


@contextmanager
def _pick(pool, n, seed, preview):
    if preview:
        yield _choose(pool, n, seed, _load_sampled() | _reserved_ids())
        return
    with ExitStack() as stack:
        with _registry_lock():
            chosen = _choose(pool, n, seed, _load_sampled() | _reserved_ids())
            lease = stack.enter_context(tempfile.NamedTemporaryFile(
                mode="w", dir=RUNS, prefix="active-", suffix=".lock", encoding="utf-8"))
            fcntl.flock(lease, fcntl.LOCK_EX)
            json.dump(chosen, lease)
            lease.flush()
        yield chosen


def _require_keys():
    roles = [("judge", "judge"), ("verifier", "verifier")]
    if os.environ.get("KB") != "off":
        roles.append(("knowledge base", "kb"))
    missing = set(config.missing_keys([role for _, role in roles]))
    if missing:
        labels = [label for label, role in roles if role in missing]
        sys.exit("!! API key missing for " + ", ".join(labels)
                 + "; inject it through the runtime configuration.")


def _require_atlas():
    import contextlib
    import io
    import shutil
    if not shutil.which("atlas"):
        sys.exit("atlas command not found: the ATLAS CLI is not installed or not on PATH.")
    from analysis.evidence_collector import EvidenceCollector
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        probe = EvidenceCollector()._atlas_view("int f(void) { return 0; }", "cfg")
    if not (isinstance(probe, dict) and probe.get("nodes")):
        sys.exit("!! atlas self-check failed: the command exists but produces "
                 "no result; going on would silently drop all graph evidence. Cause:\n  "
                 + buf.getvalue().strip().replace("\n", "\n  "))


def _parse_args(argv):
    parser = argparse.ArgumentParser(description="Paired batch evaluation", allow_abbrev=False)
    parser.add_argument("--dataset", metavar="PATH", help="JSONL path of the paired test set")
    parser.add_argument("--list", action="store_true", help="preview only: neither run nor register")
    parser.add_argument("--seed", type=int, action="append", help="non-negative random seed, default 42")
    parser.add_argument("values", metavar="N|ID", nargs="*",
                        help="one positive integer is the number of pairs; numbers of five or more digits are the sample IDs to run")
    args = parser.parse_intermixed_args(argv)
    if args.seed and (len(args.seed) != 1 or args.seed[0] < 0):
        parser.error("--seed takes exactly one non-negative integer")
    args.seed = args.seed[0] if args.seed else 42
    if any(not v.isascii() or not v.isdigit() or v.startswith("0")
           for v in args.values):
        parser.error("the count and the IDs must be positive integers without leading zeros")
    if len(args.values) > 1 and any(len(v) < 5 for v in args.values):
        parser.error("give one sample count, or a set of sample IDs of at least five digits")
    try:
        args.ids = [int(v) for v in args.values if len(v) >= 5]
    except ValueError:
        parser.error("sample ID too long")
    if len(set(args.ids)) != len(args.ids):
        parser.error("sample IDs must not repeat")
    args.count = int(args.values[0]) if args.values and not args.ids else 10
    return args


def main(argv=None):
    args = _parse_args(argv)
    try:
        by_idx, adj = evaluation.load_dataset(args.dataset)
        with ExitStack() as stack:
            if args.ids:
                idxs = args.ids
            else:
                pool = list(by_idx)
                idxs = stack.enter_context(_pick(pool, args.count, args.seed, args.list))
            invalid = [i for i in idxs if i not in by_idx]
            if invalid:
                raise ValueError(f"invalid or unpaired vulnerable-side ID {invalid}")
            if args.list:
                print(f"seed={args.seed} {len(idxs)} pair(s) previewed, not registered: {idxs}")
                return
            _require_keys()
            _require_atlas()
            status = _run_batch(idxs, by_idx, adj, args.seed, random_sample=not args.ids)
    except KeyboardInterrupt:
        sys.exit(130)
    except (ValueError, OSError) as exc:
        sys.exit(f"batch not completed: {exc}")
    if status != "COMPLETED":
        sys.exit(130 if status == "INTERRUPTED" else 2)


def _run_batch(idxs, by_idx, adj, seed, random_sample):
    _ensure_runs_dir()
    ts = time.strftime("%Y%m%d_%H%M")
    bdir = os.path.join(RUNS, f"attrib_{ts}")
    n_dir = 2
    while True:
        try:
            os.mkdir(bdir, mode=0o700)
            break
        except FileExistsError:
            bdir = os.path.join(RUNS, f"attrib_{ts}_{n_dir}")
            n_dir += 1
    with open(os.path.join(bdir, "run.log"), "w", encoding="utf-8") as logf, \
            redirect_stdout(evaluation.Tee(sys.stdout, logf)), \
            redirect_stderr(evaluation.Tee(sys.stderr, logf)):
        return _execute_batch(bdir, idxs, by_idx, adj, seed, random_sample)


def _execute_batch(bdir, idxs, by_idx, adj, seed, random_sample):
    ts = os.path.basename(bdir).removeprefix("attrib_")
    detlog = os.path.join(bdir, "detect_responses.jsonl")
    judge_model = config.model_for("judge")
    verifier_model = config.model_for("verifier")
    print(f"batch attrib_{ts}: {len(idxs)} pair(s) (seed={seed}), "
          f"judge={judge_model} verifier={verifier_model}, "
          f"knowledge base={'off' if os.environ.get('KB') == 'off' else 'online'}", flush=True)
    print(f"idx: {idxs}\n", flush=True)

    results = []
    recs = []
    completed = []
    storage_errors = []
    interrupted = False
    t0 = time.monotonic()
    try:
        for k, idx in enumerate(idxs, 1):
            vf = sf = None
            vrec = srec = None
            try:
                v = by_idx[idx]
                s_row = adj[idx]
                s = s_row['func']
                print(f"\n===== [{k}/{len(idxs)}] {idx} "
                      f"({v['cwe'][0]}, {v['project']}) =====", flush=True)
                meta_v = {"label": v["target"], "cwe": v["cwe"][0],
                          "project": v["project"]}
                meta_s = {"label": s_row["target"], "cwe": s_row["cwe"][0],
                          "project": s_row["project"]}
                pair_dir = os.path.join(bdir, "samples", str(idx))
                vdir = os.path.join(pair_dir, str(idx))
                vf, vrec = E.run_side(
                    v["func"], "V", "VULNERABLE", idx=idx,
                    log_path=detlog, project=v["project"], **kb_fields(v),
                    pair_idx=s_row["idx"], meta=meta_v,
                    archive_path=os.path.join(vdir, "record.json"),
                    return_rec=True, storage_errors=storage_errors)
                if storage_errors:
                    sf = "ERROR"
                else:
                    sdir = os.path.join(pair_dir, str(s_row["idx"]))
                    sf, srec = E.run_side(
                        s, "S", "SAFE", idx=s_row["idx"],
                        log_path=detlog, project=s_row["project"], pair_idx=idx,
                        **kb_fields(s_row),
                        meta=meta_s,
                        archive_path=os.path.join(sdir, "record.json"),
                        return_rec=True, storage_errors=storage_errors)
            except Exception as e:
                print(f"  !! {idx} exception: {type(e).__name__}: {e}",
                      flush=True)
                traceback.print_exc()
                vf, sf, _done = _error_fallback(vf, sf)
                if _done:
                    print(f"    (the verdict of the {_done} finished side is kept, "
                          f"the unfinished side is recorded as ERROR)", flush=True)
            pair_ok = (vf == "VULNERABLE" and sf == "SAFE") if _finished(vf, sf) else None
            pair = {True: "✅", False: "❌", None: "ERROR"}[pair_ok]
            results.append((idx, vf, sf, pair))
            for r in (vrec, srec):
                if r:
                    r["pair_ok"] = pair_ok
                    recs.append(r)
            print(f"  => V:{vf} S:{sf} {pair}", flush=True)
            if storage_errors:
                break
            if _finished(vf, sf):
                if random_sample:
                    try:
                        _mark_complete(idx)
                    except (OSError, ValueError) as e:
                        storage_errors.append(f"registration failed for {idx}: {e}")
                        break
                completed.append(idx)
    except KeyboardInterrupt:
        interrupted = True

    try:
        _write_csv(recs, os.path.join(bdir, "samples.csv"))
    except Exception as e:
        storage_errors.append(f"samples.csv: {e}")
    for error in storage_errors:
        print(f"!! save failed: {error}", file=sys.stderr, flush=True)

    done = set(completed)
    remaining = [idx for idx in idxs if idx not in done]
    if interrupted:
        status = "INTERRUPTED"
    elif storage_errors or not completed:
        status = "FAILED"
    elif remaining:
        status = "PARTIAL"
    else:
        status = "COMPLETED"

    m = E.aggregate_metrics(results)
    counts = [(r.get("decision") or {}).get("n_vul_reconcile", 0) for r in recs]
    n_vr_samples = sum(bool(n) for n in counts)
    n_vr_total = sum(counts)
    summary = {
        "batch": ts, "seed": seed, "n": len(results),
        "models": {"judge": judge_model, "verifier": verifier_model},
        "mode": "random" if random_sample else "explicit",
        "status": status, "planned": len(idxs), "completed": len(completed),
        "completed_ids": completed, "remaining_ids": remaining,
        "storage_errors": storage_errors,
        "secs": round(time.monotonic() - t0),
        "results": [{"idx": i, "v": a, "s": b, "pair": p}
                    for i, a, b, p in results],
        "metrics": m,
        "vul_reconcile": {"samples": n_vr_samples, "batches": n_vr_total},
    }
    try:
        evaluation.atomic_json_dump(summary, os.path.join(bdir, "summary.json"),
                                     ensure_ascii=False, indent=1)
    except Exception as e:
        print(f"!! FAILED to save the summary {bdir}/summary.json: {e}", file=sys.stderr)
        return "INTERRUPTED" if interrupted else "FAILED"

    print(f"\n===== batch summary attrib_{ts} ({summary['secs']}s) =====",
          flush=True)
    for idx, vf, sf, pair in results:
        print(f"  {idx}: V={vf} S={sf} {pair}", flush=True)
    print("\n=== metrics (pairs + confusion matrix + P/R/F1) ===", flush=True)
    print(f"  pair accuracy: {m['pair_acc']:.2%} ({m['pairs']})", flush=True)
    print(f"  P-V {m['p_v']:.2%} | P-B {m['p_b']:.2%} | P-R {m['p_r']:.2%}", flush=True)
    print(f"  Accuracy {m['accuracy']:.2%}", flush=True)
    print(f"  V-side recall (TPR): {m['v_recall']:.2%}  "
          f"[TP {m['tp']} / FN {m['fn']}]", flush=True)
    print(f"  S-side FPR:        {m['s_fpr']:.2%}  "
          f"[FP {m['fp']} / TN {m['tn']}]", flush=True)
    print(f"  precision {m['precision']:.2%} | recall {m['recall']:.2%} "
          f"| F1 {m['f1']:.2%}", flush=True)
    if n_vr_total:
        print(f"  vul-reconcile triggered: {n_vr_total} batch(es) / {n_vr_samples} "
              f"side(s) (VULNERABLE with every block rejected, re-judged)", flush=True)
    print(f"{status} {len(idxs)} pair(s) planned, {len(completed)} completed and "
          f"archived, {len(remaining)} to rerun", flush=True)
    return status


if __name__ == "__main__":
    main()
