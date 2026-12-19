import fcntl
from copy import deepcopy
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
ENTRIES_PATH = os.path.join(HERE, "entries.json")
CARD_TYPES = ("api", "macro")
_ORIGIN_FIELDS = {"repo", "parent", "path", "lines", "step", "trigger"}


def key_of(repo_url, commit_id, name):
    return f"{repo_url}|{commit_id}|{name}"


def _pack(doc):
    entries = doc["entries"].copy()
    groups = {}
    for key, entry in entries.items():
        parts = key.split("|", 2)
        if len(parts) != 3 or entry.get("type") not in CARD_TYPES:
            continue
        repo, _, name = parts
        body = {k: v for k, v in entry.items() if k not in _ORIGIN_FIELDS}
        content = json.dumps(body, sort_keys=True, ensure_ascii=False)
        groups.setdefault((repo, name, content), []).append(key)

    shared = {}
    for (_, _, content), keys in groups.items():
        if len(keys) < 2:
            continue
        ref = str(len(shared))
        shared[ref] = json.loads(content)
        for key in keys:
            origin = {k: v for k, v in entries[key].items() if k in _ORIGIN_FIELDS}
            entries[key] = {"body_ref": ref, **origin}
    packed = {**doc, "entries": entries}
    if shared:
        packed["shared_bodies"] = shared
    return packed


def load(path=ENTRIES_PATH):
    if not os.path.exists(path):
        return {"entries": {}}
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
    shared = doc.pop("shared_bodies", {})
    entries = doc.setdefault("entries", {})
    for key, entry in entries.items():
        if "body_ref" in entry:
            ref = entry["body_ref"]
            if ref not in shared:
                raise ValueError(f"knowledge-base entry {key} lacks its shared body {ref}")
            origin = {k: v for k, v in entry.items() if k in _ORIGIN_FIELDS}
            entries[key] = {**deepcopy(shared[ref]), **origin}
    return doc


def get(doc, key):
    return doc["entries"].get(key)


def _follow(doc, entry):
    seen = set()
    while entry.get("type") == "unknown" and entry.get("dependency") and entry["dependency"] not in seen:
        seen.add(entry["dependency"])
        nxt = doc["entries"].get(entry["dependency"])
        if nxt is None:
            break
        entry = nxt
    return entry


def cached_cards(repo_url, commit_id, names):
    doc = load()
    cards, pending = {}, []
    for name in names:
        entry = get(doc, key_of(repo_url, commit_id, name))
        if entry is not None and entry.get("type") == "unknown":
            entry = _follow(doc, entry)
            if entry.get("type") == "unknown":
                if entry.get("dependency"):
                    pending.append(name)
                continue
        kind = (entry or {}).get("type")
        if kind in CARD_TYPES:
            cards[name] = card_view(entry)
        elif kind != "none":
            pending.append(name)
    return cards, pending


def store_batch(repo_url, commit_id, entries, *, source_url, parent, complete):
    updates, indirect = {}, {}
    for name, entry in entries.items():
        key = key_of(repo_url, commit_id, name)
        if entry["type"] == "unknown":
            indirect[key] = dict(entry, repo=source_url, parent=parent)
        elif "library" in entry:
            dep_key = key_of(f"dep:{entry['library']}", "-", name)
            updates[dep_key] = entry
            indirect[key] = {"type": "unknown", "reason": "in_dependency",
                             "dependency": dep_key, "repo": source_url, "parent": parent}
        else:
            updates[key] = entry
    if complete:
        updates.update(indirect)
    store(updates)


def store(updates, path=ENTRIES_PATH):
    if not updates:
        return
    from batch.evaluation import atomic_json_dump
    path = os.path.abspath(path)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + ".lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        doc = load(path)
        doc["entries"].update(updates)
        atomic_json_dump(_pack(doc), path, ensure_ascii=False, indent=1)


def card_view(entry):
    preconditions = entry.get("preconditions") or []
    danger_args = [{"index": p["index"], "role": p["text"]}
                   for p in preconditions if p.get("index") is not None]
    return {"type": entry.get("type", "api"), "behavior": entry.get("behavior") or "",
            "danger_args": danger_args,
            "preconditions": preconditions,
            "return_value": entry.get("return_value") or [],
            "question": entry.get("question") or "",
            "violation": entry.get("violation") or "",
            "arity": entry.get("arity"), "signature": entry.get("signature", "")}
