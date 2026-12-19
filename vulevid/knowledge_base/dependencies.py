import hashlib
import json
import os
import posixpath
import re
import subprocess
import time

from code_facts.c_facts import is_identifier

from . import lookup, registry

REMOTE_TIMEOUT = 120
FALLBACK_CAP = 300
DOC_MAX = 6000
DEFINING_FILES = 3
DOC_SKIP = ("SEE ALSO", "COLOPHON", "HISTORY")
_DEF_LINE = (r"^[ \t*]*([A-Za-z_][A-Za-z0-9_]*[ \t*)]+)*[ \t*]*"
             r"{name}[ \t]*\("
             r"|^[ \t]*#[ \t]*define[ \t]+{name}(\(|[ \t]|$)")
_TESTLIKE = re.compile(r"(^|/)(tests?|fuzz\w*|examples?|demos?|contrib|third_party|vendor)(/|$)",
                       re.I)
_MDOC_BLOCK = {"Pp", "Bl", "El", "Bd", "Ed", "Dl", "Bk", "Ek", "Os", "Dt", "Dd", "sp",
               "br", "RS", "RE", "ns", "Ss"}
_MDOC_OPEN = {"Po": "(", "Oo": "[", "Ao": "<", "Bo": "{", "Qo": '"', "Fo": ""}
_MDOC_CLOSE = {"Pc": ")", "Oc": "]", "Ac": ">", "Bc": "}", "Qc": '"'}
_MDOC_INLINE = re.compile(r"\.(?:Ar|Fa|Va|Cm|Tn|Em|Li|Sy|Ic|No|Ns|Dv|Ft|Xr|Pa|Pf|Nm|In"
                         r"|Op|Aq|Bq|Dq|Sq|Ql|Fx)\b")
_OPENED = {}


def _plain(args):
    return " ".join(_MDOC_INLINE.sub(" ", args).replace("\\&", "").split())


def mdoc_text(raw):
    out = []
    for line in raw.splitlines():
        s = line.strip()
        if not s:
            out.append("")
            continue
        if s.startswith('.\\"'):
            continue
        if not s.startswith("."):
            out.append(s)
            continue
        parts = s[1:].split(None, 1)
        macro = parts[0] if parts else ""
        args = parts[1] if len(parts) > 1 else ""
        if macro == "It":
            if re.match(r"-(?!\d)", args):
                continue
            if args.startswith("Fn "):
                fn = args[3:].split()
                out.append(f"- {fn[0]}({'...' if len(fn) > 1 else ''})")
            else:
                out.append(f"- {_plain(args)}" if args else "")
        elif macro == "Sh":
            out.extend(("", args, "=" * len(args)))
        elif macro == "Fn":
            fn = args.split()
            out.append(f"{fn[0]}({'...' if len(fn) > 1 else ''})" if fn else "")
        elif macro == "Fo":
            out.append(f"{args}(")
        elif macro == "Fa":
            out.append(f"    {_plain(args)}")
        elif macro in _MDOC_OPEN:
            out.append(_MDOC_OPEN[macro] + (f" {_plain(args)}" if args else ""))
        elif macro in _MDOC_CLOSE:
            out.append(_MDOC_CLOSE[macro])
        elif macro in _MDOC_BLOCK:
            if macro in ("Pp", "Ss"):
                out.append("")
        else:
            out.append(_plain(args))
    body, skip = [], False
    for line in out:
        if line.startswith("=") and set(line) == {"="} and body:
            skip = body[-1] in DOC_SKIP
            if skip:
                body.pop()
            else:
                body.append(line)
            continue
        if not skip:
            body.append(line)
    body = re.sub(r"\n{3,}", "\n\n", "\n".join(body)).strip()
    return body if len(body) <= DOC_MAX else body[:DOC_MAX] + "\n..."


def system_includes(src):
    v = src.view
    files = [(src.own, v.read(src.own))] if src.own else [(p, v.read(p)) for p in _defining_files(src)]
    out = []
    for text in [t for _, t in files] + [src.func]:
        if not text:
            continue
        for quoted, target in lookup.includes(text):
            if not quoted and target not in out:
                out.append(target)
    return out


def _defining_files(src):
    v = src.view
    out = []
    if not v.bulked:
        return out
    for name in sorted(lookup.snippet_functions(src.func)):
        try:
            files = lookup._grep(v.gitdir, v.parent, name)
        except (OSError, subprocess.TimeoutExpired):
            continue
        for p in files[:FALLBACK_CAP]:
            text = v.read(p)
            if text and any(h["kind"] == "function" for h in lookup.definitions(text, name)):
                out.append(p)
                break
    return out[:DEFINING_FILES]


def _matches_header(target, lib):
    if target.startswith(lib.get("exclude_prefixes", ())):
        return False
    if target in lib["headers"]:
        return True
    directory, _, path = target.partition("/")
    return directory in lib.get("header_dirs", ()) and path.endswith(".h")


def plan(src):
    targets = system_includes(src)
    out = []
    for lib in registry.LIBRARIES:
        hit = [t for t in targets if _matches_header(t, lib)]
        if hit:
            out.append((lib, hit))
    return out


def _release_version(tag, lib):
    parts = tag.split(".")
    if len(parts) != 3 or parts[0] not in lib["tag_majors"]:
        return None
    major, minor, patch = parts
    major = major.removeprefix("v")
    if not all(p.isascii() and p.isdecimal() for p in (major, minor, patch)):
        return None
    version = int(major), int(minor), int(patch)
    if lib["stable"] == "even-minor" and version[1] % 2:
        return None
    return version


def _release(gitdir, url, lib):
    mark = os.path.join(gitdir, "kb_release.json")
    if os.path.exists(mark):
        with open(mark, encoding="utf-8") as f:
            rec = json.load(f)
        if rec.get("url") == url and rec.get("tag") and lookup._is_sha(str(rec.get("commit"))):
            return rec["tag"], rec["commit"]
    if not os.path.isdir(os.path.join(gitdir, ".git")):
        lookup._git(gitdir, "init", "--quiet")
        lookup._git(gitdir, "remote", "add", "origin", url)
    rc, out, err = lookup._git(gitdir, "ls-remote", "--tags", "origin", timeout=REMOTE_TIMEOUT)
    best = None
    for line in out.splitlines():
        _, tab, ref = line.partition("\t")
        if not tab or not ref.startswith("refs/tags/") or ref.endswith("^{}"):
            continue
        name = ref.removeprefix("refs/tags/")
        ver = _release_version(name, lib)
        if ver is None:
            continue
        if best is None or ver > best[0]:
            best = (ver, name)
    if best is None:
        return None
    ref = f"refs/kb/release/{best[1]}"
    rc, out, err = lookup._git(gitdir, "fetch", "--quiet", "--no-tags", "--depth=1",
                               "--filter=blob:none", "origin",
                               f"refs/tags/{best[1]}:{ref}", timeout=lookup.GIT_TIMEOUT)
    commit = lookup._git(gitdir, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}")[1].strip()
    if rc != 0 or not lookup._is_sha(commit):
        return None
    with open(mark, "w", encoding="utf-8") as f:
        json.dump({"url": url, "library": lib["name"], "tag": best[1], "commit": commit}, f)
    return best[1], commit


RETRY_SECS = 300


def open_library(lib):
    hit = _OPENED.get(lib["name"])
    if hit and (hit[0][0] != "transient" or time.time() - hit[1] < RETRY_SECS):
        return hit[0]
    res = ("absent", None, "")
    for url in lib["urls"]:
        gitdir = os.path.join(lookup.CACHE_DIR, hashlib.sha1(url.encode()).hexdigest()[:16])
        try:
            with lookup._locked(gitdir):
                release = _release(gitdir, url, lib)
            if release:
                view = lookup.RepoView(url, release[1], of_fix=False)
                status = "ok" if view.open() == "ok" else "transient"
                if status == "ok":
                    res = ("ok", view, release[0])
                    break
                res = (status, None, "")
        except (OSError, subprocess.TimeoutExpired):
            res = ("transient", None, "")
    _OPENED[lib["name"]] = (res, time.time())
    return res


def _candidates(view, name):
    rc, out, err = lookup._git(view.gitdir, "grep", "-l", "-E", _DEF_LINE.format(name=name),
                               view.parent, "--", *["*" + e for e in lookup.SRC_EXT], timeout=600)
    if rc not in (0, 1) or err.strip():
        raise OSError("git grep failed")
    files = [line.partition(":")[2] for line in out.splitlines() if line.partition(":")[2]]
    if not files:
        files = lookup._grep(view.gitdir, view.parent, name)[:FALLBACK_CAP]
    return sorted(files, key=lambda p: bool(_TESTLIKE.search(p)))


def _via_target(view, path, alias, depth=0):
    target = alias.get("target")
    hit = None
    if target and depth < lookup.ALIAS_DEPTH:
        text = view.read(path)
        if text:
            hit = lookup._best(lookup.definitions(text, target), None, allow_alias=False)
        if hit is None or hit["kind"] == "declaration":
            hit = locate(view, target, headers=(posixpath.basename(path),), depth=depth + 1)
    if hit is not None and hit["kind"] != "declaration":
        return dict(hit, path=hit.get("path", path),
                    alias_macro="\n".join(x for x in (alias["text"], hit.get("alias_macro")) if x))
    return alias


def locate(view, name, n_args=None, headers=(), depth=0):
    if not is_identifier(name or ""):
        return None
    alias = None
    if not view.bulked:
        for target in headers:
            for start in [p for p in view.paths if p == target or p.endswith("/" + target)][:2]:
                r = view.follow(start, name, n_args)
                alias = alias or r["alias"]
                hit = r["hit"]
                if not hit and r["decl"]:
                    hit = view.same_stem_source(r["decl"], name, n_args)
                if hit:
                    hit["path"] = hit.get("path") or start
                    return hit
        return _via_target(view, alias["path"], alias, depth) if alias else None
    for p in _candidates(view, name):
        text = view.read(p)
        if text is None:
            continue
        hits = lookup.definitions(text, name)
        hit = lookup._best(hits, n_args, allow_alias=False)
        if hit and hit["kind"] != "declaration":
            hit["path"] = p
            return hit
        hit = lookup._best(hits, n_args)
        if hit and hit.get("alias") and alias is None:
            alias = dict(hit, path=p)
    return _via_target(view, alias["path"], alias, depth) if alias else None


_DOC_RANK = (r"(?m)^\.Nm\s+{name}(?![\w.])", r"(?m)^\.It Fn\s+{name}(?![\w.])",
             r"(?m)^\.Fn\s+{name}(?![\w.])")


def documentation(view, lib, name):
    ranks = [re.compile(p.format(name=re.escape(name))) for p in _DOC_RANK]
    pages = []
    for pattern in lib["docs"]:
        rx = re.compile(pattern)
        for p in view.paths:
            if not rx.search(p):
                continue
            text = view.read(p)
            rank = next((i for i, r in enumerate(ranks) if text and r.search(text)), None)
            if rank is not None:
                pages.append((rank, len(text), p, text))
    if not pages:
        return None, ""
    page, text = min(pages)[2:]
    return page, mdoc_text(text)


def resolve(src, names):
    libs = plan(src)
    if not libs:
        return {}, set(), []
    opened, trail, missing_libs = [], [], 0
    for lib, headers in libs:
        status, view, release = open_library(lib)
        trail.append(f"{lib['name']}:{release if status == 'ok' else status}")
        if status == "ok":
            opened.append((lib, view, release, headers))
        else:
            missing_libs += 1
    found = {}
    for name in names:
        for lib, view, release, headers in opened:
            try:
                res = locate(view, name, headers=headers)
            except (OSError, subprocess.TimeoutExpired):
                trail.append(f"{lib['name']}:error")
                missing_libs += 1
                break
            if res:
                doc_path, doc_text = documentation(view, lib, name)
                found[name] = {"view": view, "library": lib["name"], "release": release,
                               "res": res, "doc_path": doc_path, "doc_text": doc_text,
                               "alias": res.pop("alias_macro", "")}
                break
    unfinished = {n for n in names if n not in found} if missing_libs else set()
    return found, unfinished, trail
