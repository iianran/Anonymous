import contextlib
import fcntl
import hashlib
import os
import posixpath
import re
import subprocess
import time
from functools import lru_cache
from urllib.parse import parse_qs, urlsplit

from code_facts.c_facts import c_words, is_identifier

KB_BULK_CAP = 5000
INCLUDE_BUDGET = 25
GIT_TIMEOUT = 240
BULK_TIMEOUT = 180
MAX_BLOB = 2_000_000
SRC_EXT = (".c", ".h", ".cc", ".cpp", ".hpp", ".hh", ".inc", ".inl")
ALIAS_DEPTH = 3
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CACHE_DIR = os.environ.get("KB_GIT_CACHE") or os.path.join(ROOT, "workspace", "kb_repos")

_TREES = {}
_BULKED = set()


@contextlib.contextmanager
def _locked(gitdir):
    os.makedirs(gitdir, exist_ok=True)
    handle = open(os.path.join(gitdir, "kb.lock"), "w")
    try:
        fcntl.flock(handle, fcntl.LOCK_EX)
        yield
    finally:
        handle.close()


def _git(gitdir, *args, timeout=GIT_TIMEOUT, stdin=None):
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
    p = subprocess.run(["git", "-C", gitdir, "-c", "advice.detachedHead=false", *args],
                       capture_output=True, text=True, encoding="utf-8",
                       errors="replace", timeout=timeout, env=env, input=stdin)
    return p.returncode, p.stdout, p.stderr


def _status(rc, err):
    if rc == 0:
        return "ok"
    low = (err or "").lower()
    for mark in ("not our ref", "no such commit", "unadvertised",
                 "couldn't find remote ref", "error: 404", "repository not found",
                 "not found", "does not exist"):
        if mark in low:
            return "absent"
    return "transient"


def _is_sha(s):
    return len(s) == 40 and all(c in "0123456789abcdef" for c in s.lower())


def _is_commit_id(s):
    s = str(s or "")
    return len(s) in (40, 64) and all(c in "0123456789abcdefABCDEF" for c in s)


def clone_url_of(url):
    u = urlsplit(url or "")
    host = u.netloc.lower()
    if not host:
        return None
    q = parse_qs(u.query)
    if "p" in q and q["p"][0].endswith(".git"):
        return f"{u.scheme}://{host}/{q['p'][0]}"
    path = u.path
    for sep in ("/commit/", "/-/commit/", "/commits/", "/commit", "/-/"):
        if sep in path:
            path = path.split(sep, 1)[0]
    path = path.rstrip("/")
    if "/cgit/" in path:
        path = path.replace("/cgit/", "/git/", 1).removesuffix(".git")
        return f"{u.scheme}://{host}{path}.git"
    if path.endswith(".git"):
        return f"{u.scheme}://{host}{path}"
    parts = [x for x in path.split("/") if x]
    github_like = (host in ("github.com", "www.github.com", "bitbucket.org", "gitlab.com")
                   or host.startswith("gitlab.") or host == "git.gnome.org")
    if github_like:
        return f"{u.scheme}://{host}/{parts[0]}/{parts[1]}.git" if len(parts) >= 2 else None
    return f"{u.scheme}://{host}/{'/'.join(parts)}.git" if parts else None


GNOME_ON_GITHUB = "https://github.com/GNOME/"


def _moved(clone_url):
    u = urlsplit(clone_url or "")
    parts = [x for x in u.path.split("/") if x]
    if u.netloc.lower() == "git.gnome.org" and len(parts) >= 2 and parts[0] == "browse":
        return f"{GNOME_ON_GITHUB}{parts[1].removesuffix('.git')}.git"
    return clone_url


def _mirror(clone_url):
    u = urlsplit(clone_url or "")
    parts = [x for x in u.path.split("/") if x]
    if u.netloc.lower() == "gitlab.gnome.org" and len(parts) == 2:
        return f"{GNOME_ON_GITHUB}{parts[1].removesuffix('.git')}.git"
    return None


def repo_candidates(commit_url, project_url):
    out = []
    for url in (commit_url, project_url):
        cu = _moved(clone_url_of(url))
        if cu and cu not in out:
            out.append(cu)
    return out + [m for m in (_mirror(cu) for cu in list(out)) if m and m not in out]


def identity_of(clone_url):
    u = urlsplit(clone_url)
    host = u.netloc.lower().replace("www.", "")
    path = u.path.strip("/").removesuffix(".git")
    if host in ("github.com", "bitbucket.org") or host.startswith("gitlab."):
        return host, "/".join(path.split("/")[:2]).lower()
    return host, path.lower()


def _fetch_commit(gitdir, commit_id):
    have = _git(gitdir, "rev-parse", "--verify", "--quiet", f"refs/kb/fix/{commit_id}^{{commit}}")
    if have[0] == 0 and have[1].strip():
        return "ok", 0.0
    t = time.time()
    rc, out, err = _git(gitdir, "fetch", "--quiet", "--no-tags", "--depth=2",
                        "--filter=blob:none", "origin", f"{commit_id}:refs/kb/fix/{commit_id}")
    if rc and ("filter" in err.lower() or "unknown option" in err.lower()):
        rc, out, err = _git(gitdir, "fetch", "--quiet", "--no-tags", "--depth=2",
                            "origin", f"{commit_id}:refs/kb/fix/{commit_id}")
    return _status(rc, err), time.time() - t


def _parent(gitdir, commit_id):
    rc, out, err = _git(gitdir, "rev-list", "--parents", "-n", "1", commit_id)
    parts = out.split()
    return parts[1] if rc == 0 and len(parts) >= 2 else None


def _tree(gitdir, ref):
    key = (gitdir, ref)
    if key not in _TREES:
        rc, out, err = _git(gitdir, "ls-tree", "-r", ref)
        tree = {}
        if rc != 0:
            raise OSError("git ls-tree failed")
        for line in out.splitlines():
            meta, sep, path = line.partition("\t")
            fields = meta.split()
            if sep and len(fields) >= 3 and fields[1] == "blob":
                tree[path] = fields[2]
        _TREES[key] = tree
    return _TREES[key]


def _bulk(gitdir, ref):
    key = (gitdir, ref)
    if key in _BULKED:
        return "ok", 0.0
    t = time.time()
    rc, out, err = _git(gitdir, "-c", "remote.origin.partialclonefilter=", "fetch",
                        "--quiet", "--refetch", "--no-tags", "--depth=1", "origin",
                        f"{ref}:refs/kb/base/{ref}", timeout=BULK_TIMEOUT)
    if rc == 0:
        _BULKED.add(key)
    return _status(rc, err), time.time() - t


def _read(gitdir, ref, path, on_fail=None):
    try:
        rc, out, err = _git(gitdir, "cat-file", "blob", f"{ref}:{path}")
    except (subprocess.TimeoutExpired, OSError):
        if on_fail:
            on_fail()
        return None
    if rc != 0 or len(out) > MAX_BLOB:
        if on_fail:
            on_fail()
        return None
    return out


def _grep(gitdir, ref, name):
    rc, out, err = _git(gitdir, "grep", "-l", "-w", "-F", name, ref, "--",
                        *["*" + e for e in SRC_EXT], timeout=600)
    if rc == 1 and not err.strip() and not out.strip():
        return []
    lines = out.splitlines()
    if rc != 0 or err.strip() or not lines or any(not line.partition(":")[2] for line in lines):
        raise OSError("git grep failed")
    return [line.partition(":")[2] for line in lines]


@lru_cache(maxsize=1)
def parser():
    from sinks.sink_matcher import SinkMatcher
    return SinkMatcher().parser


def walk(node):
    yield node
    for c in node.children:
        yield from walk(c)


_NAME_TYPES = ("identifier", "type_identifier", "field_identifier", "namespace_identifier",
               "destructor_name", "operator_name", "template_function")


def node_text(data, node):
    return data[node.start_byte:node.end_byte].decode("utf-8", "replace")


def function_name(declarator, data):
    node = declarator
    while node is not None and node.type in ("pointer_declarator", "reference_declarator"):
        node = node.child_by_field_name("declarator")
    if node is None:
        return None
    if node.type == "qualified_identifier":
        parts = [c for c in node.children if c.type in _NAME_TYPES]
        return node_text(data, parts[-1]) if parts else None
    return node_text(data, node) if node.type in _NAME_TYPES else None


def _in_vocabulary(name):
    from knowledge_base.generation import _in_rule_vocab, _known
    return name in _known() or _in_rule_vocab(name)


def alias_target(value, name, params=()):
    value = re.sub(r"\\\s*\n\s*", " ", value).strip().rstrip(";").strip()
    try:
        root = parser().parse(f"void __kb_probe(void) {{ __kb_value = {value}; }}".encode()).root_node
    except Exception:
        return None
    node = next((n for n in walk(root) if n.type == "assignment_expression"), None)
    node = node.child_by_field_name("right") if node is not None and not root.has_error else None
    while node is not None and node.type == "parenthesized_expression":
        inner = node.named_children
        node = inner[0] if len(inner) == 1 else None
    if node is not None and node.type == "call_expression":
        node = node.child_by_field_name("function")
        if node is not None and node.type != "identifier":
            node = None
    if node is None or node.type != "identifier":
        return None
    target = node.text.decode("utf-8", "replace")
    if target == name or target in params or not is_identifier(target) or _in_vocabulary(target):
        return None
    return target


def _params(node):
    plist = node.child_by_field_name("parameters")
    if plist is None:
        return 0 if node.type == "preproc_def" else None
    n = 0
    for c in plist.children:
        if c.type in ("parameter_declaration", "identifier", "preproc_param"):
            n += 1
        elif c.type in ("variadic_parameter", "..."):
            return None
    if n == 1 and plist.child_count == 3 and plist.children[1].type == "parameter_declaration" \
            and plist.children[1].text.strip() == b"void":
        return 0
    return n


def definitions(text, name):
    data = text.encode("utf-8", "replace")
    root = parser().parse(data).root_node
    out = []
    for node in walk(root):
        if node.type in ("preproc_function_def", "preproc_def"):
            nm = node.child_by_field_name("name")
            val = node.child_by_field_name("value")
            if nm is not None and name == node_text(data, nm):
                params = node.child_by_field_name("parameters")
                own = c_words(params.text.decode()) if params is not None else ()
                target = alias_target(node_text(data, val), name, own) if val is not None else None
                out.append({"kind": "macro", "start": node.start_point[0] + 1,
                            "end": node.end_point[0] + 1, "n_params": _params(node),
                            "alias": target is not None, "target": target,
                            "text": node_text(data, node)})
        elif node.type in ("function_definition", "declaration", "field_declaration"):
            kind = ("function" if node.type == "function_definition"
                    or node.child_by_field_name("body") is not None else "declaration")
            for sub in walk(node):
                if sub.type == "function_declarator":
                    nm = function_name(sub.child_by_field_name("declarator"), data)
                    if nm == name:
                        out.append({"kind": kind, "start": node.start_point[0] + 1,
                                    "end": node.end_point[0] + 1, "n_params": _params(sub),
                                    "alias": False, "text": node_text(data, node)})
                elif sub.type == "init_declarator" and sub.child_by_field_name("declarator") is not None:
                    d = sub.child_by_field_name("declarator")
                    val = sub.child_by_field_name("value")
                    if (d.type == "identifier" and name == node_text(data, d)
                            and val is not None
                            and any(c.type == "lambda_expression" for c in walk(val))):
                        out.append({"kind": "function", "start": node.start_point[0] + 1,
                                    "end": node.end_point[0] + 1, "n_params": None,
                                    "alias": False, "text": node_text(data, node)})
    return out


def snippet_functions(func):
    data = func.encode("utf-8", "replace")
    root = parser().parse(data).root_node
    names = set()
    for top in root.children:
        if top.type in ("function_definition", "template_declaration",
                        "linkage_specification", "declaration"):
            for node in walk(top):
                if node.type == "function_declarator":
                    nm = function_name(node.child_by_field_name("declarator"), data)
                    if nm:
                        names.add(nm)
    return names


def includes(text):
    data = text.encode("utf-8", "replace")
    root = parser().parse(data).root_node
    out = []
    for node in walk(root):
        if node.type == "preproc_include":
            p = node.child_by_field_name("path")
            if p is not None:
                raw = node_text(data, p)
                out.append((raw.startswith('"'), raw.strip('"<>')))
    return out


def _best(hits, n_args=None, allow_alias=True):
    pool = [h for h in hits if allow_alias or not h.get("alias")]
    if not pool:
        return None
    real = [h for h in pool if h["kind"] != "declaration"]
    if real:
        exact = [h for h in real if n_args is None or h["n_params"] in (None, n_args)]
        real = exact or real
        return min(real, key=lambda h: (h["kind"] != "function", h["start"]))
    return min(pool, key=lambda h: h["start"])


class RepoView:
    def __init__(self, clone_url, commit_id, of_fix=True):
        self.url = clone_url
        self.identity = identity_of(clone_url)
        self.gitdir = os.path.join(CACHE_DIR, hashlib.sha1(clone_url.encode()).hexdigest()[:16])
        self.commit_id = commit_id
        self.of_fix = of_fix
        self.parent = None
        self.oids = {}
        self.paths = set()
        self.srcs = []
        self.bulked = False
        self.net = 0
        self.failed = 0
        self.trace = []
        self.secs = {}
        self._by_base = {}
        self._by_stem = {}

    def open(self):
        with _locked(self.gitdir):
            return self._open()

    def _open(self):
        if not _is_commit_id(self.commit_id):
            return "bad_commit"
        if not os.path.isdir(os.path.join(self.gitdir, ".git")):
            _git(self.gitdir, "init", "--quiet")
            _git(self.gitdir, "remote", "add", "origin", self.url)
        try:
            status, secs = _fetch_commit(self.gitdir, self.commit_id)
        except subprocess.TimeoutExpired:
            status, secs = "transient", GIT_TIMEOUT
        self.trace.append(f"fetch:{status}")
        self.secs["fetch"] = round(secs, 1)
        if status != "ok":
            return status
        self.parent = _parent(self.gitdir, self.commit_id) if self.of_fix else self.commit_id
        if not self.parent:
            return "root_commit"
        t = time.time()
        self.oids = _tree(self.gitdir, self.parent)
        self.paths = set(self.oids)
        self.secs["tree"] = round(time.time() - t, 1)
        for p in self.paths:
            base = posixpath.basename(p)
            stem = base[:base.rfind(".")] if "." in base else base
            self._by_base.setdefault(base, []).append(p)
            self._by_stem.setdefault(stem, []).append(p)
        self.srcs = [p for p in self.paths if p.endswith(SRC_EXT)]
        if len(self.srcs) > KB_BULK_CAP:
            self.trace.append(f"bulk:skipped({len(self.srcs)})")
        else:
            try:
                st, secs = _bulk(self.gitdir, self.parent)
            except subprocess.TimeoutExpired:
                st, secs = "transient", BULK_TIMEOUT
            self.bulked = st == "ok"
            self.trace.append(f"bulk:{st}")
            self.secs["bulk"] = round(secs, 1)
        return "ok"

    def _note_failure(self):
        self.failed += 1

    def read(self, path):
        return _read(self.gitdir, self.parent, path, self._note_failure)

    def read_many(self, paths):
        want = [p for p in dict.fromkeys(paths) if p in self.paths]
        if want and not self.bulked:
            rc, out, err = _git(self.gitdir, "cat-file", "--batch-check",
                                stdin="".join(f"{self.oids[p]}\n" for p in want if p in self.oids))
            missing = [line.split()[0] for line in out.splitlines() if line.endswith(" missing")]
            if missing:
                self.net += 1
                with _locked(self.gitdir):
                    try:
                        _git(self.gitdir, "-c", "fetch.negotiationAlgorithm=noop", "fetch", "--quiet",
                             "--no-write-fetch-head", "--no-tags", "--filter=blob:none", "--stdin",
                             stdin="".join(f"{o}\n" for o in missing))
                    except subprocess.TimeoutExpired:
                        self.failed += 1
        return {p: _read(self.gitdir, self.parent, p, self._note_failure) for p in want}

    def own_file(self, file_name, func):
        if file_name in ("None", "", None):
            return None
        cands = self._by_base.get(file_name, [])
        if len(cands) > 1:
            names = snippet_functions(func)
            for p in sorted(cands):
                text = self.read(p)
                if text is None:
                    continue
                if any(h["kind"] == "function" for n in names for h in definitions(text, n)):
                    return p
        return sorted(cands)[0] if cands else None

    def resolve_include(self, path, target, quoted):
        here = posixpath.dirname(path)
        scored = {}
        if quoted:
            rel = posixpath.normpath(posixpath.join(here, target))
            if rel in self.paths:
                scored[rel] = 0
        if "/" in target or target in self.paths:
            pool = [p for p in self.paths if p == target or p.endswith("/" + target)]
        else:
            pool = self._by_base.get(posixpath.basename(target), [])
        for p in pool:
            d = posixpath.dirname(p)
            if d == here:
                score = 0
            elif here.startswith(d.rstrip("/") + "/"):
                score = 1
            elif "/include/" in p or p.startswith("include/"):
                score = 2
            else:
                score = 3
            if p not in scored:
                scored[p] = score
        return [p for p, _ in sorted(scored.items(), key=lambda kv: (kv[1], len(kv[0]), kv[0]))[:3]]

    def follow(self, start, name, n_args=None, budget=INCLUDE_BUDGET):
        frontier = [start]
        seen = set()
        res = {"hit": None, "decl": None, "alias": None, "reads": 0}
        while frontier and (self.bulked or res["reads"] < budget):
            todo = [p for p in frontier if p not in seen and p in self.paths]
            if not self.bulked and res["reads"] + len(todo) > budget:
                todo = todo[:max(0, budget - res["reads"])]
            if not todo:
                break
            seen.update(todo)
            res["reads"] += len(todo)
            texts = self.read_many(todo)
            local = []
            system = []
            for path in todo:
                text = texts.get(path)
                if text is None:
                    continue
                hits = definitions(text, name)
                hit = _best(hits, n_args, allow_alias=False)
                if hit and hit["kind"] != "declaration":
                    hit["path"] = path
                    res["hit"] = hit
                    return res
                if hit and res["decl"] is None:
                    res["decl"] = path
                if res["alias"] is None:
                    alias = _best(hits, n_args)
                    if alias and alias.get("alias"):
                        alias["path"] = path
                        res["alias"] = alias
                for quoted, target in includes(text):
                    (local if quoted else system).extend(self.resolve_include(path, target, quoted))
            frontier = list(dict.fromkeys(local + system))
        return res

    def same_stem_source(self, decl, name, n_args=None):
        base = posixpath.basename(decl)
        stem = base[:base.rfind(".")] if "." in base else base
        for p in self._by_stem.get(stem, []):
            if p == decl or not p.endswith((".c", ".cc", ".cpp")):
                continue
            text = self.read(p)
            if text is None:
                continue
            hit = _best(definitions(text, name), n_args, allow_alias=False)
            if hit and hit["kind"] != "declaration":
                hit["path"] = p
                return hit
        return None

    def name_files(self, name):
        toks = set(t for t in name.split("_") if len(t) >= 3)
        out = set()
        for stem, paths in self._by_stem.items():
            if stem == name or (toks and set(stem.split("_")) <= toks):
                out.update(p for p in paths if p.endswith(SRC_EXT))
        return sorted(out)[:10]


class Source:
    def __init__(self, commit_url, project_url, project, commit_id, file_name, func):
        self.commit_url = commit_url
        self.project_url = project_url
        self.project = project
        self.commit_id = commit_id
        self.file_name = file_name
        self.func = func
        self.view = None
        self.mirror = None
        self.own = None
        self.status = None
        self.trace = []
        self.secs = {}

    def open(self):
        statuses = []
        for url in repo_candidates(self.commit_url, self.project_url):
            view = RepoView(url, self.commit_id)
            try:
                st = view.open()
            except (OSError, subprocess.TimeoutExpired) as e:
                st = "transient"
                view.trace.append(f"os:{type(e).__name__}")
            self.trace.extend(f"{view.identity[1]}:{t}" for t in view.trace)
            statuses.append(st)
            if st == "ok":
                self.view = view
                self.secs = dict(view.secs)
                break
        if self.view is None:
            self.status = ("transient" if "transient" in statuses
                           else (statuses[-1] if statuses else "absent"))
            return self.status
        self.own = self.view.own_file(self.file_name, self.func)
        self.trace.append(f"own:{self.own or 'none'}")
        return "ok"

    def _found(self, step, hit, trace, t0):
        return {"status": "found", "step": step, "kind": hit["kind"], "path": hit["path"],
                "start": hit["start"], "end": hit["end"], "n_params": hit["n_params"],
                "length": len(hit["text"]), "trace": trace,
                "secs": round(time.time() - t0, 1)}

    def _unresolved(self, status, trace, t0):
        return {"status": status, "step": None, "kind": None, "path": None, "start": None,
                "end": None, "n_params": None, "length": 0, "trace": trace,
                "secs": round(time.time() - t0, 1)}

    def locate(self, name, n_args=None, depth=0):
        t0 = time.time()
        try:
            return self._locate(name, n_args, t0, depth)
        except subprocess.TimeoutExpired:
            return self._unresolved("timeout", ["git:timeout"], t0)
        except OSError:
            return self._unresolved("error", ["git:error"], t0)

    def _locate(self, name, n_args, t0, depth=0):
        trace = []
        alias = None
        v = self.view
        if self.own:
            text = v.read(self.own)
            hits = definitions(text, name) if text is not None else []
            hit = _best(hits, n_args, allow_alias=False)
            if hit and hit["kind"] != "declaration":
                hit["path"] = self.own
                return self._found("a", hit, trace, t0)
            if hit and hit["kind"] == "declaration":
                same = v.same_stem_source(self.own, name, n_args)
                if same:
                    return self._found("b", same, trace + [f"same-stem:{self.own}"], t0)
            if any(h.get("alias") for h in hits):
                alias = dict(_best(hits, n_args), path=self.own)
            trace.append("a:miss")
            r = v.follow(self.own, name, n_args)
            alias = alias or r["alias"]
            if r["hit"]:
                return self._found("b", r["hit"], trace + [f"reads={r['reads']}"], t0)
            trace.append(f"b:miss reads={r['reads']}")
            if r["decl"]:
                hit = v.same_stem_source(r["decl"], name, n_args)
                if hit:
                    return self._found("b", hit, trace + [f"same-stem:{r['decl']}"], t0)
                trace.append(f"decl-only:{r['decl']}")
        else:
            trace += ["a:skip", "b:skip"]
        for p in v.name_files(name):
            text = v.read(p)
            if text is None:
                continue
            hit = _best(definitions(text, name), n_args, allow_alias=False)
            if hit and hit["kind"] != "declaration":
                hit["path"] = p
                return self._found("c", hit, trace, t0)
        trace.append("c:miss")
        if v.bulked:
            files = _grep(v.gitdir, v.parent, name)
            decl = None
            for p in files:
                text = v.read(p)
                if text is None:
                    continue
                hits = definitions(text, name)
                hit = _best(hits, n_args, allow_alias=False)
                if hit and hit["kind"] != "declaration":
                    hit["path"] = p
                    return self._found("d", hit, trace + [f"files={len(files)}"], t0)
                if hit and decl is None:
                    decl = p
                if alias is None and any(h.get("alias") for h in hits):
                    alias = dict(_best(hits, n_args), path=p)
            if decl:
                hit = v.same_stem_source(decl, name, n_args)
                if hit:
                    return self._found("d", hit, trace + [f"files={len(files)}", f"same-stem:{decl}"], t0)
            trace.append(f"d:miss files={len(files)}")
        else:
            trace.append(f"d:skipped({len(v.srcs)})")
        if alias:
            return self._via_alias(alias, trace, t0, depth)
        if v.failed:
            return self._unresolved("error", trace, t0)
        return self._unresolved("absent" if v.bulked else "skipped", trace, t0)

    def _via_alias(self, alias, trace, t0, depth):
        target = alias.get("target")
        res = self._locate(target, None, t0, depth + 1) if target and depth < ALIAS_DEPTH else None
        if res is not None and res["status"] == "found":
            res = dict(res, step="alias", alias_macro="\n".join(
                x for x in (alias["text"], res.get("alias_macro")) if x),
                trace=trace + [f"alias:{target}"] + res["trace"],
                secs=round(time.time() - t0, 1))
            return res
        return self._found("alias", alias, trace, t0)
