import re

BOUNDARY_L = r'(?<![A-Za-z0-9_>.])'
BOUNDARY_R = r'(?![A-Za-z0-9_.])'
STOP_RE = re.compile(r'\b(return|goto|break|continue|exit)\b')


def brace_depth(lines):
    sd, ed = [0] * len(lines), [0] * len(lines)
    d = 0
    for i, ln in enumerate(lines):
        sd[i] = d
        d += ln.count("{") - ln.count("}")
        ed[i] = d
    return sd, ed


def enclosing_chains(lines, sd, ed):
    chains = [()] * len(lines)
    stack = []
    for i in range(len(lines)):
        ln = lines[i]
        first_open = ln.find("{")
        lead_closes = (ln.count("}", 0, first_open) if first_open != -1
                       else ln.count("}"))
        if lead_closes:
            close_depth = sd[i] - lead_closes
            while stack and stack[-1][1] > close_depth:
                stack.pop()
        elif ed[i] < sd[i]:
            while stack and stack[-1][1] > ed[i]:
                stack.pop()
        chains[i] = tuple(idx for idx, _ in stack)
        if "{" in ln and ed[i] > sd[i] - lead_closes:
            stack.append((i, ed[i]))
    return chains


def chain_prefix(chains, p: int, si: int) -> bool:
    cp, cs = chains[p], chains[si]
    return len(cp) <= len(cs) and cs[:len(cp)] == cp


def if_condition(lines, i: int):
    if not re.match(r'^\s*(?:\}\s*)?(?:else\s+)?if\s*\(', lines[i]):
        return None
    m = re.search(r'\bif\s*\(', lines[i])
    buf = lines[i][m.end():]
    depth = 1 + buf.count("(") - buf.count(")")
    j = i + 1
    while depth > 0 and j < min(i + 8, len(lines)):
        buf += " " + lines[j]
        depth += lines[j].count("(") - lines[j].count(")")
        j += 1
    if depth > 0:
        return None
    out, d = "", 1
    for ch in buf:
        if ch == "(":
            d += 1
        elif ch == ")":
            d -= 1
            if d <= 0:
                break
        out += ch
    return out


def join_macro_call(lines, i: int):
    m = re.search(r'^\s*(?:ENSURE|CHECK)\s*\(', lines[i])
    if not m:
        return None
    buf = lines[i][m.end():]
    depth = 1 + buf.count("(") - buf.count(")")
    j = i + 1
    while depth > 0 and j < min(i + 12, len(lines)):
        buf += " " + lines[j]
        depth += lines[j].count("(") - lines[j].count(")")
        j += 1
    if depth > 0:
        return None
    return buf


def second_arg(arg_text: str) -> str:
    depth, parts, cur = 0, [], ""
    q, esc = None, False
    for ch in arg_text:
        if q is not None:
            cur += ch
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == q:
                q = None
            continue
        if ch in ("'", '"'):
            q = ch
            cur += ch
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                break
        elif ch == "," and depth == 0:
            parts.append(cur)
            cur = ""
            if len(parts) == 2:
                break
            continue
        cur += ch
    parts.append(cur)
    return parts[1].strip() if len(parts) > 1 else ""


def head_and_rest(lines, ci: int):
    m = re.search(r'\bif\s*\(', lines[ci])
    if not m:
        return ci, lines[ci].split(")", 1)[-1] if ")" in lines[ci] else ""
    buf = lines[ci][m.end():]
    depth = 1 + buf.count("(") - buf.count(")")
    head = ci
    while depth > 0 and head + 1 < min(ci + 8, len(lines)):
        head += 1
        buf += " " + lines[head]
        depth += lines[head].count("(") - lines[head].count(")")
    if depth > 0:
        return ci, ""
    d, seen, rest = 1, False, ""
    for ch in buf:
        if ch == "(":
            d += 1
        elif ch == ")":
            d -= 1
            if d <= 0:
                seen = True
                continue
        if seen:
            rest += ch
    return head, rest


def body_stops(lines, ci: int, sd, ed, allow_continue: bool = True) -> bool:
    stop = STOP_RE if allow_continue else re.compile(r'\b(return|goto|break|exit)\b')
    head, rest = head_and_rest(lines, ci)
    d_head = sd[head]
    if "{" in rest:
        body_depth = ed[head]
        for j in range(head + 1, len(lines)):
            if sd[j] < body_depth:
                break
            if stop.search(lines[j]):
                return True
        return False
    texts = [rest]
    for j in range(head + 1, min(head + 3, len(lines))):
        if sd[j] != d_head:
            break
        texts.append(lines[j])
    return any(stop.search(t) for t in texts)
