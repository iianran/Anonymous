def _digits_end(text, start):
    end = start
    while end < len(text) and text[end].isdecimal():
        end += 1
    return end


def leading_id(text, prefix, suffix=""):
    if not text.startswith(prefix):
        return ""
    end = _digits_end(text, len(prefix))
    return text[:end] if end > len(prefix) and text.startswith(suffix, end) else ""


def numbered_ids(text, prefix, *, whole=False, suffix=""):
    if not prefix:
        raise ValueError("the id prefix must not be empty")
    pos = 0
    while (start := text.find(prefix, pos)) >= 0:
        pos = start + len(prefix)
        end = _digits_end(text, pos)
        if end == pos or not text.startswith(suffix, end):
            continue
        pos = end
        if whole:
            if start and (text[start - 1].isalnum() or text[start - 1] == "_"):
                continue
            if end < len(text) and (text[end].isalnum() or text[end] == "_"):
                continue
        yield text[start:end]


def field_id(text, label, prefix):
    for part in text.split(label)[1:]:
        token = leading_id(part.lstrip(), prefix)
        if token:
            return token
    return ""


def line_numbers(text, *, whole=False):
    return [int(token[1:]) for token in numbered_ids(text, "L", whole=whole)]


def next_id_number(text, prefix):
    return 1 + max((int(token[len(prefix):]) for token in numbered_ids(text, prefix)), default=0)


def block_starts(text, prefix):
    pos = 0
    for line in text.split("\n"):
        if leading_id(line, prefix, "."):
            yield pos
        pos += len(line) + 1
