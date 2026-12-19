from string import ascii_letters, hexdigits
from typing import List, Optional, FrozenSet

_IDENT_START = ascii_letters + "_"

NEVER_RETURNS: FrozenSet[str] = frozenset({
    "abort", "exit", "_exit", "_Exit", "quick_exit", "ExitProcess"})

UNSIGNED_TYPE_WORDS: FrozenSet[str] = frozenset({
    "unsigned",
    "size_t", "uint", "u_int",
    "u8", "u16", "u32", "u64",
    "uint8", "uint16", "uint32", "uint64",
    "uint8_t", "uint16_t", "uint32_t", "uint64_t",
    "u_int8_t", "u_int16_t", "u_int32_t", "u_int64_t",
    "uintmax_t", "uintptr_t",
    "WORD", "DWORD", "BYTE", "u_char",
})

def is_decimal_or_hex(text: str) -> bool:
    digits = text.rstrip("uUlL")
    if digits.startswith(("0x", "0X")):
        return len(digits) > 2 and all(c in hexdigits for c in digits[2:])
    return digits.isdecimal()


def int_literal(text: str) -> Optional[int]:
    text = (text or "").strip()
    body = text[1:] if text.startswith(("+", "-")) else text
    digits = body.rstrip("uUlL")
    if not digits or len(body) - len(digits) > 3 or not digits.isascii():
        return None
    if digits.startswith(("0x", "0X")):
        if not all(c in hexdigits for c in digits[2:]):
            return None
        radix = 16
    elif digits.startswith(("0b", "0B")):
        if not all(c in "01" for c in digits[2:]):
            return None
        radix = 2
    elif digits.isdecimal():
        radix = 8 if digits.startswith("0") else 10
    else:
        return None
    try:
        value = int(digits, radix)
    except ValueError:
        return None
    return -value if text.startswith("-") else value


def is_unsigned_type(type_text: str) -> bool:
    return bool(set(c_words(type_text)) & UNSIGNED_TYPE_WORDS)


def is_word_char(ch: str) -> bool:
    return ch == "_" or ch.isalnum()


def is_identifier(text: str) -> bool:
    return bool(text) and text[0] in _IDENT_START and all(map(is_word_char, text[1:]))


def has_identifier(text: str) -> bool:
    return any(c in _IDENT_START for c in text)


def identifier_prefix(text: str) -> str:
    if not text or text[0] not in _IDENT_START:
        return ""
    end = 1
    while end < len(text) and is_word_char(text[end]):
        end += 1
    return text[:end]


def has_word(text: str, *words: str) -> bool:
    return not set(c_words(text)).isdisjoint(words)


def c_words(text: str) -> List[str]:
    result = []
    start = None
    for i, ch in enumerate(text or ""):
        if start is None:
            if ch in _IDENT_START:
                start = i
        elif not is_word_char(ch):
            result.append(text[start:i])
            start = None
    if start is not None:
        result.append(text[start:])
    return result


def walk_nodes(n):
    yield n
    for ch in n.children:
        yield from walk_nodes(ch)


SIGNED_TYPE_WORDS: FrozenSet[str] = frozenset({
    "int", "long", "short", "ssize_t", "ptrdiff_t", "intptr_t",
    "int8_t", "int16_t", "int32_t", "int64_t", "s8", "s16",
    "s32", "s64", "SQInteger",
})


def is_signed_type(type_text: str) -> bool:
    if is_unsigned_type(type_text):
        return False
    return bool(set(c_words(type_text)) & SIGNED_TYPE_WORDS)
