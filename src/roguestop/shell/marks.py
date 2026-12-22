"""Private-use characters that carry shell meaning through an expanded string.

After expansion a word is plain text, but some facts must survive: "this `*` is a live wildcard, not
a quoted star", "this part is only known at run time". Each such fact is one private-use character.
`clean` removes them from untrusted input first, so a command can't forge them.
"""

from __future__ import annotations

UQ = "\ue000"      # unknown text from a quoted expansion: stays inside one word
UU = "\ue001"      # unknown text from an unquoted expansion: could split into several words
US = "\ue002"      # unknown but harmless text: a generated name that is never empty
UN = "\ue003"      # unknown text that came from the network
KEY = "\ue004"     # what is inside a file of secrets, or the whole environment
TOKEN = "\ue005"   # a credential printed by a command made for that (`gh auth token`)
STAR, QMARK, BRACKET, TILDE = "\ue010", "\ue011", "\ue012", "\ue013"
LBRACE, RBRACE, COMMA = "\ue020", "\ue021", "\ue022"
SEP = "\ue030"     # word boundary produced by an unquoted expansion
EMPTY = "\ue031"   # a quoted section, which keeps an otherwise empty word

UNKNOWN = UQ + UU + US + UN + KEY + TOKEN
GLOBS = STAR + QMARK + BRACKET
ACTIVE = {"*": STAR, "?": QMARK, "[": BRACKET, "{": LBRACE, "}": RBRACE, ",": COMMA}

_PLAIN = str.maketrans({STAR: "*", QMARK: "?", BRACKET: "[", TILDE: "~", LBRACE: "{", RBRACE: "}",
                        COMMA: ",", SEP: " ", EMPTY: None})
_SHOW = str.maketrans({UQ: "$…", UU: "$…", US: "…", UN: "$(download)", KEY: "$(secrets)", TOKEN: "$(credential)"})
_CLEAN = {c: "?" for c in range(0xE000, 0xE040)}


def clean(text: str) -> str:
    return text.translate(_CLEAN)


def plain(text: str) -> str:
    """Wildcards and braces back to ordinary characters; unknown parts stay marked."""
    return text.translate(_PLAIN)


def show(text: str) -> str:
    """Readable form for messages."""
    return plain(text).translate(_SHOW)


def unknown(text: str, kinds: str = UNKNOWN) -> bool:
    return any(c in text for c in kinds)
