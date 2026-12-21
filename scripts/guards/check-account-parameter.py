"""Check parameter names in PostgreSQL reducer declarations without resolving their types."""

import re
import sys
from pathlib import Path

# Keep literals opaque, including PL/pgSQL bodies. Nested block comments are
# handled separately because their contents can themselves contain comments.
TOKEN = re.compile(
    r"""--[^\n]*|/\*|(?P<tag>\$(?:[a-z_]\w*)?\$).*?(?-i:(?P=tag))|"""
    r"""E'(?:\\.|''|[^'\\])*'|'(?:''|[^'])*'|"(?:[^"]|"")*"|[\w$]+|[^\s]""",
    re.IGNORECASE | re.DOTALL,
)
BLOCK_EDGE = re.compile(r"/\*|\*/")


def sql_tokens(source):
    pos = 0
    while match := TOKEN.search(source, pos):
        word = match[0]
        pos = match.end()
        if word == "/*":
            depth = 1
            for edge in BLOCK_EDGE.finditer(source, pos):
                depth += 1 if edge[0] == "/*" else -1
                if depth == 0:
                    pos = edge.end()
                    break
            else:
                raise ValueError("unterminated SQL block comment")
        elif not word.startswith("--"):
            yield word if word.startswith('"') else word.lower(), match.start()


def retired_parameters(source):
    tokens = list(sql_tokens(source))
    words = [word for word, _ in tokens]
    for index, word in enumerate(words):
        if word != "function" or (
            words[index - 1 : index] != ["create"]
            and words[max(0, index - 3) : index] != ["create", "or", "replace"]
        ):
            continue
        # A function can be schema-qualified. Its first '(' opens the signature.
        start = words.index("(", index + 1)
        depth = 1
        first = start + 1
        for end in range(first, len(words)):
            word = words[end]
            if depth == 1 and word in {",", ")"}:
                name = first
                if name < end and words[name] in {"in", "out", "inout", "variadic"}:
                    name += 1
                # An unnamed domain of this name is a type, not an argument.
                if (
                    name + 1 < end
                    and words[name] in {"p_account_id", '"p_account_id"'}
                    and words[name + 1] not in {".", "[", "(", "default", "="}
                ):
                    yield source.count("\n", 0, tokens[name][1]) + 1
                first = end + 1
            if word in {"(", "["}:
                depth += 1
            elif word in {")", "]"}:
                depth -= 1
                if depth == 0:
                    break


failed = False
for path in sorted(Path(sys.argv[1]).glob("*.sql")):
    source = path.read_text(encoding="utf-8")
    if "p_account_id" in source.lower():
        for line in retired_parameters(source):
            print(
                f"  [B] {path.name}:{line} retired parameter p_account_id. "
                "Use p_mailbox_id for mailbox scope or p_user_id for the authenticated user."
            )
            failed = True
sys.exit(1 if failed else 0)
