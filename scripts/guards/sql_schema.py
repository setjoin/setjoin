"""Replay the public-table subset of Setjoin's versioned PostgreSQL migrations.

Keep SQL literals opaque at install time except for immediate DO blocks and
their supported, finite FOREACH statements. Reducer bodies are scanned
separately when determining which relations have writers.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path


class SchemaExtractionError(Exception):
    """A migration cannot be replayed safely by the static guards."""


# SQL words are folded to lower case. Literal contents, quoted names and
# dollar tags are case sensitive. Keep the original offsets for diagnostics.
TOKEN = re.compile(
    r"""--[^\n]*|/\*|(?P<tag>\$(?:[a-z_]\w*)?\$).*?(?-i:(?P=tag))|"""
    r"""E'(?:\\.|''|[^'\\])*'|'(?:''|[^'])*'|"(?:[^"]|"")*"|[\w$]+|[^\s]""",
    re.IGNORECASE | re.DOTALL,
)
BLOCK_EDGE = re.compile(r"/\*|\*/")
DOLLAR_TAG = re.compile(r"\$(?:[a-zA-Z_]\w*)?\$")
NAME = re.compile(r'[a-z_][\w$]*|"(?:[^"]|"")+"')


def statements(source: str, line: int = 1):
    """Yield tokenized statements with the source line of the first token."""
    words = []
    pos = previous = 0
    while match := TOKEN.search(source, pos):
        pos = match.end()
        word = match[0]
        if word == "/*":
            depth = 1
            for edge in BLOCK_EDGE.finditer(source, pos):
                depth += 1 if edge[0] == "/*" else -1
                if depth == 0:
                    pos = edge.end()
                    break
            else:
                raise ValueError("unterminated SQL block comment")
        elif word.startswith("--"):
            continue
        elif word == ";":
            if words:
                yield words, line
                words = []
        else:
            if not words:
                line += source.count("\n", previous, match.start())
                previous = match.start()
            if word in ("'", '"') or (not match["tag"] and DOLLAR_TAG.fullmatch(word)):
                raise ValueError("unterminated SQL literal or quoted identifier")
            words.append(
                word
                if match["tag"] or "'" in word or word.startswith('"')
                else word.lower()
            )
    if words:
        yield words, line


def literal(token: str) -> str:
    if token.startswith("'"):
        return token[1:-1].replace("''", "'")
    if tag := DOLLAR_TAG.match(token):
        return token[tag.end() : -tag.end()]
    raise ValueError("expected SQL string literal")


def ident(word: str) -> str:
    if not NAME.fullmatch(word):
        raise ValueError(f"unsupported identifier {word!r}")
    return word[1:-1].replace('""', '"') if word.startswith('"') else word


def relation(words):
    """Consume one qualified name. None means outside the public schema."""
    name = ident(words[0])
    if words[1:2] == ["."]:
        return (ident(words[2]) if name == "public" else None), words[3:]
    return name, words[1:]


def has_rls(words):
    return any(
        words[i : i + 3] == ["row", "level", "security"]
        for i, word in enumerate(words)
        if word == "row"
    )


def clauses(words):
    depth = start = 0
    for i, token in enumerate(words):
        if token in ("(", "["):
            depth += 1
        elif token in (")", "]"):
            depth -= 1
        elif token == "," and depth == 0:
            yield words[start:i]
            start = i + 1
    yield words[start:]


@dataclass
class Policy:
    command: str = "all"
    using: tuple = ()
    check: tuple = ()

    @property
    def write_capable(self):
        owner = ("current_user", "=", "'setjoin_owner'")
        return self.command != "select" and not (self.using == self.check == owner)

    def configure(self, words, creating):
        while words:
            if (
                words[0] == "as"
                and creating
                and words[1] in ("permissive", "restrictive")
            ):
                words = words[2:]
            elif (
                words[0] == "for"
                and creating
                and words[1] in ("all", "select", "insert", "update", "delete")
            ):
                self.command = words[1]
                words = words[2:]
            elif words[0] == "to":
                # Role lists do not change the writer rule.
                words = words[2:]
                while words[:1] == [","]:
                    words = words[2:]
            elif words[:1] == ["using"] or words[:2] == ["with", "check"]:
                using = words[0] == "using"
                words = words[1 if using else 2 :]
                if words[0] != "(":
                    raise ValueError("expected policy expression")
                depth = 0
                for i, word in enumerate(words):
                    depth += (word == "(") - (word == ")")
                    if depth == 0:
                        break
                else:
                    raise ValueError("unterminated policy expression")
                expression = tuple(words[1:i])
                if using:
                    self.using = expression
                else:
                    self.check = expression
                words = words[i + 1 :]
            else:
                raise ValueError(f"unsupported policy clause {words[0]!r}")


@dataclass
class Table:
    parent: str | None = None
    enabled: bool = False
    forced: bool = False
    policies: dict[str, Policy] = field(default_factory=dict)

    def alter(self, words):
        for action in clauses(words):
            if not has_rls(action):
                continue
            if action[-3:] != ["row", "level", "security"]:
                raise ValueError("unrecognized ROW LEVEL SECURITY clause")
            op = " ".join(action[:-3])
            if op in ("enable", "disable"):
                self.enabled = op == "enable"
            elif op in ("force", "no force"):
                self.forced = op == "force"
            else:
                raise ValueError(f"unrecognized RLS operation {op!r}")


def expand_execute(words, loop):
    """Accept only the finite, literal identifier lists used in migrations."""
    # GRANT/REVOKE EXECUTE ON and trigger definitions are not PL/pgSQL commands.
    if words[:1] in (["on"], ["function"], ["procedure"]):
        return
    if not words or not (
        words[0].startswith(("'", "$")) or words[:2] == ["format", "("]
    ):
        raise ValueError("cannot resolve dynamic EXECUTE command")
    if words[0] == "format" and not words[2].startswith(("'", "$")):
        raise ValueError("expected a literal EXECUTE format template")
    if len(words) == 1:
        yield literal(words[0])
        return
    # Decide by the leading statement, never a search for individual action
    # keywords. The entire action can be supplied as a format argument.
    if words[:2] == ["format", "("] and words[-1] == ")":
        template = literal(words[2])
        if ";" not in template and re.fullmatch(
            r"\s*(?:(?:grant|revoke|(?:alter|drop|comment on)\s+function"
            r"|create\s+index|set\s+local\s+role)\s+.+"
            r"|alter\s+table\s+public\.%I\s+owner\s+to\s+setjoin_owner"
            r"|create\s+table\s+%I\s+partition\s+of\s+public\.\w+\s+for\s+values\s+.+)\s*",
            template,
            re.IGNORECASE | re.DOTALL,
        ):
            # No changes to logical tables or policies. Monthly range children
            # are checked against the runtime catalog separately.
            return
    if not loop or words[:2] != ["format", "("] or words[-1] != ")":
        raise ValueError("dynamic RLS requires a fixed FOREACH and EXECUTE format")
    variable, targets = loop
    template = literal(words[2])
    if words[3:-1] != [",", variable] * template.count("%I") or "%" in template.replace(
        "%I", ""
    ):
        raise ValueError("dynamic RLS format must bind %I to the FOREACH variable")
    if not targets or "%I" not in template:
        raise ValueError("empty FOREACH targets or missing %I")
    for target in targets:
        if not re.fullmatch(r"[a-z_][a-z0-9_]*", target):
            raise ValueError("invalid FOREACH identifier")
        yield template.replace("%I", target)


class Schema:
    def __init__(self):
        self.tables: dict[str, Table] = {}
        self.temporary = set()

    def drop(self, name):
        self.tables.pop(name, None)
        for child, table in list(self.tables.items()):
            if table.parent == name:
                self.drop(child)

    def policy_ddl(self, action, words):
        if action == "drop" and words[:2] == ["if", "exists"]:
            words = words[2:]
        policy = ident(words[0])
        if words[1] != "on":
            raise ValueError("expected ON in policy statement")
        table, tail = relation(words[2:])
        if table is None or (table in self.temporary and words[3:4] != ["."]):
            return
        policies = self.tables[table].policies
        if action == "drop":
            if tail not in ([], ["restrict"], ["cascade"]):
                raise ValueError("unrecognized DROP POLICY")
            policies.pop(policy, None)
        elif action == "alter" and tail[:2] == ["rename", "to"]:
            policies[ident(tail[2])] = policies.pop(policy)
        else:
            if action == "create":
                policies[policy] = Policy()
            policies[policy].configure(tail, action == "create")

    def table_ddl(self, action, words, temp):
        optional = words[:2] == ["if", "exists"]
        if optional:
            words = words[2:]
        if words[:3] == ["if", "not", "exists"]:
            words = words[3:]
        if words[:1] == ["only"]:
            words = words[1:]
        if action == "drop":
            if words[-1] in ("restrict", "cascade"):
                words = words[:-1]
            for target in clauses(words):
                name, tail = relation(target)
                if tail:
                    raise ValueError("unrecognized DROP TABLE target")
                if name is not None:
                    if name in self.temporary and "." not in target:
                        self.temporary.remove(name)
                    else:
                        self.drop(name)
            return
        name, tail = relation(words)
        if name is None:
            return
        if temp:
            self.temporary.add(name)
            return
        if name in self.temporary and words[1:2] != ["."]:
            return
        if action == "create":
            parent = relation(tail[2:])[0] if tail[:2] == ["partition", "of"] else None
            self.tables.setdefault(name, Table(parent))
        elif optional and name not in self.tables:
            return
        elif tail[:2] == ["rename", "to"]:
            new = ident(tail[2])
            self.tables[new] = self.tables.pop(name)
            for table in self.tables.values():
                if table.parent == name:
                    table.parent = new
        elif tail[:2] in (["attach", "partition"], ["detach", "partition"]):
            child, _ = relation(tail[2:])
            if child:
                self.tables[child].parent = name if tail[0] == "attach" else None
        elif has_rls(tail):
            self.tables[name].alter(tail)

    def replay(self, source, filename, start=1, immediate=False):
        line = start
        loop = None
        try:
            for words, line in statements(source, start):
                if words[0] == "do":
                    body = words[3] if words[1] == "language" else words[1]
                    self.replay(literal(body), filename, line, immediate=True)
                    continue
                # A PL/pgSQL statement can be prefixed by BEGIN, IF or LOOP.
                if immediate:
                    if words[:2] == ["end", "loop"]:
                        loop = None
                    if "foreach" in words:
                        head = words[words.index("foreach") + 1 :]
                        loop = None
                        if head[1:5] == ["in", "array", "array", "["] and "]" in head:
                            end = head.index("]")
                            if head[end + 1 : end + 2] == ["loop"]:
                                items = head[5:end]
                                if all(v.startswith("'") for v in items[::2]) and all(
                                    v == "," for v in items[1::2]
                                ):
                                    loop = head[0], [literal(v) for v in items[::2]]
                    if "execute" in words:
                        for sql in expand_execute(
                            words[words.index("execute") + 1 :], loop
                        ):
                            self.replay(sql, filename, line)
                        continue
                for i, action in enumerate(words):
                    if action not in ("create", "alter", "drop"):
                        continue
                    args = words[i + 1 :]
                    temp = False
                    if action == "create":
                        while args and args[0] in (
                            "global",
                            "local",
                            "temp",
                            "temporary",
                            "unlogged",
                        ):
                            temp |= args.pop(0) in ("temp", "temporary")
                    if args[:1] == ["policy"]:
                        self.policy_ddl(action, args[1:])
                        break
                    if args[:1] == ["table"]:
                        self.table_ddl(action, args[1:], temp)
                        break
                else:
                    if has_rls(words):
                        raise ValueError("unrecognized ROW LEVEL SECURITY statement")
        except (ValueError, KeyError, IndexError) as exc:
            raise SchemaExtractionError(
                f"UNSUPPORTED SQL in {filename}:{line}: {exc}"
            ) from exc

    def state(self):
        tables = self.tables
        partitions = {name for name, table in tables.items() if table.parent}
        return (
            set(tables) - partitions,
            partitions,
            {name for name, table in tables.items() if table.enabled},
            {name for name, table in tables.items() if table.forced},
        )


def replay_schema(schema_dir: Path) -> Schema:
    def version(path):
        match = re.match(r"V(\d+)", path.name)
        if not match:
            raise SchemaExtractionError(f"Missing migration number in {path}")
        return int(match[1]), path.name

    migrations = sorted(schema_dir.glob("V*.sql"), key=version)
    if not migrations:
        raise SchemaExtractionError(f"No V*.sql migrations found under {schema_dir}")
    schema = Schema()
    for path in migrations:
        schema.replay(path.read_text(encoding="utf-8"), path.name)
    if not schema.state()[0]:
        raise SchemaExtractionError(f"Zero logical tables extracted from {schema_dir}")
    return schema


def extract_schema_state(schema_dir: Path):
    return replay_schema(schema_dir).state()


def command_literal(words):
    """The initial command text, including a constant prefix before ||/USING."""
    if words[:2] == ["format", "("]:
        words = words[2:]
    if words and words[0].startswith(("'", "$")):
        return literal(words[0])
    return None


def _writers(source):
    # Follow local assignments only when their variable is actually executed.
    # These are static relation names, not a general PL/pgSQL interpreter.
    commands = {}
    for words, _ in statements(source):
        if words[:3] == ["create", "or", "replace"]:
            words = ["create", *words[3:]]
        if words[:2] in (["create", "function"], ["create", "procedure"]):
            for i, token in enumerate(words[:-1]):
                if token == "as" and words[i + 1].startswith(("$", "'")):
                    yield from _writers(literal(words[i + 1]))
                    break
            continue
        for i, token in enumerate(words):
            if token == "execute":
                expression = words[i + 1 :]
                if prefix := command_literal(expression):
                    yield from _writers(prefix)
                elif expression:
                    for prefix in commands.get(expression[0], ()):
                        yield from _writers(prefix)
                continue
            if words[i + 1 : i + 3] == [":", "="] and (
                prefix := command_literal(words[i + 3 :])
            ):
                commands.setdefault(token, set()).add(prefix)
            if token == "update":
                offset = i + 1
            elif words[i : i + 2] in (["insert", "into"], ["delete", "from"]):
                offset = i + 2
            else:
                continue
            if words[offset : offset + 1] == ["only"]:
                offset += 1
            if offset < len(words) and NAME.fullmatch(words[offset]):
                name, _ = relation(words[offset:])
                if name:
                    yield name


def reducer_writers(directory: Path) -> set[str]:
    paths = sorted(directory.glob("*.sql"))
    if not paths:
        raise SchemaExtractionError(f"No reducer files under {directory}")
    result = set()
    for path in paths:
        try:
            result.update(_writers(path.read_text(encoding="utf-8")))
        except (ValueError, IndexError) as exc:
            raise SchemaExtractionError(
                f"Unable to read writers from {path}: {exc}"
            ) from exc
    if not result:
        raise SchemaExtractionError(f"No reducer writers extracted from {directory}")
    return result
