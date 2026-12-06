"""Command line: python3 -B -m oidc_trust_check FILE (or - for stdin)."""
import json
from typing import Any, BinaryIO, Callable, List, TextIO, Tuple

from oidc_trust_check.rules import check_statements, exceeds_json_depth, render, statements_of

MAX_BYTES = 1048576


class InputError(Exception):
    """Bad arguments or unusable input: one `error:` line, exit 2."""


def read_file(path: str) -> bytes:
    with open(path, "rb") as handle:
        return handle.read(MAX_BYTES + 1)


def parse_args(argv: List[str]) -> str:
    if len(argv) != 1 or (argv[0].startswith("-") and argv[0] != "-"):
        raise InputError("expected one FILE argument (or - for stdin)")
    return argv[0]


def no_constants(name: str) -> Any:
    raise ValueError(name)


def no_duplicates(pairs: List[Tuple[str, Any]]) -> Any:
    found = {}
    for key, value in pairs:
        if key in found:
            raise InputError("duplicate key in a JSON object")
        found[key] = value
    return found


def load(data: bytes) -> List[Any]:
    if len(data) > MAX_BYTES:
        raise InputError("input is too large")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise InputError("input is not UTF-8")
    if exceeds_json_depth(text):
        raise InputError("input nests too deeply")
    try:
        doc = json.loads(text, parse_constant=no_constants, object_pairs_hook=no_duplicates)
    except RecursionError:
        raise InputError("input nests too deeply")
    except ValueError:
        raise InputError("invalid JSON")
    try:
        statements = statements_of(doc)
    except RecursionError:
        raise InputError("input nests too deeply")
    if statements is None:
        raise InputError("no Statement found")
    return statements


def check_text(text: str) -> Tuple[str, int]:
    """Check policy JSON text. Returns (stdout, exit code); exit 2 has the error as stdout."""
    try:
        statements = load(text.encode("utf-8"))
    except InputError as exc:
        return "error: %s\n" % exc, 2
    return render(*check_statements(statements))


def main(
    argv: List[str],
    stdin: BinaryIO,
    out: TextIO,
    err: TextIO,
    read_bytes: Callable[[str], bytes] = read_file,
) -> int:
    try:
        path = parse_args(argv)
        if path == "-":
            data = stdin.read(MAX_BYTES + 1)
        else:
            try:
                data = read_bytes(path)
            except OSError:
                raise InputError("cannot read input")
        statements = load(data)
    except InputError as exc:
        err.write("error: %s\n" % exc)
        return 2
    text, code = render(*check_statements(statements))
    out.write(text)
    return code


def main_cli() -> int:
    import sys
    return main(sys.argv[1:], sys.stdin.buffer, sys.stdout, sys.stderr)
