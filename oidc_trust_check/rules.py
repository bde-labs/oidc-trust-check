"""Checks for CI OIDC statements in one AWS role trust policy (read-only, offline)."""
import json
import re
from typing import Any, Dict, List, NamedTuple, Optional, Tuple

CHECK_IDS = (
    "sub-binding", "set-operator", "sub-scope", "literal-wildcard", "aud-binding",
    "name-only-subject",
)
WARNINGS = ("name-only-subject",)

GITHUB = "token.actions.githubusercontent.com"
GITLAB = "gitlab.com"
BUILDKITE = "agent.buildkite.com"
ISSUERS = (GITHUB, GITLAB, BUILDKITE)
ID_KEYS = {GITHUB: (), GITLAB: ("project_id", "namespace_id"), BUILDKITE: ("organization_id", "pipeline_id")}
PINNED_AUD = {GITHUB: "sts.amazonaws.com", BUILDKITE: "sts.amazonaws.com"}

ACTION = "sts:assumerolewithwebidentity"
MAX_JSON_DEPTH = 64
PROVIDER_ARN = re.compile(r"arn:aws[a-z-]*:iam::[0-9]{12}:oidc-provider/(.+)", re.IGNORECASE)
SCOPE_PREFIX = {
    GITHUB: re.compile(r"repo:(?:[^*?/:@]+/[^*?/:@]+|[^*?/:@]+@[0-9]+/[^*?/:@]+@[0-9]+):"),
    GITLAB: re.compile(r"(?:project_path:[^*?:]+/[^*?:]+|project_id:[0-9]+):"),
    BUILDKITE: re.compile(r"organization:[^*?:]+:pipeline:[^*?:]+:"),
}
GITHUB_NAME_FORM = re.compile(r"repo:[^*?/:@]+/[^*?/:@]+(?::|$)")
NO_KEY_NOTE = {
    "ifexists": "an ...IfExists operator is true when the claim is absent",
    "negated": "a negated operator is true when the claim is absent",
    "forallvalues": "ForAllValues: is true when the claim is absent",
}


class Finding(NamedTuple):
    check_id: str
    statement: int
    issuer: str
    message: str


class Operator(NamedTuple):
    name: str       # as written in the file
    set_prefix: str  # "", "foranyvalue" or "forallvalues"
    base: str       # lower-case base name, e.g. "stringlike"
    if_exists: bool


class Condition(NamedTuple):
    op: Operator
    key: str        # lower-case condition key
    values: List[str]


def as_list(value: Any) -> List[Any]:
    return value if isinstance(value, list) else [value]


def parse_operator(name: str) -> Operator:
    low = name.lower()
    prefix = ""
    for candidate in ("foranyvalue:", "forallvalues:"):
        if low.startswith(candidate):
            prefix = candidate[:-1]
            low = low[len(candidate):]
    if_exists = low.endswith("ifexists")
    if if_exists:
        low = low[: -len("ifexists")]
    return Operator(name, prefix, low, if_exists)


def is_negated(op: Operator) -> bool:
    return "not" in op.base


def binds(op: Operator) -> bool:
    """A positive StringEquals or StringLike that is false when the claim is absent."""
    return (
        op.base in ("stringequals", "stringlike")
        and not op.if_exists
        and op.set_prefix in ("", "foranyvalue")
    )


def positive(op: Operator) -> bool:
    return not op.if_exists and not is_negated(op) and op.set_prefix != "forallvalues"


def string_values(value: Any) -> List[str]:
    out: List[str] = []
    for item in as_list(value):
        if isinstance(item, str):
            out.append(item)
        elif isinstance(item, (int, float)) and not isinstance(item, bool):
            out.append(json.dumps(item))
    return out


def conditions(statement: Dict[str, Any]) -> List[Condition]:
    found: List[Condition] = []
    block = statement.get("Condition")
    if not isinstance(block, dict):
        return found
    for op_name, keys in block.items():
        if not isinstance(keys, dict):
            continue
        op = parse_operator(op_name)
        for key, value in keys.items():
            found.append(Condition(op, key.lower(), string_values(value)))
    return found


def issuers_of(statement: Dict[str, Any]) -> List[str]:
    principal = statement.get("Principal")
    if not isinstance(principal, dict):
        return []
    found: List[str] = []
    for item in as_list(principal.get("Federated")):
        if not isinstance(item, str):
            continue
        match = PROVIDER_ARN.fullmatch(item)
        host = (match.group(1) if match else item).lower()
        if host in ISSUERS and host not in found:
            found.append(host)
    return found


def glob_match(pattern: str, text: str) -> bool:
    regex = "".join(".*" if ch == "*" else "." if ch == "?" else re.escape(ch) for ch in pattern)
    return re.fullmatch(regex, text, re.IGNORECASE | re.DOTALL) is not None


def in_scope(statement: Any) -> bool:
    if not isinstance(statement, dict) or statement.get("Effect") != "Allow":
        return False
    actions = [a for a in as_list(statement.get("Action")) if isinstance(a, str)]
    return any(glob_match(a, ACTION) for a in actions)


def quote(text: str) -> str:
    return json.dumps(text, ensure_ascii=True)


def check_statement(index: int, issuer: str, conds: List[Condition]) -> List[Finding]:
    found: List[Finding] = []

    def emit(check_id: str, message: str) -> None:
        found.append(Finding(check_id, index, issuer, message))

    sub_key, aud_key = issuer + ":sub", issuer + ":aud"
    subs = [c for c in conds if c.key == sub_key]
    auds = [c for c in conds if c.key == aud_key]
    bound_subs = [c for c in subs if binds(c.op) and c.values]
    if not subs:
        emit("sub-binding", "no condition on sub")
    elif not bound_subs:
        notes = []
        for c in subs:
            if c.op.if_exists:
                notes.append(NO_KEY_NOTE["ifexists"])
            if is_negated(c.op):
                notes.append(NO_KEY_NOTE["negated"])
            if c.op.set_prefix == "forallvalues":
                notes.append(NO_KEY_NOTE["forallvalues"])
        ops = ", ".join(sorted({c.op.name for c in subs}))
        tail = "; " + "; ".join(sorted(set(notes))) if notes else ""
        emit("sub-binding", "no positive StringEquals or StringLike condition on sub (found %s%s)" % (ops, tail))
    for c in subs + auds:
        if c.op.set_prefix:
            emit(
                "set-operator",
                "%s on %s (a single-valued claim; AWS says set operators on single-valued keys "
                "can be overly permissive)" % (c.op.name, c.key.rsplit(":", 1)[1]),
            )
    for c in subs:
        if c.op.base == "stringlike" and positive(c.op):
            for value in c.values:
                if ("*" in value or "?" in value) and not SCOPE_PREFIX[issuer].match(value):
                    emit("sub-scope", "wildcard before the end of the repository or pipeline in %s" % quote(value))
        elif c.op.base == "stringequals" and positive(c.op):
            for value in c.values:
                if "*" in value or "?" in value:
                    emit("literal-wildcard", "StringEquals matches %s literally, wildcard characters included" % quote(value))
    bound_auds = [c for c in auds if binds(c.op) and c.values]
    if not bound_auds:
        emit("aud-binding", "no positive StringEquals or StringLike condition on aud")
    for c in bound_auds:
        for value in c.values:
            if "*" in value or "?" in value:
                emit("aud-binding", "aud value %s contains a wildcard" % quote(value))
            elif issuer in PINNED_AUD and value != PINNED_AUD[issuer]:
                emit("aud-binding", "aud value %s is not %s" % (quote(value), PINNED_AUD[issuer]))
    name_only(issuer, conds, bound_subs, emit)
    return found


def name_only(issuer: str, conds: List[Condition], bound_subs: List[Condition], emit: Any) -> None:
    values = [v for c in bound_subs for v in c.values]
    id_keys = [issuer + ":" + k for k in ID_KEYS[issuer]]
    has_id = any(c.key in id_keys and positive(c.op) and c.values for c in conds)
    if issuer == GITHUB:
        if any(GITHUB_NAME_FORM.match(v) for v in values):
            emit(
                "name-only-subject",
                "sub matches repository names only; since July 15, 2026 GitHub can send the immutable "
                "form repo:OWNER@OWNER-ID/REPO@REPO-ID:...; the policy must match whichever format "
                "the repository actually sends",
            )
    elif issuer == GITLAB:
        if any(v.startswith("project_path:") for v in values) and not has_id:
            emit(
                "name-only-subject",
                "sub starts with project_path: and there is no project_id or namespace_id condition; "
                "GitLab can send a project_id-first sub; the policy must match whichever format "
                "the project actually sends",
            )
    elif not has_id:
        emit(
            "name-only-subject",
            "no organization_id or pipeline_id condition; a recycled organization or pipeline "
            "slug could match",
        )


def exceeds_json_depth(text: str, limit: int = MAX_JSON_DEPTH) -> bool:
    """Return True if JSON container nesting in text exceeds limit."""
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
        elif ch in "[{":
            depth += 1
            if depth > limit:
                return True
        elif ch in "]}":
            if depth > 0:
                depth -= 1
    return False


def statements_of(doc: Any) -> Optional[List[Any]]:
    """The Statement list of a policy or a get-role wrapper, or None."""
    if isinstance(doc, dict) and isinstance(doc.get("Role"), dict):
        doc = doc["Role"]
    if isinstance(doc, dict) and "AssumeRolePolicyDocument" in doc:
        doc = doc["AssumeRolePolicyDocument"]
        if isinstance(doc, str):
            if exceeds_json_depth(doc):
                raise RecursionError("input nests too deeply")
            try:
                doc = json.loads(doc)
            except ValueError:
                return None
    if not isinstance(doc, dict):
        return None
    statement = doc.get("Statement")
    if isinstance(statement, dict):
        return [statement]
    if isinstance(statement, list) and statement:
        return statement
    return None


def check_statements(statements: List[Any]) -> Tuple[List[Finding], int]:
    findings: List[Finding] = []
    in_scope_count = 0
    for index, statement in enumerate(statements):
        if not in_scope(statement):
            continue
        conds = conditions(statement)
        for issuer in issuers_of(statement):
            in_scope_count += 1
            findings.extend(check_statement(index, issuer, conds))
    return findings, in_scope_count


def render(findings: List[Finding], in_scope_count: int) -> Tuple[str, int]:
    counts = {check_id: 0 for check_id in CHECK_IDS}
    out: List[str] = []
    if in_scope_count == 0:
        out.append("no CI OIDC statements\n")
    for f in findings:
        counts[f.check_id] += 1
        out.append("%s statement %d %s: %s\n" % (f.check_id, f.statement, f.issuer, f.message))
    out.append("summary " + " ".join("%s=%d" % (c, counts[c]) for c in CHECK_IDS) + "\n")
    errors = [f for f in findings if f.check_id not in WARNINGS]
    return "".join(out), 1 if errors else 0
