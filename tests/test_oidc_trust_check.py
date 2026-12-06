import io
import json
import unittest
from pathlib import Path
from typing import Any, Dict, List, Tuple

from oidc_trust_check.cli import check_text, main

SAMPLES = Path(__file__).resolve().parent.parent / "samples"
GH = "token.actions.githubusercontent.com"
GH_ARN = "arn:aws:iam::123456789012:oidc-provider/" + GH
GH_ID_SUB = "repo:example-org@1234567/deploy-app@7654321:ref:refs/heads/main"
AUD = {GH + ":aud": "sts.amazonaws.com"}
ZERO = (
    "summary sub-binding=0 set-operator=0 sub-scope=0 literal-wildcard=0 aud-binding=0 "
    "name-only-subject=0\n"
)
G0 = "statement 0 " + GH + ": "


def run(argv: List[str], stdin: bytes = b"") -> Tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = main(argv, io.BytesIO(stdin), out, err)
    return code, out.getvalue(), err.getvalue()


def run_sample(name: str) -> Tuple[int, str, str]:
    return run([str(SAMPLES / name)])


def policy(condition: Dict[str, Any], federated: Any = GH_ARN, action: Any = "sts:AssumeRoleWithWebIdentity") -> str:
    statement = {"Effect": "Allow", "Principal": {"Federated": federated}, "Action": action, "Condition": condition}
    return json.dumps({"Version": "2012-10-17", "Statement": [statement]})


class SampleTests(unittest.TestCase):
    def test_github_clean_one_warning(self) -> None:
        code, out, err = run_sample("github-clean.json")
        self.assertEqual((code, err), (0, ""))
        self.assertTrue(out.startswith("name-only-subject " + G0 + "sub matches repository names only;"))
        self.assertIn("July 15, 2026", out)
        self.assertTrue(out.endswith(" aud-binding=0 name-only-subject=1\n"))
        self.assertEqual(out.count("\n"), 2)

    def test_github_immutable_clean(self) -> None:
        self.assertEqual(run_sample("github-immutable-clean.json"), (0, ZERO, ""))

    def test_no_sub(self) -> None:
        code, out, err = run_sample("no-sub.json")
        self.assertEqual((code, err), (1, ""))
        self.assertEqual(
            out,
            "sub-binding " + G0 + "no condition on sub\n"
            "summary sub-binding=1 set-operator=0 sub-scope=0 literal-wildcard=0 aud-binding=0 "
            "name-only-subject=0\n",
        )

    def test_sub_only_if_exists(self) -> None:
        code, out, err = run_sample("sub-ifexists.json")
        self.assertEqual((code, err), (1, ""))
        self.assertIn(
            "sub-binding " + G0 + "no positive StringEquals or StringLike condition on sub "
            "(found StringLikeIfExists; an ...IfExists operator is true when the claim is absent)\n",
            out,
        )

    def test_sub_only_not_like(self) -> None:
        code, out, err = run_sample("sub-notlike.json")
        self.assertEqual((code, err), (1, ""))
        self.assertIn(
            "sub-binding " + G0 + "no positive StringEquals or StringLike condition on sub "
            "(found StringNotLike; a negated operator is true when the claim is absent)\n",
            out,
        )

    def test_repo_star(self) -> None:
        code, out, err = run_sample("repo-star.json")
        self.assertEqual((code, err), (1, ""))
        self.assertEqual(
            out,
            "sub-scope " + G0 + "wildcard before the end of the repository or pipeline in \"repo:*\"\n"
            "summary sub-binding=0 set-operator=0 sub-scope=1 literal-wildcard=0 aud-binding=0 "
            "name-only-subject=0\n",
        )

    def test_org_wildcard(self) -> None:
        code, out, err = run_sample("org-wildcard.json")
        self.assertEqual((code, err), (1, ""))
        self.assertIn(
            "sub-scope " + G0 + "wildcard before the end of the repository or pipeline in "
            "\"repo:example-org/*\"\n",
            out,
        )

    def test_for_any_value_star_two_findings(self) -> None:
        code, out, err = run_sample("foranyvalue-star.json")
        self.assertEqual((code, err), (1, ""))
        lines = out.splitlines()
        self.assertEqual(len(lines), 3)
        self.assertTrue(lines[0].startswith("set-operator " + G0 + "ForAnyValue:StringLike on sub "))
        self.assertTrue(lines[1].startswith("sub-scope " + G0))
        self.assertEqual(
            lines[2],
            "summary sub-binding=0 set-operator=1 sub-scope=1 literal-wildcard=0 aud-binding=0 "
            "name-only-subject=0",
        )

    def test_string_equals_star(self) -> None:
        code, out, err = run_sample("equals-star.json")
        self.assertEqual((code, err), (1, ""))
        self.assertIn(
            "literal-wildcard " + G0 + "StringEquals matches "
            "\"repo:example-org@1234567/deploy-app@7654321:*\" literally, wildcard characters included\n",
            out,
        )

    def test_missing_aud(self) -> None:
        code, out, err = run_sample("missing-aud.json")
        self.assertEqual((code, err), (1, ""))
        self.assertIn("aud-binding " + G0 + "no positive StringEquals or StringLike condition on aud\n", out)

    def test_gitlab_path_wildcard(self) -> None:
        code, out, err = run_sample("gitlab-path-wildcard.json")
        self.assertEqual((code, err), (1, ""))
        self.assertIn(
            "sub-scope statement 0 gitlab.com: wildcard before the end of the repository or pipeline "
            "in \"project_path:example-group/*\"\n",
            out,
        )
        self.assertIn("name-only-subject statement 0 gitlab.com: sub starts with project_path:", out)

    def test_gitlab_project_id_clean(self) -> None:
        self.assertEqual(run_sample("gitlab-project-id-clean.json"), (0, ZERO, ""))

    def test_buildkite_org_wildcard(self) -> None:
        code, out, err = run_sample("buildkite-org-wildcard.json")
        self.assertEqual((code, err), (1, ""))
        self.assertIn(
            "sub-scope statement 0 agent.buildkite.com: wildcard before the end of the repository or "
            "pipeline in \"organization:example-org:*\"\n",
            out,
        )
        self.assertIn(
            "name-only-subject statement 0 agent.buildkite.com: no organization_id or pipeline_id condition;",
            out,
        )

    def test_get_role_wrapper(self) -> None:
        code, out, err = run_sample("get-role-wrapper.json")
        self.assertEqual((code, err), (1, ""))
        self.assertIn("sub-scope " + G0, out)
        self.assertIn(" sub-scope=1 ", out)

    def test_non_ci_principal(self) -> None:
        self.assertEqual(run_sample("non-ci-principal.json"), (0, "no CI OIDC statements\n" + ZERO, ""))

    def test_invalid_json(self) -> None:
        self.assertEqual(run_sample("invalid.json"), (2, "", "error: invalid JSON\n"))


class RuleTests(unittest.TestCase):
    def test_for_all_values_does_not_bind(self) -> None:
        out, code = check_text(policy({"StringEquals": AUD, "ForAllValues:StringLike": {GH + ":sub": GH_ID_SUB}}))
        self.assertEqual(code, 1)
        self.assertIn("(found ForAllValues:StringLike; ForAllValues: is true when the claim is absent)\n", out)
        self.assertIn("set-operator " + G0 + "ForAllValues:StringLike on sub ", out)

    def test_set_operator_on_aud(self) -> None:
        cond = {"StringEquals": {GH + ":sub": GH_ID_SUB}, "ForAnyValue:StringEquals": AUD}
        out, code = check_text(policy(cond))
        self.assertEqual(code, 1)
        self.assertIn("set-operator " + G0 + "ForAnyValue:StringEquals on aud ", out)
        self.assertIn(" aud-binding=0 ", out)

    def test_repo_prefix_wildcard(self) -> None:
        out, code = check_text(policy({"StringEquals": AUD, "StringLike": {GH + ":sub": "repo:example-org*"}}))
        self.assertEqual(code, 1)
        self.assertIn("in \"repo:example-org*\"\n", out)

    def test_branch_wildcard_allowed(self) -> None:
        cond = {"StringEquals": AUD, "StringLike": {GH + ":sub": "repo:example-org@1234567/deploy-app@7654321:*"}}
        self.assertEqual(check_text(policy(cond)), (ZERO, 0))

    def test_wrong_aud_value(self) -> None:
        cond = {"StringEquals": {GH + ":sub": GH_ID_SUB, GH + ":aud": "https://github.com/example-org"}}
        out, code = check_text(policy(cond))
        self.assertEqual(code, 1)
        self.assertIn(
            "aud-binding " + G0 + "aud value \"https://github.com/example-org\" is not sts.amazonaws.com\n", out
        )

    def test_wildcard_aud(self) -> None:
        cond = {"StringEquals": {GH + ":sub": GH_ID_SUB}, "StringLike": {GH + ":aud": "sts.*"}}
        out, code = check_text(policy(cond))
        self.assertEqual(code, 1)
        self.assertIn("aud-binding " + G0 + "aud value \"sts.*\" contains a wildcard\n", out)

    def test_gitlab_path_with_project_id_no_warning(self) -> None:
        cond = {
            "StringEquals": {"gitlab.com:aud": "https://gitlab.com", "gitlab.com:project_id": "4242"},
            "StringLike": {"gitlab.com:sub": "project_path:example-group/app:ref_type:branch:ref:main"},
        }
        out, code = check_text(policy(cond, "arn:aws:iam::123456789012:oidc-provider/gitlab.com"))
        self.assertEqual((out, code), (ZERO, 0))

    def test_buildkite_clean_with_ids(self) -> None:
        bk = "agent.buildkite.com"
        cond = {
            "StringEquals": {bk + ":aud": "sts.amazonaws.com", bk + ":organization_id": "0a1b2c3d"},
            "StringLike": {bk + ":sub": "organization:example-org:pipeline:deploy-app:*"},
        }
        self.assertEqual(check_text(policy(cond, bk)), (ZERO, 0))

    def test_action_wildcard_and_list_in_scope(self) -> None:
        out, code = check_text(policy({"StringEquals": AUD}, action=["s3:GetObject", "sts:AssumeRole*"]))
        self.assertEqual(code, 1)
        self.assertIn("sub-binding " + G0 + "no condition on sub\n", out)

    def test_statement_object_and_case_insensitive_keys(self) -> None:
        doc = {
            "Statement": {
                "Effect": "Allow", "Principal": {"Federated": GH}, "Action": "STS:AssumeRoleWithWebIdentity",
                "Condition": {"stringequals": {"Token.Actions.GitHubUserContent.com:Aud": "sts.amazonaws.com",
                                               GH + ":SUB": GH_ID_SUB}},
            }
        }
        self.assertEqual(check_text(json.dumps(doc)), (ZERO, 0))

    def test_deny_statement_out_of_scope(self) -> None:
        doc = {"Statement": [{"Effect": "Deny", "Principal": {"Federated": GH_ARN},
                              "Action": "sts:AssumeRoleWithWebIdentity"}]}
        self.assertEqual(check_text(json.dumps(doc)), ("no CI OIDC statements\n" + ZERO, 0))

    def test_string_policy_document_in_wrapper(self) -> None:
        inner = policy({"StringEquals": {**AUD, GH + ":sub": GH_ID_SUB}})
        self.assertEqual(check_text(json.dumps({"AssumeRolePolicyDocument": inner})), (ZERO, 0))

    def test_two_issuers_checked_separately(self) -> None:
        cond = {"StringEquals": {**AUD, GH + ":sub": GH_ID_SUB}}
        out, code = check_text(policy(cond, [GH_ARN, "gitlab.com"]))
        self.assertEqual(code, 1)
        self.assertIn("sub-binding statement 0 gitlab.com: no condition on sub\n", out)
        self.assertIn("aud-binding statement 0 gitlab.com: no positive StringEquals or StringLike condition on aud\n", out)
        self.assertNotIn(" " + GH + ": ", out)

    def test_value_is_escaped(self) -> None:
        cond = {"StringEquals": AUD, "StringLike": {GH + ":sub": "repo:*\t[2J\u00e9"}}
        out, code = check_text(policy(cond))
        self.assertEqual(code, 1)
        self.assertIn("in \"repo:*\\t[2J\\u00e9\"\n", out)
        self.assertNotIn("\t", out)


class ErrorTests(unittest.TestCase):
    def test_no_statement_exits_2(self) -> None:
        self.assertEqual(run(["-"], b'{"Version": "2012-10-17"}'), (2, "", "error: no Statement found\n"))

    def test_duplicate_key_exits_2(self) -> None:
        data = b'{"Statement": [], "Statement": [{"Effect": "Allow"}]}'
        self.assertEqual(run(["-"], data), (2, "", "error: duplicate key in a JSON object\n"))

    def test_nan_is_invalid_json(self) -> None:
        self.assertEqual(run(["-"], b'{"Statement": NaN}'), (2, "", "error: invalid JSON\n"))

    def test_not_utf8_exits_2(self) -> None:
        self.assertEqual(run(["-"], b'{"Statement": "\xff"}'), (2, "", "error: input is not UTF-8\n"))

    def test_empty_input_is_invalid_json(self) -> None:
        self.assertEqual(run(["-"], b""), (2, "", "error: invalid JSON\n"))

    def test_too_large_exits_2(self) -> None:
        self.assertEqual(run(["-"], b" " * 1048577), (2, "", "error: input is too large\n"))

    def test_deep_nesting_exits_2(self) -> None:
        self.assertEqual(run(["-"], b"[" * 100000), (2, "", "error: input nests too deeply\n"))
        self.assertEqual(run(["-"], b"[" * 65 + b"]" * 65), (2, "", "error: input nests too deeply\n"))
        wrapped = json.dumps({"AssumeRolePolicyDocument": "[" * 65 + "]" * 65}).encode("utf-8")
        self.assertEqual(run(["-"], wrapped), (2, "", "error: input nests too deeply\n"))

    def test_brackets_inside_strings_do_not_count_as_nesting(self) -> None:
        doc = {
            "Statement": [
                {
                    "Sid": '\\"' + "[" * 200 + "{" * 200,
                    "Effect": "Deny",
                    "Principal": {"Federated": GH_ARN},
                    "Action": "sts:AssumeRoleWithWebIdentity",
                }
            ]
        }
        self.assertEqual(check_text(json.dumps(doc)), ("no CI OIDC statements\n" + ZERO, 0))

    def test_bad_args_exit_2(self) -> None:
        message = "error: expected one FILE argument (or - for stdin)\n"
        self.assertEqual(run([]), (2, "", message))
        self.assertEqual(run(["--json"]), (2, "", message))
        self.assertEqual(run(["a.json", "b.json"]), (2, "", message))

    def test_unreadable_file_exits_2(self) -> None:
        def fail(path: str) -> bytes:
            raise OSError("no")

        out, err = io.StringIO(), io.StringIO()
        code = main(["x.json"], io.BytesIO(b""), out, err, read_bytes=fail)
        self.assertEqual((code, out.getvalue(), err.getvalue()), (2, "", "error: cannot read input\n"))


if __name__ == "__main__":
    unittest.main()
