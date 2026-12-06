# oidc-trust-check

Check AWS IAM OIDC trust policies for risky CI identity restrictions.

[![Checks](https://github.com/bde-labs/oidc-trust-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/oidc-trust-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen) ![License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run a local policy with uvx, or install the command with pipx:

```sh
uvx --from git+https://github.com/bde-labs/oidc-trust-check oidc-trust-check trust-policy.json
pipx install git+https://github.com/bde-labs/oidc-trust-check
```

From a clone, run the included sample:

```sh
python3 -B -m oidc_trust_check samples/github-immutable-clean.json
```

```text
summary sub-binding=0 set-operator=0 sub-scope=0 literal-wildcard=0 aud-binding=0 name-only-subject=0
```

An offline checker for AWS IAM role trust policies that let CI jobs log in with OIDC (GitHub Actions, GitLab.com and Buildkite). It flags settings that can let the wrong job in: no repository restriction, a wildcard that covers a whole organization or every repository, a missing or wrong audience, and conditions written so they pass when the claim is absent. It only reads the file. It never calls AWS.

## Usage

```
python3 -B -m oidc_trust_check trust-policy.json
aws iam get-role --role-name example-deploy > role.json && python3 -B -m oidc_trust_check role.json
python3 -B -m oidc_trust_check - < trust-policy.json
bash check    # run the tests and two sample checks
```

Input is a policy document (`{"Version": ..., "Statement": ...}`) or an `aws iam get-role` style object (`Role.AssumeRolePolicyDocument` or `AssumeRolePolicyDocument`, as an object or a JSON string). A statement is checked when `Effect` is `Allow`, `Action` matches `sts:AssumeRoleWithWebIdentity` (wildcards such as `sts:*` count) and `Principal.Federated` names `token.actions.githubusercontent.com`, `gitlab.com` or `agent.buildkite.com` (plain or as an `oidc-provider/` ARN). Operator names and condition keys are compared without case.

Output is one line per finding, `<check-id> statement <index> <issuer>: <message>` (index counts from 0), then
`summary sub-binding=a set-operator=b sub-scope=c literal-wildcard=d aud-binding=e name-only-subject=f`.
If no statement is in scope the first line is `no CI OIDC statements`. Exit 1 if there is any finding other than `name-only-subject`, else 0. Bad arguments, unreadable input, input over 1 MiB, non-UTF-8, invalid JSON (including `NaN` and duplicate object keys), very deep nesting, or no `Statement` print one `error: ...` line and exit 2. Condition values are printed JSON-escaped.

## Checks

| Check id | Rule |
| --- | --- |
| `sub-binding` | The statement needs a positive `StringEquals` or `StringLike` (or `ForAnyValue:` form) on `<issuer>:sub`. Only `...IfExists`, negated (`StringNotEquals`, `StringNotLike`) or `ForAllValues:` conditions do not count: AWS documents that they are true when the claim is absent. |
| `set-operator` | `ForAnyValue:` or `ForAllValues:` on `sub` or `aud`. Both claims are single-valued, and AWS says set operators on single-valued keys can be overly permissive. A wildcard written this way is still checked by `sub-scope` (the @hulumi/policies GHSA-q2f7-m237-v562 bypass). |
| `sub-scope` | Under `StringLike`, a `*` or `?` before the end of the repository or pipeline identity. The value must start with a literal `repo:<owner>/<repo>:` or `repo:<owner>@<id>/<repo>@<id>:` (GitHub), `project_path:<group>/<project>:` or `project_id:<digits>:` (GitLab), or `organization:<slug>:pipeline:<slug>:` (Buildkite). So `*`, `repo:*`, `repo:example-org/*` and `repo:example-org*` fail and `repo:example-org/app:*` passes. AWS's own create-time check only rejects a missing or bare-wildcard `sub`. |
| `literal-wildcard` | A `StringEquals` value containing `*` or `?`, which StringEquals matches only as a literal character. |
| `aud-binding` | A positive `StringEquals` or `StringLike` on `<issuer>:aud` is required. For GitHub and Buildkite each value must be `sts.amazonaws.com`; for GitLab any value without a wildcard passes, because the audience is user-configured. |
| `name-only-subject` (warning) | A GitHub `sub` in the name form (no `@<id>` parts; GitHub can send the immutable ID form since July 15, 2026), a GitLab `project_path:` `sub` with no `project_id` or `namespace_id` condition (GitLab 19.1 added the `project_id`-first `sub`), or a Buildkite statement with no `organization_id` or `pipeline_id` condition. The policy must match whichever format the repository actually sends. |

## Limits

- This reads policy text. It does not evaluate the full IAM policy language: `Deny` statements, `NotAction`, `NotPrincipal`, a `Principal` of `*`, service control policies and permission boundaries are not considered.
- It does not check the role's permissions. Mandiant's UNC6426 case was about an over-privileged OIDC role, which this tool cannot see.
- It does not check GCP Workload Identity, Azure federated credentials, HashiCorp Vault JWT roles, GitLab Self-Managed issuers, or Terraform/CloudFormation files.
- GitHub custom `sub` templates (for example claims led by `repository_owner_id`) are not recognized and may be reported by `sub-scope`.
- A clean result does not mean the role is safe.

## Sources (read Nov 26, 2026)

- AWS, GitHub OIDC role check: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create_for-idp_oidc.html
- AWS condition operators: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html
- AWS single- and multivalued context keys: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-single-vs-multi-valued-context-keys.html
- GitHub OIDC reference: https://docs.github.com/en/actions/reference/security/oidc
- GitLab ID tokens: https://docs.gitlab.com/ci/secrets/id_token_authentication/
- Buildkite OIDC with AWS: https://buildkite.com/docs/pipelines/security/oidc/aws
- @hulumi/policies GHSA-q2f7-m237-v562: https://github.com/kerberosmansour/hulumi/security/advisories/GHSA-q2f7-m237-v562

All samples are synthetic, written for this project (account `123456789012`, made-up organizations and IDs). No code was copied from Checkov or other scanners.

## Contributing

Report problems in [issues](https://github.com/bde-labs/oidc-trust-check/issues) or share ideas in [discussions](https://github.com/bde-labs/oidc-trust-check/discussions). Run `bash check` before submitting changes.
