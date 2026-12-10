# .github

## Workflow compliance by repository visibility

Select the workflow in the organization ruleset. Each source has one policy
for its target repositories.

| Repository visibility | Required workflow |
| --- | --- |
| Public | [Public workflow conformance](.github/workflows/public-workflow-conformance.yml) in this repository |
| Private or internal | The organization's existing Workflow conformance check |

The public check accepts `actions/setup-go@v7` and flags new references to the
internal `kollalabs/actions` repository. It also checks for persisted checkout
credentials, personal access tokens, credentials stored in Git URLs or
configuration, and GCP service account key authentication. The check compares
each changed workflow or composite action with its base, so existing findings
do not block unrelated changes.

### Ruleset rollout

1. Add a public repository ruleset targeting the default branch of repositories
   with the system property `visibility:public`. Use **Require workflows to pass
   before merging** and select `public-workflow-conformance.yml` from this
   repository's default branch.
2. Create or update the private and internal repository ruleset. Select the
   existing organization Workflow conformance workflow and target the default
   branch using both visibility values. Repository visibility changes then
   select the appropriate check automatically.
3. Start the public ruleset in Evaluate mode and verify a public PR that uses
   `actions/setup-go@v7` runs the check, including on fork PRs. Once the check
   reports as expected, switch the public ruleset to Active.

See [GitHub's workflow ruleset requirements](https://docs.github.com/en/enterprise-cloud@latest/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets).

With Python 3.10 or later, run `python3 -m pip install -r scripts/requirements.txt`
in a virtual environment, then `python3 -m unittest discover -s scripts`.
