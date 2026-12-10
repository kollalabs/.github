import os
from pathlib import Path
import subprocess
import sys
import tempfile
from textwrap import dedent
import unittest

from public_workflow_conformance import findings


SCRIPT = Path(__file__).with_name("public_workflow_conformance.py").resolve()


class PublicWorkflowConformanceTest(unittest.TestCase):
    def test_public_go_and_keyless_auth_are_allowed(self):
        self.assertEqual(findings(dedent("""
            jobs:
              go:
                steps:
                  - uses: actions/checkout@v7
                    with: {persist-credentials: false}
                  - uses: actions/setup-go@v7
                  - uses: google-github-actions/auth@v3
                    with:
                      workload_identity_provider: projects/123/locations/global/workloadIdentityPools/ci/providers/github
                  - run: echo ${{ secrets.GITHUB_TOKEN }}
            """)), {})

    def test_internal_actions_and_workflows_are_flagged(self):
        source = dedent("""\
            jobs:
              build:
                steps:
                  - uses: 'kollalabs/actions/setup-go@v1'
              release:
                uses: kollalabs/actions/.github/workflows/release.yml@v1
            """)
        self.assertEqual(findings(source), {"internal-action": [4, 6]})

    def test_composite_action_checks_credentials(self):
        source = dedent("""\
            runs:
              using: composite
              steps:
                # uses: kollalabs/actions/setup-go@v1
                - uses: actions/checkout@v7
                - uses: google-github-actions/auth@v3
                  with:
                    credentials_json: ${{ secrets.GCP_KEY }}
                - run: git clone https://user:${{ secrets.DEPLOY_PAT }}@github.com/example/module
                  shell: bash
            """)
        self.assertEqual(findings(source), {
            "checkout-credentials": [5], "gcp-key": [8],
            "personal-token": [9], "git-credentials": [9],
        })

    def test_inline_yaml_comments_are_not_credentials(self):
        source = dedent("""\
            jobs:
              build:
                runs-on: ubuntu-latest # Avoid ${{ secrets.EXAMPLE_PAT }}
                env:
                  VALUE: 'prefix # ${{ secrets.ACTUAL_PAT }}'
                steps:
                  - run: |
                      echo "prefix # ${{ secrets.SCRIPT_PAT }}"
            """)
        self.assertEqual(findings(source), {"personal-token": [5, 7]})

    def test_folded_gcloud_command_is_checked(self):
        source = dedent("""\
            jobs:
              build:
                steps:
                  - run: >-
                      gcloud auth activate-service-account
                      --key-file=fixture.json
                  - run: |
                      gcloud auth list
            """)
        self.assertEqual(findings(source), {"gcp-key": [4]})

    def test_quoted_key_flags_are_checked(self):
        source = dedent("""\
            jobs:
              build:
                steps:
                  - run: |
                      gcloud auth activate-service-account "--key-file=fixture.json"
                      gcloud auth activate-service-account --key-file='fixture.json'
            """)
        self.assertEqual(findings(source), {"gcp-key": [4, 4]})

    def test_wrapped_gcloud_checks_the_executable_and_arguments(self):
        source = dedent("""\
            jobs:
              build:
                steps:
                  - run: |
                      sudo -u ci command -p gcloud auth activate-service-account --key-file=fixture.json
                      env -u CLOUDSDK_CONFIG OPTION=example gcloud auth activate-service-account --key-file=fixture.json
                      command -v gcloud
                      sudo echo gcloud auth activate-service-account --key-file=fixture.json
            """)
        self.assertEqual(findings(source), {"gcp-key": [4, 4]})

    def test_git_url_authority_preserves_shell_substitutions(self):
        source = dedent("""\
            jobs:
              build:
                steps:
                  - run: |
                      git ls-remote "https://user:$(printf '%s' "$TOKEN")@github.com/example/one"
                      git ls-remote https://github.com/example/two
                      git ls-remote "https://user:$TOKEN@github.com.example.net/example/three"
            """)
        self.assertEqual(findings(source), {"git-credentials": [4]})

    def test_shell_comments_keep_actions_expressions_and_heredoc_data(self):
        source = dedent("""\
            jobs:
              build:
                steps:
                  - run: |
                      # Avoid writing an extraheader with Authorization
                      # Actions still expands ${{ secrets.ACTUAL_PAT }}
                      cat <<'CONFIG'
                      machine github.com
                      CONFIG
            """)
        self.assertEqual(findings(source), {"personal-token": [4], "git-credentials": [4]})

    def test_folded_script_counts_each_credential_use(self):
        source = dedent("""\
            jobs:
              build:
                steps:
                  - run: >-
                      git ls-remote https://user:${{ secrets.FIRST_PAT }}@github.com/example/first &&
                      git ls-remote https://user:${{ secrets.SECOND_PAT }}@github.com/example/second
            """)
        self.assertEqual(findings(source), {"personal-token": [4, 4], "git-credentials": [4, 4]})

    def test_ratchet_checks_a_real_git_diff(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            workflow = root / ".github/workflows/ci.yml"
            workflow.parent.mkdir(parents=True)
            summary = root / "summary"

            def git(*args):
                subprocess.run(
                    ["git", "-c", "user.email=test@example.com", "-c", "user.name=Test",
                     "-c", "commit.gpgsign=false", *args],
                    cwd=root, check=True, capture_output=True,
                )

            def commit(content):
                workflow.write_text(content, encoding="utf-8")
                git("add", "--", str(workflow))
                git("commit", "-m", "Fixture")

            def check():
                return subprocess.run(
                    [sys.executable, str(SCRIPT)], cwd=root, capture_output=True, text=True,
                    env=dict(os.environ, GITHUB_STEP_SUMMARY=str(summary)),
                )

            git("init", "-q")
            original = "jobs:\n  build:\n    steps:\n      - uses: actions/checkout@v7\n"
            commit(original)
            valid = original + "      - uses: actions/setup-go@v7\n"
            commit(valid)
            self.assertEqual(check().returncode, 0)
            commit(valid + "      - uses: kollalabs/actions/setup-go@v1\n")
            result = check()
            self.assertEqual(result.returncode, 1)
            self.assertIn("internal-action", result.stdout)
            self.assertNotIn("checkout-credentials", result.stdout)

            commit("jobs: [\n")
            result = check()
            self.assertEqual(result.returncode, 1)
            self.assertIn("Could not parse", result.stdout)

            commit("jobs: {}\n")
            self.assertEqual(check().returncode, 0)


if __name__ == "__main__":
    unittest.main()
