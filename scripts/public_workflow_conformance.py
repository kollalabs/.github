"""Check changes to public GitHub Actions workflows and composite actions."""

import collections
import os
from pathlib import PurePosixPath
import re
import subprocess

import yaml
from yaml.nodes import MappingNode, ScalarNode, SequenceNode


MESSAGES = {
    "internal-action": "Use an action available to public repositories. For Go, use actions/setup-go.",
    "checkout-credentials": "Set persist-credentials: false on actions/checkout.",
    "personal-token": "Use the built-in GITHUB_TOKEN or a scoped GitHub App token.",
    "git-credentials": "Avoid putting credentials in Git URLs, netrc, or persistent Git configuration.",
    "gcp-key": "Use Workload Identity Federation instead of a service account JSON key.",
}

PERSONAL_TOKEN = re.compile(
    r"\bsecrets\s*\.\s*(?:(?:\w+_)*PAT(?:_\w+)*|(?:PERSONAL_)?ACCESS_TOKEN|"
    r"GH_TOKEN|(?:\w+_)+(?:GITHUB|GH)_TOKEN)\b",
    re.IGNORECASE,
)
GIT_CREDENTIALS = re.compile(
    r"""https://[^/@"']*\$[^/@"']*@github\.com(?![\w.-])|"""
    r"\bmachine\s+github\.com(?:\s|$)|\bextraheader[^\r\n]*authorization",
    re.IGNORECASE,
)
ONE_COMMAND_HEADER = re.compile(
    r"\bgit\s+(?:-C\s+\S+\s+)*-c\s+['\"]?[^\s\"'=;&|]*\.extraheader\b",
    re.IGNORECASE,
)
GCP_KEY_CLI = re.compile(r"\bgcloud[ \t]+[^\r\n]*?[ \t]--key-file(?:[=\s]|$)", re.IGNORECASE)


def mapping(node):
    if not isinstance(node, MappingNode):
        return {}
    return {key.value: value for key, value in node.value if isinstance(key, ScalarNode)}


def scalar(node):
    return node.value if isinstance(node, ScalarNode) else ""


def action_entries(root):
    """Yield reusable jobs and action steps from GitHub Actions YAML."""
    jobs = mapping(root.get("jobs"))
    for node in [*jobs.values(), root.get("runs")]:
        owner = mapping(node)
        yield owner
        steps = owner.get("steps")
        if isinstance(steps, SequenceNode):
            yield from map(mapping, steps.value)


def scalar_value_nodes(document):
    """Yield scalar values once, including values referenced by YAML aliases."""
    pending = [document]
    seen = set()
    while pending:
        node = pending.pop()
        if id(node) in seen:
            continue
        seen.add(id(node))
        if isinstance(node, MappingNode):
            pending.extend(value for _, value in reversed(node.value))
        elif isinstance(node, SequenceNode):
            pending.extend(reversed(node.value))
        elif isinstance(node, ScalarNode):
            yield node


def findings(source):
    rules = collections.defaultdict(list)
    document = yaml.compose(source, Loader=yaml.SafeLoader)
    for entry in action_entries(mapping(document)):
        ref = entry.get("uses")
        action = scalar(ref).partition("@")[0].lower()
        inputs = mapping(entry.get("with"))
        if action == "kollalabs/actions" or action.startswith("kollalabs/actions/"):
            rules["internal-action"].append(ref.start_mark.line + 1)
        if action == "actions/checkout" and scalar(inputs.get("persist-credentials")).lower() != "false":
            rules["checkout-credentials"].append(ref.start_mark.line + 1)
        if action == "google-github-actions/auth" and "credentials_json" in inputs:
            rules["gcp-key"].append(inputs["credentials_json"].start_mark.line + 1)
        run = entry.get("run")
        commands = re.sub(r"\\\n[ \t]*", " ", scalar(run)).splitlines()
        for command in commands:
            if not command.lstrip().startswith("#") and GCP_KEY_CLI.search(command):
                rules["gcp-key"].append(run.start_mark.line + 1)

    # Parsed values omit YAML comments and preserve quoted text, expressions,
    # and the result of folding block scalars. Annotate the scalar's source line.
    for node in scalar_value_nodes(document):
        number = node.start_mark.line + 1
        for line in node.value.splitlines():
            if PERSONAL_TOKEN.search(line):
                rules["personal-token"].append(number)
            if GIT_CREDENTIALS.search(ONE_COMMAND_HEADER.sub("", line)):
                rules["git-credentials"].append(number)
    return rules


def in_scope(name):
    path = PurePosixPath(name)
    return not {"vendor", "node_modules", "testdata"}.intersection(path.parts[:-1]) and (
        path.name in {"action.yml", "action.yaml"}
        or (path.parent == PurePosixPath(".github/workflows") and path.suffix in {".yml", ".yaml"})
    )


def git(*args):
    return subprocess.check_output(["git", *args]).decode("utf-8", errors="surrogateescape")


def changed_files():
    entries = iter(git("diff", "--name-status", "-z", "--find-renames", "--diff-filter=AMR",
                       "HEAD^1", "HEAD", "--").split("\0")[:-1])
    for status in entries:
        old = next(entries)
        new = next(entries) if status.startswith("R") else old
        if in_scope(new):
            yield old if status != "A" and in_scope(old) else None, new


def annotate(path, number, message):
    escaped = path.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    escaped = escaped.replace(":", "%3A").replace(",", "%2C")
    print(f"::error file={escaped},line={number}::{message}")


def main():
    failed = False
    for old, new in changed_files():
        try:
            after = findings(git("show", f"HEAD:{new}"))
        except yaml.YAMLError:
            annotate(new, 1, "Could not parse the workflow or action YAML.")
            failed = True
            continue
        try:
            before = findings(git("show", f"HEAD^1:{old}")) if old else {}
        except yaml.YAMLError:
            # A repair can land, but malformed YAML provides no baseline for
            # credential or internal-action findings in the repaired file.
            before = {}
        for rule, lines in after.items():
            previous = len(before.get(rule, []))
            if len(lines) > previous:
                for line in lines:
                    annotate(new, line, f"{rule} ({previous} → {len(lines)}). {MESSAGES[rule]}")
                failed = True

    result = "Resolve the workflow annotations before merging." if failed else "No new violations."
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
        summary.write(f"## Public workflow conformance\n\n{result}\n")
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
