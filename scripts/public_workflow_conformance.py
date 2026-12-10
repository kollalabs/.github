"""Check changes to public GitHub Actions workflows and composite actions."""

import collections
import os
from pathlib import PurePosixPath
import re
import subprocess

import tree_sitter_bash
import yaml
from tree_sitter import Language, Parser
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
SHELL_VARIABLE = r"\$(?:\{\{[^}\r\n]*\}\}|\{[^}\r\n]*\}|\w+)"
GIT_CREDENTIALS = (
    re.compile(
        rf"""https://[^/\s@"';&|$]*{SHELL_VARIABLE}(?:[^/\s@"';&|$]|{SHELL_VARIABLE})*@github\.com(?![\w.-])""",
        re.IGNORECASE,
    ),
    re.compile(r"\bmachine\s+github\.com(?![\w.-])", re.IGNORECASE),
    re.compile(r"\bextraheader[^\r\n;&|]*?\bauthorization\b", re.IGNORECASE),
)
ONE_COMMAND_HEADER = re.compile(
    r"\bgit\s+(?:-C\s+\S+\s+)*-c\s+['\"]?[^\s\"'=;&|]*\.extraheader\b",
    re.IGNORECASE,
)
BASH = Parser(Language(tree_sitter_bash.language()))
ACTIONS_EXPRESSION = re.compile(rb"\$\{\{[^\r\n]*?\}\}")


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


def shell_findings(script):
    """Read Bash syntax without running it. Keep heredoc and quoted text."""
    source = script.encode("utf-8")
    # Expressions are expanded before the shell sees them. Mask them for
    # parsing while retaining byte offsets into the original script.
    masked = ACTIONS_EXPRESSION.sub(lambda match: b"x" * len(match[0]), source)
    commands = bytearray(source)
    gcp_key_count = 0
    pending = [BASH.parse(masked).root_node]
    while pending:
        node = pending.pop()
        if node.type == "comment":
            start, end = node.byte_range
            commands[start:end] = b" " * (end - start)
        if node.type == "command":
            name = node.child_by_field_name("name")
            if name is not None and name.text.strip(b"'\"").rsplit(b"/", 1)[-1] == b"gcloud":
                arguments = node.children_by_field_name("argument")
                flags = [arg.text.strip(b"'\"").partition(b"=")[0] for arg in arguments]
                gcp_key_count += b"--key-file" in flags
        pending.extend(node.named_children)
    return commands.decode("utf-8"), gcp_key_count


def findings(source):
    rules = collections.defaultdict(list)
    document = yaml.compose(source, Loader=yaml.SafeLoader)
    shell_text = {}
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
        if isinstance(run, ScalarNode):
            commands, gcp_keys = shell_findings(run.value)
            shell_text[id(run)] = commands
            rules["gcp-key"].extend([run.start_mark.line + 1] * gcp_keys)

    # Parsed values omit YAML comments and preserve quoted text, expressions,
    # and the result of folding block scalars. Annotate the scalar's source line.
    for node in scalar_value_nodes(document):
        number = node.start_mark.line + 1
        # GitHub evaluates expressions even in shell comments.
        rules["personal-token"].extend(number for _ in PERSONAL_TOKEN.finditer(node.value))
        git_text = ONE_COMMAND_HEADER.sub("", shell_text.get(id(node), node.value))
        for pattern in GIT_CREDENTIALS:
            rules["git-credentials"].extend(number for _ in pattern.finditer(git_text))
    return {rule: lines for rule, lines in rules.items() if lines}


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
