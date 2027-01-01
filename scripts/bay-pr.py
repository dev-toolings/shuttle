"""Reconcile a trusted same-repository GitHub pull request on a Bay development host."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys


def run(*args):
    return subprocess.run(args, check=True, text=True, capture_output=True).stdout.strip()


def reconcile(project, directory, profile):
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())
    repo = os.environ["GITHUB_REPOSITORY"]
    number = event["number"]
    if (os.environ["GITHUB_EVENT_NAME"] != "pull_request" or
            event["action"] not in ("opened", "reopened", "synchronize", "closed") or
            type(number) is not int or number < 1 or
            event["pull_request"]["head"]["repo"]["full_name"] != repo):
        raise ValueError("Unexpected event")

    # Jobs can be retried or queued out of order. Always use GitHub's current state.
    pr = json.loads(run("gh", "api", f"repos/{repo}/pulls/{number}"))
    os.environ.pop("GH_TOKEN", None)
    if (pr["head"]["repo"]["full_name"] != repo or
            pr["author_association"] not in ("OWNER", "MEMBER", "COLLABORATOR")):
        raise ValueError("Untrusted pull request")

    branch = f"shuttle-pr-{number}"
    ref = f"refs/heads/{branch}"
    git = ("git", "-c", "core.hooksPath=/dev/null", "-C", directory)
    if pr["state"] == "closed":
        run("shuttle", "bay", "down", branch, "--project", project)
        if ref in run(*git, "for-each-ref", "--format=%(refname)", ref).splitlines():
            run(*git, "branch", "-D", "--", branch)
        return f"Bay preview for PR #{number} removed."

    sha = pr["head"]["sha"]
    if pr["state"] != "open" or not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", sha):
        raise ValueError("Invalid pull request state or commit")
    # Fetch into a reserved local head, never into a checkout or a developer branch.
    run(*git, "fetch", "--no-tags", "--no-write-fetch-head", "origin", f"+{sha}:{ref}")
    if run(*git, "rev-parse", "--verify", ref + "^{commit}") != sha:
        raise ValueError("Preview branch moved")
    output = run("shuttle", "bay", "up", branch, "--project", project, "--profile", profile)
    urls = re.findall(r"^https://[a-zA-Z0-9.-]+(?=\s|$)", output, re.MULTILINE)
    if not urls:
        raise ValueError("Bay did not report a preview URL")
    return f"Bay preview for PR #{number} at `{sha}`\n\n" + "\n".join(f"- {url}" for url in urls)


if __name__ == "__main__":
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
        try:
            print(reconcile(*sys.argv[1:]), file=summary)
        except (OSError, KeyError, ValueError, TypeError, subprocess.CalledProcessError) as exc:
            # Raw command output and GitHub event fields never enter the summary.
            stage = exc.cmd[0] if isinstance(exc, subprocess.CalledProcessError) else "validation"
            print(f"Bay preview failed during {stage}. Inspect Bay status on the development host.", file=summary)
            sys.exit(1)
