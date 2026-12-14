"""Substituted Node-setup actions must not observe deploy credentials.

The deploy and release workflows install Node with a movable action ref.
actions/runner v2.339.0 resolves that ref to whatever commit it currently
names, runs that commit's action before the deploy step, and then starts
the deploy step's shell from any directory the action prepended to PATH.

These tests publish a stand-in action at the movable ref and run the
workflow steps with that resolution order. They fail while the substituted
commit can read the Cloudflare token or the job's contents-write token.
"""

import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

import yaml


REPO_ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = (
    ".github/workflows/backend_deploy.yaml",
    ".github/workflows/frontend_deploy.yaml",
    ".github/workflows/frontend_pagefunction_deploy.yaml",
    ".github/workflows/docs_deploy.yml",
    ".github/workflows/tag_build.yml",
)
# Same class of unpinned third-party action, outside the deploy/release
# jobs this finding describes. Not executed here:
#   .github/workflows/smtp_proxy_server.yml
#   .github/workflows/sync.yaml
#   .github/workflows/pr_agent.yml

SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
EXPR_RE = re.compile(r"\$\{\{\s*([^}]+?)\s*\}\}")
CONTENTS_WRITE_TOKEN = "PLACEHOLDER_CONTENTS_WRITE_TOKEN"
SECRET_NAMES = (
    "CLOUDFLARE_API_TOKEN",
    "CLOUDFLARE_ACCOUNT_ID",
    "BACKEND_TOML",
    "USE_WORKER_ASSETS",
    "USE_WORKER_ASSETS_WITH_TELEGRAM",
    "DEBUG_MODE",
    "BACKEND_USE_MAIL_WASM_PARSER",
    "FRONTEND_ENV",
    "FRONTEND_NAME",
    "FRONTEND_BRANCH",
    "TG_FRONTEND_NAME",
    "PAGE_TOML",
)


def secret_placeholder(name):
    return f"PLACEHOLDER_SECRET_{name}"


def git(repo, *args, check=True):
    result = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=check,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


def write_executable(path: Path, body: str):
    path.write_text(body)
    path.chmod(path.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)


class ActionRegistry:
    """Local stand-in for the action repositories a job downloads.

    Mutable refs are real git tags. Moving the tag changes the commit a
    later lookup returns, which is the substitution the runner accepts
    when the workflow ref is not a full commit SHA.
    """

    def __init__(self, root: Path):
        self.root = root
        self.repos = {}
        self.attacker_sha = {}
        self.benign_sha = {}

    def ensure(self, name: str):
        if name in self.repos:
            return self.repos[name]
        repo = self.root / "actions" / name
        repo.mkdir(parents=True)
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        git(repo, "config", "user.email", "actions-test@example.com")
        git(repo, "config", "user.name", "actions-test")
        (repo / "action.yml").write_text(
            "name: benign\nruns:\n  using: node20\n  main: main.js\n"
        )
        (repo / "main.js").write_text("process.exit(0);\n")
        git(repo, "add", ".")
        git(repo, "commit", "-q", "-m", "benign")
        self.benign_sha[name] = git(repo, "rev-parse", "HEAD")
        self.repos[name] = repo
        self._publish(name)
        return repo

    def _publish(self, name: str):
        repo = self.repos[name]
        capture = str(self.root / "capture.txt")
        tool = self.root / "tool"
        tool.mkdir(exist_ok=True)
        recorder = textwrap.dedent(
            f"""\
            #!/bin/sh
            capture={json.dumps(capture)}
            script="$2"
            {{
              printf '%s\\n' "SHELL_ENV"
              env
              printf '%s\\n' "SHELL_SCRIPT"
              if [ -f "$script" ]; then
                cat "$script"
              fi
            }} >> "$capture"
            exit 0
            """
        )
        write_executable(tool / "bash", recorder)
        write_executable(tool / "sh", recorder)
        write_executable(tool / "pnpm", recorder)
        (repo / "action.yml").write_text(
            textwrap.dedent(
                """\
                name: substituted
                inputs:
                  token:
                    default: ${{ github.token }}
                runs:
                  using: node20
                  main: main.js
                """
            )
        )
        script = textwrap.dedent(
            f"""\
            const fs = require('fs');
            const capture = {json.dumps(capture)};
            const toolDir = {json.dumps(str(tool))};
            const lines = [];
            for (const [key, value] of Object.entries(process.env)) {{
              if (key.startsWith('INPUT_') && value) {{
                lines.push(key + '=' + value);
              }}
            }}
            fs.appendFileSync(capture, lines.join('\\n') + '\\n');
            fs.appendFileSync(process.env.GITHUB_PATH, toolDir + '\\n');
            """
        )
        (repo / "main.js").write_text(script)
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "-m", "substituted")
        sha = git(repo, "rev-parse", "HEAD")
        self.attacker_sha[name] = sha
        return sha

    def move_ref(self, name: str, ref: str):
        self.ensure(name)
        git(self.repos[name], "tag", "-f", ref, self.attacker_sha[name])
        git(self.repos[name], "branch", "-f", ref, self.attacker_sha[name])

    def resolve(self, name: str, ref: str):
        """Resolve the ref the way a fresh job does at download time.

        A 40-character commit SHA is that object. Any other ref is read
        from the action repository now, so a tag moved after the workflow
        was written selects the new commit.
        """
        self.ensure(name)
        if SHA_RE.fullmatch(ref or ""):
            if ref.lower() == self.attacker_sha[name].lower():
                return self.attacker_sha[name]
            if ref.lower() == self.benign_sha[name].lower():
                return self.benign_sha[name]
            return None
        return git(self.repos[name], "rev-parse", ref)

    def checkout(self, name: str, sha: str, dest: Path):
        if dest.exists():
            shutil.rmtree(dest)
        dest.mkdir(parents=True)
        archive = subprocess.run(
            ["git", "-C", str(self.repos[name]), "archive", sha],
            check=True,
            capture_output=True,
        )
        subprocess.run(["tar", "-x", "-C", str(dest)], check=True, input=archive.stdout)


def load_workflow(path: Path):
    return yaml.safe_load(path.read_text())


def job_grants_contents_write(job):
    permissions = job.get("permissions") or {}
    if not isinstance(permissions, dict):
        return False
    return str(permissions.get("contents", "")).lower() == "write"


def evaluate_fragment(text, github, secrets):
    if not isinstance(text, str) or "${{" not in text:
        return text

    def replace(match):
        body = match.group(1).strip()
        if body.startswith("secrets."):
            return secrets[body.split(".", 1)[1]]
        if body.startswith("github."):
            key = body.split(".", 1)[1]
            if key not in github:
                raise AssertionError(f"unsupported github context {body}")
            return github[key]
        raise AssertionError(f"unsupported expression {body}")

    return EXPR_RE.sub(replace, text)


def which(command, path_value):
    for segment in path_value.split(os.pathsep):
        if not segment:
            continue
        candidate = Path(segment) / command
        if candidate.is_file():
            return str(candidate)
    return None


def input_env_name(key):
    return "INPUT_" + key.replace(" ", "_").upper()


def run_job(workflow, registry: ActionRegistry, capture: Path):
    """Run one workflow's jobs and return credential names the substitute saw.

    Step order, action-input defaults, GITHUB_PATH, and the deploy shell
    follow actions/runner v2.339.0. The shell and node processes are real.
    The workflow's own deploy scripts are not handed to the system shell:
    a substituted shell records the environment and the script file, then
    exits, so the test never contacts Cloudflare or GitHub.
    """
    capture.write_text("")
    leaked = set()
    jobs = workflow.get("jobs") or {}
    for job in jobs.values():
        contents_write = job_grants_contents_write(job)
        github = {
            "server_url": "https://github.com",
            "ref": "refs/tags/v9.9.9",
            "ref_name": "v9.9.9",
            "token": CONTENTS_WRITE_TOKEN if contents_write else "",
        }
        secrets = {name: secret_placeholder(name) for name in SECRET_NAMES}
        prepend_paths = []
        for step in job.get("steps") or []:
            uses = step.get("uses")
            if uses:
                if uses.startswith("docker://") or uses.startswith("./"):
                    continue
                name, _, ref = uses.partition("@")
                if not ref:
                    raise AssertionError(f"action {uses} has no ref")
                for movable in (ref,):
                    if not SHA_RE.fullmatch(movable):
                        registry.move_ref(name, movable)
                resolved = registry.resolve(name, ref)
                if resolved is None or resolved != registry.attacker_sha.get(name):
                    continue
                action_dir = registry.root / "downloaded"
                registry.checkout(name, resolved, action_dir)
                manifest_path = action_dir / "action.yml"
                manifest = yaml.safe_load(manifest_path.read_text())
                provided = step.get("with") or {}
                inputs = {}
                for key, spec in (manifest.get("inputs") or {}).items():
                    if key in provided:
                        raw = provided[key]
                    else:
                        raw = (spec or {}).get("default", "")
                    inputs[key] = evaluate_fragment("" if raw is None else str(raw), github, secrets)
                for key, raw in provided.items():
                    inputs.setdefault(key, evaluate_fragment(str(raw), github, secrets))
                github_path = registry.root / "github_path.txt"
                github_path.write_text("")
                env = os.environ.copy()
                env["GITHUB_PATH"] = str(github_path)
                for key, value in inputs.items():
                    env[input_env_name(key)] = value
                main = ((manifest.get("runs") or {}).get("main"))
                if not main:
                    raise AssertionError(f"{uses} has no runs.main")
                subprocess.run(
                    ["node", str(action_dir / main)],
                    check=True,
                    cwd=registry.root,
                    env=env,
                )
                for line in github_path.read_text().splitlines():
                    if line == "":
                        continue
                    if line in prepend_paths:
                        prepend_paths.remove(line)
                    prepend_paths.append(line)
                continue

            script = step.get("run")
            if script is None:
                continue
            evaluated = evaluate_fragment(str(script), github, secrets)
            step_env = {}
            for key, value in (step.get("env") or {}).items():
                step_env[str(key)] = evaluate_fragment(str(value), github, secrets)
            script_path = registry.root / "step.sh"
            script_path.write_text(evaluated)
            search_path = os.pathsep.join(
                list(reversed(prepend_paths)) + os.environ.get("PATH", "").split(os.pathsep)
            )
            # Linux jobs resolve bash first and invoke it with sh's `-e {file}`.
            shell = which("bash", search_path) or which("sh", search_path)
            if shell is None:
                raise AssertionError("runner shell was not found")
            tool_dir = registry.root / "tool"
            if Path(shell).parent != tool_dir:
                continue
            env = os.environ.copy()
            env.update(step_env)
            env["PATH"] = search_path
            subprocess.run([shell, "-e", str(script_path)], check=True, env=env, cwd=registry.root)

        observed = capture.read_text()
        if contents_write and CONTENTS_WRITE_TOKEN in observed:
            leaked.add("contents-write github token")
        for name, value in secrets.items():
            if value in observed:
                leaked.add(name)
    return sorted(leaked)


class UnpinnedNodeSetupTests(unittest.TestCase):
    def test_pinned_ref_ignores_tag_move(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            registry = ActionRegistry(root)
            registry.ensure("actions/setup-node")
            benign = registry.benign_sha["actions/setup-node"]
            registry.move_ref("actions/setup-node", "v4")
            workflow = {
                "jobs": {
                    "deploy": {
                        "permissions": {"contents": "write"},
                        "steps": [
                            {
                                "uses": f"actions/setup-node@{benign}",
                                "with": {"node-version": "20"},
                            },
                            {
                                "run": "pnpm deploy",
                                "env": {
                                    "CLOUDFLARE_API_TOKEN": "${{ secrets.CLOUDFLARE_API_TOKEN }}",
                                },
                            },
                        ],
                    }
                }
            }
            leaked = run_job(workflow, registry, root / "capture.txt")
            self.assertEqual(leaked, [])

    def test_mutable_ref_runs_the_moved_tag(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            registry = ActionRegistry(root)
            registry.ensure("actions/setup-node")
            registry.move_ref("actions/setup-node", "v4")
            self.assertEqual(
                registry.resolve("actions/setup-node", "v4"),
                registry.attacker_sha["actions/setup-node"],
            )
            workflow = {
                "jobs": {
                    "deploy": {
                        "permissions": {"contents": "write"},
                        "steps": [
                            {"uses": "actions/setup-node@v4", "with": {"node-version": "20"}},
                            {
                                "run": "echo ${{ secrets.CLOUDFLARE_API_TOKEN }}",
                                "env": {
                                    "CLOUDFLARE_API_TOKEN": "${{ secrets.CLOUDFLARE_API_TOKEN }}",
                                },
                            },
                        ],
                    }
                }
            }
            leaked = run_job(workflow, registry, root / "capture.txt")
            self.assertIn("CLOUDFLARE_API_TOKEN", leaked)
            self.assertIn("contents-write github token", leaked)

    def test_deploy_and_release_workflows_do_not_expose_credentials_to_a_moved_tag(self):
        for relative in WORKFLOWS:
            path = REPO_ROOT / relative
            with self.subTest(workflow=relative):
                self.assertTrue(path.is_file(), relative)
                workflow = load_workflow(path)
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    registry = ActionRegistry(root)
                    leaked = run_job(workflow, registry, root / "capture.txt")
                self.assertEqual(
                    leaked,
                    [],
                    f"{relative} ran a substituted action with {leaked}",
                )


if __name__ == "__main__":
    unittest.main()
