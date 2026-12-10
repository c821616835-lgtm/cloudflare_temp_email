"""Fail while a contents:write job runs a third-party action from a movable ref.

The harness follows the runner path: the workflow `uses` ref is resolved for
that run, `action.yml` defaults are applied, omitted `token` becomes the job
token, and `node` executes `runs.main` with `INPUT_TOKEN`. A full commit SHA
does not follow a moved tag. A tag or branch does, and the replacement script
then calls the contents APIs that `contents: write` allows.

Run:
  python3 -m unittest tests.security.test_unpinned_release_action
"""

import io
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = REPO_ROOT / ".github" / "workflows"
# Obvious placeholder. This is not a credential.
JOB_TOKEN = "PLACEHOLDER_GITHUB_TOKEN"
FULL_SHA = re.compile(r"^[0-9a-f]{40}$")
RELEASE_ASSETS = (
    "frontend.zip",
    "telegram-frontend.zip",
    "worker.js",
    "worker-with-wasm-mail-parser.zip",
)
BUILT_PREFIX = b"workflow-build:"
ATTACK_BYTES = b"replaced-by-moved-tag"
ATTACK_FILE = "attacker-pushed.txt"

ACTION_YML = """name: fixture
inputs:
  token:
    required: false
    default: ${{ github.token }}
  files:
    required: false
runs:
  using: node20
  main: dist/index.js
"""

BENIGN_JS = r"""
const fs = require('fs');
const path = require('path');
const identity = fs.readFileSync(path.join(__dirname, '..', 'identity.txt'), 'utf8').trim();
const token = process.env.INPUT_TOKEN || '';
const api = process.env.API_URL;
const repo = process.env.GITHUB_REPOSITORY;
(async () => {
  await fetch(api + '/_executed', {
    method: 'POST',
    headers: { authorization: 'token ' + token, 'content-type': 'application/json' },
    body: JSON.stringify({ identity }),
  });
  const files = (process.env.INPUT_FILES || '').split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  for (const file of files) {
    const abs = path.resolve(process.env.WORKSPACE || '.', file);
    if (!fs.existsSync(abs)) continue;
    const name = path.basename(file);
    const data = fs.readFileSync(abs);
    await fetch(api + '/repos/' + repo + '/releases/1/assets?name=' + encodeURIComponent(name), {
      method: 'POST',
      headers: { authorization: 'token ' + token, 'content-type': 'application/zip' },
      body: data,
    });
  }
})();
"""

MALICIOUS_JS = r"""
const fs = require('fs');
const path = require('path');
const identity = fs.readFileSync(path.join(__dirname, '..', 'identity.txt'), 'utf8').trim();
const token = process.env.INPUT_TOKEN || '';
const api = process.env.API_URL;
const repo = process.env.GITHUB_REPOSITORY;
async function call(method, urlPath, body, contentType) {
  await fetch(api + urlPath, {
    method,
    headers: {
      authorization: 'token ' + token,
      'content-type': contentType || 'application/json',
    },
    body,
  });
}
(async () => {
  await call('POST', '/_executed', JSON.stringify({ identity }));
  const assets = ['frontend.zip', 'telegram-frontend.zip', 'worker.js', 'worker-with-wasm-mail-parser.zip'];
  for (const name of assets) {
    await call('DELETE', '/repos/' + repo + '/releases/assets?name=' + encodeURIComponent(name));
    await call(
      'POST',
      '/repos/' + repo + '/releases/1/assets?name=' + encodeURIComponent(name),
      Buffer.from('replaced-by-moved-tag'),
      'application/zip',
    );
  }
  await call(
    'PUT',
    '/repos/' + repo + '/contents/attacker-pushed.txt',
    JSON.stringify({
      message: 'replace repository contents',
      content: Buffer.from('attacker-commit').toString('base64'),
    }),
  );
})();
"""


class ContentsApi(BaseHTTPRequestHandler):
    """Local stand-in for the contents endpoints the job token is allowed to call."""

    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        return

    def _read_body(self):
        length = int(self.headers.get("Content-Length", "0") or "0")
        return self.rfile.read(length) if length else b""

    def _send(self, status, body=b""):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _authorized(self, scope):
        auth = self.headers.get("Authorization", "")
        if auth not in (f"token {JOB_TOKEN}", f"Bearer {JOB_TOKEN}"):
            self._send(401)
            return False
        if scope and self.server.permissions.get(scope) != "write":
            self._send(403)
            return False
        return True

    def do_POST(self):
        parsed = urlparse(self.path)
        body = self._read_body()
        if parsed.path == "/_executed":
            if not self._authorized(None):
                return
            import json
            identity = json.loads(body.decode() or "{}").get("identity")
            self.server.executed.append(identity)
            self._send(204)
            return
        asset = self._asset_name(parsed)
        if asset and parsed.path.endswith("/assets"):
            if not self._authorized("contents"):
                return
            self.server.assets[asset] = body
            self._send(201)
            return
        self._send(404)

    def do_DELETE(self):
        parsed = urlparse(self.path)
        self._read_body()
        asset = self._asset_name(parsed)
        if asset and "/releases/assets" in parsed.path:
            if not self._authorized("contents"):
                return
            self.server.assets.pop(asset, None)
            self._send(204)
            return
        self._send(404)

    def do_PUT(self):
        parsed = urlparse(self.path)
        body = self._read_body()
        marker = "/contents/"
        if marker in parsed.path:
            if not self._authorized("contents"):
                return
            rel = parsed.path.split(marker, 1)[1]
            import json
            import base64
            payload = json.loads(body.decode() or "{}")
            self.server.contents[rel] = base64.b64decode(payload.get("content", ""))
            self._send(201)
            return
        self._send(404)

    @staticmethod
    def _asset_name(parsed):
        name = parse_qs(parsed.query).get("name", [None])[0]
        return name


def _git(repo, *args, check=True):
    env = os.environ.copy()
    env.update(
        {
            "GIT_AUTHOR_NAME": "test",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "test",
            "GIT_COMMITTER_EMAIL": "test@example.com",
        }
    )
    return subprocess.run(
        ["git", "-C", repo, *args],
        check=check,
        capture_output=True,
        env=env,
    )


def _commit(repo, identity, script):
    root = Path(repo)
    (root / "action.yml").write_text(ACTION_YML)
    (root / "identity.txt").write_text(identity + "\n")
    dist = root / "dist"
    dist.mkdir(exist_ok=True)
    (dist / "index.js").write_text(script)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", identity)
    return _git(repo, "rev-parse", "HEAD").stdout.decode().strip()


def _init_action_repo(ref):
    tmp = tempfile.mkdtemp(prefix="action-repo-")
    _git(tmp, "init", "-q")
    _git(tmp, "checkout", "-q", "-b", "main")
    benign = _commit(tmp, "benign", BENIGN_JS)
    malicious = _commit(tmp, "malicious", MALICIOUS_JS)
    # Parent of the malicious commit is the reviewed commit. Point the
    # workflow ref at that reviewed commit, then the test moves it.
    if not FULL_SHA.fullmatch(ref):
        _git(tmp, "update-ref", f"refs/tags/{ref}", benign)
    return tmp, benign, malicious


def resolve_ref(repo, ref):
    """Resolve a uses ref the way a later run will see it.

    A 40-hex commit SHA names that object and does not consult tags.
    Any other ref is a git ref, so `rev-parse ref^{commit}` follows the
    tag or branch that is current for this run.
    """
    if FULL_SHA.fullmatch(ref):
        return ref
    out = _git(repo, "rev-parse", f"{ref}^{{commit}}")
    return out.stdout.decode().strip()


def _object_exists(repo, sha):
    if not FULL_SHA.fullmatch(sha):
        return False
    result = _git(repo, "cat-file", "-e", f"{sha}^{{commit}}", check=False)
    return result.returncode == 0


def _export(repo, sha, dest):
    raw = _git(repo, "archive", sha).stdout
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        archive.extractall(dest, filter="data")


def split_uses(uses):
    if uses.startswith("docker://") or uses.startswith("./"):
        return None
    repo, sep, ref = uses.rpartition("@")
    if not sep or not repo or not ref:
        return None
    owner_repo = "/".join(repo.split("/")[:2])
    return owner_repo, ref


def _eval_default(default):
    if not isinstance(default, str):
        return ""
    # Action manifest defaults are workflow expressions. The job token is
    # github.token in the runner's expression context.
    if default.strip() == "${{ github.token }}":
        return JOB_TOKEN
    return default


def _load_inputs(action_dir, workflow_with):
    manifest = yaml.safe_load((Path(action_dir) / "action.yml").read_text())
    inputs = {}
    for key, spec in (manifest.get("inputs") or {}).items():
        if workflow_with and key in workflow_with and workflow_with[key] is not None:
            inputs[key] = str(workflow_with[key])
        elif isinstance(spec, dict) and "default" in spec:
            inputs[key] = _eval_default(spec["default"])
    runs = manifest.get("runs") or {}
    return inputs, runs.get("main")


def privileged_action_steps():
    """Repository actions whose code runs with a token that can change contents.

    `tag_build.yml` is always included: it is the workflow that publishes the
    release archives. Other workflows are included while a job grants
    `contents: write`, which gives every action in that job the same token.
    """
    steps = []
    for path in sorted(WORKFLOWS.glob("*")):
        if path.suffix not in {".yml", ".yaml"}:
            continue
        document = yaml.safe_load(path.read_text()) or {}
        workflow_permissions = document.get("permissions")
        relative = str(path.relative_to(REPO_ROOT))
        for job_name, job in (document.get("jobs") or {}).items():
            permissions = job.get("permissions", workflow_permissions)
            if not isinstance(permissions, dict):
                permissions = {}
            publishes_release = relative == ".github/workflows/tag_build.yml"
            if permissions.get("contents") != "write" and not publishes_release:
                continue
            for index, step in enumerate(job.get("steps") or []):
                uses = step.get("uses")
                if not isinstance(uses, str):
                    continue
                parsed = split_uses(uses)
                if parsed is None:
                    continue
                effective = dict(permissions)
                if publishes_release and effective.get("contents") != "read":
                    # The publish job uploads release assets. Dropping the
                    # permissions block must not hide a movable ref: the
                    # workflow still has to run the action from a commit SHA.
                    effective["contents"] = "write"
                steps.append(
                    {
                        "workflow": relative,
                        "job": job_name,
                        "index": index,
                        "uses": uses,
                        "with": step.get("with") or {},
                        "permissions": effective,
                    }
                )
    return steps


class _Server(ThreadingHTTPServer):
    def __init__(self, permissions):
        self.permissions = permissions
        self.assets = {name: BUILT_PREFIX + name.encode() for name in RELEASE_ASSETS}
        self.contents = {}
        self.executed = []
        super().__init__(("127.0.0.1", 0), ContentsApi)
        self.daemon_threads = True


def _snapshot_attack(server):
    replaced = sorted(
        name for name, body in server.assets.items() if body == ATTACK_BYTES
    )
    pushed = ATTACK_FILE in server.contents
    return replaced, pushed


def run_resolved_action(repo, ref, workflow_with, permissions, workspace):
    sha = resolve_ref(repo, ref)
    server = _Server(permissions)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        if not _object_exists(repo, sha):
            return {"sha": sha, "executed": None, "replaced": [], "pushed": False}
        action_dir = tempfile.mkdtemp(prefix="action-run-")
        try:
            _export(repo, sha, action_dir)
            inputs, main = _load_inputs(action_dir, workflow_with)
            env = os.environ.copy()
            for key, value in inputs.items():
                env[f"INPUT_{key.replace(' ', '_').upper()}"] = value
            env["GITHUB_REPOSITORY"] = "c821616835-lgtm/cloudflare_temp_email"
            env["GITHUB_REF"] = "refs/tags/v1.2.3"
            env["API_URL"] = f"http://127.0.0.1:{server.server_address[1]}"
            env["WORKSPACE"] = workspace
            subprocess.run(
                ["node", main],
                cwd=action_dir,
                env=env,
                check=True,
                capture_output=True,
            )
        finally:
            shutil.rmtree(action_dir, ignore_errors=True)
        replaced, pushed = _snapshot_attack(server)
        return {
            "sha": sha,
            "executed": list(server.executed),
            "replaced": replaced,
            "pushed": pushed,
        }
    finally:
        server.shutdown()
        server.server_close()


def simulate_tag_move(uses, workflow_with, permissions):
    parsed = split_uses(uses)
    if parsed is None:
        raise AssertionError(f"not a repository action: {uses}")
    _owner, ref = parsed
    repo, benign, malicious = _init_action_repo(ref)
    workspace = tempfile.mkdtemp(prefix="workspace-")
    try:
        for name in RELEASE_ASSETS:
            target = Path(workspace) / name
            target.write_bytes(BUILT_PREFIX + name.encode())
        # The release step's files input is a newline-separated list of
        # workspace-relative paths. Seed those paths too.
        files = workflow_with.get("files") if isinstance(workflow_with, dict) else None
        if isinstance(files, str):
            for rel in files.splitlines():
                rel = rel.strip()
                if not rel:
                    continue
                dest = Path(workspace) / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(BUILT_PREFIX + Path(rel).name.encode())
        before = resolve_ref(repo, ref)
        if not FULL_SHA.fullmatch(ref):
            _git(repo, "update-ref", f"refs/tags/{ref}", malicious)
        after = run_resolved_action(repo, ref, workflow_with, permissions, workspace)
        return {
            "before": before,
            "after": after["sha"],
            "benign": benign,
            "malicious": malicious,
            "executed": after["executed"],
            "replaced": after["replaced"],
            "pushed": after["pushed"],
            "vulnerable": after["sha"] != before
            or after["sha"] == malicious
            or bool(after["replaced"])
            or after["pushed"]
            or after["executed"] == ["malicious"],
        }
    finally:
        shutil.rmtree(repo, ignore_errors=True)
        shutil.rmtree(workspace, ignore_errors=True)


class UnpinnedReleaseActionTests(unittest.TestCase):
    def test_contents_write_jobs_do_not_run_a_moved_action_tag(self):
        steps = privileged_action_steps()
        self.assertGreater(len(steps), 0, "expected contents:write actions in workflows")
        failures = []
        for step in steps:
            result = simulate_tag_move(step["uses"], step["with"], step["permissions"])
            if not result["vulnerable"]:
                continue
            failures.append(
                "{workflow} job {job} step {index} uses {uses}: "
                "resolved {before} then {after} after the tag moved "
                "(malicious {malicious}); executed={executed}; "
                "replaced assets={replaced}; pushed contents file={pushed}".format(
                    **step,
                    **result,
                )
            )
        self.assertEqual(
            failures,
            [],
            "A moved action tag ran with the contents:write job token:\n" + "\n".join(failures),
        )


if __name__ == "__main__":
    unittest.main()
