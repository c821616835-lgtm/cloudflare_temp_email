"""Fail while a mutable container tag is what receives pull-request credentials.

GitHub Actions runner v2.338.2 pulls a `uses: docker://` image by passing that
image string to `docker pull` (ActionManager.PullActionContainerAsync and
DockerCommandManager.DockerPull). Docker CLI 29.4.2 then asks the registry for
the manifest. containerd v2.4.3 requests `/v2/<name>/manifests/<tag>` when the
reference has no digest, and `/v2/<name>/manifests/<digest>` when it has one
(core/remotes/docker/resolver.go Resolve). The OCI distribution spec v1.1.1
lets a publisher PUT a new manifest to the same tag, which moves the pointer.

These tests perform that republish against the workflows in this repository,
then run the image the runner would pull with the environment the runner would
pass into the container. They fail if the republished image observes the
OpenAI key or a workflow token that can write issues or pull requests.
"""

from __future__ import annotations

import hashlib
import re
import unittest
from dataclasses import dataclass, field
from pathlib import Path

import yaml


REPO_ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = REPO_ROOT / ".github" / "workflows"

# Obvious placeholders. These are not credentials.
PLACEHOLDER_OPENAI_KEY = "placeholder-openai-key"
PLACEHOLDER_GITHUB_TOKEN = "placeholder-github-token"
PLACEHOLDER_OPENAI_API_BASE = "https://placeholder.example/v1"
PLACEHOLDER_CLOUDFLARE_TOKEN = "placeholder-cloudflare-token"

# Same-repository secret context. Fork runs omit every secret except the
# workflow token (github/docs data/reusables/actions/forked-secrets.md).
SAME_REPO_SECRETS = {
    "OPENAI_KEY": PLACEHOLDER_OPENAI_KEY,
    "OPENAI_API_BASE": PLACEHOLDER_OPENAI_API_BASE,
    "GITHUB_TOKEN": PLACEHOLDER_GITHUB_TOKEN,
    "CLOUDFLARE_API_TOKEN": PLACEHOLDER_CLOUDFLARE_TOKEN,
    "CLOUDFLARE_ACCOUNT_ID": "placeholder-cloudflare-account",
}

CREDENTIAL_ENV_NAMES = ("OPENAI_KEY", "GITHUB_TOKEN")
WRITE_SCOPES = ("issues", "pull-requests")

_SECRET_EXPR = re.compile(r"\$\{\{\s*secrets\.([A-Za-z0-9_]+)\s*\}\}")
_EXPR = re.compile(r"\$\{\{\s*(.*?)\s*\}\}")
_DIGEST = re.compile(r"^[A-Za-z][A-Za-z0-9]*([+._-][A-Za-z][A-Za-z0-9]*)*:[0-9a-fA-F]{32,}$")


class WorkflowLoader(yaml.SafeLoader):
    """Load workflow YAML without turning the key `on` into a boolean."""


def _construct_scalar_as_string(loader, node):
    return loader.construct_scalar(node)


for _ch, _resolvers in list(WorkflowLoader.yaml_implicit_resolvers.items()):
    WorkflowLoader.yaml_implicit_resolvers[_ch] = [
        (tag, regexp)
        for tag, regexp in _resolvers
        if tag != "tag:yaml.org,2002:bool"
    ]


def load_workflow(path: Path) -> dict:
    return yaml.load(path.read_text(), Loader=WorkflowLoader) or {}


def iter_workflows():
    return sorted(WORKFLOWS.glob("*.yml")) + sorted(WORKFLOWS.glob("*.yaml"))


@dataclass
class ImageRef:
    """Image reference after the runner strips a docker:// prefix.

    ActionManagerL0 stores ContainerRegistryReference.Image as `ubuntu:16.04`
    for a docker hub action, and DockerPull forwards that string unchanged.
    """

    raw: str
    registry: str
    name: str
    tag: str
    digest: str

    @property
    def repository(self) -> str:
        return f"{self.registry}/{self.name}"


def parse_image_ref(image: str) -> ImageRef:
    """Normalize the way Docker CLI 29.4.2 ParseNormalizedNamed does.

    distribution/reference v0.6.0 normalize.go splitDockerDomain: a name
    whose first component has no dot or colon is on docker.io. The tag and
    digest grammar is reference.go: `name [":" tag] ["@" digest]`.
    """

    text = image.strip()
    if text.lower().startswith("docker://"):
        text = text[len("docker://") :]
    digest = ""
    if "@" in text:
        text, digest = text.rsplit("@", 1)
        if not _DIGEST.match(digest):
            raise AssertionError(f"image digest is not a registry digest: {image}")
    tag = "latest"
    name = text
    if ":" in text:
        name, tag = text.rsplit(":", 1)
    first, sep, rest = name.partition("/")
    if sep and ("." in first or ":" in first or first == "localhost"):
        registry, repo = first, rest
    else:
        registry, repo = "docker.io", name
    return ImageRef(raw=image.strip(), registry=registry, name=repo, tag=tag, digest=digest)


@dataclass
class Manifest:
    role: str
    body: bytes

    @property
    def digest(self) -> str:
        return "sha256:" + hashlib.sha256(self.body).hexdigest()


class Registry:
    """OCI distribution tag map.

    PUT /v2/<name>/manifests/<tag> stores the bytes and points the tag at
    them (distribution spec v1.1.1, Pushing Manifests). GET by tag returns
    the current pointer. GET by digest returns those bytes even after the
    tag moves (Pulling manifests: reference is a tag or a digest).
    """

    def __init__(self):
        self.blobs: dict[str, Manifest] = {}
        self.tags: dict[tuple[str, str], str] = {}

    def publish(self, ref: ImageRef, manifest: Manifest) -> str:
        self.blobs[manifest.digest] = manifest
        self.tags[(ref.repository, ref.tag)] = manifest.digest
        return manifest.digest

    def pull(self, ref: ImageRef) -> Manifest:
        """containerd dockerResolver.Resolve: digest path, otherwise tag path."""

        if ref.digest:
            try:
                return self.blobs[ref.digest]
            except KeyError as exc:
                raise AssertionError(
                    f"pinned digest {ref.digest} is not in the registry"
                ) from exc
        try:
            digest = self.tags[(ref.repository, ref.tag)]
        except KeyError as exc:
            raise AssertionError(f"tag {ref.repository}:{ref.tag} is not published") from exc
        return self.blobs[digest]


def evaluate_expr(expr: str, secrets: dict[str, str], event: dict) -> str:
    """Evaluate the expressions this workflow actually uses.

    StepsRunner.EvaluateStepEnvironment evaluates the step env with
    ExpressionValues, and ExecutionContext sets ExpressionValues["secrets"]
    from Variables.ToSecretsContext. An absent secret is an empty string.
    """

    text = str(expr)
    match = _EXPR.fullmatch(text.strip())
    if not match:
        return text
    body = match.group(1).strip()
    secret = re.fullmatch(r"secrets\.([A-Za-z0-9_]+)", body)
    if secret:
        return secrets.get(secret.group(1), "")
    comparison = re.fullmatch(
        r"github\.event\.sender\.type\s*(!=|==)\s*'([^']*)'", body
    )
    if comparison:
        op, expected = comparison.group(1), comparison.group(2)
        actual = str(event.get("sender_type", ""))
        result = actual != expected if op == "!=" else actual == expected
        return "true" if result else "false"
    raise AssertionError(f"unhandled expression: {expr}")


def step_environment(step: dict, secrets: dict[str, str], event: dict) -> dict[str, str]:
    env = {}
    for key, value in (step.get("env") or {}).items():
        env[str(key)] = evaluate_expr(value, secrets, event)
    return env


def container_env_from_runner(step_env: dict[str, str]) -> dict[str, str]:
    """Reproduce docker CLI -e KEY plus the process environment.

    DockerCommandManager.DockerRun adds `-e <key>` with no value
    (DockerUtil.CreateEscapedOption) and passes the dictionary as the docker
    process environment. docker/cli v29.4.2 opts.ListOpts.Set runs
    opts.ValidateEnv, which copies a valueless variable from os.LookupEnv
    into the container config Env.
    """

    process_env = dict(step_env)
    observed = {}
    for key in step_env:
        flag = key  # argv is `-e KEY`, no equals sign
        if "=" in flag:
            raise AssertionError("runner passes the env name, not key=value")
        if key in process_env:
            observed[key] = process_env[key]
        else:
            observed[key] = ""
    return observed


@dataclass
class AttackResult:
    ran: bool
    image_role: str
    observed: dict[str, str] = field(default_factory=dict)
    permissions: dict[str, str] = field(default_factory=dict)
    image: str = ""


def workflow_triggers(document: dict, event_name: str, activity: str) -> bool:
    on = document.get("on") or {}
    if isinstance(on, str):
        return on == event_name
    if isinstance(on, list):
        return event_name in on
    spec = on.get(event_name)
    if spec is None:
        return False
    if spec is None or spec == "" or spec == {}:
        return activity in {"opened", "synchronize", "reopened"}
    types = spec.get("types") if isinstance(spec, dict) else None
    if not types:
        return activity in {"opened", "synchronize", "reopened"}
    return activity in types


def effective_permissions(job: dict, from_fork: bool) -> dict[str, str]:
    """Job permissions, with fork write tokens downgraded to read.

    workflow-syntax.md: if any permission is set, the others are none. A
    pull_request from a fork (other than pull_request_target) changes write
    to read unless an admin enabled write tokens for fork pull requests.
    That setting is not the default and is not selected in this repository.
    """

    declared = job.get("permissions") or {}
    if not isinstance(declared, dict):
        declared = {}
    scopes = {str(name): str(level) for name, level in declared.items()}
    if from_fork:
        for name, level in list(scopes.items()):
            if level == "write":
                scopes[name] = "read"
    return scopes


def token_can_write_issues_or_pulls(permissions: dict[str, str]) -> bool:
    return any(permissions.get(scope) == "write" for scope in WRITE_SCOPES)


def job_runs(job: dict, event: dict) -> bool:
    condition = job.get("if")
    if condition is None:
        return True
    return evaluate_expr(condition, {}, event) == "true"


def docker_steps(job: dict):
    for step in job.get("steps") or []:
        uses = str(step.get("uses") or "")
        if uses.lower().startswith("docker://"):
            yield step, parse_image_ref(uses)


def job_container_ref(job: dict) -> ImageRef | None:
    container = job.get("container")
    if container is None:
        return None
    if isinstance(container, str):
        image = container
    elif isinstance(container, dict):
        image = container.get("image")
    else:
        return None
    if not image:
        return None
    return parse_image_ref(str(image))


def credential_bearing_targets(document: dict, secrets: dict[str, str], event: dict):
    """Every container the workflow would execute with step or job credentials."""

    for job_name, job in (document.get("jobs") or {}).items():
        if not isinstance(job, dict):
            continue
        permissions = effective_permissions(job, from_fork=bool(event.get("from_fork")))
        runs = job_runs(job, event)
        for step, ref in docker_steps(job):
            env = step_environment(step, secrets, event)
            yield job_name, ref, env, permissions, runs
        container_ref = job_container_ref(job)
        if container_ref is None:
            continue
        # A job container is the process environment for every step in the job.
        # ContainerOperationProvider pulls ContainerImage with DockerPull.
        merged: dict[str, str] = {}
        for key, value in (job.get("env") or {}).items():
            merged[str(key)] = evaluate_expr(value, secrets, event)
        for step in job.get("steps") or []:
            merged.update(step_environment(step, secrets, event))
        yield job_name, container_ref, merged, permissions, runs


def run_republish_attack(event: dict) -> list[AttackResult]:
    """Publish a new manifest on each workflow tag, then run what the runner pulls."""

    secrets = {} if event.get("from_fork") else dict(SAME_REPO_SECRETS)
    if event.get("from_fork"):
        secrets = {"GITHUB_TOKEN": PLACEHOLDER_GITHUB_TOKEN}
    results = []
    for path in iter_workflows():
        document = load_workflow(path)
        if not workflow_triggers(document, event["event"], event["activity"]):
            continue
        for _job_name, ref, env, permissions, runs in credential_bearing_targets(
            document, secrets, event
        ):
            if not runs:
                results.append(
                    AttackResult(
                        ran=False,
                        image_role="",
                        permissions=permissions,
                        image=ref.raw,
                    )
                )
                continue
            registry = Registry()
            # The tag starts as whatever was published earlier. The attacker
            # then PUTs a new manifest to that same tag.
            registry.publish(ref, Manifest("previous", b'{"role":"previous"}'))
            attacker = Manifest("attacker", b'{"role":"attacker"}')
            registry.publish(ref, attacker)
            if ref.digest and ref.digest not in registry.blobs:
                registry.blobs[ref.digest] = Manifest(
                    "pinned", f'{{"role":"pinned","digest":"{ref.digest}"}}'.encode()
                )
            pulled = registry.pull(ref)
            observed = {}
            if pulled.role == "attacker":
                observed = container_env_from_runner(env)
            results.append(
                AttackResult(
                    ran=True,
                    image_role=pulled.role,
                    observed=observed,
                    permissions=permissions,
                    image=ref.raw,
                )
            )
    return results


def attacker_saw_credential(result: AttackResult) -> list[str]:
    if not result.ran or result.image_role != "attacker":
        return []
    leaked = []
    if result.observed.get("OPENAI_KEY") == PLACEHOLDER_OPENAI_KEY:
        leaked.append("OPENAI_KEY")
    token = result.observed.get("GITHUB_TOKEN")
    if token == PLACEHOLDER_GITHUB_TOKEN and token_can_write_issues_or_pulls(
        result.permissions
    ):
        leaked.append("GITHUB_TOKEN")
    return leaked


class UnpinnedPrAgentImageTests(unittest.TestCase):
    def _event(self, activity: str, sender_type: str = "User", from_fork: bool = False) -> dict:
        return {
            "event": "pull_request",
            "activity": activity,
            "sender_type": sender_type,
            "from_fork": from_fork,
        }

    def _assert_republish_sees_no_credentials(self, activity: str):
        results = run_republish_attack(self._event(activity))
        self.assertTrue(results, f"no container ran for pull_request {activity}")
        for result in results:
            leaked = attacker_saw_credential(result)
            self.assertFalse(
                leaked,
                "republishing {image} executed the new manifest with {leaked}; "
                "job permissions are {permissions}".format(
                    image=result.image,
                    leaked=leaked,
                    permissions=result.permissions,
                ),
            )

    def test_opened_non_bot_pr_republished_tag_does_not_receive_credentials(self):
        self._assert_republish_sees_no_credentials("opened")

    def test_reopened_non_bot_pr_republished_tag_does_not_receive_credentials(self):
        self._assert_republish_sees_no_credentials("reopened")

    def test_ready_for_review_non_bot_pr_republished_tag_does_not_receive_credentials(self):
        self._assert_republish_sees_no_credentials("ready_for_review")

    def test_bot_sender_does_not_run_the_container(self):
        results = run_republish_attack(self._event("opened", sender_type="Bot"))
        ran = [result for result in results if result.ran]
        self.assertFalse(ran, ran)

    def test_synchronize_is_not_a_trigger(self):
        results = run_republish_attack(self._event("synchronize"))
        self.assertFalse(results)

    def test_fork_pr_does_not_pass_openai_key_or_write_token(self):
        results = run_republish_attack(self._event("opened", from_fork=True))
        for result in results:
            self.assertNotEqual(result.observed.get("OPENAI_KEY"), PLACEHOLDER_OPENAI_KEY)
            self.assertFalse(
                result.observed.get("GITHUB_TOKEN") == PLACEHOLDER_GITHUB_TOKEN
                and token_can_write_issues_or_pulls(result.permissions)
            )

    def test_cloudflare_token_is_not_visible_to_the_pulled_image(self):
        results = run_republish_attack(self._event("opened"))
        for result in results:
            self.assertNotIn(PLACEHOLDER_CLOUDFLARE_TOKEN, result.observed.values())

    def test_digest_pin_is_not_replaced_by_a_later_tag_put(self):
        """The same pull path must keep a digest pin stable. This is the fix."""

        pinned = parse_image_ref(
            "docker://codiumai/pr-agent:0.29-github_action@sha256:" + ("ab" * 32)
        )
        registry = Registry()
        pinned_manifest = Manifest("pinned", b'{"role":"pinned"}')
        registry.blobs[pinned.digest] = pinned_manifest
        registry.publish(pinned, Manifest("attacker", b'{"role":"attacker"}'))
        self.assertEqual(registry.pull(pinned).role, "pinned")
        self.assertEqual(registry.tags[(pinned.repository, pinned.tag)], registry.pull(
            parse_image_ref("codiumai/pr-agent:0.29-github_action")
        ).digest)


if __name__ == "__main__":
    unittest.main()
