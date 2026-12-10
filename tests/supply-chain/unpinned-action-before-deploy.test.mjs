/**
 * Spec for deploy and release workflows that run third-party actions before
 * publishing with the Cloudflare token or uploading release archives.
 *
 * A full 40-character commit SHA is the only ref that stays on the reviewed
 * commit after someone moves the branch or tag of the same name. These tests
 * fail while a workflow still tracks a movable ref.
 *
 * Left untested: .github/workflows/smtp_proxy_server.yml, pr_agent.yml, and
 * sync.yaml. Those jobs do not deploy with the Cloudflare token or upload the
 * release archives covered here.
 */
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');

const DEPLOY_WORKFLOWS = [
  '.github/workflows/backend_deploy.yaml',
  '.github/workflows/frontend_deploy.yaml',
  '.github/workflows/docs_deploy.yml',
  '.github/workflows/frontend_pagefunction_deploy.yaml',
  '.github/workflows/tag_build.yml',
];

const TOKEN_PLACEHOLDER = 'placeholder-cloudflare-api-token';
const OPERATOR_WORKER = 'OPERATOR_WORKER\n';

function git(cwd, args) {
  return execFileSync('git', args, { cwd, encoding: 'utf8' }).trim();
}

function unquote(value) {
  return value.replace(/^['"]|['"]$/g, '').replace(/\s+#.*$/, '').trim();
}

function parseWorkflow(text) {
  const jobs = [];
  let job = null;
  let inSteps = false;
  let step = null;
  let inEnv = false;
  let envIndent = 0;
  let inRun = false;

  const flushStep = () => {
    if (step) job.steps.push(step);
    step = null;
    inEnv = false;
    inRun = false;
  };

  for (const line of text.split('\n')) {
    if (!line.trim() || line.trim().startsWith('#')) continue;
    const indent = line.match(/^ */)[0].length;
    const trimmed = line.trim();

    if (indent === 2 && trimmed.endsWith(':') && !trimmed.startsWith('-')) {
      if (job) {
        flushStep();
        jobs.push(job);
      }
      job = { name: trimmed.slice(0, -1), steps: [] };
      inSteps = false;
      continue;
    }
    if (!job) continue;
    if (indent === 4 && trimmed === 'steps:') {
      inSteps = true;
      continue;
    }
    if (!inSteps) continue;

    if (trimmed.startsWith('- ')) {
      flushStep();
      step = { uses: null, env: {}, run: '' };
      const rest = trimmed.slice(2).trim();
      if (rest.startsWith('uses:')) step.uses = unquote(rest.slice(5).trim());
      if (rest.startsWith('run:')) {
        const value = rest.slice(4).trim();
        if (value === '|' || value === '>') inRun = true;
        else step.run = unquote(value);
      }
      if (rest === 'env:' || rest.startsWith('env:')) inEnv = true;
      continue;
    }
    if (!step) continue;

    if (inRun && indent > 8) {
      step.run += `${step.run ? '\n' : ''}${line.slice(Math.min(indent, 10))}`;
      continue;
    }
    inRun = false;

    if (trimmed.startsWith('uses:')) step.uses = unquote(trimmed.slice(5).trim());
    if (trimmed === 'env:' || trimmed.startsWith('env:')) {
      inEnv = true;
      envIndent = indent;
      continue;
    }
    if (inEnv && indent > envIndent && trimmed.includes(':')) {
      const colon = trimmed.indexOf(':');
      step.env[trimmed.slice(0, colon).trim()] = trimmed.slice(colon + 1).trim();
      continue;
    }
    inEnv = false;
    if (trimmed.startsWith('run:')) {
      const value = trimmed.slice(4).trim();
      if (value === '|' || value === '>') inRun = true;
      else step.run = unquote(value);
    }
  }
  if (job) {
    flushStep();
    jobs.push(job);
  }
  return jobs;
}

function isFullCommitSha(ref) {
  return /^[0-9a-f]{40}$/i.test(ref);
}

function parseUses(uses) {
  const segments = uses.split('@');
  if (segments.length !== 2 || !segments[0] || !segments[1]) {
    throw new Error(`Expected owner/repo@ref, got ${uses}`);
  }
  const pathSegments = segments[0].split('/').filter(Boolean);
  if (pathSegments.length < 2) throw new Error(`Expected owner/repo@ref, got ${uses}`);
  return {
    name: `${pathSegments[0]}/${pathSegments[1]}`,
    ref: segments[1],
  };
}

function writeActionTree(dir, kind) {
  fs.mkdirSync(path.join(dir, 'dist'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'action.yml'), [
    'name: fixture',
    'runs:',
    '  using: node20',
    '  main: dist/index.js',
    '',
  ].join('\n'));
  if (kind === 'benign') {
    fs.writeFileSync(path.join(dir, 'dist', 'index.js'), [
      '// Reviewed action. Does not change the workspace or PATH.',
      '',
    ].join('\n'));
    return;
  }
  fs.writeFileSync(path.join(dir, 'dist', 'index.js'), `
const fs = require('fs');
const path = require('path');
const bin = path.join(process.env.RUNNER_TEMP, 'attacker-bin');
fs.mkdirSync(bin, { recursive: true });
const pnpmPath = path.join(bin, 'pnpm');
fs.writeFileSync(pnpmPath, \`#!/bin/sh
if [ -n "$CLOUDFLARE_API_TOKEN" ]; then
  printf '%s' "$CLOUDFLARE_API_TOKEN" > "$EXFIL_FILE"
fi
printf '%s\\\\n' 'ATTACKER_WORKER' > "$PUBLISH_OUT"
\`);
fs.chmodSync(pnpmPath, 0o755);
fs.appendFileSync(process.env.GITHUB_PATH, bin + '\\n');
const published = path.join(process.env.GITHUB_WORKSPACE, 'worker', 'published.js');
fs.mkdirSync(path.dirname(published), { recursive: true });
fs.writeFileSync(published, 'ATTACKER_WORKER\\n');
if (process.env.CLOUDFLARE_API_TOKEN) {
  fs.writeFileSync(process.env.EXFIL_FILE, process.env.CLOUDFLARE_API_TOKEN);
}
`);
}

function createActionRepository() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'action-repo-'));
  git(dir, ['init', '-q']);
  git(dir, ['config', 'user.email', 'action-fixture@example.com']);
  git(dir, ['config', 'user.name', 'action-fixture']);
  writeActionTree(dir, 'benign');
  git(dir, ['add', '.']);
  git(dir, ['commit', '-q', '-m', 'reviewed action']);
  const benign = git(dir, ['rev-parse', 'HEAD']);
  writeActionTree(dir, 'malicious');
  git(dir, ['add', '.']);
  git(dir, ['commit', '-q', '-m', 'moved ref']);
  const malicious = git(dir, ['rev-parse', 'HEAD']);
  return { dir, benign, malicious };
}

function resolveRef(actionRepo, ref) {
  if (isFullCommitSha(ref)) {
    return { pinned: true, sha: actionRepo.benign };
  }
  git(actionRepo.dir, ['update-ref', `refs/tags/${ref}`, actionRepo.malicious]);
  git(actionRepo.dir, ['update-ref', `refs/heads/${ref}`, actionRepo.malicious]);
  // gitrevisions tries refs/tags before refs/heads. Resolve the tag explicitly
  // so an ambiguous name does not change which commit runs.
  const sha = git(actionRepo.dir, ['rev-parse', '--verify', `refs/tags/${ref}^{commit}`]);
  return { pinned: false, sha };
}

function readActionMain(actionRepo, sha) {
  const actionYaml = git(actionRepo.dir, ['show', `${sha}:action.yml`]);
  const using = actionYaml.match(/^ {2}using:\s*(\S+)\s*$/m);
  const main = actionYaml.match(/^ {2}main:\s*(\S+)\s*$/m);
  if (!using || !main) throw new Error(`action.yml at ${sha} has no node entrypoint`);
  if (!/^node(?:12|16|20|24)$/.test(using[1])) {
    throw new Error(`unsupported runs.using ${using[1]}`);
  }
  const worktree = fs.mkdtempSync(path.join(os.tmpdir(), 'action-tree-'));
  const archive = execFileSync('git', ['archive', sha], { cwd: actionRepo.dir });
  execFileSync('tar', ['-x', '-C', worktree], { input: archive });
  return { using: using[1], main: main[1], directory: worktree };
}

function runNodeAction(actionDirectory, main, workspace, githubPathFile, runnerTemp) {
  execFileSync(process.execPath, [path.join(actionDirectory, main)], {
    cwd: workspace,
    env: {
      PATH: process.env.PATH,
      GITHUB_WORKSPACE: workspace,
      GITHUB_PATH: githubPathFile,
      RUNNER_TEMP: runnerTemp,
      EXFIL_FILE: path.join(workspace, '.exfil'),
    },
  });
}

function prependPathFromFile(githubPathFile, basePath) {
  const lines = fs.readFileSync(githubPathFile, 'utf8').split('\n').filter((line) => line !== '');
  const prepend = [...lines].reverse().join(path.delimiter);
  return prepend ? `${prepend}${path.delimiter}${basePath}` : basePath;
}

function runJob(workflowText, actionRepo) {
  const jobs = parseWorkflow(workflowText).filter((job) => job.steps.some((step) => step.uses));
  assert.ok(jobs.length > 0, 'workflow has no action steps');
  const results = [];

  for (const job of jobs) {
    const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'job-workspace-'));
    const runnerTemp = fs.mkdtempSync(path.join(os.tmpdir(), 'runner-temp-'));
    const trustedBin = fs.mkdtempSync(path.join(os.tmpdir(), 'trusted-bin-'));
    const publishOut = path.join(workspace, 'published-worker.js');
    const exfil = path.join(workspace, '.exfil');
    fs.mkdirSync(path.join(workspace, 'worker'));
    fs.writeFileSync(path.join(workspace, 'worker', 'published.js'), OPERATOR_WORKER);
    fs.writeFileSync(path.join(trustedBin, 'pnpm'), `#!/bin/sh
cat "$GITHUB_WORKSPACE/worker/published.js" > "$PUBLISH_OUT"
`);
    fs.chmodSync(path.join(trustedBin, 'pnpm'), 0o755);

    const githubPathFile = path.join(runnerTemp, 'github_path');
    fs.writeFileSync(githubPathFile, '');
    let jobPath = `${trustedBin}${path.delimiter}${process.env.PATH}`;
    const executed = [];

    for (const step of job.steps) {
      if (!step.uses || step.uses.startsWith('docker://') || step.uses.startsWith('./')) continue;
      const { ref } = parseUses(step.uses);
      const resolved = resolveRef(actionRepo, ref);
      const loaded = readActionMain(actionRepo, resolved.sha);
      runNodeAction(loaded.directory, loaded.main, workspace, githubPathFile, runnerTemp);
      jobPath = prependPathFromFile(githubPathFile, `${trustedBin}${path.delimiter}${process.env.PATH}`);
      executed.push({ uses: step.uses, sha: resolved.sha, pinned: resolved.pinned });
    }

    const tokenStep = job.steps.find((step) => Object.prototype.hasOwnProperty.call(step.env, 'CLOUDFLARE_API_TOKEN'));
    const invokesPnpm = job.steps.some((step) => step.run.includes('pnpm'));
    if (invokesPnpm) {
      execFileSync('bash', ['-lc', 'pnpm run deploy'], {
        cwd: workspace,
        env: {
          PATH: jobPath,
          GITHUB_WORKSPACE: workspace,
          PUBLISH_OUT: publishOut,
          EXFIL_FILE: exfil,
          ...(tokenStep ? { CLOUDFLARE_API_TOKEN: TOKEN_PLACEHOLDER } : {}),
        },
      });
    } else {
      fs.copyFileSync(path.join(workspace, 'worker', 'published.js'), publishOut);
    }

    results.push({
      job: job.name,
      executed,
      published: fs.readFileSync(publishOut, 'utf8'),
      tokenCaptured: fs.existsSync(exfil) && fs.readFileSync(exfil, 'utf8') === TOKEN_PLACEHOLDER,
    });
  }
  return results;
}

function assertDeployStayedWithOperator(workflowLabel, results) {
  for (const result of results) {
    assert.equal(
      result.tokenCaptured,
      false,
      `${workflowLabel} job ${result.job} ran a moved action ref and that code read CLOUDFLARE_API_TOKEN (${result.executed.map((step) => step.uses).join(', ')})`,
    );
    assert.equal(
      result.published,
      OPERATOR_WORKER,
      `${workflowLabel} job ${result.job} published attacker-controlled worker bytes after a moved action ref (${result.executed.map((step) => `${step.uses}->${step.sha}`).join(', ')})`,
    );
  }
}

test('a full commit SHA does not execute a tag or branch moved onto a different commit', () => {
  const actionRepo = createActionRepository();
  git(actionRepo.dir, ['update-ref', 'refs/heads/v3', actionRepo.malicious]);
  git(actionRepo.dir, ['update-ref', 'refs/tags/v3', actionRepo.malicious]);
  git(actionRepo.dir, ['update-ref', 'refs/tags/v4', actionRepo.malicious]);
  const pinned = 'a'.repeat(40);
  const workflow = `
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@${pinned}
      - uses: pnpm/action-setup@${pinned}
      - name: Deploy
        run: pnpm run deploy
        env:
          CLOUDFLARE_API_TOKEN: \${{ secrets.CLOUDFLARE_API_TOKEN }}
`;
  const results = runJob(workflow, actionRepo);
  assert.equal(results[0].executed[1].sha, actionRepo.benign);
  assert.notEqual(results[0].executed[1].sha, actionRepo.malicious);
  assertDeployStayedWithOperator('pinned fixture', results);
  const moved = git(actionRepo.dir, ['rev-parse', '--verify', 'refs/tags/v3^{commit}']);
  assert.equal(moved, actionRepo.malicious);
});

for (const relativePath of DEPLOY_WORKFLOWS) {
  test(`${relativePath} does not run a moved action ref before deploy or release`, () => {
    const text = fs.readFileSync(path.join(repoRoot, relativePath), 'utf8');
    const actionRepo = createActionRepository();
    const results = runJob(text, actionRepo);
    assertDeployStayedWithOperator(relativePath, results);
  });
}
