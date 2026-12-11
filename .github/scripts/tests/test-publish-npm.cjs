"use strict";

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");
const { test } = require("node:test");
const vm = require("node:vm");

const workflow = fs.readFileSync(path.resolve(__dirname, "../../workflows/publish-npm.yml"), "utf8");
const steps = new Map(workflow.split(/^      - name: /m).slice(1).map(block => {
  const [name, ...lines] = block.split("\n");
  const run = lines.findIndex(line => line.startsWith("        run: "));
  const command = lines[run]?.slice("        run: ".length);
  return [name, {
    block,
    condition: lines.find(line => line.startsWith("        if: "))?.slice(12),
    script: command === "|" ? lines.slice(run + 1)
      .filter(line => line.startsWith("          ") || line === "")
      .map(line => line.slice(10)).join("\n") : command,
  }];
}));

function evaluate(expression, context) {
  return vm.runInNewContext(expression.slice(3, -3)
    .replace(/steps\.([\w-]+)/g, 'steps["$1"]')
    .replace(/\.outputs\.([\w-]+)/g, '.outputs["$1"]'), context);
}

function enabled(name, {
  recovery = "", input = recovery, split = "true", dryRun = false, restored = "", attempt = 1,
  version = "skipped", commit = "", cancelled = false, release = true, refType = "branch", refresh = "",
} = {}) {
  const expression = steps.get(name).condition;
  if (!expression) return true;
  return evaluate(expression, {
    inputs: { dry_run: dryRun, versioned_ref: input, release },
    github: { run_attempt: attempt, ref_type: refType },
    cancelled: () => cancelled,
    steps: {
      recovery: { outputs: { ref: recovery, checkpoint: restored } },
      "dev-checkout": { outputs: { refresh } },
      "publish-mode": { outputs: { split } },
      version: { outcome: version, outputs: {} },
      "versioned-commit": { outputs: { commit } },
    },
  });
}

test("live split dev publish selects the latest branch before installing or versioning", () => {
  const check = "Check whether dev publish needs the branch tip";
  const checkout = "Check out latest branch for split dev publish";
  const sequence = ["Checkout code", check, checkout, "Install dependencies", "Detect publish mode", "Version packages"];
  assert.deepEqual([...steps.keys()].filter(name => sequence.includes(name)), sequence);
  assert.match(steps.get(checkout).block, /ref: \$\{\{ github\.ref \}\}/);

  assert.equal(enabled(check, { release: false }), true);
  for (const options of [{ release: true }, { dryRun: true }, { recovery: "v1.0.1" }, { refType: "tag" }]) {
    assert.equal(enabled(check, { release: false, ...options }), false);
  }
  assert.equal(enabled(checkout), false, "skipped check cannot refresh the branch");

  fixture(({ run, base, output }) => {
    for (const split of [true, false]) {
      const scripts = split ? { "artifactory-version": "lerna version" } : {};
      fs.writeFileSync(path.join(base, "package.json"), JSON.stringify({ scripts }));
      fs.writeFileSync(output, "");
      assert.equal(run(check).status, 0);
      const result = fs.readFileSync(output, "utf8").trim();
      assert.equal(result, `refresh=${split}`);
      assert.equal(enabled(checkout, { refresh: result.split("=")[1] }), split);
    }

    const detection = run("Detect publish mode", { REFRESHED_DEV_BRANCH: "true" });
    assert.equal(detection.status, 1, "do not fall back to legacy publishing if the refreshed branch lost split mode");
    assert.match(detection.stdout, /latest branch no longer defines artifactory-version/);
  });
});

function fixture(callback) {
  const base = fs.mkdtempSync(path.join(__dirname, ".publish-npm-"));
  const bin = path.join(base, "bin");
  fs.mkdirSync(bin);
  const log = path.join(base, "calls");
  const output = path.join(base, "output");
  const summary = path.join(base, "summary");
  fs.writeFileSync(output, "");
  fs.writeFileSync(summary, "");
  fs.writeFileSync(log, "");
  fs.writeFileSync(path.join(bin, "npm"), `#!${process.execPath}
const fs = require("node:fs");
const args = process.argv.slice(2);
fs.appendFileSync(process.env.CALL_LOG, JSON.stringify(args) + "\\n");
if (args.includes("artifactory-version") && process.env.NEXT_VERSION) {
  fs.writeFileSync("package.json", JSON.stringify({ version: process.env.NEXT_VERSION }));
}
if (args.includes("build")) {
  fs.writeFileSync("generated-version.txt", JSON.parse(fs.readFileSync("package.json")).version);
}
if (args.includes("artifactory-publish") && fs.existsSync("package.json")) {
  const version = JSON.parse(fs.readFileSync("package.json")).version;
  const generated = fs.readFileSync("generated-version.txt", "utf8");
  fs.appendFileSync(process.env.VERSION_LOG, JSON.stringify({ version, generated }) + "\\n");
}
if (args.includes(process.env.FAIL_SCRIPT)) process.exit(7);
`);
  fs.writeFileSync(path.join(bin, "git"), `#!/bin/bash
case "$1" in
  rev-parse) printf '%s\\n' "$VERSIONED_COMMIT" ;;
  fetch) ;;
  diff|ls-files|cat-file) ;;
  merge-base) [[ "$REMOTE_REACHABLE" == true ]] ;;
  ls-remote) printf '%s' "$REMOTE_REFS" ;;
esac
`);
  fs.chmodSync(path.join(bin, "npm"), 0o755);
  fs.chmodSync(path.join(bin, "git"), 0o755);
  const env = {
    ...process.env,
    PATH: `${bin}:${process.env.PATH}`,
    CALL_LOG: log,
    VERSION_LOG: path.join(base, "published-versions"),
    GITHUB_OUTPUT: output,
    GITHUB_STEP_SUMMARY: summary,
    RUNNER_TEMP: base,
    VERSIONED_COMMIT: "a".repeat(40),
    REMOTE_REFS: `${"a".repeat(40)}\trefs/heads/main\n`,
    REMOTE_REACHABLE: "true",
    PUBLISH_REGISTRY: "//registry.example/npm/",
  };
  const run = (name, values = {}) => spawnSync("bash", ["-e", "-o", "pipefail", "-c", steps.get(name).script], {
    cwd: base, env: { ...env, ...values }, encoding: "utf8",
  });
  try {
    callback({
      base, run, output, summary, env,
      calls: () => fs.readFileSync(log, "utf8").trim().split("\n").filter(Boolean).map(JSON.parse),
    });
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
}

test("checkpoint download needs no API permissions and runs only on non-dry retries", () => {
  const block = steps.get("Download version checkpoint").block;
  assert.match(block, /uses: actions\/download-artifact@/);
  assert.doesNotMatch(workflow, /actions: read/);
  assert.equal(enabled("Download version checkpoint", { attempt: 1 }), false);
  assert.equal(enabled("Download version checkpoint", { attempt: 2 }), true);
  assert.equal(enabled("Download version checkpoint", { attempt: 2, input: "v1.0.0" }), true);
  assert.equal(enabled("Download version checkpoint", { attempt: 2, dryRun: true }), false);
});

test("checkpoint upload and retry download use the same caller- and matrix-specific name", () => {
  const resolve = "Resolve version checkpoint name";
  const upload = steps.get("Save version checkpoint").block.match(/^          name: (.+)$/m)[1];
  const download = steps.get("Download version checkpoint").block.match(/^          pattern: (.+)$/m)[1];
  const target = steps.get(resolve).block.match(/^          PUBLISH_TARGET: (.+)$/m)[1];
  const defaultId = workflow.match(/^      checkpoint_id:\n(?:^        .+\n)*?^        default: "([^"]+)"$/m)[1];
  const order = [...steps.keys()];
  assert.ok(order.indexOf(resolve) < order.indexOf("Download version checkpoint"));
  assert.equal(enabled(resolve, { dryRun: true }), false);
  fixture(({ run, output }) => {
    function artifactName(id, release, attempt, expression) {
      fs.writeFileSync(output, "");
      const result = run(resolve, {
        CHECKPOINT_ID: id,
        PUBLISH_TARGET: evaluate(target, { inputs: { release } }),
      });
      assert.equal(result.status, 0, result.stderr);
      const name = fs.readFileSync(output, "utf8").match(/^name=(.+)$/m)[1];
      return evaluate(expression, {
        github: { job: "publish-npm-modules", run_attempt: attempt },
        steps: { "checkpoint-name": { outputs: { name } } },
        inputs: { checkpoint_id: id, release },
      });
    }

    const artifacts = new Map();
    for (const [index, id] of ["publish-alpha", "publish-beta", "other-alpha"].entries()) {
      const name = artifactName(id, true, 1, upload);
      assert.equal(artifacts.has(name), false);
      artifacts.set(name, index);
      assert.equal(artifacts.get(artifactName(id, true, 2, download)), index);
    }
    assert.equal(artifactName(defaultId, false, 1, upload), "npm-versioned-commit-publish-npm-modules-dev");
  });
});

test("checkpoint IDs cannot inject artifact glob characters", () => {
  fixture(({ run, output }) => {
    for (const id of ["", "publish-*", "publish-[ab]", "publish/alpha", "publish\nalpha"]) {
      const result = run("Resolve version checkpoint name", { CHECKPOINT_ID: id, PUBLISH_TARGET: "dev" });
      assert.equal(result.status, 1);
      assert.match(result.stdout, /::error::checkpoint_id/);
      assert.equal(fs.readFileSync(output, "utf8"), "");
    }
  });
});

for (const version of ["10.2.0", "patch", ""]) {
  test(`first split publish versions once and saves commit before failed publish (${version || "configured bump"})`, () => {
    fixture(({ run, calls, base, output, summary }) => {
      assert.equal(enabled("Version packages"), true);
      assert.equal(run("Version packages", { RELEASE_VERSION: version }).status, 0);
      assert.equal(enabled("Record versioned commit", { version: "success" }), true);
      assert.equal(run("Record versioned commit", { VERSION_OUTCOME: "success" }).status, 0);
      assert.equal(fs.readFileSync(path.join(base, "npm-version-checkpoint/commit"), "utf8"), "a".repeat(40) + "\n");
      assert.match(fs.readFileSync(output, "utf8"), /commit=a{40}/);
      assert.match(fs.readFileSync(summary, "utf8"), /a{40}/);
      assert.equal(enabled("Save version checkpoint", { commit: "a".repeat(40) }), true);
      assert.equal(run("Publish to registry", {
        SPLIT_PUBLISH: "true", RELEASE_VERSION: version, FAIL_SCRIPT: "artifactory-publish",
      }).status, 7);
      assert.deepEqual(calls(), [
        ["run", "artifactory-version", "--", ...(version ? [version] : []), "--force-publish"],
        ["run", "--if-present", "artifactory-publish", "--", "--registry", "https://registry.example/npm/", "--force-publish"],
      ]);
    });
  });
}

test("retry restores original SHA, skips explicit/configured versioning, and publishes original versions", () => {
  fixture(({ run, base, output, calls }) => {
    fs.mkdirSync(path.join(base, "npm-version-checkpoint"));
    fs.writeFileSync(path.join(base, "npm-version-checkpoint/commit"), "a".repeat(40) + "\n");
    assert.equal(run("Restore versioned ref", { VERSIONED_REF: "" }).status, 0);
    assert.match(fs.readFileSync(output, "utf8"), /ref=a{40}/);
    assert.match(fs.readFileSync(output, "utf8"), /checkpoint=true/);
    const retry = { attempt: 2, input: "", recovery: "a".repeat(40), restored: "true", commit: "a".repeat(40) };
    assert.equal(enabled("Version packages", retry), false);
    assert.equal(enabled("Record versioned commit", retry), true);
    assert.equal(enabled("Save version checkpoint", retry), false);
    assert.equal(run("Validate recovery mode", { SPLIT_PUBLISH: "true", RECOVERY_REF: retry.recovery }).status, 0);
    for (const version of ["10.2.0", "patch", ""]) {
      assert.equal(run("Publish to registry", { SPLIT_PUBLISH: "true", RELEASE_VERSION: version }).status, 0);
    }
    assert.ok(calls().every(call => call.includes("artifactory-publish") && !call.includes("patch") && !call.includes("10.2.0")));
    assert.match(steps.get("Checkout code").block, /ref: \$\{\{ steps\.recovery\.outputs\.ref \|\|/);
    const order = [...steps.keys()];
    assert.ok(order.indexOf("Checkout code") < order.indexOf("Install dependencies"));
    assert.ok(order.indexOf("Install dependencies") < order.indexOf("Build"));
  });
});

test("explicit recovery ref skips versioning and creates checkpoint for later retries", () => {
  fixture(({ run, output }) => {
    assert.equal(run("Restore versioned ref", { VERSIONED_REF: "v10.2.0" }).status, 0);
    assert.match(fs.readFileSync(output, "utf8"), /ref=v10\.2\.0/);
    assert.doesNotMatch(fs.readFileSync(output, "utf8"), /checkpoint=true/);
    assert.equal(enabled("Version packages", { recovery: "v10.2.0" }), false);
    assert.equal(enabled("Save version checkpoint", { recovery: "v10.2.0", commit: "a".repeat(40) }), true);
    assert.equal(run("Restore versioned ref", { VERSIONED_REF: "v10.2.0\nref=other" }).status, 1);
  });
});

test("initial publish and retry both build and publish the checkpointed version", () => {
  const sequence = ["Version packages", "Record versioned commit", "Save version checkpoint", "Build", "Publish to registry"];
  assert.deepEqual([...steps.keys()].filter(name => sequence.includes(name)), sequence);
  fixture(({ run, base, env }) => {
    fs.writeFileSync(path.join(base, "package.json"), JSON.stringify({ version: "1.0.0" }));
    assert.equal(run("Version packages", { RELEASE_VERSION: "patch", NEXT_VERSION: "1.0.1" }).status, 0);
    assert.equal(run("Record versioned commit", { VERSION_OUTCOME: "success" }).status, 0);
    const versionedManifest = fs.readFileSync(path.join(base, "package.json"), "utf8");
    assert.equal(run("Build").status, 0);
    assert.equal(run("Publish to registry", {
      SPLIT_PUBLISH: "true", RELEASE_VERSION: "patch", FAIL_SCRIPT: "artifactory-publish",
    }).status, 7);
    fs.writeFileSync(path.join(base, "package.json"), JSON.stringify({ version: "1.0.2" }));
    fs.unlinkSync(path.join(base, "generated-version.txt"));
    assert.equal(run("Restore versioned ref", { VERSIONED_REF: "" }).status, 0);
    const checkoutExpression = steps.get("Checkout code").block.match(/          ref: (.+)/)[1];
    for (const release of [false, true]) {
      const ref = evaluate(checkoutExpression, {
        steps: { recovery: { outputs: { ref: env.VERSIONED_COMMIT } } },
        inputs: { release },
        github: { ref_type: "branch", ref: "refs/heads/main" },
      });
      assert.equal(ref, env.VERSIONED_COMMIT);
    }
    // Simulate checkout using the manifest stored at the selected commit.
    fs.writeFileSync(path.join(base, "package.json"), versionedManifest);
    assert.equal(enabled("Version packages", { recovery: env.VERSIONED_COMMIT, attempt: 2 }), false);
    assert.equal(run("Build").status, 0);
    assert.equal(run("Publish to registry", { SPLIT_PUBLISH: "true", RELEASE_VERSION: "patch" }).status, 0);
    assert.deepEqual(fs.readFileSync(env.VERSION_LOG, "utf8").trim().split("\n").map(JSON.parse), [
      { version: "1.0.1", generated: "1.0.1" },
      { version: "1.0.1", generated: "1.0.1" },
    ]);
  });
});

test("retry without checkpoint versions normally; corrupt checkpoint fails; combined scripts reject recovery", () => {
  fixture(({ run, base, output }) => {
    assert.equal(run("Restore versioned ref", { VERSIONED_REF: "" }).status, 0);
    assert.match(fs.readFileSync(output, "utf8"), /^ref=$/m);
    assert.equal(enabled("Version packages", { attempt: 2 }), true);
    assert.equal(run("Validate recovery mode", { SPLIT_PUBLISH: "true", RECOVERY_REF: "" }).status, 0);
    fs.mkdirSync(path.join(base, "npm-version-checkpoint"));
    fs.writeFileSync(path.join(base, "npm-version-checkpoint/commit"), "not-a-commit\n");
    assert.equal(run("Restore versioned ref", { VERSIONED_REF: "" }).status, 1);
    assert.equal(run("Validate recovery mode", { SPLIT_PUBLISH: "false", RECOVERY_REF: "v10.2.0" }).status, 1);
  });
});

test("versioning that fails after pushing still records a checkpoint", () => {
  assert.equal(enabled("Record versioned commit", { version: "failure" }), true);
  assert.equal(enabled("Record versioned commit", { version: "failure", cancelled: true }), false);
  assert.equal(enabled("Record versioned commit", { version: "skipped" }), false);
  assert.equal(enabled("Save version checkpoint", { commit: "a".repeat(40) }), true);
  assert.equal(enabled("Save version checkpoint", { commit: "" }), false);
  assert.equal(enabled("Publish to registry"), true);
  const commit = "a".repeat(40);
  const failed = { VERSION_OUTCOME: "failure", VERSION_BASE: "b".repeat(40) };
  for (const remote of [{ REMOTE_REFS: `${commit}\trefs/heads/main\n` }, { REMOTE_REFS: `${commit}\trefs/tags/v1.0.1^{}\n` }]) {
    fixture(({ run, output, base }) => {
      assert.equal(run("Record versioned commit", { ...failed, ...remote }).status, 0);
      assert.match(fs.readFileSync(output, "utf8"), /commit=a{40}/);
      assert.equal(fs.readFileSync(path.join(base, "npm-version-checkpoint/commit"), "utf8"), commit + "\n");
    });
  }
  for (const values of [{ ...failed, REMOTE_REFS: "" }, { ...failed, VERSION_BASE: commit }]) {
    fixture(({ run, output }) => {
      assert.equal(run("Record versioned commit", values).status, values.VERSION_BASE === commit ? 0 : 1);
      assert.equal(fs.readFileSync(output, "utf8"), "");
    });
  }
});

function gitFixture(callback) {
  const base = fs.mkdtempSync(path.join(__dirname, ".publish-npm-git-"));
  const repo = path.join(base, "repo");
  const remote = path.join(base, "origin.git");
  const output = path.join(base, "output");
  const summary = path.join(base, "summary");
  fs.mkdirSync(repo);
  fs.writeFileSync(output, "");
  fs.writeFileSync(summary, "");
  function git(...args) {
    const result = spawnSync("git", args, { cwd: repo, encoding: "utf8" });
    assert.equal(result.status, 0, `git ${args.join(" ")}: ${result.stderr}`);
    return result.stdout.trim();
  }
  try {
    git("init", "--bare", remote);
    git("init");
    git("config", "user.name", "Test");
    git("config", "user.email", "test@example.invalid");
    git("remote", "add", "origin", remote);
    fs.writeFileSync(path.join(repo, "package.json"), '{"version":"1.0.0"}\n');
    git("add", "package.json");
    git("commit", "-m", "initial");
    git("push", "origin", "HEAD:refs/heads/main");
    const baseCommit = git("rev-parse", "HEAD");
    function record(values = {}) {
      fs.writeFileSync(output, "");
      return spawnSync("bash", ["-e", "-o", "pipefail", "-c", steps.get("Record versioned commit").script], {
        cwd: repo,
        encoding: "utf8",
        env: {
          ...process.env, RUNNER_TEMP: base, GITHUB_OUTPUT: output, GITHUB_STEP_SUMMARY: summary,
          VERSION_OUTCOME: "success", VERSION_BASE: baseCommit, ...values,
        },
      });
    }
    callback({ base, repo, git, record, output, baseCommit, remote });
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
}

test("uncommitted, staged, untracked, ignored and deleted manifests block checkpoints", () => {
  for (const change of ["modified", "staged", "untracked", "ignored", "deleted"]) {
    gitFixture(({ repo, git, record, output, base }) => {
      const manifest = path.join(repo, "package.json");
      if (change === "deleted") fs.unlinkSync(manifest);
      if (change === "modified" || change === "staged") {
        fs.writeFileSync(manifest, '{"version":"1.0.1"}\n');
        if (change === "staged") git("add", "package.json");
      }
      if (change === "untracked" || change === "ignored") {
        fs.mkdirSync(path.join(repo, "packages", "new"), { recursive: true });
        fs.writeFileSync(path.join(repo, "packages", "new", "package.json"), '{"version":"1.0.1"}\n');
        if (change === "ignored") fs.writeFileSync(path.join(repo, ".gitignore"), "packages/new/\n");
      }
      const result = record();
      assert.equal(result.status, 1, change);
      assert.match(result.stdout, /Package manifests must be committed/);
      assert.equal(fs.readFileSync(output, "utf8"), "");
      assert.equal(fs.existsSync(path.join(base, "npm-version-checkpoint", "commit")), false);
    });
  }
});

test("changed lockfiles and Lerna configuration block checkpoints", () => {
  for (const name of ["package-lock.json", "npm-shrinkwrap.json", "lerna.json"]) {
    gitFixture(({ repo, record }) => {
      fs.writeFileSync(path.join(repo, name), "{}\n");
      const result = record();
      assert.equal(result.status, 1, name);
      assert.match(result.stdout, /Package manifests must be committed/);
    });
  }
});

test("version checkpoint requires an origin-reachable commit, including for recovery", () => {
  gitFixture(({ repo, git, record, output, baseCommit }) => {
    fs.mkdirSync(path.join(repo, "node_modules", "dependency"), { recursive: true });
    fs.writeFileSync(path.join(repo, "node_modules", "dependency", "package.json"), "{}");
    assert.equal(record().status, 0);
    assert.match(fs.readFileSync(output, "utf8"), new RegExp(baseCommit));

    fs.writeFileSync(path.join(repo, "package.json"), '{"version":"1.0.1"}\n');
    git("add", "package.json");
    git("commit", "-m", "version");
    const versioned = git("rev-parse", "HEAD");
    for (const outcome of ["success", "failure", "skipped"]) {
      const result = record({ VERSION_OUTCOME: outcome });
      assert.equal(result.status, 1);
      assert.match(result.stdout, /not recoverable from a branch or tag on origin/);
      assert.equal(fs.readFileSync(output, "utf8"), "");
    }

    git("tag", "-a", "v1.0.1", "-m", "release");
    git("push", "origin", "refs/tags/v1.0.1");
    assert.equal(record().status, 0);
    assert.match(fs.readFileSync(output, "utf8"), new RegExp(versioned));
    assert.equal(record({ VERSION_OUTCOME: "failure" }).status, 0);

    git("push", "origin", ":refs/tags/v1.0.1");
    assert.equal(record().status, 1, "a stale local tag must not count");
    git("push", "origin", "HEAD:refs/heads/main");
    assert.equal(record({ VERSION_OUTCOME: "skipped" }).status, 0);

    fs.writeFileSync(path.join(repo, "other.txt"), "newer commit\n");
    git("add", "other.txt");
    git("commit", "-m", "advance branch");
    git("push", "origin", "HEAD:refs/heads/main");
    git("checkout", "--detach", versioned);
    assert.equal(record().status, 0, "an ancestor of an origin branch remains recoverable");

    git("remote", "set-url", "origin", path.join(repo, "missing-origin"));
    const result = record();
    assert.equal(result.status, 1);
    assert.match(result.stdout, /Cannot fetch origin/);
  });
});

test("legacy publishing preserves version arguments and retry behavior", () => {
  fixture(({ run, calls }) => {
    assert.equal(enabled("Version packages", { split: "false", attempt: 2 }), false);
    assert.equal(enabled("Record versioned commit", { split: "false", attempt: 2 }), false);
    assert.equal(run("Validate recovery mode", { SPLIT_PUBLISH: "false", RECOVERY_REF: "" }).status, 0);
    assert.equal(run("Publish to registry", { SPLIT_PUBLISH: "false", RELEASE_VERSION: "patch" }).status, 0);
    assert.deepEqual(calls()[0], [
      "run", "--if-present", "artifactory-publish", "--", "patch", "--registry", "https://registry.example/npm/", "--force-publish",
    ]);
  });
});

test("dry runs neither version nor publish nor write checkpoints", () => {
  for (const name of ["Download version checkpoint", "Version packages", "Record versioned commit", "Publish to registry"]) {
    assert.equal(enabled(name, { dryRun: true, attempt: 2, version: "skipped" }), false, name);
  }
});
