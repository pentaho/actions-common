"use strict";

// Exercise shared workflow scripts without a registry or Docker daemon.

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");
const { afterEach, beforeEach, describe, test } = require("node:test");

const TESTS_DIR = __dirname;
const ROOT = path.resolve(TESTS_DIR, "../../..");
const ACTIONS = path.join(ROOT, ".github/actions");
const SQL_FILES = [
  "create_jcr_postgresql.sql",
  "create_quartz_postgresql.sql",
  "create_repository_postgresql.sql",
  "pentaho_logging_postgresql.sql",
  "pentaho_mart_postgresql.sql",
];
const SKIPPED_SQL_FILES = [
  "migrate_repository.sql",
  "alter_script_postgresql_BISERVER-13674.sql",
  "pentaho_mart_drop_postgresql.sql",
];
const SERVER_IMAGE_DIGEST = "registry.example/server@sha256:" + "a".repeat(64);

// Fake executables log every call to STUB_LOG and simulate the tools the scripts use.
function stubMain() {
  const fs = require("node:fs");
  const path = require("node:path");

  const tool = path.basename(process.argv[1]);
  const args = process.argv.slice(2);
  const env = process.env;
  fs.appendFileSync(env.STUB_LOG, JSON.stringify({
    tool,
    args,
    version: env.MANUAL_BUILD_NUMBER ?? null,
    project: env.PLAYWRIGHT_PROJECT ?? null,
    context: env.MANUAL_SERVER_CONTEXT ?? null,
    env_file: env.PT_ENV_FILE ?? null,
    results_dir: env.PT_RESULTS_DIR ?? null,
    container: env.CONTAINER ?? null,
    dst: env.DST ?? null,
    src: env.SRC ?? null,
    pt_trigger: env.PT_TRIGGER ?? null,
    pt_variant: env.PT_TESTSET_VARIANT ?? null,
  }) + "\n");
  if ([tool, ...args.slice(0, 1)].join(" ") === env.FAIL_COMMAND) {
    const calls = fs.readFileSync(env.STUB_LOG, "utf8").trim().split("\n")
      .map(line => JSON.parse(line)).filter(call => call.tool === tool).length;
    if (!env.FAIL_ON_CALL || calls === Number(env.FAIL_ON_CALL)) {
      console.error("stub command failed");
      process.exit(7);
    }
  }
  if (tool === "curl" && args.at(-1).endsWith("/maven-metadata.xml")) {
    // STUB_METADATA maps a repository name to the versions its maven-metadata.xml lists.
    const [, versions] = Object.entries(JSON.parse(env.STUB_METADATA || "{}"))
      .find(([name]) => args.at(-1).includes(`/${name}/`)) ?? [];
    if (!versions) process.exit(22);
    console.log(`<metadata><versioning><versions>${versions.map(v => `<version>${v}</version>`).join("")}</versions></versioning></metadata>`);
  } else if (tool === "curl") {
    const output = args.indexOf("-o");
    if (output !== -1) {
      fs.writeFileSync(args[output + 1], args.at(-1));
    } else {
      console.log(JSON.stringify({ results: [{ "build.number": env.STUB_RESOLVED_VERSION }] }));
    }
  } else if (tool === "unzip") {
    const url = fs.readFileSync(args[1], "utf8");
    const folder = path.join(args[args.indexOf("-d") + 1], path.basename(url, ".zip"));
    fs.mkdirSync(folder, { recursive: true });
    fs.writeFileSync(path.join(folder, "plugin.xml"), url);
  } else if (tool === "jq") {
    console.log(JSON.parse(fs.readFileSync(0, "utf8")).results[0]["build.number"] ?? "null");
  } else if (tool === "docker") {
    if (args[0] === "image" && args[1] === "inspect") {
      console.log(env.IMAGE_REPO_DIGEST);
    } else if (args[0] === "create") {
      console.log("sql-container");
    } else if (args[0] === "cp") {
      if (args[1].endsWith("/context.xml")) {
        if (!env.CONTEXT_FIXTURE) {
          console.error("Could not find the file");
          process.exit(1);
        }
        fs.copyFileSync(env.CONTEXT_FIXTURE, args[2]);
      } else if (args[1].endsWith("/server.properties")) {
        if (!env.SERVER_PROPERTIES_FIXTURE) {
          console.error("Could not find the file");
          process.exit(1);
        }
        fs.copyFileSync(env.SERVER_PROPERTIES_FIXTURE, args[2]);
      } else {
        fs.cpSync(env.SQL_FIXTURE, args[2], { recursive: true });
      }
    } else if (args[0] === "logs") {
      console.log("service console output");
    }
  } else if (tool === "mvn" && !(args.length === 1 && args[0] === "--version") && !env.MVN_NO_STAGE) {
    const plugin = path.join(env.GITHUB_WORKSPACE, "pentaho-build/pentaho-solutions/system/example");
    fs.mkdirSync(plugin, { recursive: true });
    fs.writeFileSync(path.join(plugin, "plugin.xml"), "<plugin/>");
  } else {
    console.log(tool + " command output");
  }
}
const STUB = "#!" + process.execPath + "\n(" + stubMain.toString() + ")();\n";

function isDirectory(target) {
  try {
    return fs.statSync(target).isDirectory();
  } catch {
    return false;
  }
}

function indexOf(text, needle) {
  const index = text.indexOf(needle);
  assert.notEqual(index, -1, `Missing: ${needle}`);
  return index;
}

function hasItem(collection, item) {
  if (typeof collection === "string") {
    return collection.includes(item);
  }
  return collection.some(entry => JSON.stringify(entry) === JSON.stringify(item));
}

function assertIn(item, collection, message) {
  assert.ok(hasItem(collection, item), message ?? `Missing: ${JSON.stringify(item)}`);
}

function assertNotIn(item, collection, message) {
  assert.ok(!hasItem(collection, item), message ?? `Unexpected: ${JSON.stringify(item)}`);
}

function assertLess(actual, expected) {
  assert.ok(actual < expected, `${actual} is not less than ${expected}`);
}

function sortedNames(names) {
  return [...names].sort();
}

function pick(object, keys) {
  return Object.fromEntries(keys.map(key => [key, object[key]]));
}

function splitOnce(line, separator) {
  const index = line.indexOf(separator);
  assert.notEqual(index, -1, `Malformed output line: ${line}`);
  return [line.slice(0, index), line.slice(index + separator.length)];
}

// Returns the dedented `run: |` script of a single-step composite action.
function actionRunScript(name) {
  const lines = fs.readFileSync(path.join(ACTIONS, name, "action.yml"), "utf8").split("\n");
  const start = lines.findIndex(line => /^\s+run: \|\s*$/.test(line));
  assert.notEqual(start, -1, `No run block in ${name}`);
  assert.equal(lines.slice(start + 1).findIndex(line => /^\s+run:/.test(line)), -1, `${name} has several run blocks`);
  const keyIndent = lines[start].search(/\S/);
  const body = [];
  for (const line of lines.slice(start + 1)) {
    if (line.trim() !== "" && line.search(/\S/) <= keyIndent) {
      break;
    }
    body.push(line);
  }
  const indent = Math.min(...body.filter(line => line.trim()).map(line => line.search(/\S/)));
  return body.map(line => line.slice(indent)).join("\n");
}

function useWorkflowSed(workspace) {
  if (process.platform === "darwin") {
    // The workflow uses GNU sed; adapt its in-place flag for local macOS runs.
    fs.writeFileSync(path.join(workspace.bin, "sed"),
      '#!/bin/bash\nshift\nexec /usr/bin/sed -i "" "$@"\n', { mode: 0o755 });
  }
}

class Workspace {
  constructor() {
    // Fixture dirs live inside the tests folder, not the system temp dir.
    this.base = fs.realpathSync(fs.mkdtempSync(path.join(TESTS_DIR, ".workspace-")));
    this.bin = path.join(this.base, "bin");
    fs.mkdirSync(this.bin);
    for (const tool of ["docker", "mvn", "npm", "npx", "curl", "unzip"]) {
      const executable = path.join(this.bin, tool);
      fs.writeFileSync(executable, STUB);
      fs.chmodSync(executable, 0o755);
    }
    this.sql = path.join(this.base, "sql-image");
    fs.mkdirSync(this.sql);
    for (const name of [...SQL_FILES, ...SKIPPED_SQL_FILES]) {
      fs.writeFileSync(path.join(this.sql, name), "-- image SQL\n");
    }
    this.output = path.join(this.base, "output");
    this.summary = path.join(this.base, "summary");
    this.log = path.join(this.base, "commands.jsonl");
    this.env = {
      ...process.env,
      PATH: `${this.bin}${path.delimiter}${process.env.PATH}`,
      STUB_LOG: this.log,
      SQL_FIXTURE: this.sql,
      IMAGE_REPO_DIGEST: SERVER_IMAGE_DIGEST,
      GITHUB_WORKSPACE: this.base,
      GITHUB_OUTPUT: this.output,
      GITHUB_STEP_SUMMARY: this.summary,
      VERBOSE: "false",
    };
  }

  dispose() {
    fs.rmSync(this.base, { recursive: true, force: true });
  }

  // Runs a composite action's inline script with the shell flags GitHub uses for `shell: bash`.
  runAction(name, env = {}) {
    const script = path.join(this.base, `${name}.sh`);
    fs.writeFileSync(script, actionRunScript(name));
    const merged = { ...this.env, ...env };
    for (const [key, value] of Object.entries(merged)) {
      if (value === undefined) {
        delete merged[key];
      }
    }
    return spawnSync("bash", ["--noprofile", "--norc", "-eo", "pipefail", script], {
      cwd: this.base,
      env: merged,
      encoding: "utf8",
    });
  }

  runScript(relative, { success = true, ...env } = {}) {
    const script = path.join(ACTIONS, relative);
    const runner = path.extname(script) === ".cjs" ? process.execPath : "bash";
    const result = spawnSync(runner, [script], {
      cwd: this.base,
      env: { ...this.env, ...env },
      encoding: "utf8",
    });
    const text = result.stdout + result.stderr;
    if (success) {
      assert.equal(result.status, 0, text);
    } else {
      assert.notEqual(result.status, 0, text);
    }
    return text;
  }

  downloadPlugins(env = {}) {
    return this.runScript("download-plugin-artifacts/download.sh", {
      ARTIFACTS: "com/pentaho/plugin-one com/pentaho/plugin-two",
      ARTIFACT_DIR: path.join(this.base, "plugins folder"),
      ARTIFACTORY_URL: "https://registry.example/artifactory/",
      ACCESS_TOKEN: "test-download-token",
      VERSION: "11.0.0.4.338",
      REPOSITORY: "",
      ...env,
    });
  }

  outputs() {
    const values = {};
    const lines = fs.readFileSync(this.output, "utf8").split(/\r?\n/);
    if (lines.at(-1) === "") {
      lines.pop();
    }
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (line.includes("<<")) {
        const [key, delimiter] = splitOnce(line, "<<");
        const content = [];
        let terminated = false;
        for (i += 1; i < lines.length; i++) {
          if (lines[i] === delimiter) {
            terminated = true;
            break;
          }
          content.push(lines[i]);
        }
        assert.ok(terminated, `Unterminated output: ${key}`);
        values[key] = content.join("\n");
      } else {
        const [key, value] = splitOnce(line, "=");
        values[key] = value;
      }
    }
    return values;
  }

  commands(tool) {
    return fs.readFileSync(this.log, "utf8")
      .split("\n")
      .filter(line => line.trim() !== "")
      .map(line => JSON.parse(line))
      .filter(entry => entry.tool === tool);
  }

  extract({ image = "registry.example/server:11", ...env } = {}) {
    return this.runScript("pentaho-server-fixtures/extract-sql.sh", {
      SERVER_IMAGE: image,
      SQL_OUTPUT_DIR: path.join(this.base, "extracted"),
      PLUGIN_PATH: "/opt/server/pentaho-solutions/system/",
      ...env,
    });
  }

  stage(env = {}) {
    return this.runScript("pentaho-server-fixtures/stage-fixtures.sh", {
      VOLUME_DIR: path.join(this.base, "volume"),
      HOST_VOLUME_PATH: "/cache/owner/repo/123",
      SQL_SOURCE_DIR: this.sql,
      ...env,
    });
  }

  plugin(name) {
    const plugin = path.join(this.base, "volume/pentaho-solutions/system", name);
    fs.mkdirSync(plugin, { recursive: true });
    fs.writeFileSync(path.join(plugin, "plugin.xml"), "<plugin/>");
    return plugin;
  }

  report(tests) {
    const folder = path.join(this.base, "playwright-report/chrome");
    fs.mkdirSync(folder, { recursive: true });
    fs.writeFileSync(path.join(folder, "ctrf-report.json"), JSON.stringify({
      results: { summary: { tests: 99, failed: 99 }, tests },
    }));
  }

  version(value = "11.0.0.4.338") {
    const folder = path.join(this.base, "src/resources/.auth");
    fs.mkdirSync(folder, { recursive: true });
    fs.writeFileSync(path.join(folder, "server-version.json"), JSON.stringify({ version: value }));
  }

  pullRequestNotification(env = {}) {
    this.runScript("notify-slack/payload.sh", {
      SLACK_CHANNEL: "ci",
      WORKFLOW_NAME: "PR Workflow",
      FORMAT: "pull_request",
      PR_NUMBER: "42",
      PR_URL: "https://github.com/owner/repo/pull/42",
      BRANCH: "feature",
      EVENT_NAME: "pull_request",
      GITHUB_SERVER_URL: "https://github.com",
      GITHUB_REPOSITORY: "owner/repo",
      GITHUB_RUN_ID: "123",
      GITHUB_ACTOR: "tester",
      ...env,
    });
    const outputs = this.outputs();
    return [outputs.title, JSON.parse(outputs.json)];
  }

  checkReports(pattern) {
    fs.rmSync(this.output, { force: true });
    const text = this.runScript("playwright-test-summary/check-reports.cjs", {
      SEARCH_DIRECTORY: this.base,
      REPORT_PATH: pattern,
      GITHUB_ACTION_PATH: path.join(ACTIONS, "playwright-test-summary"),
    });
    return [this.outputs().found, text];
  }
}

// Runs a case inline. node:test's t.test() would also run the describe-level beforeEach/afterEach
// hooks per case, swapping the Workspace mid-test, so cases must not use it.
function subtest(name, run) {
  try {
    run();
  } catch (error) {
    error.message = `${name}: ${error.message}`;
    throw error;
  }
}

function walkFiles(dir) {
  const files = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...walkFiles(full));
    } else if (entry.isFile()) {
      files.push(full);
    }
  }
  return files.sort();
}

describe("WorkflowScripts", () => {
  let w;

  beforeEach(() => {
    w = new Workspace();
  });

  describe("PDI compatibility Failsafe report discovery", () => {
    let script;

    beforeEach(() => {
      const workflow = fs.readFileSync(path.join(ROOT, ".github/workflows/pdi-plugin-compatibility-test.yml"), "utf8");
      const step = workflow.slice(indexOf(workflow, "- name: Get failsafe report dir"),
        indexOf(workflow, "- name: Report to practitest"));
      const match = step.match(/run: \|\n((?: {10}.*\n)+)/);
      assert.ok(match, "Missing report discovery script");
      script = match[1].replace(/^ {10}/gm, "");
      assert.match(workflow, /if: \$\{\{ always\(\) && steps\.get-report-dir\.outcome == 'success' \}\}/);
    });

    function runDiscovery(plugin) {
      return spawnSync("bash", ["-eo", "pipefail", "-c", script], {
        cwd: w.base,
        env: { ...w.env, PLUGIN_DIRECTORY: plugin, GITHUB_ENV: w.output },
        encoding: "utf8",
      });
    }

    for (const [plugin, reportDir] of [
      ["python-executor/impl", "python-executor/impl/target/failsafe-reports"],
      ["projects", "projects/integration-test/target/failsafe-reports"],
      [".", "target/failsafe-reports"],
    ]) {
      test(`finds reports in ${reportDir}`, () => {
        const directory = path.join(w.base, reportDir);
        fs.mkdirSync(directory, { recursive: true });
        fs.writeFileSync(path.join(directory, "TEST-example.xml"), "<testsuite/>");
        const result = runDiscovery(plugin);
        assert.equal(result.status, 0, result.stderr);
        assert.equal(fs.readFileSync(w.output, "utf8"), `TEST_REPORT_DIR=${directory}\n`);
      });
    }

    test("fails explicitly when the selected module has no reports", () => {
      fs.mkdirSync(path.join(w.base, "empty"), { recursive: true });
      const unrelated = path.join(w.base, "other/target/failsafe-reports");
      fs.mkdirSync(unrelated, { recursive: true });
      fs.writeFileSync(path.join(unrelated, "TEST-other.xml"), "<testsuite/>");
      const result = runDiscovery("empty");
      assert.notEqual(result.status, 0);
      assert.match(result.stdout, /No Failsafe XML reports found under empty/);
      assert.equal(fs.existsSync(w.output), false);
    });
  });

  afterEach(() => {
    w.dispose();
  });

  test("test_sql_from_server_home_excludes_migrations", () => {
    w.extract({ REGISTRY_USERNAME: "user", REGISTRY_PASSWORD: "not-a-real-secret" });
    assert.deepEqual(sortedNames(fs.readdirSync(path.join(w.base, "extracted"))), sortedNames(SQL_FILES));
    const cp = w.commands("docker").filter(c => c.args[0] === "cp")[0];
    assert.equal(cp.args[1], "sql-container:/opt/server/data/postgresql/.");
    assertIn(["rm", "--force", "sql-container"], w.commands("docker").map(c => c.args));
    assert.ok(!fs.readFileSync(w.log, "utf8").includes("not-a-real-secret"));
  });

  test("test_sql_verbose_is_opt_in", () => {
    assert.ok(!w.extract().includes(SQL_FILES[0]));
    assert.ok(w.extract({ VERBOSE: "true" }).includes(SQL_FILES[0]));
  });

  test("test_sql_extraction_and_output_use_immutable_image", async t => {
    for (const image of ["registry.example/server", "registry.example/server:11", SERVER_IMAGE_DIGEST]) {
      subtest(`image=${image}`, () => {
        w.extract({ image });
        const commands = w.commands("docker").map(c => c.args);
        assertIn(["pull", "--quiet", image], commands);
        assert.deepEqual(commands.filter(c => c[0] === "create").at(-1), ["create", SERVER_IMAGE_DIGEST]);
        assert.equal(w.outputs().server_image, SERVER_IMAGE_DIGEST);
      });
    }
  });

  test("test_unavailable_image_digest_stops_before_extraction", () => {
    const text = w.extract({ success: false, FAIL_COMMAND: "docker image" });
    assert.ok(text.includes("::error::"));
    assertNotIn("create", w.commands("docker").map(c => c.args[0]));
    assert.ok(!fs.existsSync(w.output));
  });

  test("test_missing_or_invalid_image_digest_is_rejected", async t => {
    for (const digest of ["", "<no value>", "registry.example/server:latest",
      "sha256:" + "a".repeat(64), "registry.example/server@sha256:abc"]) {
      subtest(`digest=${digest}`, () => {
        assert.ok(w.extract({ success: false, IMAGE_REPO_DIGEST: digest }).includes("::error::"));
        assertNotIn("create", w.commands("docker").map(c => c.args[0]));
        assert.ok(!fs.existsSync(w.output));
      });
    }
  });

  test("test_image_digest_matches_requested_repository", () => {
    const other = "mirror.example/server@sha256:" + "b".repeat(64);
    w.extract({ IMAGE_REPO_DIGEST: `${other}\n${SERVER_IMAGE_DIGEST}` });
    assert.equal(w.outputs().server_image, SERVER_IMAGE_DIGEST);
    assertIn(["create", SERVER_IMAGE_DIGEST], w.commands("docker").map(c => c.args));
  });

  test("test_explicit_image_digest_is_preserved", () => {
    const explicit = "registry.example/server:11@sha256:" + "c".repeat(64);
    w.extract({ image: explicit, IMAGE_REPO_DIGEST: "mirror.example/server@sha256:" + "b".repeat(64) });
    assert.equal(w.outputs().server_image, explicit);
    assertNotIn(["image", "inspect"], w.commands("docker").map(c => c.args.slice(0, 2)));
  });

  test("test_invalid_explicit_image_digest_is_rejected", () => {
    assert.ok(w.extract({ success: false, image: "registry.example/server@sha256:abc" }).includes("::error::"));
    assertNotIn("create", w.commands("docker").map(c => c.args[0]));
  });

  test("test_docker_hub_aliases_match_short_digest", async t => {
    const hub = "pentaho/server@sha256:" + "d".repeat(64);
    for (const image of ["pentaho/server:11", "docker.io/pentaho/server:11", "index.docker.io/pentaho/server"]) {
      subtest(`image=${image}`, () => {
        w.extract({ image, IMAGE_REPO_DIGEST: hub });
        assert.equal(w.outputs().server_image, hub);
      });
    }
  });

  test("test_image_digest_from_other_repository_is_rejected", () => {
    const text = w.extract({ success: false, IMAGE_REPO_DIGEST: "mirror.example/server@sha256:" + "b".repeat(64) });
    assert.ok(text.includes("::error::"));
    assertNotIn("create", w.commands("docker").map(c => c.args[0]));
  });

  test("test_fixtures_pass_resolved_image_to_service", () => {
    const action = fs.readFileSync(path.join(ACTIONS, "pentaho-server-fixtures/action.yml"), "utf8");
    const workflow = fs.readFileSync(path.join(ROOT, ".github/workflows/integration-tests-npm.yml"), "utf8");
    assert.ok(action.includes("value: ${{ steps.sql.outputs.server_image }}"));
    assert.ok(workflow.includes("server_image: ${{ steps.fixtures.outputs.server_image }}"));
    assert.ok(workflow.includes("image: ${{ needs.setup.outputs.server_image }}"));
  });

  test("test_startup_logs_are_preserved_by_cleanup_before_emptying_volume", () => {
    const workflow = fs.readFileSync(path.join(ROOT, ".github/workflows/integration-tests-npm.yml"), "utf8");
    const cleanup = workflow.slice(indexOf(workflow, "\n  cleanup:"));
    const setup = workflow.slice(indexOf(workflow, "\n  setup:"), indexOf(workflow, "\n  tests:"));
    assert.ok(!setup.includes("startup-server-logs"));
    const preserve = indexOf(cleanup, "-startup-server-logs");
    assert.ok(cleanup.slice(0, preserve).includes("if: ${{ needs.tests.result == 'failure' }}"));
    assertLess(preserve, indexOf(cleanup, "name: Empty volume"));
  });

  test("test_missing_sql_fails_and_removes_container", () => {
    fs.rmSync(path.join(w.sql, SQL_FILES[0]));
    assert.ok(w.extract({ success: false }).includes("::error::"));
    assertIn(["rm", "--force", "sql-container"], w.commands("docker").map(c => c.args));
  });

  test("test_missing_optional_sql_is_skipped", () => {
    fs.rmSync(path.join(w.sql, "pentaho_mart_postgresql.sql"));
    w.extract();
    assert.deepEqual(
      sortedNames(fs.readdirSync(path.join(w.base, "extracted"))),
      sortedNames(SQL_FILES.filter(name => name !== "pentaho_mart_postgresql.sql")),
    );
  });

  test("test_failed_sql_copy_does_not_succeed", () => {
    assert.ok(w.extract({ success: false, FAIL_COMMAND: "docker cp" }).includes("not found"));
  });

  test("test_failed_registry_login_stops_before_pull", () => {
    w.extract({
      success: false,
      REGISTRY_USERNAME: "user",
      REGISTRY_PASSWORD: "test-token",
      FAIL_COMMAND: "docker login",
    });
    assertNotIn("pull", w.commands("docker").map(c => c.args[0]));
  });

  test("test_unqualified_images_do_not_trigger_registry_login", async t => {
    for (const image of ["pentaho-server", "pentaho-server:11", "pentaho.server",
      "pentaho-server@sha256:" + "a".repeat(64), "pentaho/pentaho-server:11"]) {
      subtest(`image=${image}`, () => {
        w.extract({
          image,
          REGISTRY_USERNAME: "user",
          REGISTRY_PASSWORD: "test-token",
          IMAGE_REPO_DIGEST: image.split("@")[0].split(":")[0] + "@sha256:" + "a".repeat(64),
          FAIL_COMMAND: "docker login",
        });
        const commands = w.commands("docker").map(c => c.args);
        assertNotIn("login", commands.map(c => c[0]));
        assertIn(["pull", "--quiet", image], commands);
      });
    }
  });

  test("test_qualified_images_log_in_to_registry_host", async t => {
    for (const registry of ["registry.example", "registry.example:5000", "localhost",
      "localhost:5000", "registry:5000"]) {
      subtest(`registry=${registry}`, () => {
        w.extract({
          image: `${registry}/pentaho-server:11`,
          IMAGE_REPO_DIGEST: `${registry}/pentaho-server@sha256:` + "a".repeat(64),
          REGISTRY_USERNAME: "user",
          REGISTRY_PASSWORD: "test-token",
        });
        const logins = w.commands("docker").map(c => c.args).filter(args => args[0] === "login");
        assert.deepEqual(logins.at(-1), ["login", registry, "--username", "user", "--password-stdin"]);
        assert.ok(!fs.readFileSync(w.log, "utf8").includes("test-token"));
      });
    }
  });

  test("test_plugin_mounts_match_scheduler_bind_mount_style", () => {
    w.plugin("pas-scheduler");
    w.plugin("scheduler-plugin");
    w.stage({
      REQUIRED_PLUGINS: "pas-scheduler,scheduler-plugin",
      PLUGIN_PATH: "/opt/server/pentaho-solutions/system/",
    });
    const output = w.outputs();
    assert.equal(output.plugins, "pas-scheduler,scheduler-plugin");
    assert.equal(output.mounts.split("--mount").length - 1, 3);
    assert.ok(output.mounts.includes("target=/opt/server/tomcat/logs"));
    assert.ok(output.mounts.includes("target=/opt/server/pentaho-solutions/system/scheduler-plugin"));
  });

  test("test_no_plugins_uses_bundled_plugins", () => {
    assert.ok(w.stage().includes("::warning::"));
    assert.equal(w.outputs().mounts.split("--mount").length - 1, 1);
  });

  test("test_missing_required_plugin_fails", () => {
    assert.ok(w.stage({ success: false, REQUIRED_PLUGINS: "missing" }).includes("Required plugin"));
  });

  test("test_any_staged_plugin_needs_descriptor", () => {
    const plugin = w.plugin("broken");
    fs.rmSync(path.join(plugin, "plugin.xml"));
    assert.ok(w.stage({ success: false }).includes("missing plugin.xml"));
  });

  test("test_invalid_plugin_name_fails", () => {
    w.plugin("bad,name");
    assert.ok(w.stage({ success: false }).includes("Invalid plugin"));
  });

  function contextFixture(jdbcHost) {
    const file = path.join(w.base, "context-fixture.xml");
    fs.writeFileSync(file, [
      "<Context>",
      `  <Resource name="jdbc/Hibernate" url="jdbc:postgresql://${jdbcHost}:5432/hibernate"/>`,
      `  <Resource name="jdbc/Quartz" url="jdbc:postgresql://${jdbcHost}/quartz"/>`,
      "  <Resource name=\"jdbc/SampleData\" url=\"jdbc:hsqldb:hsql://localhost/sampledata\"/>",
      "</Context>",
    ].join("\n"));
    return file;
  }

  function extractContext(env = {}) {
    return w.extract({
      SERVER_CONTEXT: "pentaho",
      CONTEXT_OUTPUT_DIR: path.join(w.base, "context"),
      ...env,
    });
  }

  test("test_context_localhost_datasources_point_at_db_host", async t => {
    for (const host of ["localhost", "127.0.0.1"]) {
      subtest(`host=${host}`, () => {
        extractContext({ CONTEXT_FIXTURE: contextFixture(host) });
        const cp = w.commands("docker").filter(c => c.args[0] === "cp" && c.args[1].endsWith("/context.xml")).at(-1);
        assert.equal(cp.args[1], "sql-container:/opt/server/tomcat/webapps/pentaho/META-INF/context.xml");
        const context = fs.readFileSync(path.join(w.base, "context/context.xml"), "utf8");
        assert.ok(context.includes("jdbc:postgresql://postgres:5432/hibernate"));
        assert.ok(context.includes("jdbc:postgresql://postgres/quartz"));
        assert.ok(context.includes("jdbc:hsqldb:hsql://localhost/sampledata"));
        assert.ok(!context.includes(`jdbc:postgresql://${host}`));
      });
    }
  });

  test("test_context_db_host_is_configurable", () => {
    extractContext({ CONTEXT_FIXTURE: contextFixture("localhost"), DB_HOST: "repository-db" });
    const context = fs.readFileSync(path.join(w.base, "context/context.xml"), "utf8");
    assert.ok(context.includes("jdbc:postgresql://repository-db:5432/hibernate"));
  });

  test("test_context_without_localhost_datasources_is_not_staged", () => {
    const text = extractContext({ CONTEXT_FIXTURE: contextFixture("${pg_host}") });
    assert.ok(text.includes("No localhost PostgreSQL datasources"));
    assert.ok(!fs.existsSync(path.join(w.base, "context/context.xml")));
  });

  test("test_missing_context_warns_and_clears_stale_output", () => {
    fs.mkdirSync(path.join(w.base, "context"), { recursive: true });
    fs.writeFileSync(path.join(w.base, "context/context.xml"), "stale");
    assert.ok(extractContext().includes("::warning::"));
    assert.ok(!fs.existsSync(path.join(w.base, "context/context.xml")));
    assert.equal(w.outputs().server_image, SERVER_IMAGE_DIGEST);
  });

  test("test_context_is_skipped_without_server_context", () => {
    w.extract({ CONTEXT_FIXTURE: contextFixture("localhost") });
    assert.equal(w.commands("docker").filter(c => c.args[0] === "cp").length, 1);
  });

  test("test_invalid_context_or_db_host_is_rejected", async t => {
    for (const env of [{ SERVER_CONTEXT: "../pentaho" }, { SERVER_CONTEXT: "a b" },
      { DB_HOST: "post#gres" }, { DB_HOST: "-postgres" }]) {
      subtest(`env=${JSON.stringify(env)}`, () => {
        assert.ok(extractContext({ success: false, ...env }).includes("::error::Invalid"));
        assert.ok(!fs.existsSync(w.log) || !w.commands("docker").some(c => c.args[0] === "pull"));
      });
    }
  });

  test("test_staged_context_is_mounted_read_only", () => {
    const source = contextFixture("postgres");
    w.stage({ SERVER_CONTEXT: "pentaho", CONTEXT_SOURCE_FILE: source, PLUGIN_PATH: "/opt/server/pentaho-solutions/system/" });
    const mounts = w.outputs().mounts;
    assert.equal(mounts.split("--mount").length - 1, 2);
    assert.ok(mounts.includes("--mount type=bind,source=/cache/owner/repo/123/tomcat/context.xml,"
      + "target=/opt/server/tomcat/webapps/pentaho/META-INF/context.xml,readonly"));
    assert.equal(fs.readFileSync(path.join(w.base, "volume/tomcat/context.xml"), "utf8"),
      fs.readFileSync(source, "utf8"));
  });

  test("test_missing_context_source_adds_no_mount", () => {
    fs.mkdirSync(path.join(w.base, "volume/tomcat"), { recursive: true });
    fs.writeFileSync(path.join(w.base, "volume/tomcat/context.xml"), "stale");
    w.stage({ SERVER_CONTEXT: "pentaho", CONTEXT_SOURCE_FILE: path.join(w.base, "missing.xml") });
    assert.equal(w.outputs().mounts.split("--mount").length - 1, 1);
    assert.ok(!fs.existsSync(path.join(w.base, "volume/tomcat/context.xml")));
  });

  test("test_invalid_context_name_fails_staging", () => {
    const text = w.stage({ success: false, SERVER_CONTEXT: "bad,name", CONTEXT_SOURCE_FILE: contextFixture("postgres") });
    assert.ok(text.includes("Invalid server context"));
  });

  function serverPropertiesFixture(url) {
    const file = path.join(w.base, "server-fixture.properties");
    fs.writeFileSync(file, [
      "# fully-qualified-server-url=http://commented:8080/pentaho/",
      `fully-qualified-server-url=${url}`,
      "locale-language=en",
    ].join("\n") + "\n");
    return file;
  }

  test("test_server_url_host_points_at_localhost", async t => {
    for (const [url, expected] of [
      ["http://pas:8080/sample/", "http://localhost:8080/sample/"],
      ["http\\://pas\\:8080/sample/", "http\\://localhost\\:8080/sample/"],
      ["https://server.example.com/pentaho/", "https://localhost/pentaho/"],
    ]) {
      subtest(`url=${url}`, () => {
        const text = extractContext({ SERVER_PROPERTIES_FIXTURE: serverPropertiesFixture(url) });
        const cp = w.commands("docker").filter(c => c.args[0] === "cp" && c.args[1].endsWith("/server.properties")).at(-1);
        assert.equal(cp.args[1], "sql-container:/opt/server/pentaho-solutions/system/server.properties");
        assert.ok(text.includes("at localhost"), text);
        const properties = fs.readFileSync(path.join(w.base, "context/server.properties"), "utf8");
        assert.ok(properties.includes(`\nfully-qualified-server-url=${expected}\n`), properties);
        assert.ok(properties.includes("# fully-qualified-server-url=http://commented:8080/pentaho/"));
        assert.ok(properties.includes("locale-language=en"));
      });
    }
  });

  test("test_localhost_server_url_is_not_staged", async t => {
    for (const url of ["http://localhost:8080/pentaho/", "http://127.0.0.1:8080/pentaho/"]) {
      subtest(`url=${url}`, () => {
        fs.mkdirSync(path.join(w.base, "context"), { recursive: true });
        fs.writeFileSync(path.join(w.base, "context/server.properties"), "stale");
        const text = extractContext({ SERVER_PROPERTIES_FIXTURE: serverPropertiesFixture(url) });
        assert.ok(text.includes("No non-localhost fully-qualified-server-url"), text);
        assert.ok(!fs.existsSync(path.join(w.base, "context/server.properties")));
      });
    }
  });

  test("test_missing_server_properties_warns", () => {
    const text = extractContext({ CONTEXT_FIXTURE: contextFixture("localhost") });
    assert.ok(text.includes("::warning::'/opt/server/pentaho-solutions/system/server.properties' not found"), text);
    assert.ok(!fs.existsSync(path.join(w.base, "context/server.properties")));
    assert.ok(fs.existsSync(path.join(w.base, "context/context.xml")));
  });

  test("test_staged_server_properties_is_mounted_read_only", () => {
    const source = serverPropertiesFixture("http://localhost:8080/sample/");
    w.stage({
      SERVER_CONTEXT: "sample",
      SERVER_PROPERTIES_SOURCE_FILE: source,
      PLUGIN_PATH: "/opt/server/pentaho-solutions/system/",
    });
    const mounts = w.outputs().mounts;
    assert.equal(mounts.split("--mount").length - 1, 2);
    assert.ok(mounts.includes("--mount type=bind,source=/cache/owner/repo/123/server/server.properties,"
      + "target=/opt/server/pentaho-solutions/system/server.properties,readonly"));
    assert.equal(fs.readFileSync(path.join(w.base, "volume/server/server.properties"), "utf8"),
      fs.readFileSync(source, "utf8"));
  });

  test("test_server_properties_without_server_context_adds_no_mount", () => {
    w.stage({ SERVER_PROPERTIES_SOURCE_FILE: serverPropertiesFixture("http://localhost:8080/sample/") });
    assert.equal(w.outputs().mounts.split("--mount").length - 1, 1);
    assert.ok(!fs.existsSync(path.join(w.base, "volume/server/server.properties")));
  });

  test("test_missing_server_properties_source_adds_no_mount", () => {
    fs.mkdirSync(path.join(w.base, "volume/server"), { recursive: true });
    fs.writeFileSync(path.join(w.base, "volume/server/server.properties"), "stale");
    w.stage({ SERVER_CONTEXT: "sample", SERVER_PROPERTIES_SOURCE_FILE: path.join(w.base, "missing.properties") });
    assert.equal(w.outputs().mounts.split("--mount").length - 1, 1);
    assert.ok(!fs.existsSync(path.join(w.base, "volume/server/server.properties")));
  });

  test("test_fixtures_receive_server_context", () => {
    const action = fs.readFileSync(path.join(ACTIONS, "pentaho-server-fixtures/action.yml"), "utf8");
    const workflow = fs.readFileSync(path.join(ROOT, ".github/workflows/integration-tests-npm.yml"), "utf8");
    const fixtures = workflow.slice(indexOf(workflow, "name: Stage Pentaho Server fixtures"), indexOf(workflow, "\n  tests:"));
    assert.ok(fixtures.includes("server_context: ${{ inputs.server_context }}"));
    assert.ok(fixtures.includes("db_host: postgres"));
    assert.ok(workflow.includes("\n      postgres:\n"));
    assert.ok(action.includes("SERVER_CONTEXT: ${{ inputs.server_context }}"));
    assert.ok(action.includes("CONTEXT_SOURCE_FILE: ${{ runner.temp }}/pentaho-server-context/context.xml"));
    assert.ok(action.includes("SERVER_PROPERTIES_SOURCE_FILE: ${{ runner.temp }}/pentaho-server-context/server.properties"));
    assert.ok(action.includes("CONTEXT_OUTPUT_DIR: ${{ runner.temp }}/pentaho-server-context"));
  });

  test("test_maven_flags_and_multiline_directives", async t => {
    for (const tests of ["true", "false"]) {
      subtest(`tests=${tests}`, () => {
        w.runScript("build-plugins/build.sh", {
          MAVEN_SETTINGS_FILE: "/settings file.xml",
          RUN_UNIT_TESTS: tests,
          MVN_DIRECTIVES: "-f app/pom.xml\n-pl assemblies/plugin -am",
        });
        const args = w.commands("mvn").at(-1).args;
        assertIn("/settings file.xml", args);
        assert.deepEqual(args.slice(-5), ["-f", "app/pom.xml", "-pl", "assemblies/plugin", "-am"]);
        assertIn(tests === "true" ? "-DskipTests=false" : "-DskipTests", args);
        if (tests === "true") {
          assertIn("-Dmaven.test.failure.ignore=false", args);
        } else {
          assertNotIn("-Dmaven.test.failure.ignore=false", args);
        }
        assertNotIn("-Dmaven-surefire-plugin.testFailureIgnore=false", args);
        assertIn(`-DbiserverHome=${w.base}/pentaho-build`, args);
      });
    }
  });

  test("test_build_failure_propagates", () => {
    w.runScript("build-plugins/build.sh", {
      success: false,
      MAVEN_SETTINGS_FILE: "/settings.xml",
      FAIL_COMMAND: "mvn -B",
    });
  });

  test("test_maven_quoted_arguments_are_not_shell_evaluated", () => {
    w.runScript("build-plugins/build.sh", {
      MAVEN_SETTINGS_FILE: "/settings.xml",
      MVN_DIRECTIVES: '-Dlabel="hello world" -Dliteral=$HOME',
    });
    const args = w.commands("mvn").at(-1).args;
    assertIn("-Dlabel=hello world", args);
    assertIn("-Dliteral=$HOME", args);
  });

  test("test_maven_invalid_quoting_fails_before_build", () => {
    w.runScript("build-plugins/build.sh", {
      success: false,
      MAVEN_SETTINGS_FILE: "/settings.xml",
      MVN_DIRECTIVES: '-Dlabel="unterminated',
    });
    assert.ok(!fs.existsSync(w.log));
  });

  test("test_build_verbose_is_opt_in", () => {
    w.runScript("build-plugins/build.sh", { MAVEN_SETTINGS_FILE: "/settings.xml" });
    assertNotIn(["--version"], w.commands("mvn").map(c => c.args));
    const text = w.runScript("build-plugins/build.sh", { MAVEN_SETTINGS_FILE: "/settings.xml", VERBOSE: "true" });
    assert.ok(text.includes("plugin.xml"));
    assertIn(["--version"], w.commands("mvn").map(c => c.args));
  });

  test("test_verbose_build_without_staging_leaves_it_to_post_build", () => {
    const text = w.runScript("build-plugins/build.sh", {
      MAVEN_SETTINGS_FILE: "/settings.xml",
      VERBOSE: "true",
      MVN_NO_STAGE: "1",
    });
    assert.ok(text.includes("No plugins staged by Maven"));
    assert.ok(!fs.existsSync(path.join(w.base, "pentaho-build")));
  });

  for (const [name, separator] of [
    ["comma", ","], ["space", " "], ["newline", "\n"], ["crlf", "\r\n"], ["mixed", ", \r\n\t"]
  ]) {
    test(`test_plugin_download_accepts_${name}_separated_maven_paths`, () => {
      w.downloadPlugins({ ARTIFACTS: `/com/pentaho/plugin-one/${separator}com/pentaho/plugin-two` });
      const downloads = w.commands("curl");
      const extractions = w.commands("unzip");
      assert.equal(downloads.length, 2);
      assert.equal(extractions.length, 2);
      for (const [index, artifact] of ["plugin-one", "plugin-two"].entries()) {
        const zip = downloads[index].args[4];
        const url = `https://registry.example/artifactory/pntprv-maven-dev/com/pentaho/${artifact}/11.0.0.4.338/${artifact}-11.0.0.4.338.zip`;
        assert.deepEqual(downloads[index].args,
          ["-LgfsS", "-H", "Authorization: Bearer test-download-token", "-o", zip, url]);
        assert.deepEqual(extractions[index].args, ["-qo", zip, "-d", path.join(w.base, "plugins folder")]);
        assert.equal(fs.readFileSync(path.join(w.base, "plugins folder", `${artifact}-11.0.0.4.338`, "plugin.xml"), "utf8"), url);
        assert.ok(!fs.existsSync(zip), "temporary download was not removed");
      }
      assert.deepEqual(w.outputs(), { version: "11.0.0.4.338" });
    });
  }

  test("test_plugin_download_uses_explicit_version_and_repository", () => {
    w.downloadPlugins({ VERSION: "12.0.1", REPOSITORY: "pntpub-maven-release", ARTIFACTORY_URL: "https://registry.example/artifactory" });
    assert.deepEqual(w.commands("curl").map(call => call.args.at(-1)), [
      "https://registry.example/artifactory/pntpub-maven-release/com/pentaho/plugin-one/12.0.1/plugin-one-12.0.1.zip",
      "https://registry.example/artifactory/pntpub-maven-release/com/pentaho/plugin-two/12.0.1/plugin-two-12.0.1.zip",
    ]);
    assert.deepEqual(w.outputs(), { version: "12.0.1" });
  });

  test("test_plugin_download_uses_resolved_latest_version", () => {
    fs.writeFileSync(path.join(w.bin, "jq"), STUB, { mode: 0o755 });
    const inputs = {
      build_name: "plugin-build", artifactory_url: "https://registry.example/artifactory",
      artifactory_user: "test-user", artifactory_password: "test-password",
    };
    const script = actionRunScript("get-latest-version")
      .replace(/\$\{\{ inputs\.([a-z_]+) \}\}/g, (_, name) => {
        assert.ok(Object.hasOwn(inputs, name), `unknown resolver input: ${name}`);
        return inputs[name];
      });
    const latestOutput = path.join(w.base, "latest-output");
    const resolution = spawnSync("bash", ["--noprofile", "--norc", "-eo", "pipefail", "-c", script], {
      cwd: w.base, encoding: "utf8",
      env: { ...w.env, GITHUB_OUTPUT: latestOutput, STUB_RESOLVED_VERSION: "12.0.2.456" },
    });
    assert.equal(resolution.status, 0, resolution.stdout + resolution.stderr);
    const version = fs.readFileSync(latestOutput, "utf8").trim().split("=")[1];
    assert.equal(version, "12.0.2.456");
    w.downloadPlugins({ VERSION: version });
    const urls = w.commands("curl").map(call => call.args.at(-1));
    assert.deepEqual(urls.slice(1), [
      "https://registry.example/artifactory/pntprv-maven-dev/com/pentaho/plugin-one/12.0.2.456/plugin-one-12.0.2.456.zip",
      "https://registry.example/artifactory/pntprv-maven-dev/com/pentaho/plugin-two/12.0.2.456/plugin-two-12.0.2.456.zip",
    ]);
    assert.deepEqual(w.outputs(), { version });
    const action = fs.readFileSync(path.join(ACTIONS, "download-plugin-artifacts/action.yml"), "utf8");
    assert.match(action, /if: \$\{\{ inputs\.version == '' \}\}/);
    assert.match(action, /uses: pentaho\/actions-common\/\.github\/actions\/get-latest-version@stable/);
    assert.match(action, /VERSION: \$\{\{ inputs\.version \|\| steps\.latest\.outputs\.version \}\}/);
    assert.match(action, /value: \$\{\{ steps\.download\.outputs\.version \}\}/);
    assert.match(action, /run: bash "\$GITHUB_ACTION_PATH\/download\.sh"/);
  });

  for (const tool of ["curl", "unzip"]) {
    for (const call of [1, 2]) {
      test(`test_plugin_download_${tool}_failure_on_artifact_${call}_does_not_publish_version`, () => {
        const text = w.downloadPlugins({
          success: false, FAIL_COMMAND: `${tool} ${tool === "curl" ? "-LgfsS" : "-qo"}`, FAIL_ON_CALL: String(call),
        });
        assert.match(text, /stub command failed/);
        assert.equal(w.commands("curl").length, call);
        assert.equal(w.commands("unzip").length, tool === "curl" ? call - 1 : call);
        assert.ok(!fs.existsSync(w.output), "failed download published a version output");
        for (const download of w.commands("curl")) {
          assert.ok(!fs.existsSync(download.args[4]), "failed download left a temporary archive");
        }
      });
    }
  }

  for (const version of ["", "null"]) {
    test(`test_plugin_download_rejects_${version || "empty"}_version_before_commands`, () => {
      assert.match(w.downloadPlugins({ success: false, VERSION: version }), /latest build version could not be resolved/);
      assert.ok(!fs.existsSync(w.log));
      assert.ok(!fs.existsSync(w.output));
    });
  }

  test("test_plugin_download_rejects_separator_only_artifact_list", () => {
    assert.match(w.downloadPlugins({ success: false, ARTIFACTS: ", \r\n\t," }), /No artifacts given/);
    assert.ok(!fs.existsSync(w.log));
    assert.ok(!fs.existsSync(w.output));
  });

  test("test_install_matches_scheduler_and_browser_selection", () => {
    w.runScript("install-playwright/install.sh", { PLAYWRIGHT_BROWSERS: "chromium firefox webkit chrome msedge" });
    assert.deepEqual(w.commands("npm")[0].args, ["install"]);
    assert.deepEqual(w.commands("npx")[0].args,
      ["playwright", "install", "--with-deps", "chromium", "firefox", "webkit", "chrome", "msedge"]);
  });

  test("test_empty_browsers_skips_install", () => {
    w.runScript("install-playwright/install.sh", { PLAYWRIGHT_BROWSERS: "" });
    assert.equal(w.commands("npx").length, 0);
  });

  test("test_install_failure_propagates", () => {
    w.runScript("install-playwright/install.sh", { success: false, FAIL_COMMAND: "npm install" });
    assert.equal(w.commands("npx").length, 0);
  });

  test("test_test_args_and_failure_propagation", () => {
    w.runScript("run-playwright/run.sh", { TEST_SCRIPT: "test", TEST_ARGS: "--project=chrome --workers=1" });
    assert.deepEqual(w.commands("npm").at(-1).args, ["run", "test", "--", "--project=chrome", "--workers=1"]);
    w.runScript("run-playwright/run.sh", { success: false, TEST_SCRIPT: "test", FAIL_COMMAND: "npm run" });
  });

  test("test_multiline_test_args_are_all_passed", () => {
    w.runScript("run-playwright/run.sh", {
      TEST_SCRIPT: "test",
      TEST_ARGS: "--project=chrome\n--workers=1\r\n  --retries=2\n",
    });
    assert.deepEqual(w.commands("npm").at(-1).args,
      ["run", "test", "--", "--project=chrome", "--workers=1", "--retries=2"]);
    w.runScript("run-playwright/run.sh", { TEST_SCRIPT: "test", TEST_ARGS: "\n\n" });
    assert.deepEqual(w.commands("npm").at(-1).args, ["run", "test"]);
  });

  test("test_custom_locales_forward_container_and_target_with_default_source", () => {
    const result = w.runAction("apply-custom-locales", {
      CONTAINER: "pba-container",
      DST: "/server/system",
      SOURCE_DIR: "",
      SRC: undefined,
    });
    assert.equal(result.status, 0, result.stdout + result.stderr);
    const [call] = w.commands("npm");
    assert.deepEqual(call.args, ["exec", "--no", "--", "copy-custom-locales"]);
    assert.deepEqual(pick(call, ["container", "dst", "src"]),
      { container: "pba-container", dst: "/server/system", src: null });
    assert.equal(w.commands("npm").length, 1);
  });

  test("test_custom_locales_source_override_sets_src", () => {
    const result = w.runAction("apply-custom-locales", {
      CONTAINER: "pba-container",
      DST: "/server/system",
      SOURCE_DIR: "custom/locales dir",
      SRC: undefined,
    });
    assert.equal(result.status, 0, result.stdout + result.stderr);
    assert.deepEqual(pick(w.commands("npm")[0], ["container", "dst", "src"]),
      { container: "pba-container", dst: "/server/system", src: "custom/locales dir" });
  });

  test("test_custom_locales_failure_propagates", () => {
    const result = w.runAction("apply-custom-locales", {
      CONTAINER: "pba-container",
      DST: "/server/system",
      SOURCE_DIR: "",
      FAIL_COMMAND: "npm exec",
    });
    assert.equal(result.status, 7, result.stdout + result.stderr);
    assert.ok(result.stderr.includes("stub command failed"));
  });

  test("test_custom_locales_run_only_when_enabled_between_install_and_tests", () => {
    const workflow = fs.readFileSync(path.join(ROOT, ".github/workflows/integration-tests-npm.yml"), "utf8");
    assert.match(workflow, /apply_custom_locales:\s+type: boolean\s+required: false\s+default: false/);
    const install = indexOf(workflow, "- name: Install Playwright dependencies");
    const locales = indexOf(workflow, "- name: Apply custom locale overrides");
    const run = indexOf(workflow, "- name: Run Playwright tests");
    assertLess(install, locales);
    assertLess(locales, run);
    const step = workflow.slice(locales, run);
    assert.match(step, /^\s+if: \$\{\{ inputs\.apply_custom_locales \}\}$/m);
    assert.ok(step.includes("uses: pentaho/actions-common/.github/actions/apply-custom-locales@stable"));
    assert.ok(step.includes("container: ${{ job.services.pba.id }}"));
    assert.ok(step.includes("working_directory: ${{ inputs.working_directory }}"));
    assert.equal(workflow.split("apply-custom-locales@").length, 2, "locale action must run once");
    const action = fs.readFileSync(path.join(ACTIONS, "apply-custom-locales/action.yml"), "utf8");
    assert.match(action, /DST: \$\{\{ inputs\.target_dir \}\}/);
    assert.match(action, /CONTAINER: \$\{\{ inputs\.container \}\}/);
    assert.match(action, /SOURCE_DIR: \$\{\{ inputs\.source_dir \}\}/);
  });

  test("test_installation_has_a_separate_timeout_without_duplicate_install", () => {
    const workflow = fs.readFileSync(path.join(ROOT, ".github/workflows/integration-tests-npm.yml"), "utf8");
    assert.ok(workflow.includes("timeout-minutes: ${{ inputs.playwright_install_timeout_minutes }}"));
    assert.match(workflow,
      /playwright_install_timeout_minutes:\s+type: number\s+required: false\s+default: 10/);
    assert.ok(workflow.includes("install_dependencies: false"));
    assertLess(indexOf(workflow, "- name: Install Playwright dependencies"),
      indexOf(workflow, "- name: Run Playwright tests"));
    const action = fs.readFileSync(path.join(ACTIONS, "run-playwright/action.yml"), "utf8");
    assert.ok(action.includes("inputs.install_dependencies == 'true'"));
    assert.ok(action.includes("uses: pentaho/actions-common/.github/actions/install-playwright@stable"));
  });

  test("test_summary_uses_per_test_statuses_and_excludes_setup", () => {
    w.report([
      { status: "passed", suite: "setup > auth" },
      { status: "passed", suite: "chrome > expected failure" },
      { status: "failed", suite: "chrome > broken" },
      { status: "pending", suite: "firefox > pending" },
      { status: "passed", suite: "firefox > works" },
    ]);
    w.version();
    w.runScript("playwright-test-summary/summarize.cjs", { SEARCH_DIRECTORY: w.base });
    assert.deepEqual(pick(w.outputs(), ["total", "passed", "failed", "skipped"]),
      { total: "4", passed: "2", failed: "1", skipped: "1" });
    assert.equal(w.outputs().server_version, "11.0.0.4-338");
    assert.ok(w.outputs().summary.includes("chrome: 2 total"));
    assert.ok(w.outputs().summary.includes("firefox: 2 total"));
  });

  test("test_summary_accepts_array_suites", () => {
    w.report([
      { status: "passed", suite: ["setup", "auth"] },
      { status: "passed", suite: ["chrome", "plugin tests"] },
      { status: "failed", suite: ["firefox", "plugin tests"] },
      { status: "passed", suite: [] },
      { status: "passed" },
    ]);
    w.version();
    w.runScript("playwright-test-summary/summarize.cjs", { SEARCH_DIRECTORY: w.base });
    const outputs = w.outputs();
    assert.deepEqual(pick(outputs, ["total", "passed", "failed", "skipped"]),
      { total: "4", passed: "3", failed: "1", skipped: "0" });
    assert.equal(outputs.server_version, "11.0.0.4-338");
    assert.equal(outputs.ctrf_found, "true");
    for (const line of ["chrome: 1 total", "firefox: 1 total", "Tests: 2 total"]) {
      assert.ok(outputs.summary.includes(line), `Missing: ${line}`);
    }
  });

  test("test_summary_prefers_explicit_browser_and_excludes_setup_by_project", () => {
    w.report([
      { status: "passed", suite: "setup > auth", browser: "chromium" },
      { status: "passed", suite: "Login > works", browser: "chromium" },
      { status: "failed", suite: "Login > broken", browser: "firefox" },
      { status: "passed", suite: ["Login", "works"], browser: "firefox" },
    ]);
    w.runScript("playwright-test-summary/summarize.cjs", { SEARCH_DIRECTORY: w.base });
    const summary = w.outputs().summary;
    assert.equal(w.outputs().total, "3");
    assert.ok(summary.includes("chromium: 1 total"));
    assert.ok(summary.includes("firefox: 2 total, ✅ 1 passed, ❌ 1 failed"));
    assert.ok(!summary.includes("Login"));
  });

  test("test_multiline_summary_preserves_browser_names_and_line_breaks", () => {
    w.report([
      { status: "passed", suite: "chrome > works" },
      { status: "failed", suite: "firefox > broken" },
    ]);
    w.runScript("playwright-test-summary/summarize.cjs", { SEARCH_DIRECTORY: w.base, SUMMARY_FORMAT: "multiline" });
    assert.equal(w.outputs().summary,
      "Chrome: 1 total, ✅ 1 passed, ❌ 0 failed, ⏭️ 0 skipped\n" +
      "Firefox: 1 total, ✅ 0 passed, ❌ 1 failed, ⏭️ 0 skipped");
  });

  test("test_summary_groups_by_module_folder", () => {
    for (const [module, suite, status] of [
      ["browse-files", "chrome > a", "passed"],
      ["browse-files", "chrome > b", "failed"],
      ["browse-files", "setup > auth", "passed"],
      ["home", "chrome > c", "pending"],
    ]) {
      const folder = path.join(w.base, module, "automation/playwright-report");
      fs.mkdirSync(folder, { recursive: true });
      const file = path.join(folder, "ctrf-report.json");
      const tests = fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, "utf8")).results.tests : [];
      fs.writeFileSync(file, JSON.stringify({ results: { tests: [...tests, { status, suite }] } }));
    }
    w.runScript("playwright-test-summary/summarize.cjs", {
      SEARCH_DIRECTORY: w.base, SUMMARY_FORMAT: "multiline", SUMMARY_GROUP_BY: "module",
    });
    assert.equal(w.outputs().summary,
      "Browse Files - Chrome: 2 total, ✅ 1 passed, ❌ 1 failed, ⏭️ 0 skipped\n" +
      "Home - Chrome: 1 total, ✅ 0 passed, ❌ 0 failed, ⏭️ 1 skipped");
    const text = w.runScript("playwright-test-summary/summarize.cjs", {
      success: false, SEARCH_DIRECTORY: w.base, SUMMARY_GROUP_BY: "suite",
    });
    assert.ok(text.includes("Unsupported summary grouping: suite"), text);
  });

  test("test_summary_lists_missing_module_and_browser_reports", () => {
    for (const [module, suite] of [
      ["core", "chrome > a"],
      ["core", "firefox > b"],
      ["home", "chrome > c"],
    ]) {
      const folder = path.join(w.base, module, "automation/playwright-report");
      fs.mkdirSync(folder, { recursive: true });
      const file = path.join(folder, "ctrf-report.json");
      const tests = fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, "utf8")).results.tests : [];
      fs.writeFileSync(file, JSON.stringify({ results: { tests: [...tests, { status: "passed", suite }] } }));
    }
    w.runScript("playwright-test-summary/summarize.cjs", {
      SEARCH_DIRECTORY: w.base, SUMMARY_FORMAT: "multiline", SUMMARY_GROUP_BY: "module",
      EXPECTED_MODULES: "core, home browse-files",
    });
    const outputs = w.outputs();
    assert.equal(outputs.missing, "2");
    assert.deepEqual(outputs.summary.split("\n").slice(3), [
      "Browse Files: ⚠️ missing report",
      "Home - Firefox: ⚠️ missing report",
    ]);
    assert.ok(fs.readFileSync(w.summary, "utf8").includes("Browse Files: ⚠️ missing report"));
    const text = w.runScript("playwright-test-summary/summarize.cjs", {
      success: false, SEARCH_DIRECTORY: w.base, EXPECTED_MODULES: "core",
    });
    assert.ok(text.includes("Expected modules require module grouping"), text);
  });

  test("test_summary_counts_flaky_tests_only_when_present", () => {
    w.report([
      { status: "passed", suite: "chrome > a", flaky: true },
      { status: "passed", suite: "chrome > b" },
      { status: "failed", suite: "firefox > c", flaky: true },
    ]);
    w.runScript("playwright-test-summary/summarize.cjs", { SEARCH_DIRECTORY: w.base });
    assert.equal(w.outputs().summary,
      "chrome: 2 total, ✅ 2 passed, ❌ 0 failed, ⏭️ 0 skipped, 🔁 1 flaky; " +
      "firefox: 1 total, ✅ 0 passed, ❌ 1 failed, ⏭️ 0 skipped");
    assert.equal(w.outputs().flaky, "1");
  });

  test("test_summary_tracks_modules_of_playwright_json_fallback", () => {
    for (const [module, projectName] of [["core", "chrome"], ["home", "chrome"], ["home", "firefox"]]) {
      const folder = path.join(w.base, module, "automation/playwright-report", projectName);
      fs.mkdirSync(folder, { recursive: true });
      fs.writeFileSync(path.join(folder, "results.json"), JSON.stringify({
        suites: [{ specs: [{ tests: [{ projectName, status: "expected" }] }] }],
      }));
    }
    w.runScript("playwright-test-summary/summarize.cjs", {
      SEARCH_DIRECTORY: w.base, SUMMARY_GROUP_BY: "module", EXPECTED_MODULES: "core home",
    });
    assert.equal(w.outputs().summary, [
      "Core - Chrome: 1 total, ✅ 1 passed, ❌ 0 failed, ⏭️ 0 skipped",
      "Home - Chrome: 1 total, ✅ 1 passed, ❌ 0 failed, ⏭️ 0 skipped",
      "Home - Firefox: 1 total, ✅ 1 passed, ❌ 0 failed, ⏭️ 0 skipped",
      "Core - Firefox: ⚠️ missing report",
    ].join("; "));
    assert.equal(w.outputs().missing, "1");
  });

  test("test_summary_uses_playwright_json_for_modules_without_ctrf", () => {
    const ctrfFolder = path.join(w.base, "core/automation/test-results");
    fs.mkdirSync(ctrfFolder, { recursive: true });
    fs.writeFileSync(path.join(ctrfFolder, "ctrf-report.json"), JSON.stringify({
      results: { tests: [{ status: "passed", suite: "chrome > a.spec.ts > a", browser: "chromium" }] },
    }));
    for (const module of ["core", "home"]) {
      const folder = path.join(w.base, module, "automation/playwright-report");
      fs.mkdirSync(folder, { recursive: true });
      fs.writeFileSync(path.join(folder, "results.json"), JSON.stringify({
        suites: [{ specs: [{ tests: [{ projectName: "chrome", status: "flaky" }] }] }],
      }));
    }
    w.runScript("playwright-test-summary/summarize.cjs", {
      SEARCH_DIRECTORY: w.base, SUMMARY_GROUP_BY: "module", EXPECTED_MODULES: "core home",
    });
    assert.equal(w.outputs().summary, [
      "Core - Chrome: 1 total, ✅ 1 passed, ❌ 0 failed, ⏭️ 0 skipped",
      "Home - Chrome: 1 total, ✅ 1 passed, ❌ 0 failed, ⏭️ 0 skipped, 🔁 1 flaky",
    ].join("; "));
    assert.deepEqual(pick(w.outputs(), ["total", "flaky", "missing"]), { total: "2", flaky: "1", missing: "0" });
  });

  test("test_summary_lists_expected_modules_without_results", () => {
    w.runScript("playwright-test-summary/summarize.cjs", {
      SEARCH_DIRECTORY: w.base, SUMMARY_GROUP_BY: "module", EXPECTED_MODULES: "core",
    });
    assert.equal(w.outputs().summary, "Tests: no results found; Core: ⚠️ missing report");
    assert.equal(w.outputs().missing, "1");
  });

  test("test_report_template_defaults_and_override", () => {
    w.report([]);
    const env = { SEARCH_DIRECTORY: w.base, GITHUB_ACTION_PATH: path.join(ACTIONS, "playwright-test-summary") };
    w.runScript("playwright-test-summary/check-reports.cjs", env);
    assert.equal(w.outputs().template_path, path.join(ACTIONS, "playwright-test-summary/custom-report.hbs"));
    fs.writeFileSync(path.join(w.base, "custom.hbs"), "{{ctrf.summary.tests}}");
    w.runScript("playwright-test-summary/check-reports.cjs", { ...env, REPORT_TEMPLATE_PATH: "custom.hbs" });
    assert.equal(w.outputs().template_path, path.join(w.base, "custom.hbs"));
    const text = w.runScript("playwright-test-summary/check-reports.cjs", {
      success: false,
      ...env,
      REPORT_TEMPLATE_PATH: "missing.hbs",
    });
    assert.ok(text.includes("::error::"));
    assert.ok(text.includes("missing.hbs"));
  });

  test("test_report_glob_and_empty_guard_preserve_paths_with_spaces", () => {
    const folder = path.join(w.base, "custom reports");
    fs.mkdirSync(folder);
    fs.writeFileSync(path.join(folder, "results.json"), "{}");
    const env = {
      SEARCH_DIRECTORY: w.base,
      GITHUB_ACTION_PATH: path.join(ACTIONS, "playwright-test-summary"),
    };
    w.runScript("playwright-test-summary/check-reports.cjs", { ...env, REPORT_PATH: "custom reports/*.json" });
    assert.equal(w.outputs().found, "true");
    assert.equal(w.outputs().report_path, path.join(folder, "*.json"));
    const text = w.runScript("playwright-test-summary/check-reports.cjs", { ...env, REPORT_PATH: "missing/*.json" });
    assert.equal(w.outputs().found, "false");
    assert.ok(text.includes("Skipping CTRF report publishing"));
  });

  test("test_report_glob_uses_reporter_semantics", async t => {
    for (const browser of ["chrome", "firefox", ".hidden"]) {
      const folder = path.join(w.base, "playwright-report", browser);
      fs.mkdirSync(folder, { recursive: true });
      fs.writeFileSync(path.join(folder, "ctrf-report.json"), "{}");
    }
    fs.mkdirSync(path.join(w.base, "only-dir.json"));
    for (const [pattern, found] of [
      ["playwright-report/{chrome,firefox}/ctrf-report.json", "true"],
      ["playwright-report/+(chrome|firefox)/ctrf-report.json", "true"],
      ["playwright-report/!(chrome)/ctrf-report.json", "true"],
      ["playwright-report/{edge,safari}/ctrf-report.json", "false"],
      ["playwright-report/.hid*/missing.json", "false"],
      ["only-dir.json", "false"],
    ]) {
      subtest(`pattern=${pattern}`, () => {
        assert.equal(w.checkReports(pattern)[0], found);
      });
    }
    fs.rmSync(path.join(w.base, "playwright-report/chrome/ctrf-report.json"));
    fs.rmSync(path.join(w.base, "playwright-report/firefox/ctrf-report.json"));
    // Like the reporter, wildcards do not match dot folders.
    assert.equal(w.checkReports("playwright-report/*/ctrf-report.json")[0], "false");
  });

  test("test_report_glob_matches_reporter_glob_package", {
    skip: isDirectory(path.join(TESTS_DIR, "node_modules/glob")) ? false
      : "npm ci --prefix .github/scripts/tests installs the reporter's glob package",
  }, () => {
    // ctrf-io/github-test-reporter v1 resolves report-path with glob.sync from glob@14.
    for (const name of ["playwright-report/chrome/ctrf-report.json", "playwright-report/firefox/ctrf-report.json",
      "playwright-report/.hidden/ctrf-report.json", "a/b/ctrf-report.json",
      "custom reports/r.json", ".dot.json"]) {
      fs.mkdirSync(path.dirname(path.join(w.base, name)), { recursive: true });
      fs.writeFileSync(path.join(w.base, name), "{}");
    }
    const patterns = ["playwright-report/{chrome,firefox}/ctrf-report.json", "**/ctrf-report.json",
      "playwright-report/*/ctrf-report.json", "*.json", "custom reports/*.json",
      "playwright-report/+(chrome|firefox)/*.json", "playwright-report/[cf]*/ctrf-report.json",
      "playwright-report/!(chrome)/*.json"];
    const script = "const fs=require('fs');const {glob}=require('glob');" +
      "const [root,...ps]=process.argv.slice(1);" +
      "for(const p of ps){const a=glob.sync(root+'/'+p).sort(),b=fs.globSync(root+'/'+p).sort();" +
      "if(JSON.stringify(a)!==JSON.stringify(b)){console.log(p,a,b);process.exitCode=1}}";
    const result = spawnSync(process.execPath, ["-e", script, w.base, ...patterns], {
      cwd: path.join(ROOT, ".github/scripts/tests"),
      encoding: "utf8",
    });
    assert.equal(result.status, 0, result.stdout + result.stderr);
  });

  test("test_report_guide_and_fork_link", () => {
    w.runScript("playwright-test-summary/summarize.cjs", { SEARCH_DIRECTORY: w.base });
    const summary = fs.readFileSync(w.summary, "utf8");
    assert.ok(summary.includes("npx playwright show-report path/to/playwright-report"));
    assert.ok(summary.includes("npx playwright show-trace"));
    assert.ok(summary.includes("retained trace file"));
    assert.ok(!summary.includes("test-results"));
    fs.writeFileSync(path.join(w.base, "guide.md"), "Inspect traces");
    w.runScript("playwright-test-summary/summarize.cjs", {
      SEARCH_DIRECTORY: w.base,
      REPORT_GUIDE_PATH: "guide.md",
      GUIDE_REPOSITORY: "fork/project",
      GUIDE_REF: "feature/report",
    });
    assert.ok(fs.readFileSync(w.summary, "utf8")
      .includes("https://github.com/fork/project/blob/feature%2Freport/guide.md"));
    const text = w.runScript("playwright-test-summary/summarize.cjs", {
      success: false,
      SEARCH_DIRECTORY: w.base,
      REPORT_GUIDE_PATH: "missing.md",
    });
    assert.ok(text.includes("::error::"));
  });

  test("test_custom_report_is_wired_through_workflow", () => {
    const action = fs.readFileSync(path.join(ACTIONS, "playwright-test-summary/action.yml"), "utf8");
    assert.ok(action.includes("template-path: ${{ steps.report-files.outputs.template_path }}"));
    assert.ok(action.includes("report-path: ${{ steps.report-files.outputs.report_path }}"));
    assert.ok(action.includes("steps.report-files.outputs.found == 'true'"));
    assert.ok(action.includes("custom-report: true"));
    assert.ok(action.includes("fetch-previous-results: true"));
    assert.ok(action.includes("upload-artifact: true"));
    assert.ok(action.includes("artifact-name: ${{ inputs.artifact_name }}"));
    assert.ok(action.includes("GITHUB_TOKEN: ${{ github.token }}"));
    assert.match(action, /artifact_name:\s+description: [^\n]+\s+default: ctrf-report/);
    assert.ok(!action.includes("summary-report: true"));
    const workflow = fs.readFileSync(path.join(ROOT, ".github/workflows/integration-tests-npm.yml"), "utf8");
    assert.match(workflow, /permissions:\s+contents: read\s+actions: read/);
    assert.match(workflow, /ctrf_artifact_name:\s+type: string\s+required: false\s+default: ctrf-report/);
    for (const binding of [
      "template_path: ${{ inputs.report_template_path }}",
      "report_title: ${{ inputs.report_title }}",
      "report_path: ${{ inputs.ctrf_report_path }}",
      "artifact_name: ${{ inputs.ctrf_artifact_name }}",
      "guide_path: ${{ inputs.report_guide_path }}",
      "summary_format: ${{ inputs.summary_format }}",
      "BASE_URL: ${{ inputs.server_url }}/${{ inputs.server_context }}/",
    ]) {
      assert.ok(workflow.includes(binding), `Missing binding: ${binding}`);
    }
  });

  test("test_node_version_and_artifact_retention_are_wired", () => {
    const action = fs.readFileSync(path.join(ACTIONS, "build-plugins/action.yml"), "utf8");
    assert.ok(action.includes("dorny/test-reporter@79b4b4400dc2354b89e9dd811ef9caa9bdd4f665"));
    assert.ok(action.includes("if: ${{ always() && inputs.run_unit_tests == 'true' }}"));
    assert.ok(action.includes("cmd_type: BUILD"));
    assert.ok(action.includes('run: bash "$GITHUB_ACTION_PATH/update-summary.sh"'));
    assert.ok(!action.includes("actions/setup-node@"));
    assert.ok(!action.includes("post_build_node_version"));
    assert.ok(!action.includes("setup_node"));
    const workflow = fs.readFileSync(path.join(ROOT, ".github/workflows/build-plugins.yml"), "utf8");
    assertLess(indexOf(workflow, "- name: Set up Node"), indexOf(workflow, "- name: Retrieve settings file"));
    assertLess(indexOf(workflow, "- name: Set up Node"), indexOf(workflow, "- name: Configure npm workspace"));
    assertLess(indexOf(workflow, "- name: Set up Node"), indexOf(workflow, "- name: Build\n"));
    assert.ok(workflow.includes("if: ${{ inputs.node_version != '' }}"));
    assert.match(workflow, /node_version:\s+type: string\s+required: false\s+default: ""/);
    assert.ok(workflow.includes("uses: actions/setup-node@v6"));
    assert.ok(workflow.includes("node-version: ${{ inputs.node_version }}"));
    assert.ok(!workflow.includes("post_build_node_version"));
    assert.ok(!workflow.includes("setup_node:"));
    assert.ok(workflow.includes("retention-days: ${{ inputs.artifact_retention_days }}"));
  });

  test("test_build_summary_tracking", () => {
    useWorkflowSed(w);
    const cases = [
      { name: "success", build: "success", report: "success", conclusion: "success",
        runTests: "true", event: "pull_request", expectedBuild: "white_check_mark",
        expectedTest: "white_check_mark", url: "https://example.test/check/1" },
      { name: "build-failure", build: "failure", report: "success", conclusion: "success",
        runTests: "true", event: "push", expectedBuild: "boom", expectedTest: "boom" },
      { name: "report-failure", build: "success", report: "failure", conclusion: "",
        runTests: "true", event: "pull_request", expectedBuild: "white_check_mark", expectedTest: "boom" },
      { name: "failed-tests", build: "success", report: "success", conclusion: "failure",
        runTests: "true", event: "pull_request", expectedBuild: "white_check_mark", expectedTest: "boom" },
      { name: "tests-disabled", build: "success", report: "skipped", conclusion: "",
        runTests: "false", event: "push", expectedBuild: "white_check_mark", expectedTest: "x" },
    ];

    for (const c of cases) {
      subtest(c.name, () => {
        const temp = path.join(w.base, c.name);
        fs.mkdirSync(temp);
        w.runScript("build-plugins/update-summary.sh", {
          RUNNER_TEMP: temp,
          GITHUB_EVENT_NAME: c.event,
          BUILD_OUTCOME: c.build,
          REPORT_OUTCOME: c.report,
          REPORT_CONCLUSION: c.conclusion,
          REPORT_URL: c.url || "",
          RUN_UNIT_TESTS: c.runTests,
        });
        const icons = fs.readFileSync(path.join(temp, "icons.properties"), "utf8");
        assert.ok(icons.includes(`build=${c.expectedBuild}\n`));
        assert.ok(icons.includes(`unit_test=${c.expectedTest}\n`));
        assert.equal(icons.includes("create_tag=x\n"), c.event !== "pull_request");
        const links = path.join(temp, "unit_test_links.txt");
        assert.equal(fs.existsSync(links), Boolean(c.url));
        if (c.url) assert.equal(fs.readFileSync(links, "utf8"), `url=${c.url}\n`);
      });
    }
  });

  test("test_build_summary_tracking_preserves_existing_icons", () => {
    useWorkflowSed(w);
    fs.writeFileSync(path.join(w.base, "icons.properties"),
      "build=x\nunit_test=x\nintegration_test=white_check_mark\n");
    w.runScript("build-plugins/update-summary.sh", {
      RUNNER_TEMP: w.base,
      GITHUB_EVENT_NAME: "pull_request",
      BUILD_OUTCOME: "success",
      REPORT_OUTCOME: "success",
      REPORT_CONCLUSION: "success",
      REPORT_URL: "",
      RUN_UNIT_TESTS: "true",
    });
    assert.equal(fs.readFileSync(path.join(w.base, "icons.properties"), "utf8"),
      "build=white_check_mark\nunit_test=white_check_mark\nintegration_test=white_check_mark\n");
  });

  test("test_playwright_json_fallback", () => {
    const folder = path.join(w.base, "playwright-report");
    fs.mkdirSync(folder);
    fs.writeFileSync(path.join(folder, "results.json"), JSON.stringify({
      suites: [{
        specs: [{ tests: [{ projectName: "setup", status: "expected" }] }],
        suites: [{
          specs: [{
            tests: [
              { projectName: "chrome", status: "expected" },
              { projectName: "firefox", status: "flaky" },
              { projectName: "webkit", status: "unexpected" },
              { projectName: "chrome", status: "skipped" },
              { projectName: "firefox", status: "expected",
                expectedStatus: "failed", results: [{ status: "failed" }] },
            ],
          }],
        }],
      }],
      stats: { expected: 3, unexpected: 1, flaky: 1, skipped: 1 },
    }));
    w.runScript("playwright-test-summary/summarize.cjs", { SEARCH_DIRECTORY: folder });
    assert.deepEqual(pick(w.outputs(), ["total", "passed", "failed", "skipped"]),
      { total: "5", passed: "3", failed: "1", skipped: "1" });
    assert.equal(w.outputs().ctrf_found, "false");

    const outside = path.join(w.base, "other-results");
    fs.mkdirSync(outside);
    fs.renameSync(path.join(folder, "results.json"), path.join(outside, "results.json"));
    w.runScript("playwright-test-summary/summarize.cjs", { SEARCH_DIRECTORY: w.base });
    assert.equal(w.outputs().found, "false");
  });

  test("test_missing_reports_and_version_are_explicit", () => {
    const text = w.runScript("playwright-test-summary/summarize.cjs", { SEARCH_DIRECTORY: w.base });
    assert.ok(text.includes("no results found"));
    assert.ok(text.includes("::warning::"));
    assert.equal(w.outputs().found, "false");
    assert.equal(w.outputs().server_version, "");
  });

  test("test_malformed_report_warns", () => {
    w.report([]);
    fs.writeFileSync(path.join(w.base, "playwright-report/chrome/ctrf-report.json"), "{");
    const text = w.runScript("playwright-test-summary/summarize.cjs", { SEARCH_DIRECTORY: w.base });
    assert.ok(text.includes("Unable to parse"));
    assert.equal(w.outputs().found, "false");
  });

  test("test_report_paths_are_verbose_only", () => {
    w.report([]);
    w.version();
    const env = { SEARCH_DIRECTORY: w.base };
    assert.ok(!w.runScript("playwright-test-summary/summarize.cjs", env).includes("parsed playwright-report"));
    assert.ok(w.runScript("playwright-test-summary/summarize.cjs", { VERBOSE: "true", ...env })
      .includes("parsed playwright-report"));
  });

  test("test_practitest_preserves_browser_grouping_and_filtered_link", () => {
    fs.writeFileSync(path.join(w.base, ".env"), 'PT_PROJECT_ID="123"\nPT_TESTSET_FILTER_ID=456\n');
    w.runScript("practitest-publish/publish.sh", {
      MANUAL_API_TOKEN: "test-token",
      MANUAL_BUILD_NUMBER: "11.0.0.4-338",
      MANUAL_SERVER_CONTEXT: "sample",
      PLAYWRIGHT_PROJECT: "all",
    });
    const npm = w.commands("npm").at(-1);
    assert.equal(npm.project, null);
    assert.equal(npm.version, "11.0.0.4-338");
    assert.equal(npm.context, "sample");
    assert.deepEqual(npm.args, ["run", "upload"]);
    assert.equal(npm.env_file, path.join(w.base, ".env"));
    assert.equal(npm.results_dir, null);
    assert.equal(w.outputs().sets_url, "https://eu1-prod.practitest.app/p/123/sets?cv=456");
  });

  test("test_practitest_supports_packaged_uploader", () => {
    fs.writeFileSync(path.join(w.base, "practitest.env"), "PT_PROJECT_ID=789\n");
    w.runScript("practitest-publish/publish.sh", {
      MANUAL_API_TOKEN: "test-token",
      MANUAL_BUILD_NUMBER: "11.1.0.0-12",
      MANUAL_SERVER_CONTEXT: "sample",
      SCRIPT: "practitest:upload",
      ENV_FILE: "practitest.env",
      RESULTS_DIR: "playwright-report",
    });
    const npm = w.commands("npm").at(-1);
    assert.deepEqual(npm.args, ["run", "practitest:upload"]);
    assert.equal(npm.env_file, path.join(w.base, "practitest.env"));
    assert.equal(npm.results_dir, path.join(w.base, "playwright-report"));
    assert.equal(w.outputs().sets_url, "https://eu1-prod.practitest.app/p/789/sets");
  });

  test("test_practitest_requires_env_file", () => {
    const text = w.runScript("practitest-publish/publish.sh", {
      success: false,
      MANUAL_API_TOKEN: "test-token",
      MANUAL_BUILD_NUMBER: "11.0",
      ENV_FILE: "missing.env",
    });
    assert.ok(text.includes("Practitest env file not found"));
    assert.ok(!(fs.existsSync(w.log) && w.commands("npm").length > 0));
  });

  test("test_practitest_requires_token_and_propagates_upload_failure", () => {
    fs.writeFileSync(path.join(w.base, ".env"), "PT_PROJECT_ID=123\n");
    w.runScript("practitest-publish/publish.sh", {
      success: false,
      MANUAL_API_TOKEN: "",
      MANUAL_BUILD_NUMBER: "11.0",
    });
    w.runScript("practitest-publish/publish.sh", {
      success: false,
      MANUAL_API_TOKEN: "test-token",
      MANUAL_BUILD_NUMBER: "11.0",
      FAIL_COMMAND: "npm run",
    });
  });

  test("test_practitest_link_validation_and_project_override", () => {
    fs.writeFileSync(path.join(w.base, ".env"), "PT_PROJECT_ID=invalid\n");
    w.runScript("practitest-publish/link.cjs", { success: false });
    w.runScript("practitest-publish/link.cjs", { PROJECT_ID: "123" });
    assert.equal(w.outputs().sets_url, "https://eu1-prod.practitest.app/p/123/sets");
  });

  test("test_log_capture_and_verbose_console", () => {
    const env = {
      LOG_DIRECTORY: path.join(w.base, "logs"),
      PAS_CONTAINER: "pas",
      POSTGRES_CONTAINER: "postgres",
    };
    assert.ok(!w.runScript("collect-service-logs/collect.sh", env).includes("service console output"));
    assert.ok(fs.readFileSync(path.join(w.base, "logs/postgres.log"), "utf8").includes("service console output"));
    assert.ok(w.runScript("collect-service-logs/collect.sh", { VERBOSE: "true", ...env })
      .includes("service console output"));
    assert.ok(w.runScript("collect-service-logs/collect.sh", { FAIL_COMMAND: "docker logs", ...env })
      .includes("::warning::"));
  });

  test("test_notifications_include_setup_failure_and_escape_json", () => {
    w.runScript("notify-integration-tests/payload.sh", {
      SETUP_RESULT: "failure",
      TESTS_RESULT: "skipped",
      SLACK_CHANNEL: "ci",
      TESTS_SUMMARY: 'chrome: "failed"\nnext line',
      SERVER_VERSION: "11.0",
      SERVER_BUILD_NAME: "pdia-master",
      SERVER_CONTEXT: "sample",
      PLAYWRIGHT_PROJECT: "chrome",
      BRANCH: 'branch"with-quotes',
      EVENT_NAME: "pull_request",
      GITHUB_SERVER_URL: "https://github.com",
      GITHUB_REPOSITORY: "owner/repo",
      GITHUB_RUN_ID: "123",
      GITHUB_ACTOR: "tester",
    });
    const payload = JSON.parse(w.outputs().json);
    assert.equal(payload.status, "failure");
    assertIn('chrome: "failed"\nnext line', payload.attachments[0].fields.map(field => field.value));
  });

  test("test_pull_request_notification_keeps_caller_message", () => {
    const [title, payload] = w.pullRequestNotification({
      RESULTS: "success skipped failure",
      SERVER_VERSION: "11.0",
      TESTS_SUMMARY: 'chrome: "failed"',
      JOBS_SUMMARY: "Build: success, Tests: failure",
    });
    assert.equal(title, "PR Workflow #42");
    assert.equal(payload.status, "failure");
    assert.equal(payload.attachments[0].title, "PR Workflow #42");
    assert.deepEqual(payload.attachments[0].fields.map(field => field.value), [
      "Event: <https://github.com/owner/repo/actions/runs/123|pull_request>",
      "Status: failure ❌",
      "Branch: feature",
      "PR: <https://github.com/owner/repo/pull/42|#42>",
      "Version: 11.0",
      'chrome: "failed"',
      "Build: success, Tests: failure",
    ]);
    assert.equal(payload.attachments[0].footer, "by tester");
  });

  test("test_pull_request_notification_status_and_defaults", () => {
    const [, payload] = w.pullRequestNotification({ RESULTS: "success cancelled" });
    const fields = payload.attachments[0].fields.map(field => field.value);
    assert.equal(payload.status, "cancelled");
    assert.ok(fields.includes("Status: cancelled ⚠️"));
    assert.ok(fields.includes("Version: unknown"));
    assert.ok(fields.includes("Tests: no results found"));
    const [, second] = w.pullRequestNotification({ RESULTS: "success skipped" });
    assert.equal(second.status, "success");
  });

  test("test_shared_notification_preserves_integration_test_message", () => {
    w.runScript("notify-slack/payload.sh", {
      FORMAT: "integration_tests",
      WORKFLOW_NAME: "Nightly",
      SETUP_RESULT: "success",
      TESTS_RESULT: "failure",
      SLACK_CHANNEL: "ci",
      TESTS_SUMMARY: "chrome: 2 passed, 1 failed",
      SERVER_VERSION: "11.0",
      SERVER_BUILD_NAME: "pdia-master",
      SERVER_CONTEXT: "sample",
      PLAYWRIGHT_PROJECT: "chrome",
      PRACTITEST_URL: "https://practitest.example/sets",
      BRANCH: "master",
      EVENT_NAME: "schedule",
      GITHUB_SERVER_URL: "https://github.com",
      GITHUB_REPOSITORY: "owner/repo",
      GITHUB_RUN_ID: "123",
      GITHUB_ACTOR: "tester",
    });
    const payload = JSON.parse(w.outputs().json);
    assert.equal(payload.status, "failure");
    assert.equal(payload.attachments[0].title, "Pentaho Plugin Integration Tests");
    assert.deepEqual(payload.attachments[0].fields.map(field => field.value), [
      "Event: <https://github.com/owner/repo/actions/runs/123|schedule>",
      "Status: Failed",
      "Branch: master",
      "Platform version and build: 11.0",
      "Server: pdia-master (sample), Project: chrome",
      "chrome: 2 passed, 1 failed",
      "Practitest: <https://practitest.example/sets|Test Sets & Runs>",
      "Setup: success, Integration tests: failure",
    ]);
    assert.equal(payload.attachments[0].footer, "by tester");
  });

  test("test_integration_notification_includes_plugin_version", () => {
    w.runScript("notify-slack/payload.sh", {
      FORMAT: "integration_tests",
      SETUP_RESULT: "success",
      TESTS_RESULT: "success",
      SLACK_CHANNEL: "ci",
      SERVER_VERSION: "11.0.0.0-1",
      PLUGIN_VERSION: "0.1.16",
      SERVER_BUILD_NAME: "pdia-master",
      SERVER_CONTEXT: "sample",
      PLAYWRIGHT_PROJECT: "all",
      BRANCH: "master",
      EVENT_NAME: "schedule",
      GITHUB_SERVER_URL: "https://github.com",
      GITHUB_REPOSITORY: "owner/repo",
      GITHUB_RUN_ID: "123",
      GITHUB_ACTOR: "tester",
    });
    const values = JSON.parse(w.outputs().json).attachments[0].fields.map(field => field.value);
    assertIn("Platform version and build: 11.0.0.0-1 | Plugin version: 0.1.16", values);
  });

  test("test_shared_notification_preserves_integration_skipped_status", () => {
    w.runScript("notify-slack/payload.sh", {
      FORMAT: "integration_tests",
      WORKFLOW_NAME: "Nightly",
      SETUP_RESULT: "success",
      TESTS_RESULT: "skipped",
      SLACK_CHANNEL: "ci",
      SERVER_BUILD_NAME: "pdia-master",
      SERVER_CONTEXT: "sample",
      PLAYWRIGHT_PROJECT: "all",
      BRANCH: "master",
      EVENT_NAME: "workflow_dispatch",
      GITHUB_SERVER_URL: "https://github.com",
      GITHUB_REPOSITORY: "owner/repo",
      GITHUB_RUN_ID: "123",
      GITHUB_ACTOR: "tester",
    });
    const payload = JSON.parse(w.outputs().json);
    const fields = payload.attachments[0].fields.map(field => field.value);
    assert.equal(payload.status, "skipped");
    assert.ok(fields.includes("Tests: no results found"));
    assert.ok(!fields.join("\n").includes("Practitest: <"));
  });

  test("test_scheduler_nightly_notification_preserves_title_icons_and_browser_lines", () => {
    const summary = "Chrome: 2 passed\nFirefox: 1 failed";
    w.runScript("notify-slack/payload.sh", {
      FORMAT: "integration_tests",
      NOTIFICATION_TITLE: "Scheduler PAS Integration Tests",
      STATUS_ICONS: "true",
      SETUP_RESULT: "success",
      TESTS_RESULT: "failure",
      SLACK_CHANNEL: "ci",
      TESTS_SUMMARY: summary,
      SERVER_BUILD_NAME: "pdia-master",
      SERVER_CONTEXT: "sample",
      PLAYWRIGHT_PROJECT: "all",
      BRANCH: "master",
      EVENT_NAME: "schedule",
      GITHUB_SERVER_URL: "https://github.com",
      GITHUB_REPOSITORY: "owner/repo",
      GITHUB_RUN_ID: "123",
      GITHUB_ACTOR: "tester",
    });
    const payload = JSON.parse(w.outputs().json);
    assert.equal(w.outputs().title, "Scheduler PAS Integration Tests");
    assert.equal(payload.attachments[0].title, "Scheduler PAS Integration Tests");
    const fields = payload.attachments[0].fields.map(field => field.value);
    assert.ok(fields.includes("Status: Failed ❌"));
    assert.ok(fields.includes(summary));
  });

  test("test_practitest_passes_trigger_and_variant_only_when_set", () => {
    fs.writeFileSync(path.join(w.base, ".env"), "PT_PROJECT_ID=123\n");
    const env = { MANUAL_API_TOKEN: "test-token", MANUAL_BUILD_NUMBER: "11.1.0.0-12" };
    w.runScript("practitest-publish/publish.sh", { ...env, PT_TRIGGER: "Scheduled", PT_TESTSET_VARIANT: "sample" });
    assert.deepEqual(pick(w.commands("npm").at(-1), ["pt_trigger", "pt_variant"]),
      { pt_trigger: "Scheduled", pt_variant: "sample" });
    w.runScript("practitest-publish/publish.sh", { ...env, PT_TRIGGER: "", PT_TESTSET_VARIANT: "" });
    assert.deepEqual(pick(w.commands("npm").at(-1), ["pt_trigger", "pt_variant"]),
      { pt_trigger: null, pt_variant: null });
  });

  test("test_integration_notification_marks_release_candidate_and_variant", () => {
    const env = {
      FORMAT: "integration_tests",
      SETUP_RESULT: "success",
      TESTS_RESULT: "success",
      SLACK_CHANNEL: "ci",
      NOTIFICATION_TITLE: "Pentaho App Shell Integration Tests",
      TESTS_SUMMARY: "Core - Chrome: 1 total\nHome: ⚠️ missing report",
      SERVER_VERSION: "11.1.0.0-123",
      PLUGIN_VERSION: "0.1.19-rc.6",
      SERVER_BUILD_NAME: "pdia-master",
      SERVER_CONTEXT: "sample",
      PLAYWRIGHT_PROJECT: "chrome",
      BRANCH: "main",
      EVENT_NAME: "schedule",
      GITHUB_SERVER_URL: "https://github.com",
      GITHUB_REPOSITORY: "owner/repo",
      GITHUB_RUN_ID: "123",
      GITHUB_ACTOR: "tester",
    };
    w.runScript("notify-slack/payload.sh", { ...env, RELEASE_CANDIDATE: "true", TEST_VARIANT: "Webapp: sample" });
    const payload = JSON.parse(w.outputs().json);
    assert.equal(w.outputs().title, "Pentaho App Shell Integration Tests (RC)");
    assert.equal(payload.attachments[0].title, "Pentaho App Shell Integration Tests (RC)");
    assert.deepEqual(payload.attachments[0].fields.map(field => field.value).slice(3, 8), [
      "Platform version and build: 11.1.0.0-123 | Plugin version: 0.1.19-rc.6",
      "Server: pdia-master (sample), Project: chrome",
      "Type: Release Candidate",
      "Webapp: sample",
      "Core - Chrome: 1 total\nHome: ⚠️ missing report",
    ]);
    fs.rmSync(w.output);
    w.runScript("notify-slack/payload.sh", { ...env, RELEASE_CANDIDATE: "false", TEST_VARIANT: "" });
    const fields = JSON.parse(w.outputs().json).attachments[0].fields.map(field => field.value);
    assert.equal(w.outputs().title, "Pentaho App Shell Integration Tests");
    assert.ok(!fields.some(value => value.startsWith("Type:") || value.startsWith("Webapp:")));
  });

  test("test_integration_notification_links_run_and_fails_missing_reports", () => {
    const env = {
      FORMAT: "integration_tests",
      SETUP_RESULT: "success",
      TESTS_RESULT: "success",
      SLACK_CHANNEL: "ci",
      SERVER_BUILD_NAME: "pdia-master",
      SERVER_CONTEXT: "pentaho",
      PLAYWRIGHT_PROJECT: "all",
      BRANCH: "main",
      EVENT_NAME: "schedule",
      GITHUB_SERVER_URL: "https://github.com",
      GITHUB_REPOSITORY: "owner/repo",
      GITHUB_RUN_ID: "123",
      GITHUB_ACTOR: "tester",
    };
    w.runScript("notify-slack/payload.sh", { ...env, MISSING_REPORTS: "0" });
    let payload = JSON.parse(w.outputs().json);
    assert.equal(payload.status, "success");
    assert.equal(payload.attachments[0].title_link, "https://github.com/owner/repo/actions/runs/123");
    assertIn("Status: Passed", payload.attachments[0].fields.map(field => field.value));
    fs.rmSync(w.output);
    w.runScript("notify-slack/payload.sh", { ...env, MISSING_REPORTS: "2" });
    payload = JSON.parse(w.outputs().json);
    assert.equal(payload.status, "failure");
    assertIn("Status: Failed", payload.attachments[0].fields.map(field => field.value));
  });

  test("test_resolve_plugin_version_selectors", () => {
    const env = {
      ARTIFACT: "com/pentaho/plugin-assembly",
      ARTIFACTORY_URL: "https://artifactory.example/artifactory/",
      ACCESS_TOKEN: "token",
      STUB_METADATA: JSON.stringify({
        "pntprv-maven-release": ["0.1.9", "0.1.16", "0.1.18"],
        "pntprv-maven-dev": ["0.1.18-rc.3", "0.1.19-rc.9", "0.1.19-rc.10", "0.1.19-SNAPSHOT"],
      }),
    };
    for (const [version, expected] of [
      ["", { version: "0.1.18", kind: "released", repository: "pntprv-maven-release" }],
      ["latest-release", { version: "0.1.18", kind: "released", repository: "pntprv-maven-release" }],
      ["latest-rc", { version: "0.1.19-rc.10", kind: "rc", repository: "pntprv-maven-dev" }],
      [" 0.1.16 ", { version: "0.1.16", kind: "previous", repository: "pntprv-maven-release" }],
      ["0.1.19-rc.6", { version: "0.1.19-rc.6", kind: "rc", repository: "pntprv-maven-dev" }],
      ["0.1.19-SNAPSHOT", { version: "0.1.19-SNAPSHOT", kind: "previous", repository: "pntprv-maven-dev" }],
    ]) {
      subtest(`version=${version}`, () => {
        fs.rmSync(w.output, { force: true });
        w.runScript("resolve-plugin-version/resolve.sh", { ...env, VERSION: version });
        assert.deepEqual(pick(w.outputs(), ["version", "kind", "repository", "latest_released"]),
          { ...expected, latest_released: "0.1.18" });
      });
    }
    const url = w.commands("curl").at(-1).args.at(-1);
    assert.equal(url, "https://artifactory.example/artifactory/pntprv-maven-release/com/pentaho/plugin-assembly/maven-metadata.xml");
    const invalid = w.runScript("resolve-plugin-version/resolve.sh", { ...env, success: false, VERSION: "1.0;rm" });
    assert.ok(invalid.includes("Invalid plugin version"), invalid);
  });

  test("test_resolve_plugin_version_requires_a_newer_release_candidate", () => {
    const env = {
      ARTIFACT: "com/pentaho/plugin-assembly",
      ARTIFACTORY_URL: "https://artifactory.example/artifactory",
      ACCESS_TOKEN: "token",
      VERSION: "latest-rc",
    };
    for (const dev of [[], ["0.1.18-rc.3", "0.1.17-rc.1"]]) {
      subtest(`dev=${dev}`, () => {
        const text = w.runScript("resolve-plugin-version/resolve.sh", {
          ...env,
          success: false,
          STUB_METADATA: JSON.stringify({ "pntprv-maven-release": ["0.1.18"], "pntprv-maven-dev": dev }),
        });
        assert.ok(text.includes("No com/pentaho/plugin-assembly release candidate newer than 0.1.18"), text);
      });
    }
    const missing = w.runScript("resolve-plugin-version/resolve.sh", {
      ...env, success: false, VERSION: "", STUB_METADATA: "{}",
    });
    assert.ok(missing.includes("Unable to read the com/pentaho/plugin-assembly versions"), missing);
  });

  test("test_reporting_policy_routes_slack_and_practitest", () => {
    const base = { SEND_SLACK: "true", EXPORT_PRACTITEST: "true", PLUGIN_CHANNEL: "milf_builds" };
    for (const [event, platform, plugin, configuration, expected] of [
      ["schedule", "master", "released", "standard", ["pentaho-qa-automation", "true", "Scheduled"]],
      ["schedule", "master", "released", "alternative", ["pentaho-qa-automation", "true", "Scheduled"]],
      ["schedule", "master", "rc", "standard", ["pentaho-qa-automation", "false", "Scheduled"]],
      ["workflow_dispatch", "sp", "released", "standard", ["pentaho-qa-automation", "true", "On-Demand"]],
      ["workflow_dispatch", "sp", "released", "alternative", ["milf_builds", "false", "On-Demand"]],
      ["workflow_dispatch", "master", "released", "standard", ["milf_builds", "false", "On-Demand"]],
      ["workflow_dispatch", "sp", "rc", "standard", ["milf_builds", "false", "On-Demand"]],
      ["workflow_dispatch", "previous", "released", "standard", ["milf_builds", "false", "On-Demand"]],
      ["workflow_dispatch", "sp", "previous", "standard", ["milf_builds", "false", "On-Demand"]],
      ["pull_request", "master", "released", "standard", ["milf_builds", "false", "On-Demand"]],
      ["pull_request", "sp", "released", "standard", ["milf_builds", "false", "On-Demand"]],
      ["push", "sp", "released", "standard", ["milf_builds", "false", "On-Demand"]],
    ]) {
      subtest(`${event}/${platform}/${plugin}/${configuration}`, () => {
        fs.rmSync(w.output, { force: true });
        w.runScript("resolve-reporting-policy/policy.sh", {
          ...base, EVENT_NAME: event, PLATFORM_KIND: platform, PLUGIN_KIND: plugin, CONFIGURATION: configuration,
        });
        const outputs = w.outputs();
        assert.deepEqual([outputs.slack_channel, outputs.practitest, outputs.trigger], expected);
      });
    }
    assert.ok(fs.readFileSync(w.summary, "utf8").includes("## Reporting decision"));
  });

  test("test_reporting_policy_honors_disabled_switches_and_validates", () => {
    const env = { EVENT_NAME: "schedule", PLATFORM_KIND: "master", PLUGIN_KIND: "released", PLUGIN_CHANNEL: "milf_builds" };
    const text = w.runScript("resolve-reporting-policy/policy.sh", { ...env, SEND_SLACK: "false", EXPORT_PRACTITEST: "false" });
    assert.deepEqual(pick(w.outputs(), ["slack_channel", "practitest"]), { slack_channel: "", practitest: "false" });
    assert.ok(text.includes("Effective: Slack=disabled by input, Practitest=disabled by input"), text);
    fs.rmSync(w.output);
    const blocked = w.runScript("resolve-reporting-policy/policy.sh", { ...env, PLUGIN_KIND: "rc" });
    assert.ok(blocked.includes("::notice::Practitest export blocked"), blocked);
    for (const invalid of [{ PLATFORM_KIND: "dev" }, { PLUGIN_KIND: "" }, { CONFIGURATION: "x" }, { SEND_SLACK: "yes" }]) {
      w.runScript("resolve-reporting-policy/policy.sh", { ...env, ...invalid, success: false });
    }
  });

  test("test_wait_server_build_pins_the_latest_build_image", () => {
    const env = {
      IMAGE: "registry.example/docker/app/pdia-master/pentaho",
      BUILD_NAME: "pdia-master",
      ARTIFACTORY_URL: "https://registry.example/artifactory",
      ARTIFACTORY_USER: "user",
      ARTIFACTORY_PASSWORD: "password",
      REGISTRY_USERNAME: "user",
      REGISTRY_PASSWORD: "password",
      STUB_RESOLVED_VERSION: "11.1.0.0-123",
      INTERVAL_SECONDS: "1",
    };
    const text = w.runScript("wait-server-build/wait.sh", { ...env, FAIL_COMMAND: "docker manifest", FAIL_ON_CALL: "2" });
    assert.ok(text.includes("Waiting 1s for registry.example/docker/app/pdia-master/pentaho:11.1.0.0-123"), text);
    assert.deepEqual(w.outputs(), { ready: "true", image: `${env.IMAGE}:11.1.0.0-123`, build: "11.1.0.0-123" });
    const docker = w.commands("docker").map(call => call.args);
    assert.deepEqual(docker[0], ["login", "registry.example", "--username", "user", "--password-stdin"]);
    assert.deepEqual(docker.slice(1), Array(2).fill(["manifest", "inspect", `${env.IMAGE}:11.1.0.0-123`]));
  });

  test("test_wait_server_build_fails_when_the_image_is_not_ready", () => {
    const env = {
      IMAGE: "registry.example/docker/app/pdia-master/pentaho",
      BUILD_NAME: "pdia-master",
      ARTIFACTORY_URL: "https://registry.example/artifactory",
      STUB_RESOLVED_VERSION: "11.1.0.0-123",
      WAIT_MINUTES: "0",
      success: false,
    };
    const text = w.runScript("wait-server-build/wait.sh", { ...env, FAIL_COMMAND: "docker manifest" });
    assert.ok(text.includes("The pdia-master build 11.1.0.0-123 is not ready"), text);
    assert.ok(!fs.existsSync(w.output) || !w.outputs().image);
    for (const invalid of [
      { STUB_RESOLVED_VERSION: "" },
      { IMAGE: `${env.IMAGE}:latest` },
      { INTERVAL_SECONDS: "0" },
      { BUILD_NAME: "a b" },
    ]) {
      w.runScript("wait-server-build/wait.sh", { ...env, ...invalid });
    }
  });

  test("test_wait_server_build_checks_a_given_build_without_failing", () => {
    const env = {
      IMAGE: "registry.example/docker/app/pdia-master/sample",
      BUILD_NAME: "pdia-master",
      BUILD: " 11.1.0.0-99 ",
      WAIT_MINUTES: "0",
      FAIL_WHEN_MISSING: "false",
    };
    const text = w.runScript("wait-server-build/wait.sh", { ...env, FAIL_COMMAND: "docker manifest" });
    assert.ok(text.includes("::notice::Server image not published yet"), text);
    assert.deepEqual(w.outputs(), { ready: "false", image: `${env.IMAGE}:11.1.0.0-99`, build: "11.1.0.0-99" });
    assert.equal(w.commands("curl").length, 0);
    fs.rmSync(w.output);
    w.runScript("wait-server-build/wait.sh", env);
    assert.equal(w.outputs().ready, "true");
    w.runScript("wait-server-build/wait.sh", { ...env, FAIL_WHEN_MISSING: "no", success: false });
  });

  test("test_plan_plugin_validation_applies_schedules_and_on_demand_inputs", () => {
    const schedules = "30 5 * * 3 | configuration=sample\n30 5 * * 6 | plugin_version=latest-rc\n";
    const keys = ["platform_version", "platform_build", "platform_kind", "configuration", "variant",
      "test_configuration", "plugin_version", "send_slack", "export_practitest"];
    for (const [name, env, expected] of [
      ["scheduled standard", { EVENT_NAME: "schedule", SCHEDULE: "30 5 * * 1,4", PLATFORM_VERSION: "pdia-11.0", SEND_SLACK: "false" },
        ["pdia-master", "", "master", "standard", "", "all", "latest-release", "true", "true"]],
      ["scheduled alternative", { EVENT_NAME: "schedule", SCHEDULE: "30 5 * * 3" },
        ["pdia-master", "", "master", "alternative", "sample", "chrome", "latest-release", "true", "true"]],
      ["scheduled rc", { EVENT_NAME: "schedule", SCHEDULE: "30 5 * * 6" },
        ["pdia-master", "", "master", "standard", "", "all", "latest-rc", "true", "true"]],
      ["on-demand service pack", { EVENT_NAME: "workflow_dispatch", PLATFORM_VERSION: "pdia-11.0", TEST_CONFIGURATION: "firefox", EXPORT_PRACTITEST: "false" },
        ["pdia-11.0", "", "sp", "standard", "", "firefox", "latest-release", "true", "false"]],
      ["on-demand specific build", { EVENT_NAME: "workflow_dispatch", PLATFORM_BUILD: " 11.1.0.0-9 ", CONFIGURATION: "sample", TEST_CONFIGURATION: "all", PLUGIN_VERSION: "latest-build" },
        ["pdia-master", "11.1.0.0-9", "previous", "alternative", "sample", "chrome", "latest-build", "true", "true"]],
    ]) {
      subtest(name, () => {
        fs.rmSync(w.output, { force: true });
        w.runScript("plan-plugin-validation/plan.sh", {
          SCHEDULES: schedules, ALTERNATIVE_TEST_CONFIGURATION: "chrome", ...env,
        });
        assert.deepEqual(keys.map(key => w.outputs()[key]), expected);
      });
    }
    const invalid = { EVENT_NAME: "schedule", SCHEDULE: "0 1 * * *", success: false };
    const text = w.runScript("plan-plugin-validation/plan.sh", { ...invalid, SCHEDULES: "0 1 * * * | browser=chrome" });
    assert.ok(text.includes("Unsupported schedule setting 'browser=chrome'"), text);
    w.runScript("plan-plugin-validation/plan.sh", { EVENT_NAME: "workflow_dispatch", PLATFORM_BUILD: "a;b", success: false });
  });

  test("test_actions_use_container_safe_action_path", async t => {
    // ${{ github.action_path }} expands to the host path, which does not exist in job containers.
    for (const entry of fs.readdirSync(ACTIONS, { withFileTypes: true })) {
      const actionFile = path.join(ACTIONS, entry.name, "action.yml");
      if (!entry.isDirectory() || !fs.existsSync(actionFile)) {
        continue;
      }
      subtest(`action=${entry.name}`, () => {
        assert.doesNotMatch(fs.readFileSync(actionFile, "utf8"), /\$\{\{\s*github\.action_path/);
      });
    }
  });

  test("test_actions_never_enable_shell_tracing", async t => {
    // xtrace prints expanded commands, exposing derived credentials that secret masking misses.
    const tracing = /set\s+-[a-wyz]*x|set\s+-o\s+xtrace|bash\s+-[a-wyz]*x|\(-x\)/;
    for (const file of walkFiles(ACTIONS)) {
      if ([".yml", ".sh"].includes(path.extname(file))) {
        subtest(`path=${path.relative(ACTIONS, file)}`, () => {
          assert.doesNotMatch(fs.readFileSync(file, "utf8"), tracing);
        });
      }
    }
  });
});
