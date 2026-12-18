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
  }) + "\n");
  if ([tool, ...args.slice(0, 1)].join(" ") === env.FAIL_COMMAND) {
    const calls = fs.readFileSync(env.STUB_LOG, "utf8").trim().split("\n")
      .map(line => JSON.parse(line)).filter(call => call.tool === tool).length;
    if (!env.FAIL_ON_CALL || calls === Number(env.FAIL_ON_CALL)) {
      console.error("stub command failed");
      process.exit(7);
    }
  }
  if (tool === "curl") {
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

  test("test_plugin_download_keeps_zips_when_unzip_is_false", () => {
    const folder = path.join(w.base, "plugins folder");
    const text = w.downloadPlugins({ VERSION: "12.0.1", UNZIP: "false", VERBOSE: "true" });
    const zips = ["plugin-one", "plugin-two"].map(artifact => path.join(folder, `${artifact}-12.0.1.zip`));
    assert.equal(w.commands("unzip").length, 0);
    assert.deepEqual(w.commands("curl").map(call => call.args[4]), zips);
    for (const [index, zip] of zips.entries()) {
      assert.equal(fs.readFileSync(zip, "utf8"), w.commands("curl")[index].args.at(-1));
      assert.ok(text.includes(zip));
    }
    assert.deepEqual(w.outputs(), { version: "12.0.1", files: zips.join("\n") });
    const action = fs.readFileSync(path.join(ACTIONS, "download-plugin-artifacts/action.yml"), "utf8");
    assert.match(action, /UNZIP: \$\{\{ inputs\.unzip \}\}/);
    assert.match(action, /value: \$\{\{ steps\.download\.outputs\.files \}\}/);
  });

  test("test_plugin_download_rejects_invalid_unzip_value", () => {
    assert.match(w.downloadPlugins({ success: false, UNZIP: "yes" }), /unzip must be true or false, got 'yes'/);
    assert.ok(!fs.existsSync(w.log));
    assert.ok(!fs.existsSync(w.output));
  });

  test("test_plugin_download_failure_names_url_and_repository", () => {
    const text = w.downloadPlugins({ success: false, FAIL_COMMAND: "curl -LgfsS", UNZIP: "false" });
    assert.match(text, /::error::Could not download https:\/\/registry\.example\/artifactory\/pntprv-maven-dev\/com\/pentaho\/plugin-one\/11\.0\.0\.4\.338\/plugin-one-11\.0\.0\.4\.338\.zip\. Check that version 11\.0\.0\.4\.338 of plugin-one exists in pntprv-maven-dev\./);
    assert.ok(!fs.existsSync(w.output));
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

  test("test_release_notification_keeps_compact_message_and_run_link", () => {
    for (const [result, name, version, message, color] of [
      ["success", "PDI Observability EE", "1.0.0", ":white_check_mark: PDI Observability EE 1.0.0 release: *success*", "good"],
      ["failure", "PDI & <Tools>", "1.0.0", ":x: PDI &amp; &lt;Tools&gt; 1.0.0 release: *failure*", "danger"],
      ["skipped", "", "", ":x: repo release: *skipped*", "warning"],
      ["cancelled", "", "", ":x: repo release: *cancelled*", "warning"],
    ]) {
      fs.rmSync(w.output, { force: true });
      w.runScript("notify-slack/payload.sh", {
        FORMAT: "release",
        SLACK_CHANNEL: "ci",
        RELEASE_RESULT: result,
        RELEASE_NAME: name,
        RELEASE_VERSION: version,
        GITHUB_SERVER_URL: "https://github.com",
        GITHUB_REPOSITORY: "owner/repo",
        GITHUB_RUN_ID: "123",
      });
      const outputs = w.outputs();
      assert.equal(outputs.title, `${name || "repo"} release`);
      const text = `${message} - <https://github.com/owner/repo/actions/runs/123|run>`;
      assert.deepEqual(JSON.parse(outputs.json), {
        channel: "ci",
        attachments: [{ fallback: text, text, mrkdwn_in: ["text"], color }],
      });
    }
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
    assert.equal(payload.attachments[0].title, "Integration Tests");
    assert.deepEqual(payload.attachments[0].fields.map(field => field.value), [
      "Event: <https://github.com/owner/repo/actions/runs/123|schedule>",
      "Status: failure",
      "Branch: master",
      "Version: 11.0",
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
    assertIn("Version: 11.0.0.0-1 | Plugin version: 0.1.16", values);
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
    assert.ok(fields.includes("Status: failure ❌"));
    assert.ok(fields.includes(summary));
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

  describe("get-image-tags", () => {
    const CLIENT_TAGS = ["11.0", "11.0.0.1", "11.0.0.10", "11.0.0.2", "11.0.0.5", "11.1.0.1", "11.1.0.2", "11.1.0.3",
      "12.0-SNAPSHOT", "latest"];
    const SERVER_TAGS = ["11.0.0.1-pgsql", "11.0.0.2-pgsql", "11.0.0.5-pgsql", "11.0.0.10-pgsql", "11.1.0.1-pgsql",
      "11.1.0.2-pgsql", "11.1.0.3", "11.1.0.2-mysql"];

    // Serves the registry tag lists; FAIL_IMAGE makes one image unreadable.
    function stubRegistry(client = CLIENT_TAGS, server = SERVER_TAGS) {
      fs.writeFileSync(path.join(w.bin, "curl"), `#!/bin/bash
printf '%s\\n' "$*" >> "$CURL_LOG"
url="\${@: -1}"
case "$url" in
  *"/$FAIL_IMAGE/"*) exit 22 ;;
  */automation/pdi-client/tags/list*) echo '${JSON.stringify({ name: "automation/pdi-client", tags: client })}' ;;
  */automation/pentaho-server/tags/list*) echo '${JSON.stringify({ name: "automation/pentaho-server", tags: server })}' ;;
  *) exit 22 ;;
esac
`, { mode: 0o755 });
    }

    function resolve(versions, { success = true, ...env } = {}) {
      const text = w.runScript("get-image-tags/resolve.sh", {
        success,
        VERSIONS: versions,
        SCOPE: "latest",
        ARTIFACTORY_URL: "https://registry.example/artifactory/",
        ARTIFACTORY_USER: "",
        ARTIFACTORY_PASSWORD: "",
        DOCKER_REPOSITORY: "pnt-docker",
        IMAGE: "automation/pdi-client",
        TAG_PATTERN: "^[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+$",
        COMPANION_IMAGE: "automation/pentaho-server",
        COMPANION_TAG_SUFFIX: "-pgsql",
        STRICT: "false",
        CURL_LOG: path.join(w.base, "curl.log"),
        FAIL_IMAGE: "none",
        ...env,
      });
      const tags = success ? JSON.parse(w.outputs().tags) : undefined;
      return { text, tags };
    }

    function curlCalls() {
      const log = path.join(w.base, "curl.log");
      return fs.existsSync(log) ? fs.readFileSync(log, "utf8").trim().split("\n") : [];
    }

    beforeEach(() => stubRegistry());

    test("test_image_tags_scopes", () => {
      for (const [scope, expected] of [
        ["newest", ["11.1.0.2"]],
        ["latest", ["11.1.0.2", "11.0.0.10"]],
        ["all", ["11.1.0.1", "11.1.0.2", "11.0.0.1", "11.0.0.2", "11.0.0.5", "11.0.0.10"]],
      ]) {
        subtest(`scope=${scope}`, () => {
          fs.rmSync(w.output, { force: true });
          assert.deepEqual(resolve(" 11.1 , 11.0 ", { SCOPE: scope }).tags, expected);
        });
      }
    });

    test("test_image_tags_keep_exact_tags_and_drop_duplicates", () => {
      const { tags } = resolve("11.0.0.4,11.0,11.0.0.10,12.0-SNAPSHOT", { SCOPE: "newest" });
      assert.deepEqual(tags, ["11.0.0.4", "11.0.0.10", "12.0-SNAPSHOT"]);
    });

    test("test_image_tags_without_streams_do_not_call_registry", () => {
      assert.deepEqual(resolve("11.0.0.4").tags, ["11.0.0.4"]);
      assert.deepEqual(curlCalls(), []);
    });

    test("test_image_tags_server_check_can_be_disabled", () => {
      assert.deepEqual(resolve("11.1", { COMPANION_IMAGE: "" }).tags, ["11.1.0.3"]);
      assert.equal(curlCalls().length, 1);
    });

    test("test_image_tags_authenticate_only_with_credentials", () => {
      resolve("11.1", { ARTIFACTORY_USER: "test-user" });
      for (const call of curlCalls()) {
        assert.doesNotMatch(call, /-u /);
      }
      fs.rmSync(path.join(w.base, "curl.log"));
      fs.rmSync(w.output, { force: true });
      resolve("11.1", { ARTIFACTORY_USER: "test-user", ARTIFACTORY_PASSWORD: "test-password" });
      const calls = curlCalls();
      assert.equal(calls.length, 2);
      for (const call of calls) {
        assert.match(call, /-u test-user:test-password /);
      }
      assert.match(calls[0], /https:\/\/registry\.example\/artifactory\/api\/docker\/pnt-docker\/v2\/automation\/pdi-client\/tags\/list\?n=10000$/);
      assert.match(calls[1], /\/v2\/automation\/pentaho-server\/tags\/list\?n=10000$/);
    });

    test("test_image_tags_fall_back_to_stream_tags", () => {
      for (const [name, env, expected, warning] of [
        ["client unreadable", { FAIL_IMAGE: "automation/pdi-client" }, ["11.1", "9.9"], /Could not read the tags of automation\/pdi-client/],
        ["no patch tag", {}, ["11.1.0.2", "9.9"], /No tag found for stream 9\.9/],
        ["server unreadable", { FAIL_IMAGE: "automation/pentaho-server" }, ["11.1.0.3", "9.9"], /Could not read the tags of automation\/pentaho-server/],
      ]) {
        subtest(name, () => {
          fs.rmSync(w.output, { force: true });
          const { text, tags } = resolve("11.1,9.9", env);
          assert.deepEqual(tags, expected);
          assert.match(text, /::warning::/);
          assert.match(text, warning);
        });
      }
    });

    test("test_image_tags_strict_mode_fails_instead_of_falling_back", () => {
      for (const [name, env] of [
        ["client unreadable", { FAIL_IMAGE: "automation/pdi-client" }],
        ["server unreadable", { FAIL_IMAGE: "automation/pentaho-server" }],
        ["no patch tag", { VERSIONS: "9.9" }],
      ]) {
        subtest(name, () => {
          const { text } = resolve("11.1", { STRICT: "true", success: false, ...env });
          assert.match(text, /::error::/);
        });
      }
    });

    test("test_image_tags_reject_invalid_input", () => {
      for (const [name, versions, env, error] of [
        ["bad item", "11.1,11.1;rm", {}, /is not a valid stream or image tag/],
        ["bad scope", "11.1", { SCOPE: "every" }, /Unknown scope 'every'/],
        ["no item", " , ", {}, /No image tag resolved/],
      ]) {
        subtest(name, () => {
          const { text } = resolve(versions, { success: false, ...env });
          assert.match(text, error);
          assert.equal(fs.existsSync(w.output) ? w.outputs().tags : undefined, undefined);
        });
      }
    });

    test("test_image_tags_defaults_are_generic", () => {
      const { tags } = resolve("11.0", { TAG_PATTERN: "", COMPANION_IMAGE: "", COMPANION_TAG_SUFFIX: "" });
      assert.deepEqual(tags, ["11.0.0.10"]);
      assert.equal(curlCalls().length, 1);
      const action = fs.readFileSync(path.join(ACTIONS, "get-image-tags/action.yml"), "utf8");
      assert.doesNotMatch(action, /pdi|automation\//i);
    });

    test("test_image_tags_require_image", () => {
      const { text } = resolve("11.1", { IMAGE: "", success: false });
      assert.match(text, /IMAGE is required/);
    });

    test("test_image_tags_action_wiring", () => {
      const action = fs.readFileSync(path.join(ACTIONS, "get-image-tags/action.yml"), "utf8");
      assert.match(action, /run: bash "\$GITHUB_ACTION_PATH\/resolve\.sh"/);
      assert.match(action, /value: \$\{\{ steps\.resolve\.outputs\.tags \}\}/);
      for (const [variable, input] of [
        ["VERSIONS", "versions"], ["SCOPE", "scope"], ["ARTIFACTORY_URL", "artifactory_url"],
        ["ARTIFACTORY_USER", "artifactory_user"], ["ARTIFACTORY_PASSWORD", "artifactory_password"],
        ["DOCKER_REPOSITORY", "docker_repository"], ["IMAGE", "image"], ["TAG_PATTERN", "tag_pattern"],
        ["COMPANION_IMAGE", "companion_image"], ["COMPANION_TAG_SUFFIX", "companion_tag_suffix"], ["STRICT", "strict"],
      ]) {
        assert.match(action, new RegExp(`${variable}: \\$\\{\\{ inputs\\.${input} \\}\\}`));
      }
    });
  });

  describe("notify-slack colours and matrix_integration_tests", () => {
    const BASE = {
      SLACK_CHANNEL: "ci",
      WORKFLOW_NAME: "Workflow",
      BRANCH: "master",
      EVENT_NAME: "push",
      GITHUB_SERVER_URL: "https://github.com",
      GITHUB_REPOSITORY: "owner/repo",
      GITHUB_RUN_ID: "123",
      GITHUB_ACTOR: "tester",
    };

    function payload(env) {
      fs.rmSync(w.output, { force: true });
      w.runScript("notify-slack/payload.sh", { ...BASE, ...env });
      return { title: w.outputs().title, json: JSON.parse(w.outputs().json) };
    }

    test("test_matrix_integration_notification_omits_server_fields", () => {
      const summary = "PDI 11.1.0.2 PAN: 3 total, ✅ 3 passed, ❌ 0 failed, ⏭️ 0 skipped\nPDI 11.1.0.2 CARTE: no results found";
      const { title, json } = payload({
        FORMAT: "matrix_integration_tests",
        STATUS_ICONS: "true",
        SETUP_RESULT: "success",
        TESTS_RESULT: "failure",
        TESTS_SUMMARY: summary,
        SERVER_VERSION: "11.1",
        PLUGIN_VERSION: "1.0.0",
      });
      assert.equal(title, "Integration Tests");
      assert.equal(json.status, "failure");
      assert.equal(json.attachments[0].title, "Integration Tests");
      assert.equal(json.attachments[0].color, "danger");
      assert.deepEqual(json.attachments[0].fields.map(field => field.value), [
        "Event: <https://github.com/owner/repo/actions/runs/123|push>",
        "Status: failure ❌",
        "Branch: master",
        summary,
        "Setup: success, Integration tests: failure",
      ]);
    });

    test("test_matrix_integration_notification_uses_custom_title", () => {
      const { title, json } = payload({
        FORMAT: "matrix_integration_tests",
        NOTIFICATION_TITLE: "OTEL [Merge]",
        SETUP_RESULT: "success",
        TESTS_RESULT: "success",
      });
      assert.equal(title, "OTEL [Merge]");
      assert.equal(json.attachments[0].title, "OTEL [Merge]");
      assert.ok(json.attachments[0].fields.some(field => field.value === "Tests: no results found"));
    });

    test("test_notification_colour_follows_status", () => {
      for (const [format, env, color] of [
        ["pull_request", { RESULTS: "success success", PR_NUMBER: "42", PR_URL: "https://github.com/owner/repo/pull/42" }, "good"],
        ["pull_request", { RESULTS: "success failure", PR_NUMBER: "42", PR_URL: "https://github.com/owner/repo/pull/42" }, "danger"],
        ["pull_request", { RESULTS: "success cancelled", PR_NUMBER: "42", PR_URL: "https://github.com/owner/repo/pull/42" }, "warning"],
        ["integration_tests", { SETUP_RESULT: "success", TESTS_RESULT: "success" }, "good"],
        ["integration_tests", { SETUP_RESULT: "success", TESTS_RESULT: "skipped" }, "warning"],
        ["matrix_integration_tests", { SETUP_RESULT: "failure", TESTS_RESULT: "skipped" }, "danger"],
        ["matrix_integration_tests", { SETUP_RESULT: "success", TESTS_RESULT: "cancelled" }, "warning"],
      ]) {
        subtest(`${format} ${JSON.stringify(env)}`, () => {
          const { json } = payload({ FORMAT: format, ...env });
          assert.ok(json.attachments.length > 0);
          for (const attachment of json.attachments) assert.equal(attachment.color, color);
        });
      }
    });

    test("test_notify_slack_action_documents_matrix_format", () => {
      const action = fs.readFileSync(path.join(ACTIONS, "notify-slack/action.yml"), "utf8");
      assert.match(action, /matrix_integration_tests/);
    });
  });

  describe("failsafe-test-summary", () => {
    const MATRIX = JSON.stringify({
      include: [
        { pdi_version: "11.1.0.2", execution_type: "PAN" },
        { pdi_version: "11.1.0.2", execution_type: "CARTE" },
        { pdi_version: "11.0.0.5", execution_type: "SERVER" },
      ],
    });

    const TEMPLATES = {
      DIRECTORY_TEMPLATE: "failsafe-reports-{pdi_version}-{execution_type}",
      LABEL_TEMPLATE: "PDI {pdi_version} {execution_type}",
    };

    function report(relative, { completed = 0, errors = 0, failures = 0, skipped = 0 } = {}) {
      const file = path.join(w.base, "reports", relative, "failsafe-summary.xml");
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.writeFileSync(file, `<?xml version="1.0" encoding="UTF-8"?>
<failsafe-summary result="${failures + errors ? 255 : 0}" timeout="false">
  <completed>${completed}</completed>
  <errors>${errors}</errors>
  <failures>${failures}</failures>
  <skipped>${skipped}</skipped>
  <failureMessage/>
</failsafe-summary>
`);
    }

    function summarize(env = {}) {
      fs.rmSync(w.output, { force: true });
      fs.rmSync(w.summary, { force: true });
      const text = w.runScript("failsafe-test-summary/summarize.cjs", {
        SEARCH_DIRECTORY: "reports",
        MATRIX: "",
        DIRECTORY_TEMPLATE: "",
        LABEL_TEMPLATE: "",
        SUMMARY_FORMAT: "",
        ...env,
      });
      return { text, outputs: env.success === false ? {} : w.outputs() };
    }

    test("test_failsafe_summary_lists_matrix_cells", () => {
      report("failsafe-reports-11.1.0.2-PAN", { completed: 5, skipped: 1 });
      report("failsafe-reports-11.1.0.2-CARTE/integration-test/target/failsafe-reports", { completed: 4, failures: 1, errors: 1 });
      const { outputs } = summarize({ MATRIX, ...TEMPLATES });
      assert.equal(outputs.summary, [
        "PDI 11.1.0.2 PAN: 5 total, ✅ 4 passed, ❌ 0 failed, ⏭️ 1 skipped",
        "PDI 11.1.0.2 CARTE: 4 total, ✅ 2 passed, ❌ 2 failed, ⏭️ 0 skipped",
        "PDI 11.0.0.5 SERVER: no results found",
      ].join("\n"));
      assert.deepEqual([outputs.total, outputs.passed, outputs.failed, outputs.skipped, outputs.found],
        ["9", "6", "2", "1", "true"]);
      const markdown = fs.readFileSync(w.summary, "utf8");
      assert.match(markdown, /\| PDI 11\.0\.0\.5 SERVER \| - \| - \| - \| - \|/);
      assert.match(markdown, /\| \*\*Total\*\* \| \*\*9\*\* \| \*\*6\*\* \| \*\*2\*\* \| \*\*1\*\* \|/);
    });

    test("test_failsafe_summary_accepts_array_matrix_and_compact_format", () => {
      report("failsafe-reports-11.1.0.2-PAN", { completed: 2 });
      const { outputs } = summarize({
        MATRIX: JSON.stringify([{ pdi_version: "11.1.0.2", execution_type: "PAN" }, { pdi_version: "11.1.0.2", execution_type: "CARTE" }]),
        SUMMARY_FORMAT: "compact",
        ...TEMPLATES,
      });
      assert.equal(outputs.summary,
        "PDI 11.1.0.2 PAN: 2 total, ✅ 2 passed, ❌ 0 failed, ⏭️ 0 skipped; PDI 11.1.0.2 CARTE: no results found");
    });

    test("test_failsafe_summary_custom_templates", () => {
      report("it-PAN", { completed: 1 });
      const { outputs } = summarize({
        MATRIX: JSON.stringify([{ mode: "PAN" }]),
        DIRECTORY_TEMPLATE: "it-{mode}",
        LABEL_TEMPLATE: "Mode {mode}",
      });
      assert.equal(outputs.summary, "Mode PAN: 1 total, ✅ 1 passed, ❌ 0 failed, ⏭️ 0 skipped");
    });

    test("test_failsafe_summary_labels_cells_by_directory_without_label_template", () => {
      report("failsafe-reports-linux-21", { completed: 1 });
      const { outputs } = summarize({
        MATRIX: JSON.stringify([{ os: "linux", java: 21 }, { os: "windows", java: 17 }]),
        DIRECTORY_TEMPLATE: "failsafe-reports-{os}-{java}",
      });
      assert.equal(outputs.summary, [
        "linux-21: 1 total, ✅ 1 passed, ❌ 0 failed, ⏭️ 0 skipped",
        "windows-17: no results found",
      ].join("\n"));
    });

    test("test_failsafe_summary_action_has_no_product_defaults", () => {
      const action = fs.readFileSync(path.join(ACTIONS, "failsafe-test-summary/action.yml"), "utf8");
      const script = fs.readFileSync(path.join(ACTIONS, "failsafe-test-summary/summarize.cjs"), "utf8");
      for (const text of [action, script]) assert.doesNotMatch(text, /pdi|execution_type/i);
    });

    test("test_failsafe_summary_discovers_reports_without_matrix", () => {
      report("failsafe-reports-11.1.0.2-SERVER", { completed: 3, failures: 1 });
      report("other", { completed: 1, skipped: 1 });
      const { outputs } = summarize({ VERBOSE: "true" });
      assert.equal(outputs.summary, [
        "11.1.0.2-SERVER: 3 total, ✅ 2 passed, ❌ 1 failed, ⏭️ 0 skipped",
        "other: 1 total, ✅ 0 passed, ❌ 0 failed, ⏭️ 1 skipped",
      ].join("\n"));
    });

    test("test_failsafe_summary_without_reports", () => {
      const { outputs } = summarize({ MATRIX, ...TEMPLATES });
      assert.equal(outputs.summary, "Tests: no results found");
      assert.equal(outputs.found, "false");
      assert.equal(outputs.total, "0");
      assert.match(fs.readFileSync(w.summary, "utf8"), /No test results found\./);
    });

    test("test_failsafe_summary_rejects_invalid_input", () => {
      for (const [name, env, error] of [
        ["bad json", { MATRIX: "{" }, /The matrix is not valid JSON/],
        ["bad shape", { MATRIX: "{\"include\": 3}" }, /must be a JSON array of objects/],
        ["no template", { MATRIX }, /directory template is required with a matrix/],
        ["unknown key", { MATRIX: JSON.stringify([{ mode: "PAN" }]), ...TEMPLATES }, /placeholder \{pdi_version\} is not a matrix key/],
        ["traversal", { MATRIX: JSON.stringify([{ pdi_version: "../..", execution_type: "x" }]), DIRECTORY_TEMPLATE: "{pdi_version}" },
          /must be a single directory name/],
        ["separator", { MATRIX: JSON.stringify([{ pdi_version: "a/b", execution_type: "x" }]), ...TEMPLATES }, /must be a single directory name/],
        ["format", { SUMMARY_FORMAT: "table" }, /must be multiline or compact/],
      ]) {
        subtest(name, () => {
          const { text } = summarize({ success: false, ...env });
          assert.match(text, /::error::Unable to summarize test results/);
          assert.match(text, error);
        });
      }
    });

    test("test_failsafe_summary_action_wiring", () => {
      const action = fs.readFileSync(path.join(ACTIONS, "failsafe-test-summary/action.yml"), "utf8");
      assert.match(action, /run: node "\$GITHUB_ACTION_PATH\/summarize\.cjs"/);
      for (const output of ["summary", "total", "passed", "failed", "skipped", "found"]) {
        assert.match(action, new RegExp(`value: \\$\\{\\{ steps\\.summarize\\.outputs\\.${output} \\}\\}`));
      }
      for (const [variable, input] of [
        ["SEARCH_DIRECTORY", "search_directory"], ["MATRIX", "matrix"], ["DIRECTORY_TEMPLATE", "directory_template"],
        ["LABEL_TEMPLATE", "label_template"], ["DIRECTORY_PREFIX", "directory_prefix"],
        ["SUMMARY_FORMAT", "summary_format"], ["VERBOSE", "verbose"],
      ]) {
        assert.match(action, new RegExp(`${variable}: \\$\\{\\{ inputs\\.${input} \\}\\}`));
      }
    });
  });

  describe("notify-failsafe-tests workflow", () => {
    const WORKFLOW = path.join(ACTIONS, "..", "workflows", "notify-failsafe-tests.yml");

    // Extracts the run block of the "Compose the title" step.
    function titleScript() {
      const lines = fs.readFileSync(WORKFLOW, "utf8").split("\n");
      const start = lines.findIndex(line => line.includes("name: Compose the title"));
      const run = lines.findIndex((line, index) => index > start && line.trim() === "run: |");
      const indent = lines[run].indexOf("run:") + 2;
      const body = [];
      for (const line of lines.slice(run + 1)) {
        if (line.trim() && line.search(/\S/) < indent) break;
        body.push(line.slice(indent));
      }
      return body.join("\n");
    }

    test("test_notify_failsafe_title_names_run_kind", () => {
      const script = path.join(w.base, "title.sh");
      fs.writeFileSync(script, titleScript());
      for (const [event, prTitle, description, expected] of [
        ["pull_request", "Fix\nexporter", "", "IT | [PR] Fix exporter"],
        ["push", "", "Merge to master", "IT | [Merge] Merge to master"],
        ["workflow_dispatch", "", "", "IT | [Manual] run"],
        ["schedule", "", "Daily", "IT | [Scheduled] Daily"],
      ]) {
        subtest(event, () => {
          fs.rmSync(w.output, { force: true });
          const result = spawnSync("bash", ["-eo", "pipefail", script], {
            env: { ...w.env, EVENT: event, PR_TITLE: prTitle, TITLE: "IT", DESCRIPTION: description },
            encoding: "utf8",
          });
          assert.equal(result.status, 0, result.stderr);
          assert.equal(w.outputs().title, expected);
        });
      }
    });

    test("test_notify_failsafe_workflow_wiring", () => {
      const workflow = fs.readFileSync(WORKFLOW, "utf8");
      assert.doesNotMatch(workflow, /pdi|execution_type/i);
      assert.match(workflow, /uses: pentaho\/actions-common\/\.github\/actions\/failsafe-test-summary@stable/);
      assert.match(workflow, /uses: pentaho\/actions-common\/\.github\/actions\/notify-slack@stable/);
      assert.match(workflow, /format: matrix_integration_tests/);
      assert.match(workflow, /pattern: \$\{\{ inputs\.artifact_pattern \}\}/);
      assert.match(workflow, /search_directory: reports/);
      assert.match(workflow, /token: \$\{\{ secrets\.SLACK_TOKEN \}\}/);
      for (const input of ["matrix", "directory_template", "label_template", "directory_prefix"]) {
        assert.match(workflow, new RegExp(`${input}: \\$\\{\\{ inputs\\.${input} \\}\\}`));
      }
      for (const [input, value] of [["setup_result", "inputs.setup_result"], ["tests_result", "inputs.tests_result"],
        ["summary", "steps.summary.outputs.summary"], ["title", "steps.title.outputs.title"], ["channel", "inputs.slack_channels"]]) {
        assert.match(workflow, new RegExp(`${input}: \\$\\{\\{ ${value.replace(/\./g, "\\.")} \\}\\}`));
      }
    });
  });
});
