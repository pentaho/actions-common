"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { test } = require("node:test");

const workflow = fs.readFileSync(path.resolve(__dirname, "../../workflows/merge.yml"), "utf8");
const [, snapshot, releaseCandidate] = workflow.split(/^  (?:snapshot|release-candidate):$/m);

function step(job, label) {
  const block = job.split(/^      - /m).find(block => block.split("\n").some(
    (line, index) => line === (index === 0 ? label : `        ${label}`),
  ));
  assert.ok(block, `Missing step with ${label}`);
  return block;
}

test("merge dry runs verify without deploying; regular builds still deploy", () => {
  assert.match(workflow, /^      dry_run:\n        type: boolean\n        required: false\n        default: false$/m);

  const snapshotBuild = step(snapshot, "id: Build_Unit_Test");
  assert.ok(snapshotBuild.includes(
    "mvn clean ${{ inputs.dry_run && 'verify -P!cicd-release -Dmaven.deploy.skip=true' || 'deploy' }}",
  ));

  const rcBuild = step(releaseCandidate, "id: Build_Unit_Test");
  assert.ok(rcBuild.includes("mvn clean ${{ inputs.dry_run && 'verify' || 'deploy' }}"));
  assert.ok(rcBuild.includes(
    "${{ inputs.dry_run && '-P!cicd-release -Dmaven.deploy.skip=true' || '-Pcicd-release' }}",
  ));
});

test("merge dry runs skip tags, artifact links, and notifications", () => {
  for (const name of ["Tag release", "Create artifacts download links"]) {
    assert.match(step(releaseCandidate, `name: ${name}`), /^        if: \$\{\{ !inputs\.dry_run \}\}$/m);
  }
  for (const job of [snapshot, releaseCandidate]) {
    assert.match(step(job, "name: Report notifications"), /^        if: \$\{\{ always\(\) && !inputs\.dry_run \}\}$/m);
  }
});

test("enabled npm build-info step receives dry-run mode even after a build failure", () => {
  const buildInfo = step(releaseCandidate, "name: Add npm modules to the build-info");
  assert.match(buildInfo, /^        if: \$\{\{ !cancelled\(\) && inputs\.add_npm_buildinfo == true \}\}$/m);
  assert.match(buildInfo, /^          dry_run: \$\{\{ inputs\.dry_run \}\}$/m);
});
