"use strict";

const fs = require("fs");
const path = require("path");
const { randomUUID } = require("crypto");

const SUMMARY_FILE = "failsafe-summary.xml";

function findSummaries(dir) {
  const found = [];
  if (!fs.existsSync(dir)) return found;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) found.push(...findSummaries(full));
    else if (entry.isFile() && entry.name === SUMMARY_FILE) found.push(full);
  }
  return found;
}

function count(xml, tag) {
  const match = xml.match(new RegExp(`<${tag}>\\s*(\\d+)\\s*</${tag}>`));
  return match ? Number(match[1]) : 0;
}

function readSummary(file) {
  const xml = fs.readFileSync(file, "utf8");
  if (!/<failsafe-summary[\s>]/.test(xml)) throw new Error(`${file} is not a Failsafe summary.`);
  const total = count(xml, "completed");
  const failed = count(xml, "failures") + count(xml, "errors");
  const skipped = count(xml, "skipped");
  return { total, passed: Math.max(total - failed - skipped, 0), failed, skipped };
}

function add(target, counts) {
  for (const key of Object.keys(target)) target[key] += counts[key];
}

function zero() {
  return { total: 0, passed: 0, failed: 0, skipped: 0 };
}

function render(template, cell, name) {
  return template.replace(/\{([^{}]+)\}/g, (_, key) => {
    if (!Object.prototype.hasOwnProperty.call(cell, key)) {
      throw new Error(`The ${name} placeholder {${key}} is not a matrix key.`);
    }
    return String(cell[key]);
  });
}

function parseMatrix(value) {
  if (!value.trim()) return null;
  let matrix;
  try {
    matrix = JSON.parse(value);
  } catch (error) {
    throw new Error(`The matrix is not valid JSON: ${error.message}`);
  }
  const cells = Array.isArray(matrix) ? matrix : matrix?.include;
  if (!Array.isArray(cells) || cells.some((cell) => !cell || typeof cell !== "object" || Array.isArray(cell))) {
    throw new Error("The matrix must be a JSON array of objects or an object with an include array of objects.");
  }
  return cells;
}

function cellDirectory(root, name) {
  if (!name || name === "." || name === ".." || /[\\/]/.test(name)) {
    throw new Error(`The report directory ${JSON.stringify(name)} must be a single directory name.`);
  }
  return path.join(root, name);
}

function main() {
  const root = path.resolve(process.env.SEARCH_DIRECTORY || ".");
  const summaryFormat = process.env.SUMMARY_FORMAT || "multiline";
  if (!["multiline", "compact"].includes(summaryFormat)) {
    throw new Error("The summary format must be multiline or compact.");
  }
  const directoryTemplate = process.env.DIRECTORY_TEMPLATE || "";
  const labelTemplate = process.env.LABEL_TEMPLATE || "";
  const prefix = process.env.DIRECTORY_PREFIX ?? "failsafe-reports-";
  const directoryLabel = (directory) => (prefix && directory.startsWith(prefix) ? directory.slice(prefix.length) : directory);

  const cells = [];
  const matrix = parseMatrix(process.env.MATRIX || "");
  if (matrix) {
    if (!directoryTemplate) throw new Error("The directory template is required with a matrix.");
    for (const cell of matrix) {
      const name = render(directoryTemplate, cell, "directory_template");
      const label = labelTemplate ? render(labelTemplate, cell, "label_template") : directoryLabel(name);
      cells.push({ label, files: findSummaries(cellDirectory(root, name)) });
    }
  } else {
    const groups = new Map();
    for (const file of findSummaries(root)) {
      const relative = path.relative(root, file).split(path.sep);
      const directory = relative.length > 1 ? relative[0] : path.basename(root);
      const label = directoryLabel(directory);
      if (!groups.has(label)) groups.set(label, []);
      groups.get(label).push(file);
    }
    for (const [label, files] of groups) cells.push({ label, files });
  }

  const totals = zero();
  const parsed = [];
  const line = (name, counts) =>
    `${name}: ${counts.total} total, ✅ ${counts.passed} passed, ❌ ${counts.failed} failed, ⏭️ ${counts.skipped} skipped`;
  const rows = cells.map(({ label, files }) => {
    if (files.length === 0) return { label, counts: null, text: `${label}: no results found` };
    const counts = zero();
    for (const file of files) {
      add(counts, readSummary(file));
      parsed.push(file);
    }
    add(totals, counts);
    return { label, counts, text: line(label, counts) };
  });

  const found = parsed.length > 0;
  const summary = found ? rows.map((row) => row.text).join(summaryFormat === "multiline" ? "\n" : "; ") : "Tests: no results found";

  console.log(summary);
  if (process.env.VERBOSE === "true") {
    for (const file of parsed) console.log(`  parsed ${path.relative(root, file) || file}`);
  }

  if (process.env.GITHUB_OUTPUT) {
    const lines = Object.entries(totals).map(([key, value]) => `${key}=${value}`);
    lines.push(`found=${found}`);
    const delimiter = randomUUID();
    lines.push(`summary<<${delimiter}`, summary, delimiter);
    fs.appendFileSync(process.env.GITHUB_OUTPUT, `${lines.join("\n")}\n`);
  }

  if (process.env.GITHUB_STEP_SUMMARY) {
    const cellText = (counts, key) => (counts ? counts[key] : "-");
    const markdown = found
      ? [
          "## Failsafe test results",
          "",
          "| Cell | Total | Passed | Failed | Skipped |",
          "| --- | ---: | ---: | ---: | ---: |",
          ...rows.map(({ label, counts }) =>
            `| ${label} | ${cellText(counts, "total")} | ${cellText(counts, "passed")} | ${cellText(counts, "failed")} | ${cellText(counts, "skipped")} |`),
          `| **Total** | **${totals.total}** | **${totals.passed}** | **${totals.failed}** | **${totals.skipped}** |`,
          ""
        ]
      : ["## Failsafe test results", "", "No test results found.", ""];
    fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${markdown.join("\n")}\n`);
  }
}

try {
  main();
} catch (error) {
  console.error(`::error::Unable to summarize test results: ${error.message}`);
  process.exitCode = 1;
}
