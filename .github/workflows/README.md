# Workflows Documentation

This folder contains GitHub Actions workflows and related documentation for Pentaho projects, including both reusable workflows and repository-internal/standalone workflows.
Below is an overview of the available documentation files.

---

## 📄 [COMMON_CHECKS.md](COMMON_CHECKS.md)

Documents the **core CI/CD workflows** that cover the full software delivery lifecycle — from pull request validation through to artifact promotion.

| Workflow | Purpose |
|----------|---------|
| [`pr.yml`](pr.yml) | Runs on every pull request: builds, tests, Sonar code quality scan, and Frogbot security scan. |
| [`merge.yml`](merge.yml) | Runs on merge: deploys SNAPSHOT artifacts and optionally produces a versioned/tagged Release Candidate with configurable property-token replacements. |
| [`release.yml`](release.yml) | Promotes a Release Candidate artifact from the dev repository to the release repository in Artifactory. |

Also includes:
- An introduction to **what reusable workflows are** and how they work in GitHub Actions.
- Notes on **required project files** (`sonar-project.properties`, `.github/release-versions.properties`).

---

## 📄 [AUXILIAR.md](AUXILIAR.md)

Documents the **auxiliary and supporting workflows** that are either called internally by the core workflows or serve specific standalone purposes.

| Workflow | Purpose |
|----------|---------|
| [`check.yml`](check.yml) | Validates all PR commit messages against the [Conventional Commits](https://www.conventionalcommits.org/) specification. |
| [`update-version.yml`](update-version.yml) | Automatically increments the patch version in `pom.xml` and `package.json` after a release. |
| [`publish-npm.yml`](publish-npm.yml) *(Legacy)* | Builds and publishes NPM packages to Artifactory, targeting either dev or release registries. Superseded by `pr-npm.yml`, `merge-npm.yml`, and `release-npm.yml`. |
| [`pr-npm.yml`](pr-npm.yml) | Runs PR checks for NPM projects: commit message validation, build, tests, Sonar scan, and Frogbot scan. |
| [`merge-npm.yml`](merge-npm.yml) | Runs on merge for NPM projects: builds, runs a Sonarqube scan, and publishes packages to the dev Artifactory registry. |
| [`release-npm.yml`](release-npm.yml) | Promotes an NPM package release to the release Artifactory registry, with optional dry-run. |
| [`bootstrap-image.yml`](bootstrap-image.yml) | Builds and pushes the CI runner Docker image to Artifactory for JDK 17 and JDK 21. |
| [`script-tests.yml`](script-tests.yml) | Runs npm build-info unit tests and plugin workflow and scanner regression tests on pull requests touching their scripts, shared actions or covered workflows. |
| [`pdi-plugin-compatibility-test.yml`](pdi-plugin-compatibility-test.yml) | Runs Maven plugin integration tests and archives the first Failsafe report directory found within the selected module, including the module itself. Missing reports fail the job. |

| [`integration-tests-npm.yml`](integration-tests-npm.yml) | npm Playwright tests with server-image SQL, optional PR plugins (`use_pr_build`), directory-enabled Practitest, Slack, automatic cleanup and default-off verbose diagnostics. |
| [`build-plugins.yml`](build-plugins.yml) | Maven build with `-DbiserverHome`, optional unit tests, SonarQube and FrogBot scans, and verbose diagnostics; uploads installed plugins as `pentaho-plugins`. |
| [`notify-pull-request.yml`](notify-pull-request.yml) | Slack notification summarizing a pull request workflow through shared `notify-slack` action. |
| [`notify-failsafe-tests.yml`](notify-failsafe-tests.yml) | Slack notification of a Maven Failsafe test matrix, one line per matrix cell, through the shared `failsafe-test-summary` and `notify-slack` actions. |

See [plugin workflow usage](AUXILIAR.md#plugin-workflow-usage-examples) for a project caller that chains both reusable workflows on pull requests and manual dispatch, plus the shared script-backed actions.

The [actionlint configuration](../actionlint.yaml) declares `k8s` and `orl-lab` as valid self-hosted runner labels.
