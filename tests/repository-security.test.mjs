// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import test from "node:test";
import { parse } from "yaml";

const load = (name) =>
  parse(
    readFileSync(
      new URL("../.github/workflows/" + name, import.meta.url),
      "utf8"
    )
  );
const quality = load("quality.yml");
const deployment = load("deploy-uberspace.yml");
const dailyWorkflow = "daily-repository-security.yml";
const boundaries = [
  ["required quality build", quality.jobs.build],
  ["Uberspace publication", deployment.jobs.deploy],
];

function admission(job) {
  return job.steps?.find(
    (step) => step.name === "Require clean repository security"
  );
}

for (const [name, job] of boundaries) {
  test(name + " scans exact source read-only before build execution", () => {
    assert.deepEqual(job.permissions, { contents: "read" });
    const steps = job.steps;
    assert.deepEqual(steps[0].with, {
      ref: "${{ github.sha }}",
      "persist-credentials": false,
    });
    const scan = steps.find((step) => step.id === "repository-security");
    assert.equal(
      scan?.uses,
      "./.github/actions/trivy-repository-scan"
    );
    for (const key of ["with", "env", "if", "continue-on-error"]) {
      assert.equal(Object.hasOwn(scan, key), false);
    }
    const gate = admission(job);
    assert.equal(steps.indexOf(scan), 1);
    assert.equal(steps.indexOf(gate), 2);
    assert.equal(gate.if, "${{ always() }}");
    assert.equal(gate.shell, "bash");
    assert.equal(Object.hasOwn(gate, "continue-on-error"), false);
    assert.deepEqual(gate.env, {
      SCAN_OUTCOME: "${{ steps.repository-security.outcome }}",
      GATE_STATE: "${{ steps.repository-security.outputs.gate-state }}",
    });
    for (const step of steps.slice(3)) {
      assert.equal(
        step.if,
        undefined,
        "later steps must retain default success() admission"
      );
      assert.equal(Object.hasOwn(step, "continue-on-error"), false);
    }
    assert.ok(
      steps.slice(3).some((step) => step.run?.includes("npm run build"))
    );
  });

  test(
    name +
      " admits only successful CLEAN evidence and prints no untrusted state",
    () => {
      // Execute the real workflow guard. Before adoption, no admission phase runs.
      const command = admission(job)?.run ?? "";
      for (const outcome of [
        "success",
        "failure",
        "cancelled",
        "skipped",
        "",
      ]) {
        for (const state of [
          "CLEAN",
          "ACTIONABLE",
          "REVIEW_REQUIRED",
          "UNKNOWN_STALE",
          "",
          "CLEAN;true",
        ]) {
          const result = spawnSync(
            "bash",
            ["--noprofile", "--norc", "-eo", "pipefail", "-c", command],
            {
              encoding: "utf8",
              env: { ...process.env, SCAN_OUTCOME: outcome, GATE_STATE: state },
            }
          );
          assert.equal(
            result.status === 0,
            outcome === "success" && state === "CLEAN",
            outcome + "/" + state
          );
          assert.equal(result.stdout, "");
          assert.equal(result.stderr, "");
        }
      }
    }
  );
}

test("quality preserves its required build identity and never skips it through dependencies", () => {
  assert.equal(quality.jobs.build.name, "Astro Build / Build Project");
  assert.equal(quality.jobs.build.if, undefined);
  assert.equal(quality.jobs.build.needs, undefined);
  assert.deepEqual(quality.on.push.branches, ["main"]);
  assert.deepEqual(quality.on.pull_request.branches, ["main"]);
});

test("CodeQL retains its independent schedule and source triggers", () => {
  const codeql = load("codeql.yml");
  assert.deepEqual(codeql.on, {
    push: { branches: ["main"] },
    pull_request: { branches: ["main"] },
    schedule: [{ cron: "0 2 * * *" }],
  });
  assert.deepEqual(codeql.jobs.analyze.strategy.matrix.language, [
    "javascript-typescript",
  ]);
});

test("daily assessment only reuses the required source scan and CLEAN gate", () => {
  const daily = load(dailyWorkflow);
  assert.deepEqual(Object.keys(daily).sort(), [
    "jobs",
    "name",
    "on",
    "permissions",
  ]);
  assert.deepEqual(daily.on, {
    schedule: [{ cron: "37 3 * * *" }],
    workflow_dispatch: null,
  });
  assert.deepEqual(daily.permissions, { contents: "read" });
  assert.deepEqual(Object.keys(daily.jobs), ["repository-security"]);
  const job = daily.jobs["repository-security"];
  assert.deepEqual(Object.keys(job).sort(), [
    "name",
    "runs-on",
    "steps",
    "timeout-minutes",
  ]);
  const qualityBuild = quality.jobs.build;
  assert.equal(job["runs-on"], qualityBuild["runs-on"]);
  assert.equal(job["timeout-minutes"], qualityBuild["timeout-minutes"]);
  const [guard, ...assessment] = job.steps;
  assert.deepEqual(Object.keys(guard).sort(), ["name", "run", "shell"]);
  assert.equal(guard.shell, "bash");
  // These are the exact checkout, immutable scanner, and shell gate exercised above.
  assert.deepEqual(assessment, qualityBuild.steps.slice(0, 3));
});

test("daily schedule and diagnostic admit only exact protected website main", () => {
  const guard = load(dailyWorkflow).jobs["repository-security"].steps[0];
  const cases = [
    {},
    { GITHUB_EVENT_NAME: "push" },
    { GITHUB_REPOSITORY: "Other/secpal.app" },
    { GITHUB_REF: "refs/heads/topic" },
    { GITHUB_REF: "refs/tags/main" },
    { GITHUB_REF_PROTECTED: "false" },
    { GITHUB_REF_PROTECTED: "" },
    { GITHUB_SHA: "main" },
    { GITHUB_SHA: "a".repeat(39) },
    { GITHUB_SHA: "A".repeat(40) },
    { GITHUB_SHA: "" },
  ];
  for (const event of ["schedule", "workflow_dispatch"]) {
    for (const [index, changes] of cases.entries()) {
      const result = spawnSync(
        "bash",
        ["--noprofile", "--norc", "-eo", "pipefail", "-c", guard.run],
        {
          encoding: "utf8",
          env: {
            GITHUB_EVENT_NAME: event,
            GITHUB_REPOSITORY: "SecPal/secpal.app",
            GITHUB_REF: "refs/heads/main",
            GITHUB_REF_PROTECTED: "true",
            GITHUB_SHA: "a".repeat(40),
            ...changes,
          },
        }
      );
      assert.equal(result.status, index === 0 ? 0 : 1, event + "/" + index);
      assert.equal(result.stdout, "");
      if (index === 0) {
        assert.equal(result.stderr, "");
      } else {
        assert.match(
          result.stderr,
          /requires protected SecPal\/secpal\.app main/
        );
      }
    }
  }
});

test("publication stays main-only with credentials and atomic SSH after security admission", () => {
  const job = deployment.jobs.deploy;
  const steps = job.steps;
  const credentials = steps.findIndex(
    (step) => step.name === "Install restricted SSH credentials"
  );
  const publish = steps.findIndex((step) => step.name === "Publish atomically");
  const build = steps.findIndex((step) => step.name === "Build static release");
  const gate = steps.indexOf(admission(job));
  assert.deepEqual(deployment.permissions, { contents: "read" });
  assert.deepEqual(job.permissions, { contents: "read" });
  assert.deepEqual(deployment.on.push.branches, ["main"]);
  assert.equal(Object.hasOwn(deployment.on, "workflow_dispatch"), true);
  assert.equal(Object.hasOwn(deployment.on, "pull_request"), false);
  assert.equal(job.if, "${{ github.ref == 'refs/heads/main' }}");
  assert.deepEqual(deployment.concurrency, {
    group: "deploy-uberspace-secpal-app",
    "cancel-in-progress": false,
  });
  assert.ok(
    gate >= 0 && build > gate && credentials > build && publish > credentials
  );
  assert.equal(
    steps
      .slice(0, credentials)
      .some((step) => JSON.stringify(step).includes("secrets.")),
    false
  );
  assert.deepEqual(steps[credentials].env, {
    UBERSPACE_KNOWN_HOSTS: "${{ secrets.UBERSPACE_KNOWN_HOSTS }}",
    UBERSPACE_SSH_KEY: "${{ secrets.UBERSPACE_SSH_KEY }}",
  });
  assert.deepEqual(steps[publish].env, { REVISION: "${{ github.sha }}" });
  assert.match(steps[publish].run, /StrictHostKeyChecking=yes/);
  assert.match(steps[publish].run, /UserKnownHostsFile=/);
  assert.match(steps[publish].run, /deploy-secpal-app \$REVISION/);
});

test("CI-only deliveries do not publish the website", () => {
  assert.deepEqual(deployment.on.push["paths-ignore"], [
    ".github/**",
    "tests/**",
    ".pre-commit-config.yaml",
  ]);
  assert.ok(Object.hasOwn(deployment.on, "workflow_dispatch"));
  assert.deepEqual(deployment.on.push.branches, ["main"]);
  const ignored = (path) =>
    deployment.on.push["paths-ignore"].some((pattern) =>
      pattern.endsWith("/**")
        ? path.startsWith(pattern.slice(0, -2))
        : path === pattern
    );
  assert.ok(ignored(".github/workflows/" + dailyWorkflow));
  assert.ok(ignored("tests/repository-security.test.mjs"));
  for (const path of [
    "src/pages/index.astro",
    "public/favicon.svg",
    "package-lock.json",
  ]) {
    assert.ok(!ignored(path));
  }
});
