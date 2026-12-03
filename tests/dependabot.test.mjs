// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import test from "node:test";
import { parse } from "yaml";

test("the retired Dependabot auto-merge workflow is absent", () => {
  assert.equal(existsSync(".github/workflows/dependabot-auto-merge.yml"), false);
});

test("Actions groups leave every shared component independent", () => {
  const config = parse(readFileSync(".github/dependabot.yml", "utf8"));
  const groups = config.updates.find(
    (entry) => entry["package-ecosystem"] === "github-actions"
  ).groups;
  assert.deepEqual(Object.keys(groups).sort(), [
    "github-actions-major",
    "github-actions-minor",
    "github-actions-patch",
  ]);
  for (const kind of ["patch", "minor", "major"]) {
    assert.deepEqual(groups[`github-actions-${kind}`]["update-types"], [kind]);
    assert.deepEqual(groups[`github-actions-${kind}`]["exclude-patterns"], [
      "SecPal/.github/*",
    ]);
  }
});
