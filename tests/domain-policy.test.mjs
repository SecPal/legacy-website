// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const unapprovedSubdomain = ["Unapproved", "SECPAL", "APP"].join(".");
const forbiddenDomain = ["secpal", "xyz"].join(".");
const domainCheckScript = fileURLToPath(
  new URL("../scripts/check-domains.sh", import.meta.url)
);

test("the domain policy rejects an unapproved mixed-case subdomain beside an allowed host", (t) => {
  const temporaryDirectory = mkdtempSync(
    join(tmpdir(), "secpal-domain-policy-")
  );
  t.after(() => rmSync(temporaryDirectory, { recursive: true, force: true }));

  writeFileSync(
    join(temporaryDirectory, "mixed-host.md"),
    `Current site: secpal.app; unapproved site: ${unapprovedSubdomain}`
  );

  assert.throws(
    () =>
      execFileSync("bash", [domainCheckScript], {
        cwd: temporaryDirectory,
        encoding: "utf8",
      }),
    (error) => {
      assert.equal(error?.status, 1);
      assert.match(error.stdout, /Found forbidden domains:/);
      assert.ok(error.stdout.includes(unapprovedSubdomain));
      return true;
    }
  );
});

test("the domain policy rejects a forbidden domain beside an allowed host", (t) => {
  const temporaryDirectory = mkdtempSync(
    join(tmpdir(), "secpal-domain-policy-")
  );
  t.after(() => rmSync(temporaryDirectory, { recursive: true, force: true }));

  writeFileSync(
    join(temporaryDirectory, "mixed-domain.md"),
    `Current site: secpal.app; forbidden site: ${forbiddenDomain}`
  );

  assert.throws(
    () =>
      execFileSync("bash", [domainCheckScript], {
        cwd: temporaryDirectory,
        encoding: "utf8",
      }),
    (error) => {
      assert.equal(error?.status, 1);
      assert.match(error.stdout, /Found forbidden domains:/);
      assert.ok(error.stdout.includes(forbiddenDomain));
      return true;
    }
  );
});
