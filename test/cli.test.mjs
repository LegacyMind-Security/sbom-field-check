// The CLI as a user runs it: exit codes 0/1/2 as documented, --json equal to the golden reports.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { fixtureNames, FIXTURES, GOLDEN } from "./report.mjs";

const BIN = fileURLToPath(new URL("../bin/sbom-field-check.mjs", import.meta.url));
const fx = (f) => fileURLToPath(new URL(f, FIXTURES));
const cli = (...args) => spawnSync(process.execPath, [BIN, ...args], { encoding: "utf8" });

test("exit 0: every field the TR always asks for is there (SPDX 3.0.1, all fields, LicenseRef)", () => {
  const r = cli(fx("tr-complete-smoke.spdx3.json"));
  assert.equal(r.status, 0, r.stdout + r.stderr);
});

test("exit 1: checked, with gaps (ST STM32CubeF4 v1.29.0; the CycloneDX all-fields file names its licence)", () => {
  assert.equal(cli(fx("st-stm32cubef4-1.29.0.cdx.json")).status, 1);
  assert.equal(cli(fx("tr-complete-smoke.cdx16.json")).status, 1); // § 6.1: licence by name
  assert.equal(cli(fx("tr-nearmiss-sha512.cdx16.json")).status, 1);
});

test("exit 2: missing file, no SBOM, no file given", () => {
  assert.equal(cli("/nonexistent/sbom.json").status, 2);
  assert.equal(cli(fileURLToPath(new URL("../package.json", import.meta.url))).status, 2);
  assert.equal(cli().status, 2);
  // One unreadable file among good ones still exits 2.
  assert.equal(cli(fx("tr-complete-smoke.spdx3.json"), "/nonexistent/sbom.json").status, 2);
});

test("--help and --version exit 0", () => {
  assert.equal(cli("--help").status, 0);
  assert.match(cli("--version").stdout, /^\d+\.\d+\.\d+\s*$/);
});

for (const f of fixtureNames()) {
  test(`${f}: --json equals the golden report`, () => {
    const r = cli(fx(f), "--json");
    const got = JSON.parse(r.stdout);
    const golden = JSON.parse(readFileSync(new URL(`${f}.json`, GOLDEN), "utf8"));
    assert.equal(got.ok, true);
    assert.deepEqual(got.report, golden.report);
  });
}

test("text report for ST v1.29.0 carries the numbers a manufacturer acts on", () => {
  const out = cli(fx("st-stm32cubef4-1.29.0.cdx.json")).stdout;
  for (const s of [
    "CycloneDX 1.5 JSON: not accepted for new SBOMs",
    "Components  141, of which 1 logical (TR 3.2.2)",
  ])
    assert.ok(out.includes(s), s);
  assert.match(out, /SHA-512 of the deployable\s+5\.2\.2\s+0\/140\s+missing on all/);
  assert.match(out, /Component creator\s+5\.2\.2\s+0\/141\s+missing on all; 120 carry it in supplier, author or publisher/);
  assert.match(out, /76\/140 components with a licence name it by SPDX identifier/);
  assert.match(out, /62x\s+Ultimate Liberty license \(SLA0044\)\s+\(name instead of identifier\)/);
  assert.match(out, /Field coverage, no statement of conformity\./);
  assert.doesNotMatch(out, /complian|conform(?!ity\.)|certif/i);
});
