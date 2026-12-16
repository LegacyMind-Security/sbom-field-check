// The package must give the same report as the website checker (www.legacymind.de/en/sbom-checker)
// on every fixture, and the same as the committed golden JSON. Inside the LegacyMind monorepo the
// website module sits at ../../../website; in the standalone repo that half is skipped.
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { checkSbom } from "../src/check.ts";
import { fixtureNames, reportOf, FIXTURES, GOLDEN } from "./report.mjs";

const WEBSITE = new URL("../../../website/src/lib/sbom-check/check.ts", import.meta.url);
const WEBSITE_FX = new URL("../../../website/scripts/fixtures/sbom/", import.meta.url);
const site = existsSync(WEBSITE) ? await import(WEBSITE.href) : null;

test("fixtures are present", () => assert.ok(fixtureNames().length >= 11));

for (const f of fixtureNames()) {
  test(`${f}: package report equals golden`, () => {
    const golden = JSON.parse(readFileSync(new URL(`${f}.json`, GOLDEN), "utf8"));
    assert.deepEqual(reportOf(checkSbom, f), golden);
  });
  test(`${f}: package report equals the website checker`, { skip: !site && "no website module" }, () => {
    assert.deepEqual(reportOf(checkSbom, f), reportOf(site.checkSbom, f));
  });
  test(`${f}: fixture is byte-identical to the website's`, { skip: !site && "no website module" }, () => {
    assert.equal(
      readFileSync(new URL(f, FIXTURES), "utf8"),
      readFileSync(new URL(f, WEBSITE_FX), "utf8"),
    );
  });
}

test("the module itself is the website's, byte for byte", { skip: !site && "no website module" }, () => {
  assert.equal(
    readFileSync(new URL("../src/check.ts", import.meta.url), "utf8"),
    readFileSync(WEBSITE, "utf8"),
  );
});

test("text report equals the golden text on every fixture (the Python port's contract too)", async () => {
  const { toText } = await import("../lib/text.mjs");
  for (const f of fixtureNames())
    assert.equal(toText(reportOf(checkSbom, f).report, f), readFileSync(new URL(`${f}.txt`, GOLDEN), "utf8"), f);
});

test("differential cases reproduce from the package module", async () => {
  const { makeCases } = await import("./differential.mjs");
  const committed = JSON.parse(readFileSync(new URL("differential.cases", GOLDEN), "utf8"));
  assert.deepEqual(makeCases(checkSbom), committed);
});
