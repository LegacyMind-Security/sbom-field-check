// node test/make-golden.mjs: write test/golden/<fixture>.json from the package module.
// The golden files are the contract the Python port is held to.
import { mkdirSync, writeFileSync } from "node:fs";
import { checkSbom } from "../src/check.ts";
import { fixtureNames, reportOf, GOLDEN } from "./report.mjs";
import { toText } from "../lib/text.mjs";
import { makeCases } from "./differential.mjs";
mkdirSync(GOLDEN, { recursive: true });
for (const f of fixtureNames()) {
  const r = reportOf(checkSbom, f);
  writeFileSync(new URL(`${f}.json`, GOLDEN), JSON.stringify(r, null, 1) + "\n");
  writeFileSync(new URL(`${f}.txt`, GOLDEN), toText(r.report, f));
}
writeFileSync(
  new URL("differential.cases", GOLDEN),
  "[\n" + makeCases(checkSbom).map((c) => JSON.stringify(c)).join(",\n") + "\n]\n",
);
