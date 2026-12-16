// Seeded single-value mutations of the small fixtures, with the sha256 of the TypeScript result for
// each. The Python port (python/tests/test_golden.py) applies the same mutation and must hash the same.
// Canonical form on both sides: keys sorted, no spaces, every non-ASCII char as \uXXXX.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { FIXTURES } from "./report.mjs";

export const BASES = [
  "tr-complete-smoke.cdx16.json",
  "tr-complete-smoke.spdx3.json",
  "spdx-example11.spdx23.json",
  "spdx-example11.spdx3.json",
  "st-stm32cubef4-1.28.3.cdx.json",
];
const PER_BASE = 160;
// Replacement values aimed at the edges of each rule: placeholders, whitespace, URL and URI forms,
// e-mail, hashes, dates, licence expressions, wrong types.
const VALUES = [
  null, "", " ", "NOASSERTION", "NONE", "UNKNOWN", "Other", "See LICENSE", "...", 0, 1.5, true, [], {},
  "http:example.com", "https://[::1]/x", "https://a.b:99999/", "https://a.b:8080/x", "https://user@a.b",
  "ftp://a.b/x", "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79", "a@b.cd", "a@b", "mailto:a@b.cd",
  "a".repeat(128), "f".repeat(127), "2026-01-01", "2025-12-31T23:59:59+01:00", "Tue, 1 Jul 2025 10:00:00 GMT",
  "MIT", "mit OR apache-2.0", "MIT AND (", "GPL-2.0+", "GPL-2.0-only WITH LicenseRef-scancode-x",
  "Classpath-exception-2.0", "LicenseRef-Acme-1", "Apache License 2.0", "https://opensource.org/licenses/MIT",
  "concluded", "declared", "complete", "not_specified", "distribution", "source-distribution", "vcs", "bom",
  "executable", "archive", "structured", "application", "firmware", "source", "sha512", "SHA-512",
  "  padded value  ", "Ünïcödé ✓", "1.6", "1.5", "3.0.1", "SPDX-2.2.1",
];
// Systematic sweep: every string leaf of the TR-complete smoke files set to each edge value, so a rule
// with one narrow edge (host without a dot, nesting depth, a purpose on a package with files) is hit.
const SWEEP_BASES = ["tr-complete-smoke.cdx16.json", "tr-complete-smoke.spdx3.json"];
const SWEEP = [
  "", "UNKNOWN", "https://localhost/x", "((MIT))", "(((MIT OR Apache-2.0)))", "application", "firmware",
  "source", "https://spdx.org/licenses/MIT", "LicenseRef-scancode-x", null,
];

function mulberry32(a) {
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function paths(v, at = [], out = []) {
  if (at.length) out.push(at);
  if (Array.isArray(v)) v.forEach((x, i) => paths(x, [...at, i], out));
  else if (v && typeof v === "object") for (const k of Object.keys(v)) paths(v[k], [...at, k], out);
  return out;
}

export function applyCase(doc, c) {
  const parent = c.path.slice(0, -1).reduce((o, k) => o[k], doc);
  const last = c.path[c.path.length - 1];
  if (c.op === "del") {
    if (Array.isArray(parent)) parent.splice(last, 1);
    else delete parent[last];
  } else parent[last] = c.op === "wrap" ? [parent[last]] : c.value;
  return doc;
}

export function canon(v) {
  const sort = (x) =>
    Array.isArray(x)
      ? x.map(sort)
      : x && typeof x === "object"
        ? Object.fromEntries(Object.keys(x).sort().map((k) => [k, sort(x[k])]))
        : x;
  return JSON.stringify(sort(v)).replace(
    /[\u0080-￿]/g,
    (ch) => `\\u${ch.charCodeAt(0).toString(16).padStart(4, "0")}`,
  );
}

export const sha = (v) => createHash("sha256").update(canon(v)).digest("hex");

export function makeCases(checkSbom) {
  const rand = mulberry32(20261216);
  const cases = [];
  for (const base of BASES) {
    const text = readFileSync(new URL(base, FIXTURES), "utf8");
    const all = paths(JSON.parse(text));
    for (let n = 0; n < PER_BASE; n++) {
      const path = all[Math.floor(rand() * all.length)];
      const r = rand();
      const c =
        r < 0.15
          ? { base, path, op: "del" }
          : r < 0.22
            ? { base, path, op: "wrap" }
            : { base, path, op: "set", value: VALUES[Math.floor(rand() * VALUES.length)] };
      const doc = applyCase(JSON.parse(text), c);
      cases.push({ ...c, sha: sha(checkSbom(JSON.stringify(doc))) });
    }
  }
  for (const base of SWEEP_BASES) {
    const text = readFileSync(new URL(base, FIXTURES), "utf8");
    const parsed = JSON.parse(text);
    const leaf = (path) => path.reduce((o, k) => o[k], parsed);
    for (const path of paths(parsed).filter((p) => typeof leaf(p) === "string"))
      for (const value of SWEEP) {
        const c = { base, path, op: "set", value };
        cases.push({ ...c, sha: sha(checkSbom(JSON.stringify(applyCase(JSON.parse(text), c)))) });
      }
  }
  return cases;
}
