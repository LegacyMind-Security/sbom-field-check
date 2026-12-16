// node scripts/build.mjs: src/check.ts -> dist/check.js by stripping the types (Node >= 22.13).
// check.ts has no runtime TypeScript (no enums, namespaces or parameter properties), so the
// output is the same code with the annotations removed. src/check.ts ships as the types.
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { stripTypeScriptTypes } from "node:module";

const src = readFileSync(new URL("../src/check.ts", import.meta.url), "utf8");
mkdirSync(new URL("../dist/", import.meta.url), { recursive: true });
writeFileSync(
  new URL("../dist/check.js", import.meta.url),
  "// Generated from src/check.ts by scripts/build.mjs. Edit the source, not this file.\n" +
    stripTypeScriptTypes(src, { mode: "strip" }),
);
