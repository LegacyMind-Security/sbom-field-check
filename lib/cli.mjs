// sbom-field-check <file...> [--json]   |   sbom-field-check mcp
import { readFileSync } from "node:fs";
import { checkFile, hasGaps } from "./run.mjs";
import { toText, ERRORS } from "./text.mjs";

const VERSION = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")).version;
const HELP = `sbom-field-check ${VERSION}

Which fields of BSI TR-03183-2 v2.1.0 an SBOM fills, per component, and where data
sits in a field the TR does not read. CycloneDX (JSON, XML) and SPDX (2.x, 3.0.1 JSON).

Usage
  sbom-field-check <file...>          report as text
  sbom-field-check <file...> --json   report as JSON (one object per file)
  sbom-field-check mcp                start the MCP server on stdio

Exit codes
  0  every field the TR asks for in all cases is there (format, 5.2.1, 5.2.2, 6.1 identifier form)
  1  the file was checked and has gaps
  2  a file could not be read or is not a CycloneDX or SPDX SBOM

Field coverage, no statement of conformity. https://www.legacymind.de/en/sbom-checker`;

export async function main(argv) {
  if (argv[0] === "mcp") {
    const { serve } = await import("./mcp.mjs");
    await serve();
    return null;
  }
  if (argv.includes("--version") || argv.includes("-v")) {
    console.log(VERSION);
    return 0;
  }
  const files = argv.filter((a) => !a.startsWith("-"));
  if (argv.includes("--help") || argv.includes("-h")) {
    console.log(HELP);
    return 0;
  }
  if (!files.length) {
    console.error(HELP);
    return 2;
  }
  const json = argv.includes("--json");
  let code = 0;
  const results = [];
  for (const f of files) {
    const r = await checkFile(f);
    if (!r.ok) {
      code = 2;
      if (json) results.push({ file: f, ok: false, error: r.error });
      else console.error(`${f}: ${ERRORS[r.error] ?? r.error}`);
      continue;
    }
    if (hasGaps(r.report) && code === 0) code = 1;
    if (json) results.push({ file: f, ok: true, report: r.report });
    else console.log(toText(r.report, f) + (files.length > 1 ? "\n" : ""));
  }
  if (json) console.log(JSON.stringify(files.length === 1 ? results[0] : results, null, 2));
  return code;
}
