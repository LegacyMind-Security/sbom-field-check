// Read an SBOM (path or text) and check it. Shared by the CLI and the MCP server.
import { readFile } from "node:fs/promises";
import { DOMParser } from "@xmldom/xmldom";
import { checkSbom } from "../dist/check.js";

const parseXml = (s) => new DOMParser().parseFromString(s, "application/xml");

export function checkText(text) {
  return checkSbom(text, parseXml);
}

export async function checkFile(path) {
  let text;
  try {
    text = await readFile(path, "utf8");
  } catch (e) {
    return { ok: false, error: "read", detail: e.code ?? String(e) };
  }
  return checkText(text);
}

/* Exit code contract (README): 0 every field the TR asks for in all cases is there,
   1 the file was checked and has gaps, 2 the file could not be read or is no SBOM.
   "Every field" = format accepted (§ 4, or § 7 for files made before 21.02.2026),
   the required SBOM fields (§ 5.2.1), every required component field on every
   component it applies to (§ 5.2.2), every licence named by identifier (§ 6.1).
   The additional fields (§ 5.2.3, 5.2.4) are required only where the information
   exists, which a file alone cannot tell, so they never set the exit code. */
export function hasGaps(report) {
  if (report.componentCount === 0) return true;
  if (!report.versionOk && !report.legacyOk) return true;
  if (report.sbomFields.some((f) => f.kind === "required" && !f.ok)) return true;
  if (
    report.componentFields.some(
      (f) => f.kind === "required" && !f.notApplicable && f.present < f.total,
    )
  )
    return true;
  return report.licenceIds.valid < report.licenceIds.total;
}
