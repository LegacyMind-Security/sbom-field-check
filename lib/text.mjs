// The report as plain text, in the words of www.legacymind.de/en/sbom-checker.
const FIELD = {
  creator: ["Component creator", "5.2.2"],
  name: ["Component name", "5.2.2"],
  version: ["Component version", "5.2.2"],
  filename: ["Filename", "5.2.2"],
  dependencies: ["Dependencies", "5.2.2"],
  completeness: ["Completeness of dependencies", "5.2.2"],
  licenceConcluded: ["Distribution licence (concluded)", "5.2.2"],
  hash: ["SHA-512 of the deployable", "5.2.2"],
  executable: ["Executable property", "5.2.2"],
  archive: ["Archive property", "5.2.2"],
  structured: ["Structured property", "5.2.2"],
  sourceUri: ["Source code URI", "5.2.4"],
  deployableUri: ["URI of the deployable form", "5.2.4"],
  identifiers: ["Identifier (CPE, purl, SWID)", "5.2.4"],
  licenceDeclared: ["Original licence (declared)", "5.2.4"],
};
const SBOM_FIELD = {
  sbomCreator: ["Creator of the SBOM", "5.2.1"],
  timestamp: ["Timestamp", "5.2.1"],
  sbomUri: ["SBOM-URI", "5.2.3"],
};
const ELSEWHERE = {
  cyclonedx: {
    creator: "in supplier, author or publisher; the TR expects manufacturer with url or contact.email",
    hash: "on the component (hashes); the TR expects it on the distribution reference",
    licenceConcluded: "as a licence without acknowledgement concluded",
    sourceUri: "as a vcs reference; the TR expects source-distribution",
  },
  spdx3: {
    creator: "in originatedBy without an e-mail or URL",
    hash: "on the package; the TR expects it on the distribution file",
    deployableUri:
      "in software_downloadLocation; the TR expects a binaryArtifact reference on the distribution file",
  },
  spdx2: { creator: "in originator or supplier without an e-mail or URL" },
};
const SBOM_ELSEWHERE = {
  cyclonedx: "found in metadata.authors or supplier; the TR expects metadata.manufacturer",
  spdx3: "createdBy names no one with an e-mail or URL",
  spdx2: "creators names no one with an e-mail",
};
const PROBLEM = {
  name: "name instead of identifier",
  text: "licence text only",
  unknown: "identifier not on the SPDX list",
  exception: "exception without a licence, attach it with WITH",
  url: "only a link to the licence",
  placeholder: "placeholder, names no licence",
  syntax: "not a valid SPDX expression",
};
const FORMAT = { cyclonedx: "CycloneDX", spdx3: "SPDX", spdx2: "SPDX" };
export const ERRORS = {
  empty: "The file is empty.",
  "not-json": "The file is neither valid JSON nor XML.",
  "unknown-format": "This is not a CycloneDX or SPDX SBOM.",
  "xml-not-cyclonedx": "The XML is not a CycloneDX SBOM.",
  "xml-invalid": "The XML is not well-formed.",
  read: "The file could not be read.",
};
export const WEB = "https://www.legacymind.de/en/sbom-checker";

const pad = (s, n) => (s.length >= n ? s + " " : s + " ".repeat(n - s.length));
const count = (p, t) => `${p}/${t}`;

export function toText(report, name = "") {
  const r = report;
  const out = [];
  if (name) out.push(name);
  const fmt = `${FORMAT[r.format]} ${r.version} ${r.encoding.toUpperCase()}`;
  out.push(
    `Format      ${fmt}: ${
      r.versionOk
        ? "fits (TR 4)"
        : r.legacyOk
          ? "made while TR v2.0.0 still applied, which accepted it (TR 7)"
          : "not accepted for new SBOMs, the TR wants CycloneDX 1.6 or SPDX 3.0.1 or later (TR 4)"
    }`,
  );
  if (r.ownMapping)
    out.push("            The TR maps its fields to SPDX 3; for SPDX 2.x the closest fields are read.");
  const roles = [
    r.roles.logical ? `${r.roles.logical} logical (TR 3.2.2)` : "",
    r.roles.referenced ? `${r.roles.referenced} referenced (TR 3.2.5)` : "",
  ].filter(Boolean);
  out.push(`Components  ${r.componentCount}${roles.length ? `, of which ${roles.join(", ")}` : ""}`);
  if (r.primary) out.push(`Describes   ${r.primary}`);

  out.push("", "About the SBOM");
  for (const f of r.sbomFields) {
    const [label, tr] = SBOM_FIELD[f.id];
    let line = `  ${pad(label, 36)}${pad(tr, 7)}${f.ok ? "present" : "missing"}`;
    if (f.value) line += `  ${f.value}`;
    if (!f.ok && f.elsewhere) line += `  (${SBOM_ELSEWHERE[r.format]})`;
    out.push(line);
  }
  for (const [kind, title] of [
    ["required", "Per component, required fields (TR 5.2.2)"],
    ["additional", "Per component, additional fields, required where they exist (TR 5.2.3, 5.2.4)"],
  ]) {
    out.push("", title);
    for (const f of r.componentFields.filter((x) => x.kind === kind)) {
      const [label, tr] = FIELD[f.id];
      if (f.notApplicable) {
        out.push(`  ${pad(label, 36)}${pad(tr, 7)}not expressible in this format`);
        continue;
      }
      let line = `  ${pad(label, 36)}${pad(tr, 7)}${pad(count(f.present, f.total), 9)}`;
      line += f.present === f.total ? "complete" : f.present === 0 ? "missing on all" : `missing on ${f.total - f.present}`;
      if (f.derived && f.present) line += ", derived from the distribution file";
      const where = ELSEWHERE[r.format]?.[f.id];
      if (f.elsewhere && where) line += `; ${f.elsewhere} carry it ${where}`;
      out.push(line);
    }
  }

  const l = r.licenceIds;
  out.push("", `Licence identifiers (TR 6.1, SPDX licence list ${l.listVersion})`);
  if (!l.total) out.push("  No component names a licence.");
  else {
    out.push(`  ${count(l.valid, l.total)} components with a licence name it by SPDX identifier or LicenseRef`);
    if (l.elsewhere)
      out.push(
        `  ${l.elsewhere} give at least one licence only by name, text or link. To make it an identifier: the SPDX`,
        "  identifier where one exists, else the ScanCode LicenseDB (LicenseRef-scancode-...), else your own",
        "  LicenseRef-<your company>-<licence> with the licence text in the SBOM.",
      );
    if (l.deprecated) out.push(`  ${l.deprecated} use an identifier SPDX lists as deprecated.`);
    const seen = new Map();
    for (const c of l.invalid)
      for (const v of c.values) {
        const k = [v.problem, v.value, ...(v.suggest ?? [])].join("\u0000");
        seen.set(k, { ...v, n: (seen.get(k)?.n ?? 0) + 1 });
      }
    const top = [...seen.values()].sort((a, b) => b.n - a.n).slice(0, 10);
    for (const v of top) {
      out.push(`  ${pad(`${v.n}x`, 6)}${v.value}  (${PROBLEM[v.problem]})`);
      if (v.suggest?.length) out.push(`        SPDX list for the licence link: ${v.suggest.join(" or ")}`);
    }
  }

  // Like the website: only required fields that apply in this format.
  const required = new Set(
    r.componentFields.filter((f) => f.kind === "required" && !f.notApplicable).map((f) => f.id),
  );
  const gaps = r.components
    .map((c) => ({ ...c, missing: c.missing.filter((m) => required.has(m)) }))
    .filter((c) => c.missing.length)
    .sort((a, b) => b.missing.length - a.missing.length);
  if (gaps.length) {
    out.push("", `${gaps.length} of ${r.componentCount} components have gaps, those with the most first:`);
    for (const c of gaps.slice(0, 10))
      out.push(`  ${c.label}: ${c.missing.map((m) => FIELD[m][0]).join(", ")}`);
  }
  out.push(
    "",
    "Checked: format (TR 4), data fields (TR 5.2) and the form of licence identifiers (TR 6.1) of BSI TR-03183-2 v2.1.0.",
    "Not checked: whether an identifier fits the licence (TR 6.1, Annex C), LicenseRef definitions, schema",
    "validity, dependency depth (TR 5.1). Field coverage, no statement of conformity.",
    `The same check runs in the browser: ${WEB}`,
  );
  return out.join("\n");
}
