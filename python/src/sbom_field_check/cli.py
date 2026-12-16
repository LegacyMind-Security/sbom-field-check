"""sbom-field-check <file...> [--json]: a port of lib/cli.mjs and lib/text.mjs, same text, same exit codes."""

from __future__ import annotations

import json
import sys
from typing import Optional

from . import __version__
from .check import check_sbom

FIELD = {
    "creator": ("Component creator", "5.2.2"),
    "name": ("Component name", "5.2.2"),
    "version": ("Component version", "5.2.2"),
    "filename": ("Filename", "5.2.2"),
    "dependencies": ("Dependencies", "5.2.2"),
    "completeness": ("Completeness of dependencies", "5.2.2"),
    "licenceConcluded": ("Distribution licence (concluded)", "5.2.2"),
    "hash": ("SHA-512 of the deployable", "5.2.2"),
    "executable": ("Executable property", "5.2.2"),
    "archive": ("Archive property", "5.2.2"),
    "structured": ("Structured property", "5.2.2"),
    "sourceUri": ("Source code URI", "5.2.4"),
    "deployableUri": ("URI of the deployable form", "5.2.4"),
    "identifiers": ("Identifier (CPE, purl, SWID)", "5.2.4"),
    "licenceDeclared": ("Original licence (declared)", "5.2.4"),
}
SBOM_FIELD = {
    "sbomCreator": ("Creator of the SBOM", "5.2.1"),
    "timestamp": ("Timestamp", "5.2.1"),
    "sbomUri": ("SBOM-URI", "5.2.3"),
}
ELSEWHERE = {
    "cyclonedx": {
        "creator": "in supplier, author or publisher; the TR expects manufacturer with url or contact.email",
        "hash": "on the component (hashes); the TR expects it on the distribution reference",
        "licenceConcluded": "as a licence without acknowledgement concluded",
        "sourceUri": "as a vcs reference; the TR expects source-distribution",
    },
    "spdx3": {
        "creator": "in originatedBy without an e-mail or URL",
        "hash": "on the package; the TR expects it on the distribution file",
        "deployableUri": "in software_downloadLocation; the TR expects a binaryArtifact reference on the distribution file",
    },
    "spdx2": {"creator": "in originator or supplier without an e-mail or URL"},
}
SBOM_ELSEWHERE = {
    "cyclonedx": "found in metadata.authors or supplier; the TR expects metadata.manufacturer",
    "spdx3": "createdBy names no one with an e-mail or URL",
    "spdx2": "creators names no one with an e-mail",
}
PROBLEM = {
    "name": "name instead of identifier",
    "text": "licence text only",
    "unknown": "identifier not on the SPDX list",
    "exception": "exception without a licence, attach it with WITH",
    "url": "only a link to the licence",
    "placeholder": "placeholder, names no licence",
    "syntax": "not a valid SPDX expression",
}
FORMAT = {"cyclonedx": "CycloneDX", "spdx3": "SPDX", "spdx2": "SPDX"}
ERRORS = {
    "empty": "The file is empty.",
    "not-json": "The file is neither valid JSON nor XML.",
    "unknown-format": "This is not a CycloneDX or SPDX SBOM.",
    "xml-not-cyclonedx": "The XML is not a CycloneDX SBOM.",
    "xml-invalid": "The XML is not well-formed.",
    "read": "The file could not be read.",
}
WEB = "https://www.legacymind.de/en/sbom-checker"

HELP = f"""sbom-field-check {__version__}

Which fields of BSI TR-03183-2 v2.1.0 an SBOM fills, per component, and where data
sits in a field the TR does not read. CycloneDX (JSON, XML) and SPDX (2.x, 3.0.1 JSON).

Usage
  sbom-field-check <file...>          report as text
  sbom-field-check <file...> --json   report as JSON (one object per file)

Exit codes
  0  every field the TR asks for in all cases is there (format, 5.2.1, 5.2.2, 6.1 identifier form)
  1  the file was checked and has gaps
  2  a file could not be read or is not a CycloneDX or SPDX SBOM

Field coverage, no statement of conformity. {WEB}"""


def _pad(s: str, n: int) -> str:
    return s + " " if len(s) >= n else s + " " * (n - len(s))


def to_text(r: dict, name: str = "") -> str:
    out = []
    if name:
        out.append(name)
    fmt = f"{FORMAT[r['format']]} {r['version']} {r['encoding'].upper()}"
    verdict = (
        "fits (TR 4)" if r["versionOk"]
        else "made while TR v2.0.0 still applied, which accepted it (TR 7)" if r["legacyOk"]
        else "not accepted for new SBOMs, the TR wants CycloneDX 1.6 or SPDX 3.0.1 or later (TR 4)"
    )
    out.append(f"Format      {fmt}: {verdict}")
    if r["ownMapping"]:
        out.append("            The TR maps its fields to SPDX 3; for SPDX 2.x the closest fields are read.")
    roles = [
        x for x in (
            f"{r['roles']['logical']} logical (TR 3.2.2)" if r["roles"]["logical"] else "",
            f"{r['roles']['referenced']} referenced (TR 3.2.5)" if r["roles"]["referenced"] else "",
        ) if x
    ]
    out.append(f"Components  {r['componentCount']}" + (f", of which {', '.join(roles)}" if roles else ""))
    if r.get("primary"):
        out.append(f"Describes   {r['primary']}")

    out += ["", "About the SBOM"]
    for f in r["sbomFields"]:
        label, tr = SBOM_FIELD[f["id"]]
        line = f"  {_pad(label, 36)}{_pad(tr, 7)}{'present' if f['ok'] else 'missing'}"
        if f.get("value"):
            line += f"  {f['value']}"
        if not f["ok"] and f.get("elsewhere"):
            line += f"  ({SBOM_ELSEWHERE[r['format']]})"
        out.append(line)
    for kind, title in (
        ("required", "Per component, required fields (TR 5.2.2)"),
        ("additional", "Per component, additional fields, required where they exist (TR 5.2.3, 5.2.4)"),
    ):
        out += ["", title]
        for f in (x for x in r["componentFields"] if x["kind"] == kind):
            label, tr = FIELD[f["id"]]
            if f.get("notApplicable"):
                out.append(f"  {_pad(label, 36)}{_pad(tr, 7)}not expressible in this format")
                continue
            count = f"{f['present']}/{f['total']}"
            line = f"  {_pad(label, 36)}{_pad(tr, 7)}{_pad(count, 9)}"
            line += (
                "complete" if f["present"] == f["total"]
                else "missing on all" if f["present"] == 0
                else f"missing on {f['total'] - f['present']}"
            )
            if f.get("derived") and f["present"]:
                line += ", derived from the distribution file"
            where = ELSEWHERE.get(r["format"], {}).get(f["id"])
            if f.get("elsewhere") and where:
                line += f"; {f['elsewhere']} carry it {where}"
            out.append(line)

    l = r["licenceIds"]
    out += ["", f"Licence identifiers (TR 6.1, SPDX licence list {l['listVersion']})"]
    if not l["total"]:
        out.append("  No component names a licence.")
    else:
        out.append(f"  {l['valid']}/{l['total']} components with a licence name it by SPDX identifier or LicenseRef")
        if l["elsewhere"]:
            out += [
                f"  {l['elsewhere']} give at least one licence only by name, text or link. To make it an identifier: the SPDX",
                "  identifier where one exists, else the ScanCode LicenseDB (LicenseRef-scancode-...), else your own",
                "  LicenseRef-<your company>-<licence> with the licence text in the SBOM.",
            ]
        if l["deprecated"]:
            out.append(f"  {l['deprecated']} use an identifier SPDX lists as deprecated.")
        seen: dict = {}
        for c in l["invalid"]:
            for v in c["values"]:
                k = "\u0000".join([v["problem"], v["value"], *v.get("suggest", [])])
                seen[k] = {**v, "n": seen[k]["n"] + 1 if k in seen else 1}
        for v in sorted(seen.values(), key=lambda x: -x["n"])[:10]:
            out.append(f"  {_pad(str(v['n']) + 'x', 6)}{v['value']}  ({PROBLEM[v['problem']]})")
            if v.get("suggest"):
                out.append(f"        SPDX list for the licence link: {' or '.join(v['suggest'])}")

    required = {f["id"] for f in r["componentFields"] if f["kind"] == "required" and not f.get("notApplicable")}
    gaps = [{**c, "missing": [m for m in c["missing"] if m in required]} for c in r["components"]]
    gaps = sorted((c for c in gaps if c["missing"]), key=lambda c: -len(c["missing"]))
    if gaps:
        out += ["", f"{len(gaps)} of {r['componentCount']} components have gaps, those with the most first:"]
        for c in gaps[:10]:
            out.append(f"  {c['label']}: {', '.join(FIELD[m][0] for m in c['missing'])}")
    out += [
        "",
        "Checked: format (TR 4), data fields (TR 5.2) and the form of licence identifiers (TR 6.1) of BSI TR-03183-2 v2.1.0.",
        "Not checked: whether an identifier fits the licence (TR 6.1, Annex C), LicenseRef definitions, schema",
        "validity, dependency depth (TR 5.1). Field coverage, no statement of conformity.",
        f"The same check runs in the browser: {WEB}",
    ]
    return "\n".join(out)


def has_gaps(r: dict) -> bool:
    """Exit code 1 rule, as lib/run.mjs: format, 5.2.1, required 5.2.2 fields, 6.1."""
    if r["componentCount"] == 0:
        return True
    if not r["versionOk"] and not r["legacyOk"]:
        return True
    if any(f["kind"] == "required" and not f["ok"] for f in r["sbomFields"]):
        return True
    if any(
        f["kind"] == "required" and not f.get("notApplicable") and f["present"] < f["total"]
        for f in r["componentFields"]
    ):
        return True
    return r["licenceIds"]["valid"] < r["licenceIds"]["total"]


def check_file(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except (OSError, UnicodeDecodeError) as e:
        return {"ok": False, "error": "read", "detail": type(e).__name__}
    return check_sbom(text)


def main(argv: Optional[list] = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if "--version" in argv or "-v" in argv:
        print(__version__)
        return 0
    files = [a for a in argv if not a.startswith("-")]
    if "--help" in argv or "-h" in argv:
        print(HELP)
        return 0
    if not files:
        print(HELP, file=sys.stderr)
        return 2
    as_json = "--json" in argv
    code = 0
    results = []
    for f in files:
        r = check_file(f)
        if not r["ok"]:
            code = 2
            if as_json:
                results.append({"file": f, "ok": False, "error": r["error"]})
            else:
                print(f"{f}: {ERRORS.get(r['error'], r['error'])}", file=sys.stderr)
            continue
        if has_gaps(r["report"]) and code == 0:
            code = 1
        if as_json:
            results.append({"file": f, "ok": True, "report": r["report"]})
        else:
            print(to_text(r["report"], f) + ("\n" if len(files) > 1 else ""))
    if as_json:
        print(json.dumps(results[0] if len(files) == 1 else results, indent=2, ensure_ascii=False))
    return code


if __name__ == "__main__":
    sys.exit(main())
