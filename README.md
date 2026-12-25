# sbom-field-check

[![PyPI](https://img.shields.io/pypi/v/sbom-field-check)](https://pypi.org/project/sbom-field-check/) [![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25638604.svg)](https://doi.org/10.5281/zenodo.25638604)

Which fields of BSI TR-03183-2 your SBOM fills, per component, where the data already sits in the wrong field, offline, as CLI, library and MCP tool.

CycloneDX (JSON, XML) and SPDX (2.x, 3.0.1 JSON). Checked against TR-03183-2 version 2.1.0 and the SPDX licence list 3.29.0. Field coverage, no statement of conformity.

The same check runs in the browser, nothing uploaded: https://www.legacymind.de/en/sbom-checker

## Run it

Python:

```
pip install sbom-field-check
sbom-field-check sbom.cdx.json
```

Node (the npm package follows; until it is published, use the Python package):

```
npx @legacymind/sbom-field-check sbom.cdx.json
npx @legacymind/sbom-field-check sbom.spdx.json --json
```

Exit codes, for CI:

| Code | Meaning |
|---|---|
| 0 | every field the TR asks for in all cases is there (format, 5.2.1, 5.2.2, 6.1 identifier form) |
| 1 | the file was checked and has gaps |
| 2 | a file could not be read or is not a CycloneDX or SPDX SBOM |

The additional fields of 5.2.3 and 5.2.4 are required only where the information exists. A file alone cannot tell, so they are reported but never set the exit code.

`--json` prints the full report: per field how many components carry it, which ones miss it, and how many carry the data somewhere the TR does not read.

## As a library

```js
import { checkSbom } from "@legacymind/sbom-field-check";

const result = checkSbom(text);
if (result.ok) console.log(result.report.componentFields);
```

Python, standard library only, same report (see `python/`):

```
pip install sbom-field-check
sbom-field-check sbom.cdx.json
```

## As an MCP tool

The package is an MCP server over stdio with one tool, `check_sbom_fields`. It takes a path or the SBOM text and returns the report as text or JSON. Read only, no network.

```
claude mcp add sbom-field-check -- npx -y @legacymind/sbom-field-check mcp
```

Other clients:

```json
{ "mcpServers": { "sbom-field-check": { "command": "npx", "args": ["-y", "@legacymind/sbom-field-check", "mcp"] } } }
```

## Example: ST STM32CubeF4 v1.29.0

ST ships a CycloneDX SBOM with STM32CubeF4 (`sbom_cdx.json`, 141 components). What the check says:

- Format: CycloneDX 1.5. The TR wants 1.6 or later for SBOMs made after 21.02.2026, and this one is from 29.10.2026.
- Creator of the SBOM: missing in `metadata.manufacturer`. It is there, in `metadata.authors` and `supplier`.
- Component creator: 0 of 141 where the TR reads it. 120 carry it in supplier, author or publisher.
- Distribution licence: 0 of 141 marked as concluded. 140 give a licence, without `acknowledgement: concluded`.
- Licence identifiers (6.1): 76 of 140 use SPDX identifiers. 62 name their licence only as "Ultimate Liberty license (SLA0044)", 1 as SLA0047, 1 as SLA0048. Neither the SPDX list nor the ScanCode LicenseDB has one for these, so the fix is an own identifier such as `LicenseRef-STMicroelectronics-SLA0044` with the licence text in the SBOM.
- Dependencies: 7 of 141. Identifiers (CPE, purl, SWID): 8 of 141.
- Filename, SHA-512 of the deployable, executable, archive and structured: 0 of 140.

Much of what the TR asks for is already in the file, one field over. That is the part a generator setting fixes fastest.

## What it checks

- Section 4: format and version, with the section 7 grace for SBOMs made before 21.02.2026 under v2.0.0.
- Section 5.2.1 and 5.2.3: creator of the SBOM with e-mail or URL, timestamp, SBOM-URI.
- Section 5.2.2 and 5.2.4: all 15 component fields, per component. Logical components (3.2.2) and referenced ones (3.2.5) are held only to the fields the TR asks of them.
- Section 6.1: every licence named by an SPDX identifier or a LicenseRef, in valid SPDX expression syntax. Names, licence text alone, links alone and placeholders such as UNKNOWN are listed with their count. Where the SBOM gives a licence link, the SPDX list's own links suggest the identifier.

Each value rule has a test file that misses it by one character or one field (`test/fixtures/tr-nearmiss-*`).

Not checked: whether an identifier fits the licence text (6.1, Annex C), whether a LicenseRef is defined in the file, schema validity, depth of the dependency resolution (5.1). No statement of conformity.

## How we know the numbers are right

Every count in the tests was measured on the file with jq or Python before the checker ran on it: ST STM32CubeF4 v1.28.3 and v1.29.0, PX4 fmu-v6x v1.18.0, Alpine 3.20.3, Dropwizard 1.3.15, the SPDX 2.3 and 3.0.1 examples. The 6.1 counts match aboutcode license-expression on the same files. The Python port is held to the same reports and to 2,406 seeded variations of them.

## Licence

Apache-2.0. Made by LegacyMind GmbH, Ingolstadt: https://www.legacymind.de
