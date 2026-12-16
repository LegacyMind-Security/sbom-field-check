# sbom-field-check (Python)

Which fields of BSI TR-03183-2 v2.1.0 your SBOM fills, per component, and where the data already sits in a field the TR does not read. CycloneDX (JSON, XML) and SPDX (2.x, 3.0.1 JSON). Offline, standard library only, Python 3.9 or later.

Field coverage, no statement of conformity.

```
pip install sbom-field-check
sbom-field-check sbom.cdx.json
sbom-field-check sbom.spdx.json --json
```

```python
from sbom_field_check import check_sbom

result = check_sbom(open("sbom.cdx.json", encoding="utf-8").read())
if result["ok"]:
    print(result["report"]["licenceIds"])
```

Exit codes: 0 every field the TR asks for in all cases is there, 1 the file was checked and has gaps, 2 a file could not be read or is not a CycloneDX or SPDX SBOM.

## Same report as the npm package

This is a port of the TypeScript checker that also runs at https://www.legacymind.de/en/sbom-checker. The tests hold it to the TypeScript report, key for key, on 18 SBOMs (ST STM32CubeF4, PX4, Alpine, Dropwizard, the SPDX examples, TR-complete test files) and on 2,406 seeded variations of them.

Two readings follow JavaScript closely but not to the letter:

- A timestamp counts when it is ISO 8601 or RFC 2822. JavaScript's Date.parse accepts a few more forms.
- A creator link counts when it is http or https with a dot in the host, read like the WHATWG URL parser for the forms SBOMs use.

The SPDX licence list (3.29.0) is generated from the same pinned source as the TypeScript checker: `python scripts/gen_spdx_ids.py`.

Apache-2.0, LegacyMind GmbH.
