# Where the test SBOMs come from

Each count in the tests was measured on these files with jq or Python before the checker ran on them. The files are kept byte for byte as published (sha256 prefix in brackets).

Public SBOMs, as their makers publish them:

- `st-stm32cubef4-1.28.3.cdx.json` (5418487d): STMicroelectronics, STM32CubeF4 v1.28.3, `sbom_cdx.json`, https://github.com/STMicroelectronics/STM32CubeF4
- `st-stm32cubef4-1.29.0.cdx.json` (e50c48bc): STMicroelectronics, STM32CubeF4 tag v1.29.0, `sbom_cdx.json`, same repository
- `px4-fmu-v6x-1.18.0.spdx23.json` (84af9270): PX4 Autopilot release v1.18.0, https://github.com/PX4/PX4-Autopilot/releases/download/v1.18.0/px4_fmu-v6x_default.sbom.spdx.json
- `dropwizard-1.3.15.cdx.json` (e0eb128b): CycloneDX bom-examples, `SBOM/dropwizard-1.3.15/bom.json`, https://github.com/CycloneDX/bom-examples
- `spdx-example11.spdx23.json` (e38ee905), `spdx-example11.spdx3.json` (81996577): SPDX examples, `software/example11`, https://github.com/spdx/spdx-examples

Made by us from a public image:

- `alpine-3.20.3-syft.cdx16.json`, `.cdx16.xml`, `.spdx.json`: syft 1.45.1 on `alpine-minirootfs-3.20.3-x86_64.tar.gz` from https://dl-cdn.alpinelinux.org, with `--source-name alpine-minirootfs --source-version 3.20.3`; the scan-root prefix of file paths removed.

Written by us from the specifications, as tests of the all-fields path, never as ground truth:

- `tr-complete-smoke.cdx16.json`: every field of TR-03183-2 Tables 8 to 11 in CycloneDX 1.6.
- `tr-complete-smoke.spdx3.json`: the same in SPDX 3.0.1.
- `tr-nearmiss-*.cdx16.json`: the CycloneDX smoke file with one value made almost right (a 127 character SHA-512, an e-mail without a domain, a URL without a scheme, a bare UUID as SBOM-URI, NOASSERTION licences, `not_specified` completeness, an unknown licence id). Each drops exactly its own field.
