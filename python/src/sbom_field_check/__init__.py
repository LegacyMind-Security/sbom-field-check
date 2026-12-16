"""BSI TR-03183-2 v2.1.0 field coverage of CycloneDX and SPDX SBOMs, per component, offline.

Field coverage, no statement of conformity. Same report as the npm package and
https://www.legacymind.de/en/sbom-checker.
"""

__version__ = "0.1.0"

from .check import check_sbom, licence_expression_problem, SPDX_LIST_VERSION  # noqa: E402

__all__ = ["check_sbom", "licence_expression_problem", "SPDX_LIST_VERSION", "__version__"]
