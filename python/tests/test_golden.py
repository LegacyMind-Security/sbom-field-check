"""The Python port gives the report of the TypeScript module, key for key, on every fixture.

python -m unittest discover -s tests   (from python/, no install needed)
Golden files: ../test/golden, written by ../test/make-golden.mjs from src/check.ts.
"""

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
PY = HERE.parent
sys.path.insert(0, str(PY / "src"))

from sbom_field_check import check_sbom  # noqa: E402
from sbom_field_check.cli import has_gaps, to_text  # noqa: E402

ROOT = PY.parent
FIXTURES = ROOT / "test" / "fixtures"
GOLDEN = ROOT / "test" / "golden"
NAMES = sorted(p.name for p in FIXTURES.iterdir() if p.suffix in (".json", ".xml"))


def apply_case(doc, c):
    parent = doc
    for k in c["path"][:-1]:
        parent = parent[k]
    last = c["path"][-1]
    if c["op"] == "del":
        del parent[last]
    else:
        parent[last] = [parent[last]] if c["op"] == "wrap" else c["value"]
    return doc


def sha(v):
    canon = json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canon.encode("ascii")).hexdigest()


def golden(name, ext="json"):
    return (GOLDEN / f"{name}.{ext}").read_text(encoding="utf-8")


class Golden(unittest.TestCase):
    def test_every_fixture_has_a_golden(self):
        self.assertGreaterEqual(len(NAMES), 18)
        for n in NAMES:
            self.assertTrue((GOLDEN / f"{n}.json").exists(), n)

    def test_report_equals_golden(self):
        for n in NAMES:
            with self.subTest(n):
                got = check_sbom((FIXTURES / n).read_text(encoding="utf-8"))
                self.assertEqual(got, json.loads(golden(n)))

    def test_text_equals_golden(self):
        for n in NAMES:
            with self.subTest(n):
                rep = check_sbom((FIXTURES / n).read_text(encoding="utf-8"))["report"]
                self.assertEqual(to_text(rep, n), golden(n, "txt"))

    def test_differential_cases_equal_typescript(self):
        # Seeded single-value mutations with the hash of the TypeScript result (../test/differential.mjs).
        cases = json.loads(golden("differential", "cases"))
        self.assertGreaterEqual(len(cases), 800)
        texts = {}
        for i, c in enumerate(cases):
            with self.subTest(i=i, base=c["base"], path=c["path"], op=c["op"], value=c.get("value")):
                text = texts.setdefault(c["base"], (FIXTURES / c["base"]).read_text(encoding="utf-8"))
                doc = apply_case(json.loads(text), c)
                got = check_sbom(json.dumps(doc, ensure_ascii=False))
                self.assertEqual(sha(got), c["sha"])

    def test_spdx_ids_follow_the_typescript_block(self):
        r = subprocess.run([sys.executable, "-I", str(PY / "scripts" / "gen_spdx_ids.py"), "--check"])
        self.assertEqual(r.returncode, 0, "run scripts/gen_spdx_ids.py: _spdx_ids.py differs from src/check.ts")


class Cli(unittest.TestCase):
    def run_cli(self, *args):
        r = subprocess.run(
            [sys.executable, "-m", "sbom_field_check", *args],
            capture_output=True, text=True, cwd=str(PY / "src"),
        )
        return r.returncode, r.stdout, r.stderr

    def test_exit_codes(self):
        self.assertEqual(self.run_cli(str(FIXTURES / "tr-complete-smoke.spdx3.json"))[0], 0)
        for n in ("st-stm32cubef4-1.29.0.cdx.json", "tr-complete-smoke.cdx16.json", "tr-nearmiss-sha512.cdx16.json"):
            self.assertEqual(self.run_cli(str(FIXTURES / n))[0], 1, n)
        self.assertEqual(self.run_cli(str(FIXTURES / "missing.json"))[0], 2)
        self.assertEqual(self.run_cli(str(ROOT / "package.json"))[0], 2)
        self.assertEqual(self.run_cli()[0], 2)
        self.assertEqual(self.run_cli(str(FIXTURES / "tr-complete-smoke.spdx3.json"), str(FIXTURES / "nope.json"))[0], 2)
        self.assertEqual(self.run_cli("--help")[0], 0)
        self.assertEqual(self.run_cli("--version")[1].strip(), "0.1.0")

    def test_exit_code_follows_has_gaps(self):
        for n in NAMES:
            rep = check_sbom((FIXTURES / n).read_text(encoding="utf-8"))["report"]
            self.assertEqual(int(has_gaps(rep)), self.run_cli(str(FIXTURES / n))[0], n)

    def test_json_output_is_the_golden_report(self):
        for n in ("st-stm32cubef4-1.29.0.cdx.json", "px4-fmu-v6x-1.18.0.spdx23.json", "alpine-3.20.3-syft.cdx16.xml"):
            code, out, _ = self.run_cli(str(FIXTURES / n), "--json")
            self.assertEqual(json.loads(out)["report"], json.loads(golden(n))["report"], n)


if __name__ == "__main__":
    unittest.main()
