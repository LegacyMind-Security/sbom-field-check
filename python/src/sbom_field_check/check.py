"""BSI TR-03183-2 v2.1.0 field coverage of CycloneDX and SPDX SBOMs: a port of src/check.ts.

Standard library only. The TypeScript module is the source and its comments carry the TR clauses
behind each rule; this port is held to the same report, key for key, by tests/test_golden.py on
every fixture in ../test/fixtures (the golden files are written by the TypeScript module).

Where JavaScript and Python differ, the port follows JavaScript: an empty list or object counts as
present, "a ?? b" falls back only on null, String.prototype.trim and the regex classes \\s and \\d
keep their JavaScript meaning. Two readings are approximations, both named in the README: which
timestamps Date.parse accepts (ISO 8601 and RFC 2822 here) and new URL() for http(s) links.
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from email.utils import mktime_tz, parsedate_tz
from typing import Any, Optional

from ._spdx_ids import SPDX_DEPRECATED, SPDX_EXCEPTIONS, SPDX_LICENCES, SPDX_LIST_VERSION, SPDX_SEE_ALSO

REQUIRED_FIELDS = [
    "creator", "name", "version", "filename", "dependencies", "completeness",
    "licenceConcluded", "hash", "executable", "archive", "structured",
]
ADDITIONAL_FIELDS = ["sourceUri", "deployableUri", "identifiers", "licenceDeclared"]
ROLE_FIELDS = {
    "full": set(REQUIRED_FIELDS + ADDITIONAL_FIELDS),
    # § 3.2.2
    "logical": {
        "creator", "name", "version", "dependencies", "completeness",
        "licenceConcluded", "identifiers", "licenceDeclared",
    },
    # § 3.2.5
    "referenced": {"creator", "name", "version"},
}

# ------------------------------------------------------------------ helpers

# JavaScript's \s and String.prototype.trim (WhiteSpace and LineTerminator).
WS = "\t\n\v\f\r    -     　﻿"
_WS_CHARS = "".join(chr(c) for c in range(0x2000, 0x200B)) + "\t\n\v\f\r       　﻿"
A = re.ASCII  # JavaScript \d, \w and /i without the u flag are ASCII


def rx(pattern: str, flags: int = 0) -> "re.Pattern[str]":
    """A JavaScript regex: \\s and \\S as in JavaScript, \\d and \\w ASCII."""
    out, i, in_class = [], 0, False
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\" and i + 1 < len(pattern):
            nxt = pattern[i + 1]
            if nxt == "s":
                out.append(WS if in_class else f"[{WS}]")
            elif nxt == "S" and not in_class:
                out.append(f"[^{WS}]")
            else:
                out.append(ch + nxt)
            i += 2
            continue
        if ch == "[" and not in_class:
            in_class = True
        elif ch == "]" and in_class:
            in_class = False
        out.append(ch)
        i += 1
    return re.compile("".join(out), flags | A)


def g(o: Any, k: str) -> Any:
    """o?.[k] for parsed JSON."""
    return o.get(k) if isinstance(o, dict) else None


def nn(a: Any, b: Any) -> Any:
    """a ?? b"""
    return a if a is not None else b


def arr(v: Any) -> list:
    if isinstance(v, list):
        return v
    return [] if v is None else [v]


def s(v: Any) -> str:
    return v.strip(_WS_CHARS) if isinstance(v, str) else ""


def has_text(v: Any) -> bool:
    return len(s(v)) > 0


def is_obj(v: Any) -> bool:
    """v && typeof v === "object" (arrays included)."""
    return isinstance(v, (dict, list))


def truthy(v: Any) -> bool:
    return True if is_obj(v) else bool(v)


_EMAIL = rx(r"^[^\s@]+@[^\s@]+\.[^\s@]{2,}$")
_URI = rx(r"^[a-z][a-z0-9+.-]*:[^\s]+$", re.I)
_DOTS = rx(r"^\.+$")
_SHA512 = rx(r"^[0-9a-f]{128}$", re.I)
_NOASSERT = rx(r"^(NOASSERTION|NONE)$", re.I)
_PLACEHOLDER = rx(
    r"^(unknown|other|others|n\/?a|tbd|todo|undefined|null|see licen[cs]e( file)?|see licen[cs]e\.\w+|-+|\?+)$",
    re.I,
)
_HTTP = re.compile(r"^(https?):[/\\]*([^/\\?#]*)", re.I | A)


def is_email(v: Any) -> bool:
    return bool(_EMAIL.match(s(v)))


def is_url(v: Any) -> bool:
    """new URL(v) is http(s) and its hostname has a dot (WHATWG, approximated)."""
    t = re.sub(r"[\t\n\r]", "", s(v))
    m = _HTTP.match(t)
    if not m:
        return False
    host = m.group(2).rsplit("@", 1)[-1]
    if host.startswith("["):  # IPv6: no dot once serialised
        return False
    hp = re.match(r"^([^:]*)(?::(\d*))?$", host, A)
    if not hp or (hp.group(2) and int(hp.group(2)) > 65535):
        return False
    return "." in hp.group(1)


def is_uri(v: Any) -> bool:
    return bool(_URI.match(s(v))) and not _DOTS.match(s(v))


def is_sha512(v: Any) -> bool:
    return bool(_SHA512.match(s(v)))


def real_licence(v: Any) -> bool:
    return has_text(v) and not _NOASSERT.match(s(v)) and not _DOTS.match(s(v))


def licence_given(v: Any) -> bool:
    return real_licence(v) and not _PLACEHOLDER.match(s(v))


def _parse_int(x: str) -> Optional[int]:
    m = rx(r"^\s*([+-]?\d+)").match(x)
    return int(m.group(1)) if m else None


def version_at_least(v: str, minimum: list) -> bool:
    parts = [_parse_int(x) for x in v.split(".")]
    for i, want in enumerate(minimum):
        p = parts[i] if i < len(parts) and parts[i] is not None else 0
        if p > want:
            return True
        if p < want:
            return False
    return True


_ISO = rx(
    r"^([+-]\d{6}|\d{4})(?:-(\d{2})(?:-(\d{2}))?)?"
    r"(?:[T ](\d{2}):(\d{2})(?::(\d{2})(?:[.,](\d+))?)?)?\s*(Z|[+-]\d{2}:?\d{2})?$",
    re.I,
)


def date_parse(v: str) -> Optional[float]:
    """Date.parse for the forms SBOMs use, ISO 8601 and RFC 2822: milliseconds or None."""
    t = s(v)
    if not t:
        return None
    m = _ISO.match(t)
    if m:
        y, mo, d, hh, mi, ss, frac, tz = m.groups()
        try:
            dt = datetime(
                int(y), int(mo or 1), int(d or 1), int(hh or 0), int(mi or 0), int(ss or 0),
                int((frac or "0")[:6].ljust(6, "0")), tzinfo=timezone.utc,
            )
        except (ValueError, OverflowError):
            return None
        if tz and tz.upper() != "Z":
            sign = 1 if tz[0] == "+" else -1
            digits = tz[1:].replace(":", "")
            dt -= sign * timedelta(hours=int(digits[:2]), minutes=int(digits[2:]))
        return dt.timestamp() * 1000
    p = parsedate_tz(t)
    if p:
        try:
            return float(mktime_tz(p)) * 1000
        except (OverflowError, ValueError):
            return None
    return None


V200_UNTIL = date_parse("2026-02-21T00:00:00Z")  # § 7


def legacy(timestamp: str, version: str, minimum: list) -> bool:
    t = date_parse(timestamp)
    return (
        t is not None and t < V200_UNTIL and bool(rx(r"^\d").match(version))
        and version_at_least(version, minimum)
    )


def label_of(name: str, version: str, i: int) -> str:
    return (f"{name} {version}" if version else name) if name else f"#{i + 1}"


# ------------------------------------------------ § 6.1 licence identifiers

_lists: Optional[dict] = None


def licence_url_key(u: str) -> str:
    k = s(u).lower()
    k = re.sub(r"^[a-z][a-z0-9+.-]*://", "", k)
    k = re.sub(r"^www\.", "", k)
    k = re.split(r"[?#]", k)[0]
    k = re.sub(r"/+$", "", k)
    k = re.sub(r"\.(html?|txt|php)$", "", k)
    return re.sub(r"^opensource\.org/licenses/", "opensource.org/license/", k)


def lists() -> dict:
    global _lists
    if _lists is None:
        see_also: dict = {}
        for line in SPDX_SEE_ALSO.split("\n"):
            parts = [x for x in line.split(" ") if x]
            if not parts:
                continue
            lid, urls = parts[0], parts[1:]
            for u in urls:
                ids = see_also.setdefault(licence_url_key(u), [])
                if lid not in ids:
                    ids.append(lid)
        _lists = {
            "licence": set(SPDX_LICENCES.split()),
            "deprecated": set(SPDX_DEPRECATED.split()),
            "exception": set(SPDX_EXCEPTIONS.split()),
            "seeAlso": see_also,
        }
    return _lists


def suggest_from_url(u: str) -> list:
    return sorted(lists()["seeAlso"].get(licence_url_key(u), []))


_LICENCE_REF = rx(r"^(DocumentRef-[A-Za-z0-9.-]+:)?LicenseRef-[A-Za-z0-9.-]+$")
_ADDITION_REF = rx(r"^(DocumentRef-[A-Za-z0-9.-]+:)?AdditionRef-[A-Za-z0-9.-]+$")
_OPERATORS = {"AND", "OR", "WITH"}
_TOKENS = rx(r"\(|\)|[^\s()]+")
MAX_DEPTH = 64


def licence_expression_problem(expr: str) -> Optional[str]:
    """None, "deprecated", "unknown", "exception" or "syntax" (see check.ts)."""
    tokens = _TOKENS.findall(s(expr))
    st = {"i": 0, "depth": 0, "unknown": False, "exception": False, "deprecated": False}
    lst = lists()

    def tok():
        return tokens[st["i"]] if st["i"] < len(tokens) else None

    def at(op):
        t = tok()
        return t is not None and t.upper() == op

    def plain(t):
        return bool(t) and t not in ("(", ")") and t.upper() not in _OPERATORS

    def licence(t):
        if _LICENCE_REF.match(t):
            return
        for i in (t.lower(), re.sub(r"\+$", "", t).lower()):
            if i in lst["licence"]:
                return
            if i in lst["deprecated"]:
                st["deprecated"] = True
                return
        if t.lower() in lst["exception"]:
            st["exception"] = True
        else:
            st["unknown"] = True

    def simple():
        t = tok()
        if t == "(":
            st["depth"] += 1
            if st["depth"] > MAX_DEPTH:
                return False
            st["i"] += 1
            if not or_() or tok() != ")":
                return False
            st["i"] += 1
            st["depth"] -= 1
            return True
        if not plain(t):
            return False
        st["i"] += 1
        licence(t)
        if at("WITH"):
            st["i"] += 1
            e = tok()
            if not plain(e):
                return False
            st["i"] += 1
            if not _ADDITION_REF.match(e) and not _LICENCE_REF.match(e) and e.lower() not in lst["exception"]:
                st["unknown"] = True
        return True

    def and_():
        if not simple():
            return False
        while at("AND"):
            st["i"] += 1
            if not simple():
                return False
        return True

    def or_():
        if not and_():
            return False
        while at("OR"):
            st["i"] += 1
            if not and_():
                return False
        return True

    if not tokens or not or_() or st["i"] != len(tokens):
        return "syntax"
    if st["unknown"]:
        return "unknown"
    if st["exception"]:
        return "exception"
    return "deprecated" if st["deprecated"] else None


def licence_value(v: Any, kind: str, url: Optional[str] = None) -> list:
    if not real_licence(v):
        return []
    out = {"value": s(v), "kind": "placeholder" if _PLACEHOLDER.match(s(v)) else kind}
    if url:
        out["url"] = url
    return [out]


def licence_ids(rows: list) -> dict:
    out = {"listVersion": SPDX_LIST_VERSION, "total": 0, "valid": 0, "elsewhere": 0, "deprecated": 0, "invalid": []}
    for r in rows:
        values = r.get("licences") or []
        if not values:
            continue
        out["total"] += 1
        bad: dict = {}
        old = False
        for v in values:
            k = v["kind"]
            p = None if k == "own" else licence_expression_problem(v["value"]) if k == "expr" else k
            if p == "deprecated":
                old = True
            elif p:
                suggest = suggest_from_url(v["url"]) if v.get("url") else []
                item = {"value": v["value"], "problem": p}
                if suggest:
                    item["suggest"] = suggest
                bad.setdefault("\u0000".join([p, v["value"], *suggest]), item)
        if not bad:
            out["valid"] += 1
            if old:
                out["deprecated"] += 1
            continue
        lst = list(bad.values())
        if all(x["problem"] in ("name", "text", "url") for x in lst):
            out["elsewhere"] += 1
        out["invalid"].append({"label": r["label"], "values": lst})
    return out


def tally(rows: list, not_applicable: tuple = (), derived: tuple = ()) -> tuple:
    fields = []
    for kind, ids in (("required", REQUIRED_FIELDS), ("additional", ADDITIONAL_FIELDS)):
        for fid in ids:
            if fid in not_applicable:
                fields.append({"id": fid, "kind": kind, "present": 0, "total": 0, "missing": [], "notApplicable": True})
                continue
            applies = [r for r in rows if fid in ROLE_FIELDS[r["role"]]]
            missing = [r for r in applies if not r["has"].get(fid)]
            elsewhere = len([r for r in missing if (r.get("elsewhere") or {}).get(fid)])
            f = {
                "id": fid, "kind": kind, "present": len(applies) - len(missing),
                "total": len(applies), "missing": [r["label"] for r in missing],
            }
            if elsewhere:
                f["elsewhere"] = elsewhere
            if fid in derived:
                f["derived"] = True
            fields.append(f)
    components = [
        {
            "label": r["label"], "role": r["role"],
            "missing": [
                fid for fid in REQUIRED_FIELDS + ADDITIONAL_FIELDS
                if fid not in not_applicable and fid in ROLE_FIELDS[r["role"]] and not r["has"].get(fid)
            ],
        }
        for r in rows
    ]
    roles = {"full": 0, "logical": 0, "referenced": 0}
    for r in rows:
        roles[r["role"]] += 1
    return fields, components, roles, licence_ids(rows)


# ---------------------------------------------------------------- CycloneDX


def cdx_entity_ok(e: Any) -> bool:
    return any(
        any(is_url(u) for u in arr(g(m, "url"))) or any(is_email(g(c, "email")) for c in arr(g(m, "contact")))
        for m in arr(e)
    )


def cdx_components(doc: Any) -> list:
    out: list = []

    def walk(c):
        if not is_obj(c):
            return
        out.append(c)
        for sub in arr(g(c, "components")):
            walk(sub)

    mc = g(g(doc, "metadata"), "component")
    if truthy(mc):
        walk(mc)
    for c in arr(g(doc, "components")):
        walk(c)
    return out


def prop(c: Any, name: str) -> Any:
    return next((p for p in arr(g(c, "properties")) if s(g(p, "name")) == name), None)


def cdx_licences(c: Any) -> list:
    out = []
    for l in arr(g(c, "licenses")):
        lic = g(l, "license")
        if truthy(lic):
            out.append({"value": s(g(lic, "id")) or s(g(lic, "name")), "ack": s(g(lic, "acknowledgement"))})
        else:
            out.append({"value": s(g(l, "expression")), "ack": s(g(l, "acknowledgement"))})
    return out


def cdx_licence_values(c: Any) -> list:
    out: list = []
    for l in arr(g(c, "licenses")):
        lic = g(l, "license")
        if not truthy(lic):
            out += licence_value(g(l, "expression"), "expr")
            continue
        lid, name = s(g(lic, "id")), s(g(lic, "name"))
        url = s(g(lic, "url")) or None
        if lid:
            out += licence_value(lid, "expr")
            continue
        if name:
            p = licence_expression_problem(name)
            out += licence_value(name, "name" if p in ("syntax", "unknown") else "expr", url)
            continue
        t = g(lic, "text")
        text = s(t if isinstance(t, str) else g(t, "content"))
        if text:
            v = {"value": f"{text[:60]}…" if len(text) > 60 else text, "kind": "text"}
            if url:
                v["url"] = url
            out.append(v)
            continue
        if url:
            out.append({"value": url, "kind": "url", "url": url})
    return out


LOGICAL_TYPES = {"application", "framework", "operating-system", "platform", "container", "device"}


def check_cyclonedx(doc: Any, encoding: str) -> dict:
    version = s(g(doc, "specVersion")) or "unbekannt"
    version_ok = bool(rx(r"^\d").match(version)) and version_at_least(version, [1, 6])
    md = nn(g(doc, "metadata"), {})
    ts = s(g(md, "timestamp"))
    creator_ok = cdx_entity_ok(g(md, "manufacturer"))
    creator_elsewhere = not creator_ok and (
        len(arr(g(md, "authors"))) > 0
        or has_text(g(g(md, "supplier"), "name"))
        or any(has_text(u) for u in arr(g(g(md, "supplier"), "url")))
        or has_text(g(g(md, "manufacture"), "name"))
    )
    serial = g(doc, "serialNumber")
    sbom_fields = [
        {"id": "sbomCreator", "kind": "required", "ok": creator_ok, **({"elsewhere": True} if creator_elsewhere else {})},
        {"id": "timestamp", "kind": "required", "ok": date_parse(ts) is not None, **({"value": ts} if ts else {})},
        {"id": "sbomUri", "kind": "additional", "ok": is_uri(serial), **({"value": s(serial)} if has_text(serial) else {})},
    ]

    in_graph = {s(g(d, "ref")) for d in arr(g(doc, "dependencies")) if has_text(g(d, "ref"))}
    complete_refs = set()
    for c in arr(g(doc, "compositions")):
        agg = s(g(c, "aggregate"))
        if not agg or agg == "not_specified":
            continue
        for r in arr(g(c, "dependencies")) + arr(g(c, "assemblies")):
            ref = r if isinstance(r, str) else s(g(r, "ref"))
            if ref:
                complete_refs.add(ref)

    def sha512(hs):
        return any(rx(r"^sha-?512$", re.I).match(s(g(h, "alg"))) and is_sha512(g(h, "content")) for h in arr(hs))

    rows = []
    for i, c in enumerate(cdx_components(doc)):
        ext = arr(g(c, "externalReferences"))
        dist = [r for r in ext if s(g(r, "type")) == "distribution"]
        lic = cdx_licences(c)

        def ack(a, lic=lic):
            return any(l["ack"] == a and licence_given(l["value"]) for l in lic)

        def val(n, allowed, c=c):
            return s(g(prop(c, n), "value")) in allowed

        name, ver, ref = s(g(c, "name")), s(g(c, "version")), s(g(c, "bom-ref"))
        filename = has_text(g(prop(c, "bsi:component:filename"), "value"))
        if any(s(g(r, "type")) == "bom" for r in ext):
            role = "referenced"
        elif s(g(c, "type")) in LOGICAL_TYPES and not filename and not dist and not arr(g(c, "hashes")):
            role = "logical"
        else:
            role = "full"
        creator = cdx_entity_ok(g(c, "manufacturer"))
        supplier = g(c, "supplier")
        rows.append({
            "label": label_of(name, ver, i),
            "role": role,
            "has": {
                "creator": creator,
                "name": has_text(name),
                "version": has_text(ver),
                "filename": filename,
                "dependencies": (bool(ref) and ref in in_graph) or isinstance(g(c, "components"), list),
                "completeness": bool(ref) and ref in complete_refs,
                "licenceConcluded": ack("concluded"),
                "hash": any(sha512(g(r, "hashes")) for r in dist),
                "executable": val("bsi:component:executable", ["executable", "non-executable"]),
                "archive": val("bsi:component:archive", ["archive", "no archive"]),
                "structured": val("bsi:component:structured", ["structured", "unstructured"]),
                "sourceUri": any(s(g(r, "type")) == "source-distribution" and is_uri(g(r, "url")) for r in ext),
                "deployableUri": any(is_uri(g(r, "url")) for r in dist),
                "identifiers": bool(rx(r"^cpe:", re.I).match(s(g(c, "cpe"))))
                or bool(rx(r"^pkg:", re.I).match(s(g(c, "purl"))))
                or has_text(g(g(c, "swid"), "tagId")),
                "licenceDeclared": ack("declared"),
            },
            "licences": cdx_licence_values(c),
            "elsewhere": {
                "creator": not creator and (
                    has_text(g(supplier, "name"))
                    or any(has_text(u) for u in arr(g(supplier, "url")))
                    or has_text(g(c, "author"))
                    or len(arr(g(c, "authors"))) > 0
                    or has_text(g(c, "publisher"))
                ),
                "hash": sha512(g(c, "hashes")),
                "licenceConcluded": any(licence_given(l["value"]) for l in lic) and not ack("concluded"),
                "sourceUri": any(s(g(r, "type")) == "vcs" and is_uri(g(r, "url")) for r in ext),
            },
        })

    fields, components, roles, lids = tally(rows)
    mc = g(md, "component")
    report = {
        "format": "cyclonedx", "encoding": encoding, "version": version, "versionOk": version_ok,
        "legacyOk": not version_ok and legacy(ts, version, [1, 5]), "ownMapping": False,
    }
    if truthy(mc):
        report["primary"] = label_of(s(g(mc, "name")), s(g(mc, "version")), 0)
    report.update({
        "sbomFields": sbom_fields, "componentCount": len(rows), "roles": roles, "sourceArtifacts": 0,
        "componentFields": fields, "components": components, "licenceIds": lids,
    })
    return report


# ------------------------------------------------------------------- SPDX 3


def local_type(e: Any) -> str:
    return " ".join(re.split(r"[/#_]", s(x))[-1] for x in arr(nn(g(e, "type"), g(e, "@type"))))


def is_a(e: Any, t: str) -> bool:
    return t in local_type(e).split(" ")


def is_rel(e: Any) -> bool:
    return bool(re.search(r"Relationship$", local_type(e)))


def enum_val(v: Any) -> str:
    return re.split(r"[/#]", s(v))[-1]


def js_json(v: Any) -> str:
    return json.dumps(v, separators=(",", ":"), ensure_ascii=False)


def check_spdx3(doc: Any) -> dict:
    graph = arr(g(doc, "@graph"))

    def id_of(e):
        return s(g(e, "spdxId")) or s(g(e, "@id"))

    by_id = {}
    for e in graph:
        if id_of(e):
            by_id[id_of(e)] = e

    def resolve(x):
        return x if is_obj(x) else by_id.get(s(x)) if truthy(x) else None

    from_idx: dict = {}
    to_idx: dict = {}
    for r in (e for e in graph if is_rel(e)):
        kind = enum_val(g(r, "relationshipType"))
        from_idx.setdefault(f"{s(g(r, 'from'))}|{kind}", []).append(r)
        for t in arr(g(r, "to")):
            to_idx.setdefault(f"{s(t)}|{kind}", []).append(r)

    def rels_from(i, kind):
        return from_idx.get(f"{i}|{kind}", [])

    def rels_to(i, kind):
        return to_idx.get(f"{i}|{kind}", [])

    def targets(i, kind):
        return [x for r in rels_from(i, kind) for x in map(resolve, arr(g(r, "to"))) if truthy(x)]

    def agent_ok(a):
        for x in arr(nn(g(a, "externalIdentifier"), g(a, "externalIdentifiers"))):
            t = enum_val(g(x, "externalIdentifierType"))
            if (t == "email" and is_email(g(x, "identifier"))) or (t in ("urlScheme", "other") and is_url(g(x, "identifier"))):
                return True
        return False

    infos = [e for e in graph if is_a(e, "CreationInfo")] + [
        ci for ci in (g(e, "creationInfo") for e in graph) if is_obj(ci)
    ]
    creators = [x for ci in infos for x in map(resolve, arr(g(ci, "createdBy"))) if truthy(x)]
    created = next((s(g(ci, "created")) for ci in infos if s(g(ci, "created"))), "")
    ctx = js_json(nn(g(doc, "@context"), ""))
    version = next((s(g(ci, "specVersion")) for ci in infos if s(g(ci, "specVersion"))), None)
    if version is None:
        m = rx(r"rdf/(\d+\.\d+(?:\.\d+)?)/").search(ctx)
        version = m.group(1) if m else "3"
    version_ok = version_at_least(version, [3, 0, 1])
    doc0 = next((e for e in graph if is_a(e, "Sbom")), None)
    if doc0 is None:
        doc0 = next((e for e in graph if is_a(e, "SpdxDocument")), None)

    any_ok = any(agent_ok(c) for c in creators)
    sbom_fields = [
        {"id": "sbomCreator", "kind": "required", "ok": any_ok, **({"elsewhere": True} if creators and not any_ok else {})},
        {"id": "timestamp", "kind": "required", "ok": date_parse(created) is not None, **({"value": created} if created else {})},
        {
            "id": "sbomUri", "kind": "additional", "ok": doc0 is not None and is_uri(id_of(doc0)),
            **({"value": id_of(doc0)} if doc0 is not None else {}),
        },
    ]

    def licence_values(i, kinds=("hasConcludedLicense", "hasDeclaredLicense")):
        out: list = []
        for k in kinds:
            for r in rels_from(i, k):
                for x in arr(g(r, "to")):
                    t = resolve(x)
                    iri = id_of(t) if truthy(t) else s(x)
                    if re.search(r"NoAssertionLicense$|NoneLicense$", iri):
                        continue
                    if truthy(t) and is_a(t, "LicenseExpression"):
                        out += licence_value(
                            s(nn(g(t, "simplelicensing_licenseExpression"), g(t, "licenseExpression"))), "expr"
                        )
                        continue
                    listed = re.match(r"^https?://spdx\.org/licenses/([^/#]+)$", iri)
                    if listed:
                        out.append({"value": listed.group(1), "kind": "expr"})
                    elif truthy(t) and is_a(t, "ListedLicense"):
                        out.append({"value": re.split(r"[/#]", iri)[-1], "kind": "expr"})
                    elif truthy(t):
                        out.append({"value": iri, "kind": "own"})
        return out

    def purposes_of(f):
        return [enum_val(x) for x in arr(g(f, "software_primaryPurpose")) + arr(g(f, "software_additionalPurpose"))]

    def sha512(e):
        return any(
            rx(r"^sha512$", re.I).match(enum_val(g(h, "algorithm"))) and is_sha512(g(h, "hashValue"))
            for h in arr(g(e, "verifiedUsing"))
        )

    def ref_locator(e, types):
        return any(
            enum_val(g(x, "externalRefType")) in types and any(is_uri(l) for l in arr(g(x, "locator")))
            for x in arr(g(e, "externalRef"))
        )

    pkgs_all = [e for e in graph if is_a(e, "Package")]
    pkgs = [p for p in pkgs_all if not ("source" in purposes_of(p) or rels_from(id_of(p), "generates"))]
    logical_purposes = {"application", "framework", "operatingSystem", "platform", "container", "device"}

    rows = []
    for i, p in enumerate(pkgs):
        pid = id_of(p)
        files = [f for f in targets(pid, "hasDistributionArtifact") if is_a(f, "File")]
        origin = [x for x in map(resolve, arr(g(p, "originatedBy"))) if truthy(x)]
        sources = [x for x in (resolve(g(r, "from")) for r in rels_to(pid, "generates")) if truthy(x)]
        own_rels = rels_from(pid, "contains") + rels_from(pid, "dependsOn")
        name, ver = s(g(p, "name")), s(g(p, "software_packageVersion"))
        role = "logical" if not files and any(x in logical_purposes for x in purposes_of(p)) else "full"
        rows.append({
            "label": label_of(name, ver, i),
            "role": role,
            "has": {
                "creator": any(agent_ok(o) for o in origin),
                "name": has_text(name),
                "version": has_text(ver),
                "filename": any(has_text(g(f, "name")) for f in files),
                "dependencies": bool(own_rels) or bool(rels_to(pid, "contains")) or bool(rels_to(pid, "dependsOn")),
                "completeness": any(
                    enum_val(g(r, "completeness")) in ("complete", "incomplete", "noAssertion") for r in own_rels
                ),
                "licenceConcluded": any(v["kind"] != "placeholder" for v in licence_values(pid, ("hasConcludedLicense",))),
                "hash": any(sha512(f) for f in files),
                "executable": bool(files),
                "archive": bool(files),
                "structured": any(any(x in ("container", "firmware") for x in purposes_of(f)) for f in files),
                "sourceUri": any(ref_locator(x, ["sourceArtifact", "SourceArtifact"]) for x in sources),
                "deployableUri": any(ref_locator(f, ["binaryArtifact"]) or is_uri(g(f, "binaryArtifact")) for f in files),
                "identifiers": any(
                    enum_val(g(x, "externalIdentifierType")) in ("cpe22", "cpe23", "swid", "packageUrl", "packageURL")
                    and has_text(g(x, "identifier"))
                    for x in arr(nn(g(p, "externalIdentifier"), g(p, "externalIdentifiers")))
                ) or bool(rx(r"^pkg:", re.I).match(s(g(p, "software_packageUrl")))),
                "licenceDeclared": any(v["kind"] != "placeholder" for v in licence_values(pid, ("hasDeclaredLicense",))),
            },
            "licences": licence_values(pid),
            "elsewhere": {
                "creator": bool(origin) and not any(agent_ok(o) for o in origin),
                "hash": sha512(p),
                "deployableUri": is_uri(g(p, "software_downloadLocation")),
            },
        })

    fields, components, roles, lids = tally(rows, (), ("executable", "archive"))
    report = {
        "format": "spdx3", "encoding": "json", "version": version, "versionOk": version_ok, "legacyOk": False,
        "ownMapping": False, "sbomFields": sbom_fields, "componentCount": len(rows), "roles": roles,
        "sourceArtifacts": len(pkgs_all) - len(pkgs),
    }
    if not rows:
        report["seenTypes"] = list(dict.fromkeys(t for t in map(local_type, graph) if t))[:12]
    report.update({"componentFields": fields, "components": components, "licenceIds": lids})
    return report


# ----------------------------------------------------------------- SPDX 2.x


def check_spdx2(doc: Any) -> dict:
    version = re.sub(r"^SPDX-", "", s(g(doc, "spdxVersion"))) or "2"
    ci = nn(g(doc, "creationInfo"), {})

    def contact(x: str) -> bool:
        m = re.search(r"\(([^)]*)\)", x)
        return bool(m and is_email(m.group(1))) or bool(rx(r"https?://\S+\.\S+").search(x))

    people = [c for c in map(s, arr(g(ci, "creators"))) if re.match(r"^(Person|Organization):", c)]
    created = s(g(ci, "created"))
    dep_ids = set()
    for r in arr(g(doc, "relationships")):
        if s(g(r, "relationshipType")) in ("DEPENDS_ON", "CONTAINS", "DEPENDENCY_OF", "CONTAINED_BY"):
            dep_ids.add(s(g(r, "spdxElementId")))
            dep_ids.add(s(g(r, "relatedSpdxElement")))

    any_ok = any(contact(p) for p in people)
    ns = g(doc, "documentNamespace")
    sbom_fields = [
        {"id": "sbomCreator", "kind": "required", "ok": any_ok, **({"elsewhere": True} if people and not any_ok else {})},
        {"id": "timestamp", "kind": "required", "ok": date_parse(created) is not None, **({"value": created} if created else {})},
        {"id": "sbomUri", "kind": "additional", "ok": is_uri(ns), **({"value": s(ns)} if has_text(ns) else {})},
    ]

    rows = []
    for i, p in enumerate(x for x in arr(g(doc, "packages")) if is_obj(x)):
        name, ver = s(g(p, "name")), s(g(p, "versionInfo"))
        dl = g(p, "downloadLocation")
        rows.append({
            "label": label_of(name, ver, i),
            "role": "full",
            "has": {
                "creator": real_licence(g(p, "originator")) and contact(s(g(p, "originator"))),
                "name": has_text(name),
                "version": has_text(ver),
                "filename": has_text(g(p, "packageFileName")),
                "dependencies": s(g(p, "SPDXID")) in dep_ids,
                "licenceConcluded": licence_given(g(p, "licenseConcluded")),
                "hash": any(
                    s(g(c, "algorithm")).upper() == "SHA512" and is_sha512(g(c, "checksumValue"))
                    for c in arr(g(p, "checksums"))
                ),
                "sourceUri": is_uri(g(p, "sourceInfo")),
                "deployableUri": real_licence(dl) and is_uri(dl),
                "identifiers": any(
                    re.match(r"^(cpe22Type|cpe23Type|purl|swid)$", s(g(r, "referenceType")))
                    and has_text(g(r, "referenceLocator"))
                    for r in arr(g(p, "externalRefs"))
                ),
                "licenceDeclared": licence_given(g(p, "licenseDeclared")),
            },
            "licences": licence_value(g(p, "licenseConcluded"), "expr") + licence_value(g(p, "licenseDeclared"), "expr"),
            "elsewhere": {"creator": real_licence(g(p, "originator")) or real_licence(g(p, "supplier"))},
        })

    fields, components, roles, lids = tally(rows, ("completeness", "executable", "archive", "structured"))
    return {
        "format": "spdx2", "encoding": "json", "version": version, "versionOk": False,
        "legacyOk": legacy(created, version, [2, 2, 1]), "ownMapping": True, "sbomFields": sbom_fields,
        "componentCount": len(rows), "roles": roles, "sourceArtifacts": 0, "componentFields": fields,
        "components": components, "licenceIds": lids,
    }


# ------------------------------------------------------------ CycloneDX XML


def _local(el) -> str:
    return el.tag.rsplit("}", 1)[-1] if isinstance(el.tag, str) else ""


def _content(el) -> str:
    return s("".join(el.itertext()))


def parse_cyclonedx_xml(root) -> Optional[dict]:
    if _local(root) != "bom":
        return None

    def kids(el, name):
        return [c for c in el if _local(c) == name] if el is not None else []

    def kid(el, name):
        k = kids(el, name)
        return k[0] if k else None

    def text(el, name):
        k = kid(el, name)
        return _content(k) if k is not None else ""

    def attr(el, name):
        return el.get(name, "") if el is not None else ""

    def entity(el):
        if el is None:
            return None
        return {
            "name": text(el, "name"),
            "url": [_content(u) for u in kids(el, "url")],
            "contact": [{"email": text(c, "email")} for c in kids(el, "contact")],
        }

    def hashes(el):
        return [{"alg": attr(h, "alg"), "content": _content(h)} for h in kids(kid(el, "hashes"), "hash")]

    def component(c):
        lic_el = kid(c, "licenses")
        licenses = []
        for l in (lic_el if lic_el is not None else []):
            if not isinstance(l.tag, str):
                continue
            if _local(l) == "expression":
                licenses.append({"expression": _content(l), "acknowledgement": attr(l, "acknowledgement")})
            else:
                licenses.append({"license": {
                    "id": text(l, "id"), "name": text(l, "name"), "text": text(l, "text"),
                    "url": text(l, "url"), "acknowledgement": attr(l, "acknowledgement"),
                }})
        swid = kid(c, "swid")
        out = {
            "type": attr(c, "type"), "bom-ref": attr(c, "bom-ref"), "name": text(c, "name"),
            "version": text(c, "version"), "cpe": text(c, "cpe"), "purl": text(c, "purl"),
            "swid": {"tagId": attr(swid, "tagId")} if swid is not None else None,
            "author": text(c, "author"), "publisher": text(c, "publisher"),
            "manufacturer": entity(kid(c, "manufacturer")), "supplier": entity(kid(c, "supplier")),
            "hashes": hashes(c), "licenses": licenses,
            "externalReferences": [
                {"type": attr(r, "type"), "url": text(r, "url"), "hashes": hashes(r)}
                for r in kids(kid(c, "externalReferences"), "reference")
            ],
            "properties": [{"name": attr(p, "name"), "value": _content(p)} for p in kids(kid(c, "properties"), "property")],
        }
        if kid(c, "components") is not None:
            out["components"] = [component(x) for x in kids(kid(c, "components"), "component")]
        return out

    md = kid(root, "metadata")
    ns = root.tag[1:].split("}", 1)[0] if root.tag.startswith("{") else ""
    m = re.search(r"bom/(\d+\.\d+)", ns, A)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": m.group(1) if m else "",
        "serialNumber": attr(root, "serialNumber"),
        "metadata": {
            "timestamp": text(md, "timestamp"),
            "manufacturer": entity(kid(md, "manufacturer")),
            "supplier": entity(kid(md, "supplier")),
            "authors": kids(kid(md, "authors"), "author"),
            "component": component(kid(md, "component")) if kid(md, "component") is not None else None,
        } if md is not None else {},
        "components": [component(c) for c in kids(kid(root, "components"), "component")],
        "dependencies": [
            {"ref": attr(d, "ref"), "dependsOn": [attr(x, "ref") for x in kids(d, "dependency")]}
            for d in kids(kid(root, "dependencies"), "dependency")
        ],
        "compositions": [
            {
                "aggregate": text(c, "aggregate"),
                "dependencies": [attr(d, "ref") for d in kids(kid(c, "dependencies"), "dependency")],
                "assemblies": [attr(d, "ref") for d in kids(kid(c, "assemblies"), "assembly")],
            }
            for c in kids(kid(root, "compositions"), "composition")
        ],
    }


# -------------------------------------------------------------------- entry


def _no_constant(name: str):
    raise ValueError(name)  # JSON.parse rejects NaN and Infinity


def check_sbom(text: str) -> dict:
    """Check one SBOM document: {"ok": True, "report": {...}} or {"ok": False, "error": code}."""
    t = s(re.sub(r"^﻿", "", text))
    if not t:
        return {"ok": False, "error": "empty"}
    if t.startswith("<"):
        try:
            root = ET.fromstring(t)
        except (ET.ParseError, ValueError):
            return {"ok": False, "error": "xml-invalid"}
        doc = parse_cyclonedx_xml(root)
        if doc is None:
            return {"ok": False, "error": "xml-not-cyclonedx"}
        return {"ok": True, "report": check_cyclonedx(doc, "xml")}
    try:
        doc = json.loads(t, parse_constant=_no_constant)
    except (ValueError, RecursionError):
        return {"ok": False, "error": "not-json"}
    if s(g(doc, "bomFormat")) == "CycloneDX" or has_text(g(doc, "specVersion")):
        return {"ok": True, "report": check_cyclonedx(doc, "json")}
    if isinstance(g(doc, "@graph"), list) and re.search(r"spdx", js_json(nn(g(doc, "@context"), "")), re.I):
        return {"ok": True, "report": check_spdx3(doc)}
    if has_text(g(doc, "spdxVersion")):
        return {"ok": True, "report": check_spdx2(doc)}
    return {"ok": False, "error": "unknown-format"}
