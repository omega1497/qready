"""Export findings as a CycloneDX 1.6 Cryptography Bill of Materials (CBOM)."""
from __future__ import annotations

import datetime as dt
import uuid

from . import __version__
from .models import Finding

QUANTUM_LEVEL = {"broken": 0, "quantum-vulnerable": 0, "weakened": 1, "quantum-safe": 3}


_TIER_ORDER = "ABC"


def _merge_fix(comp: dict, fix: dict) -> None:
    """Add/merge qready:tier (most effortful tier wins) and qready:frist (most urgent wins) properties."""
    from .fixplan import frist_rank
    props = {p["name"]: p for p in comp["properties"]}
    t = props.get("qready:tier")
    if t is None:
        comp["properties"].append({"name": "qready:tier", "value": fix["tier"]})
    elif _TIER_ORDER.index(fix["tier"]) > _TIER_ORDER.index(t["value"]):
        t["value"] = fix["tier"]
    fr = props.get("qready:frist")
    if fr is None:
        comp["properties"].append({"name": "qready:frist", "value": fix["frist"]})
    elif frist_rank(fix["frist"]) < frist_rank(fr["value"]):
        fr["value"] = fix["frist"]


def to_cbom(findings: list[Finding], target: str, plan: dict | None = None) -> dict:
    """CycloneDX 1.6 CBOM. With ``plan`` (fixplan.build_plan over the same findings, same order) components get
    qready:tier and qready:frist properties."""
    components: dict[str, dict] = {}
    per_finding = (plan or {}).get("per_finding") or []
    for idx, f in enumerate(findings):
        if f.source == "dependency" or f.primitive == "protocol":
            continue
        is_cert = f.source in ("certificate",) or (f.source == "tls" and "subject" in f.extra)
        ref = f"crypto/{'certificate' if is_cert else 'algorithm'}/{f.algorithm}" + (
            f"@{f.location}" if is_cert else "")
        comp = components.get(ref)
        if comp is None:
            if is_cert:
                crypto = {"assetType": "certificate", "certificateProperties": {
                    "subjectName": f.extra.get("subject", ""),
                    "notValidAfter": f.extra.get("not_after", ""),
                    "signatureAlgorithmRef": f"crypto/algorithm/{f.algorithm}",
                }}
            else:
                crypto = {"assetType": "algorithm", "algorithmProperties": {
                    "primitive": f.primitive if f.primitive != "pke" else "pke",
                    "nistQuantumSecurityLevel": QUANTUM_LEVEL.get(f.status, 0),
                }}
                if f.key_size:
                    crypto["algorithmProperties"]["parameterSetIdentifier"] = str(f.key_size)
            comp = {
                "type": "cryptographic-asset", "bom-ref": ref, "name": f.algorithm,
                "cryptoProperties": crypto,
                "properties": [{"name": "qready:status", "value": f.status}],
                "evidence": {"occurrences": []},
            }
            components[ref] = comp
        fix = per_finding[idx] if idx < len(per_finding) else None
        if fix and not f.is_test:
            _merge_fix(comp, fix)
        occ = {"location": f.location}
        if f.line:
            occ["line"] = f.line
        if occ not in comp["evidence"]["occurrences"]:
            comp["evidence"]["occurrences"].append(occ)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "tools": {"components": [{"type": "application", "name": "qready", "version": __version__}]},
            "component": {"type": "application", "name": target, "bom-ref": "target"},
        },
        "components": list(components.values()),
    }
