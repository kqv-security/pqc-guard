from __future__ import annotations

import io
import json
import zipfile
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple
from urllib.parse import quote

from scanner import scan_zip_bytes

SENSITIVE_KEYWORDS = (
    "auth", "pay", "wallet", "vault", "token", "key",
    "secret", "exchange", "bank", "ledger", "sign", "crypto"
)


def simulate_quantum_breach(res: Dict[str, Any]) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = list(res.get("findings") or [])
    risk_score = int(res.get("risk_score", 0))

    if not findings:
        return {
            "crack_time": "Safe (>10 Years)",
            "estimated_fine": "$0",
            "sensitive_files_count": 0,
            "threat_summary": "No quantum-vulnerable cryptographic primitives detected across scanned files.",
        }

    critical_count = sum(1 for f in findings if str(f.get("severity", "")).upper() == "CRITICAL")
    high_count = sum(1 for f in findings if str(f.get("severity", "")).upper() == "HIGH")
    total_count = len(findings)

    unique_files = {str(f.get("file", "")) for f in findings if f.get("file")}
    sensitive_files = sum(
        1 for fp in unique_files if any(kw in fp.lower() for kw in SENSITIVE_KEYWORDS)
    )

    # Dynamic crack time (decreases continuously as critical/high findings increase)
    impact_weight = (critical_count * 0.9) + (high_count * 0.35) + (total_count * 0.12)
    hours = round(max(0.5, 64.0 / (1.0 + impact_weight)), 1)
    crack_time = f"{hours} Hours"

    # Dynamic financial exposure (scales with sensitive files, severity counts, and risk score)
    exposure_usd = (
        120000
        + (sensitive_files * 165000)
        + (critical_count * 38000)
        + (high_count * 14000)
        + (risk_score * 1500)
    )
    estimated_fine = f"${exposure_usd:,}+"

    threat_summary = (
        f"Estimated {crack_time} break horizon on a fault-tolerant quantum computer "
        f"across {sensitive_files} sensitive file(s); exposure estimated at {estimated_fine}."
    )
    return {
        "crack_time": crack_time,
        "estimated_fine": estimated_fine,
        "sensitive_files_count": sensitive_files,
        "threat_summary": threat_summary,
    }


def _comment_line(file_path: str, finding: Dict[str, Any]) -> str:
    algo = finding.get("algorithm", "LEGACY_CRYPTO")
    nist = finding.get("nist_replacement", "NIST PQC Standard")
    line_no = finding.get("line", 0)
    prefix = "//" if file_path.endswith((".js", ".ts", ".java", ".go")) else "#"
    return f"{prefix} TODO [KQV PQC-Guard Line {line_no}]: Replace {algo} with {nist}\n"


def auto_fix_codebase(zip_bytes: bytes, proj_name: str) -> Tuple[bytes, str, int]:
    res = scan_zip_bytes(zip_bytes, proj_name)
    findings: List[Dict[str, Any]] = list(res.get("findings") or [])

    by_file: Dict[str, List[Dict[str, Any]]] = {}
    for item in findings:
        fp = str(item.get("file", ""))
        if fp:
            by_file.setdefault(fp, []).append(item)

    patch_hunks: List[str] = []
    fix_count = 0
    out_buf = io.BytesIO()

    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zin, zipfile.ZipFile(
        out_buf, "w", zipfile.ZIP_DEFLATED
    ) as zout:
        for info in zin.infolist():
            raw = zin.read(info.filename)
            if info.is_dir() or info.filename not in by_file:
                zout.writestr(info, raw)
                continue

            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                zout.writestr(info, raw)
                continue

            lines = text.splitlines(keepends=True)
            file_findings = sorted(by_file[info.filename], key=lambda x: int(x.get("line", 1)))
            patch_hunks.append(f"--- a/{info.filename}\n+++ b/{info.filename}")

            for f in file_findings:
                ln = max(1, int(f.get("line", 1)))
                c_line = _comment_line(info.filename, f).rstrip("\n")
                patch_hunks.append(f"@@ -{ln},1 +{ln},2 @@\n+{c_line}")

            for f in reversed(file_findings):
                idx = max(0, int(f.get("line", 1)) - 1)
                c_text = _comment_line(info.filename, f)
                if idx < len(lines):
                    lines.insert(idx, c_text)
                else:
                    lines.append(c_text)
                fix_count += 1

            zout.writestr(info.filename, "".join(lines).encode("utf-8"))

    patch_text = "\n".join(patch_hunks) + ("\n" if patch_hunks else "# No PQC fixes required.\n")
    return out_buf.getvalue(), patch_text, fix_count


def generate_investor_cbom(res: Dict[str, Any]) -> str:
    findings = list(res.get("findings") or [])
    cbom = {
        "bomFormat": "CycloneDX-PQC",
        "specVersion": "1.6",
        "vendor": "Kashmir Quantum Valley (KQV)",
        "product": "PQC-Guard v2.0",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "targetProject": res.get("project_name", "Unknown"),
        "quantumRiskScore": int(res.get("risk_score", 0)),
        "quantumRiskLevel": str(res.get("risk_level", "UNKNOWN")),
        "filesScanned": int(res.get("files_scanned", 0)),
        "totalVulnerabilities": len(findings),
        "cryptographicAssets": findings,
    }
    return json.dumps(cbom, indent=2)


def generate_github_badge(res: Dict[str, Any]) -> str:
    proj = str(res.get("project_name", "PQC-Guard"))
    score = int(res.get("risk_score", 0))
    level = str(res.get("risk_level", "UNKNOWN")).upper()
    colors = {"LOW": "brightgreen", "MEDIUM": "yellow", "HIGH": "orange", "CRITICAL": "red"}
    color = colors.get(level, "blue")
    label = quote(f"PQC-Guard ({proj})")
    msg = quote(f"{score}/100 {level}")
    badge_url = f"https://shields.io{label}-{msg}-{color}"
    return f"[![PQC-Guard]({badge_url})](https://streamlit.app)"
    
