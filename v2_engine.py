from __future__ import annotations

import io
import json
import os
import re
import zipfile
from datetime import datetime, timezone
from typing import Any, Dict, List, Set, Tuple

EXTS = {".py", ".js", ".ts", ".java", ".go"}
SKIP_DIRS = {"doc", "docs", "test", "tests", ".git", "node_modules", "__pycache__"}
SENSITIVE_WORDS = (
    "auth", "pay", "wallet", "vault", "token", "key",
    "secret", "exchange", "bank", "ledger", "sign", "crypto",
)
ASYM_RE = re.compile(
    r"(?i)\b(rsa|pkcs1|oaep|pss|generate_private_key|ecc|ecdh|secp\w+|curve25519|"
    r"x25519|x448|ecdsa|es256|es384|es512|dsa|dss|diffie[-_]?hellman|dhe|dh_key)\b"
)
ANY_VULN_RE = re.compile(
    r"(?i)\b(rsa|pkcs1|oaep|pss|generate_private_key|ecc|ecdh|secp\w+|curve25519|"
    r"x25519|x448|ecdsa|es256|es384|es512|dsa|dss|diffie[-_]?hellman|dhe|dh_key|md5|sha[-_]?1)\b"
)


def _skip(path_str: str) -> bool:
    parts = {p.lower() for p in path_str.replace("\\", "/").split("/") if p and p != "."}
    return bool(parts & SKIP_DIRS)


def simulate_quantum_breach(scan_result: dict) -> dict:
    """Dynamically estimate quantum crack time and financial breach exposure."""
    findings: List[Dict[str, Any]] = list(scan_result.get("findings") or [])
    total_findings = int(scan_result.get("total_findings") if scan_result.get("total_findings") is not None else len(findings))
    risk_score = int(scan_result.get("risk_score") if scan_result.get("risk_score") is not None else 100)

    critical_count = sum(1 for f in findings if str(f.get("severity") or "").upper() == "CRITICAL")
    high_count = sum(1 for f in findings if str(f.get("severity") or "").upper() == "HIGH")

    sensitive_files: Set[str] = set()
    for f in findings:
        fp = str(f.get("file") or "")
        low_fp = fp.lower()
        if any(w in low_fp for w in SENSITIVE_WORDS):
            sensitive_files.add(fp)
    sensitive_files_count = len(sensitive_files)

    if critical_count == 0 and high_count == 0:
        crack_time = "Safe (>10 Years)"
    else:
        hours = round(max(0.8, 72.0 / (1.0 + (critical_count * 0.65) + (high_count * 0.25))), 1)
        crack_time = f"{hours} Hours"

    if total_findings == 0 and critical_count == 0 and high_count == 0:
        estimated_fine = "$0"
    else:
        exposure = (
            120000
            + (sensitive_files_count * 145000)
            + (critical_count * 35000)
            + (high_count * 12000)
        )
        estimated_fine = f"${exposure:,}+"

    return {
        "crack_time": crack_time,
        "estimated_fine": estimated_fine,
        "sensitive_files_count": sensitive_files_count,
        "critical_count": critical_count,
        "high_count": high_count,
        "risk_score": risk_score,
        "threat_summary": (
            f"Crack horizon: {crack_time} ({critical_count} CRITICAL, {high_count} HIGH across "
            f"{sensitive_files_count} sensitive file(s); Risk Score {risk_score}/100); "
            f"estimated exposure: {estimated_fine}."
        ),
    }


def generate_investor_cbom(scan_result: dict) -> str:
    """Return a CycloneDX 1.6 JSON Cryptographic Bill of Materials (CBOM) string."""
    project = str(scan_result.get("project_name") or "codebase")
    findings: List[Dict[str, Any]] = list(scan_result.get("findings") or [])
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    components: List[Dict[str, Any]] = []
    for idx, f in enumerate(findings, start=1):
        algo = str(f.get("algorithm") or "CRYPTO")
        sev = str(f.get("severity") or "HIGH").upper()
        repl = str(f.get("nist_replacement") or "ML-KEM-768 / ML-DSA-65 / SHA-3-256")
        q_status = "VULNERABLE_TO_QUANTUM" if sev == "CRITICAL" else "LEGACY_WEAK_HASH"
        components.append({
            "bom-ref": f"crypto-asset-{idx}",
            "type": "cryptographic-asset",
            "name": algo,
            "cryptoProperties": {
                "assetType": "algorithm",
                "quantumVulnerability": q_status,
                "nistRecommendedReplacement": repl,
                "location": f"{f.get('file', '')}:{f.get('line', '')}",
                "severity": sev,
            },
        })

    cbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:pqc-guard-{abs(hash((project, stamp))) % 10**12:012d}",
        "version": 1,
        "metadata": {
            "timestamp": stamp,
            "tools": [{"vendor": "Kashmir Quantum Valley (KQV)", "name": "PQC-Guard", "version": "2.0"}],
            "component": {"type": "application", "name": project},
            "properties": [
                {"name": "pqc:issuer", "value": "Kashmir Quantum Valley (KQV) - PQC-Guard v2.0"},
                {"name": "pqc:risk_score", "value": str(scan_result.get("risk_score", 100))},
                {"name": "pqc:risk_level", "value": str(scan_result.get("risk_level", "LOW"))},
            ],
        },
        "components": components,
    }
    return json.dumps(cbom, indent=2)


def generate_github_badge(scan_result: dict) -> str:
    """Return a ready-to-paste Markdown badge linking to PQC-Guard."""
    project = str(scan_result.get("project_name") or "Project")
    score = int(scan_result.get("risk_score") if scan_result.get("risk_score") is not None else 100)
    status = "Quantum Safe" if score >= 80 else "PQC Audited"
    color = "brightgreen" if score >= 80 else "orange"
    label = f"PQC-Guard%20({project})-{score}%2F100%20{status.replace(' ', '%20')}-{color}"
    return f"[![PQC-Guard](https://img.shields.io/badge/{label})](https://kqv-pqc-guard.streamlit.app)"


def auto_fix_codebase(zip_bytes: bytes, project_name: str) -> tuple[bytes, str, int]:
    """Apply PQC hash replacements and NIST remediation comments, returning zip, patch, and fix count."""
    out_buf = io.BytesIO()
    diff_lines: List[str] = []
    total_fixes = 0
    changed_files: List[str] = []

    with zipfile.ZipFile(io.BytesIO(zip_bytes), mode="r") as zin, zipfile.ZipFile(
        out_buf, mode="w", compression=zipfile.ZIP_DEFLATED
    ) as zout:
        for info in sorted(zin.infolist(), key=lambda m: m.filename):
            if info.is_dir():
                continue
            rel = info.filename.replace("\\", "/").lstrip("./")
            raw_bytes = zin.read(info)
            ext = os.path.splitext(rel)[1].lower()
            if _skip(rel) or ext not in EXTS:
                zout.writestr(rel, raw_bytes)
                continue

            orig_text = raw_bytes.decode("utf-8", errors="replace")
            new_lines: List[str] = []
            file_fixes = 0

            for line in orig_text.splitlines(keepends=True):
                s = line.strip()
                if not s or s.startswith("#") or s.startswith("//"):
                    new_lines.append(line)
                    continue
                updated = line
                indent = line[: len(line) - len(line.lstrip(" \t"))]
                eol = "\r\n" if line.endswith("\r\n") else "\n"
                if ext == ".py":
                    u1, c1 = re.subn(r"\bhashlib\.md5\s*\(", "hashlib.sha3_256(", updated)
                    u2, c2 = re.subn(r"\bhashlib\.sha1\s*\(", "hashlib.sha256(", u1)
                    updated = u2
                    file_fixes += c1 + c2
                    if ASYM_RE.search(updated):
                        new_lines.append(
                            f"{indent}# [PQC-GUARD AUTO-FIX]: Upgrade asymmetric primitive to NIST FIPS 203 (ML-KEM-768) / FIPS 204 (ML-DSA-65){eol}"
                        )
                        file_fixes += 1
                elif ANY_VULN_RE.search(updated):
                    new_lines.append(
                        f"{indent}// [PQC-GUARD AUTO-FIX]: Upgrade to NIST PQC (ML-KEM / ML-DSA / SHA-3-256){eol}"
                    )
                    file_fixes += 1
                new_lines.append(updated)

            new_text = "".join(new_lines)
            if file_fixes > 0 and new_text != orig_text:
                total_fixes += file_fixes
                changed_files.append(f"{rel} ({file_fixes} fix(es))")
                diff_lines.extend([f"--- a/{rel}", f"+++ b/{rel}"])
                for o_ln, n_ln in zip(orig_text.splitlines(), new_text.splitlines()):
                    if o_ln != n_ln:
                        diff_lines.extend([f"-{o_ln}", f"+{n_ln}"])
                for extra in new_text.splitlines()[len(orig_text.splitlines()) :]:
                    diff_lines.append(f"+{extra}")
            zout.writestr(rel, new_text.encode("utf-8"))

        changelog = "\n".join([
            f"# PQC-Guard v2.0 Auto-Remediation Changelog - {project_name}",
            f"- Total fixes applied: {total_fixes}",
            "- Replaced `hashlib.md5(` -> `hashlib.sha3_256(` and `hashlib.sha1(` -> `hashlib.sha256(` in Python files.",
            "- Added NIST FIPS 203 / 204 / 205 / 202 migration comments above vulnerable code.",
            "## Modified Files",
            *(f"- {item}" for item in (changed_files or ["No source files modified."])),
            "",
        ])
        zout.writestr("PQC_GUARD_CHANGELOG.md", changelog.encode("utf-8"))

    return out_buf.getvalue(), "\n".join(diff_lines), total_fixes


simulate_breach_loss = simulate_quantum_breach
generate_cbom_json = generate_investor_cbom
generate_readme_badge = generate_github_badge


def generate_autofix_zip(zip_bytes: bytes, project_name: str) -> bytes:
    patched_zip, _, _ = auto_fix_codebase(zip_bytes, project_name)
    return patched_zip


def generate_git_patch(zip_bytes: bytes, project_name: str) -> str:
    _, patch_text, _ = auto_fix_codebase(zip_bytes, project_name)
    return patch_text

