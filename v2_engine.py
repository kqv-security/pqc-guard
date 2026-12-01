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
SENSITIVE_WORDS = ("auth", "pay", "wallet", "token", "user", "login", "key", "secret", "crypto")
ASYM_RE = re.compile(r"(?i)\b(rsa|pkcs1|oaep|pss|generate_private_key|ecc|ecdh|secp\w+|curve25519|x25519|x448|ecdsa|es256|es384|es512|dsa|dss|diffie[-_]?hellman|dhe|dh_key)\b")
ANY_VULN_RE = re.compile(r"(?i)\b(rsa|pkcs1|oaep|pss|generate_private_key|ecc|ecdh|secp\w+|curve25519|x25519|x448|ecdsa|es256|es384|es512|dsa|dss|diffie[-_]?hellman|dhe|dh_key|md5|sha[-_]?1)\b")


def _skip(path_str: str) -> bool:
    parts = {p.lower() for p in path_str.replace("\\", "/").split("/") if p and p != "."}
    return bool(parts & SKIP_DIRS)


def simulate_quantum_breach(scan_result: dict) -> dict:
    """Estimate quantum decryption timeline and regulatory breach exposure."""
    findings: List[Dict[str, Any]] = list(scan_result.get("findings") or [])
    crit_algos = {str(f.get("algorithm") or "").upper() for f in findings if str(f.get("severity") or "").upper() == "CRITICAL"}
    sensitive_files: Set[str] = set()
    for f in findings:
        fp = str(f.get("file") or "").lower()
        if any(w in fp for w in SENSITIVE_WORDS):
            sensitive_files.add(str(f.get("file") or ""))

    if not crit_algos and not findings:
        return {
            "crack_time": "Quantum-Safe (>100 Years)",
            "estimated_fine": "$0",
            "sensitive_files_count": 0,
            "threat_summary": "No critical quantum-vulnerable primitives or high-risk files detected.",
        }
    if crit_algos & {"RSA", "ECC", "ECDSA"}:
        crack_time = "4.2 Hours"
    elif crit_algos & {"DIFFIE-HELLMAN", "DSA"}:
        crack_time = "18 Hours"
    else:
        crack_time = "72 Hours (Collision/Downgrade Exposure)"

    if crit_algos and sensitive_files:
        fine = "$450,000+"
    elif crit_algos or findings:
        fine = "$180,000+"
    else:
        fine = "$0"

    return {
        "crack_time": crack_time,
        "estimated_fine": fine,
        "sensitive_files_count": len(sensitive_files),
        "threat_summary": (
            f"Estimated {crack_time} break horizon on a fault-tolerant quantum computer across "
            f"{len(sensitive_files)} sensitive file(s); exposure estimated at {fine}."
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
        quantum_status = "VULNERABLE_TO_QUANTUM" if sev == "CRITICAL" else "LEGACY_WEAK_HASH"
        components.append({
            "bom-ref": f"crypto-asset-{idx}",
            "type": "cryptographic-asset",
            "name": algo,
            "cryptoProperties": {
                "assetType": "algorithm",
                "quantumVulnerability": quantum_status,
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
    """Apply safe PQC hash replacements and NIST remediation notices, returning zip, patch, and fix count."""
    out_buf = io.BytesIO()
    diff_lines: List[str] = []
    total_fixes = 0
    changed_files: List[str] = []

    with zipfile.ZipFile(io.BytesIO(zip_bytes), mode="r") as zin, zipfile.ZipFile(out_buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zout:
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
            lines = orig_text.splitlines(keepends=True)
            new_lines: List[str] = []
            file_fixes = 0

            for line in lines:
                s = line.strip()
                if not s or s.startswith("#") or s.startswith("//"):
                    new_lines.append(line)
                    continue

                updated = line
                if ext == ".py":
                    u1, c1 = re.subn(r"\bhashlib\.md5\s*\(", "hashlib.sha3_256(", updated)
                    u2, c2 = re.subn(r"\bhashlib\.sha1\s*\(", "hashlib.sha256(", u1)
                    updated = u2
                    if c1 + c2 > 0:
                        file_fixes += c1 + c2
                    if ASYM_RE.search(updated):
                        indent = line[: len(line) - len(line.lstrip(" \t"))]
                        eol = "\r\n" if line.endswith("\r\n") else "\n"
                        notice = f"{indent}# [PQC-GUARD AUTO-FIX]: Upgrade asymmetric primitive to NIST FIPS 203 (ML-KEM-768) / FIPS 204 (ML-DSA-65){eol}"
                        new_lines.append(notice)
                        file_fixes += 1
                else:
                    if ANY_VULN_RE.search(updated):
                        indent = line[: len(line) - len(line.lstrip(" \t"))]
                        eol = "\r\n" if line.endswith("\r\n") else "\n"
                        notice = f"{indent}// [PQC-GUARD AUTO-FIX]: Upgrade to NIST PQC (ML-KEM / ML-DSA / SHA-3-256){eol}"
                        new_lines.append(notice)
                        file_fixes += 1

                new_lines.append(updated)

            new_text = "".join(new_lines)
            if file_fixes > 0 and new_text != orig_text:
                total_fixes += file_fixes
                changed_files.append(f"{rel} ({file_fixes} fix(es))")
                diff_lines.append(f"--- a/{rel}")
                diff_lines.append(f"+++ b/{rel}")
                for o_ln, n_ln in zip(orig_text.splitlines(), new_text.splitlines()):
                    if o_ln != n_ln:
                        diff_lines.append(f"-{o_ln}")
                        diff_lines.append(f"+{n_ln}")
                if len(new_text.splitlines()) > len(orig_text.splitlines()):
                    for extra in new_text.splitlines()[len(orig_text.splitlines()):]:
                        diff_lines.append(f"+{extra}")
            zout.writestr(rel, new_text.encode("utf-8"))

        changelog = "\n".join([
            f"# PQC-Guard v2.0 Auto-Remediation Changelog - {project_name}",
            "",
            f"- Total fixes applied: {total_fixes}",
            "- Replaced `hashlib.md5(` -> `hashlib.sha3_256(` and `hashlib.sha1(` -> `hashlib.sha256(` in Python files.",
            "- Injected NIST FIPS 203 / 204 / 205 / 202 migration comments above quantum-vulnerable lines.",
            "",
            "## Modified Files",
            *(f"- {item}" for item in (changed_files or ["No source files modified."])),
            "",
        ])
        zout.writestr("PQC_GUARD_CHANGELOG.md", changelog.encode("utf-8"))

    return out_buf.getvalue(), "\n".join(diff_lines), total_fixes

          
