import io
import json
import zipfile
from datetime import datetime, timezone
from urllib.parse import quote


SENSITIVE_KEYWORDS = (
    "auth", "pay", "wallet", "vault", "token", "key",
    "secret", "exchange", "bank", "ledger", "sign", "crypto"
)


def simulate_breach_loss(findings: list, risk_score: int = 0) -> dict:
    if not findings:
        return {
            "crack_time": "Safe (>10 Years)",
            "exposure": "$0",
            "sensitive_files": 0,
            "summary": "No quantum-vulnerable cryptographic primitives detected across scanned files."
        }

    critical_count = sum(1 for f in findings if str(f.get("severity", "")).upper() == "CRITICAL")
    high_count = sum(1 for f in findings if str(f.get("severity", "")).upper() == "HIGH")
    total_count = len(findings)

    unique_files = {str(f.get("file", "")) for f in findings if f.get("file")}
    sensitive_files = sum(
        1 for fp in unique_files if any(kw in fp.lower() for kw in SENSITIVE_KEYWORDS)
    )

    # Dynamic crack horizon formula (scales continuously with critical & high flaws)
    weight = (critical_count * 0.85) + (high_count * 0.30) + (total_count * 0.10)
    hours = round(max(0.6, 68.0 / (1.0 + weight)), 1)
    crack_time = f"{hours} Hours"

    # Dynamic financial exposure formula (scales with sensitive files, severity, and risk score)
    exposure_val = (
        125000
        + (sensitive_files * 165000)
        + (critical_count * 38000)
        + (high_count * 14000)
        + (int(risk_score) * 1500)
    )
    exposure = f"${exposure_val:,}+"

    summary = (
        f"Estimated {crack_time} break horizon on a fault-tolerant quantum computer "
        f"across {sensitive_files} sensitive file(s); exposure estimated at {exposure}."
    )
    return {
        "crack_time": crack_time,
        "exposure": exposure,
        "sensitive_files": sensitive_files,
        "summary": summary
    }


def _build_fix_comment(file_path: str, finding: dict) -> str:
    algo = finding.get("algorithm", "LEGACY_CRYPTO")
    nist = finding.get("nist_replacement", "NIST PQC Standard")
    line_no = finding.get("line", 0)
    prefix = "//" if file_path.endswith((".js", ".ts", ".java", ".go")) else "#"
    return f"{prefix} TODO [KQV PQC-Guard Line {line_no}]: Replace {algo} with {nist}\n"


def generate_autofix_zip(files_map: dict, findings: list) -> bytes:
    by_file = {}
    for item in findings:
        by_file.setdefault(item.get("file", ""), []).append(item)

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for path, content in files_map.items():
            lines = content.splitlines(keepends=True)
            file_findings = sorted(by_file.get(path, []), key=lambda x: int(x.get("line", 0)), reverse=True)
            for f in file_findings:
                idx = max(0, int(f.get("line", 1)) - 1)
                comment = _build_fix_comment(path, f)
                if idx < len(lines):
                    lines.insert(idx, comment)
                else:
                    lines.append(comment)
            zf.writestr(path, "".join(lines))
    return buf.getvalue()


def generate_git_patch(files_map: dict, findings: list) -> str:
    by_file = {}
    for item in findings:
        by_file.setdefault(item.get("file", ""), []).append(item)

    patch_chunks = []
    for path, file_findings in by_file.items():
        if path not in files_map:
            continue
        patch_chunks.append(f"--- a/{path}\n+++ b/{path}")
        for f in sorted(file_findings, key=lambda x: int(x.get("line", 0))):
            ln = int(f.get("line", 1))
            comment = _build_fix_comment(path, f).rstrip("\n")
            patch_chunks.append(f"@@ -{ln},1 +{ln},2 @@\n+{comment}")
    return "\n".join(patch_chunks) + ("\n" if patch_chunks else "# No PQC remediation hunks generated.\n")


def generate_cbom_json(project_name: str, risk_score: int, risk_level: str, findings: list) -> str:
    cbom = {
        "bomFormat": "CycloneDX-PQC",
        "specVersion": "1.6",
        "vendor": "Kashmir Quantum Valley (KQV)",
        "product": "PQC-Guard v2.0",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "targetProject": project_name,
        "quantumRiskScore": risk_score,
        "quantumRiskLevel": risk_level,
        "totalVulnerabilities": len(findings),
        "cryptographicAssets": findings
    }
    return json.dumps(cbom, indent=2)


def generate_readme_badge(project_name: str, risk_score: int, risk_level: str) -> str:
    color_map = {"LOW": "brightgreen", "MEDIUM": "yellow", "HIGH": "orange", "CRITICAL": "red"}
    color = color_map.get(str(risk_level).upper(), "blue")
    label = quote(f"PQC-Guard ({project_name})")
    msg = quote(f"{risk_score}/100 {risk_level}")
    url = f"https://shields.io{label}-{msg}-{color}"
    return f"[![PQC-Guard]({url})](https://streamlit.app)"
    
