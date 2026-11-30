from __future__ import annotations

import io
import re
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import streamlit as st

from pdf_report import generate_pqc_pdf
from scanner import scan_target


st.set_page_config(
    page_title="PQC-Guard | Post-Quantum Cryptography Compliance Scanner",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


def _inject_saas_styles() -> None:
    """Apply clean, high-trust cybersecurity SaaS styling."""
    st.markdown(
        """
        <style>
        .main .block-container {
            padding-top: 2rem;
            padding-bottom: 3rem;
            max-width: 1200px;
        }
        .kqv-hero {
            background: linear-gradient(135deg, #0f172a 0%, #134e4a 100%);
            border: 1px solid #1e293b;
            border-radius: 12px;
            padding: 1.5rem 1.75rem;
            color: #f8fafc;
            margin-bottom: 1.25rem;
        }
        .kqv-badge {
            display: inline-block;
            background-color: rgba(45, 212, 191, 0.16);
            color: #5eead4;
            border: 1px solid rgba(94, 234, 212, 0.4);
            border-radius: 999px;
            padding: 0.2rem 0.75rem;
            font-size: 0.78rem;
            font-weight: 600;
            letter-spacing: 0.04em;
            margin-bottom: 0.6rem;
        }
        .kqv-hero h1 {
            color: #ffffff;
            font-size: 1.85rem;
            margin: 0 0 0.4rem 0;
            font-weight: 700;
        }
        .kqv-hero p {
            color: #cbd5e1;
            margin: 0;
            font-size: 0.98rem;
            line-height: 1.5;
        }
        .kqv-cta-card {
            background-color: #f8fafc;
            border: 1px solid #cbd5e1;
            border-left: 4px solid #0d9488;
            border-radius: 8px;
            padding: 0.9rem 1rem;
            margin-top: 0.75rem;
        }
        .kqv-cta-title {
            font-weight: 700;
            color: #0f172a;
            font-size: 0.92rem;
            margin-bottom: 0.25rem;
        }
        .kqv-cta-copy {
            color: #475569;
            font-size: 0.82rem;
            line-height: 1.45;
            margin: 0;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def _parse_github_repo(url: str) -> Optional[Tuple[str, str]]:
    """Extract (owner, repo) from a public GitHub repository URL."""
    cleaned = url.strip()
    if not cleaned:
        return None
    if not cleaned.startswith(("http://", "https://")):
        cleaned = f"https://{cleaned}"

    parsed = urlparse(cleaned)
    host = parsed.netloc.lower()
    if host.startswith("www."):
        host = host[4:]
    if host != "github.com":
        return None

    parts = [p for p in parsed.path.split("/") if p]
    if len(parts) < 2:
        return None

    owner = parts[0].strip()
    repo = parts[1].strip()
    if repo.endswith(".git"):
        repo = repo[:-4]

    if not re.match(r"^[A-Za-z0-9_.-]+$", owner) or not re.match(r"^[A-Za-z0-9_.-]+$", repo):
        return None

    return owner, repo


def _download_github_zip(owner: str, repo: str) -> Tuple[bytes, str, str]:
    """
    Download repository archive zip from GitHub across common default branches ('main', 'master').
    Returns (zip_bytes, branch_used, project_name).
    """
    branches = ("main", "master")
    last_error = "Unable to download repository archive."

    for branch in branches:
        archive_url = f"https://codeload.github.com/{urllib.parse.quote(owner)}/{urllib.parse.quote(repo)}/zip/refs/heads/{urllib.parse.quote(branch)}"
        req = urllib.request.Request(
            archive_url,
            headers={
                "User-Agent": "PQC-Guard-Scanner/1.0 (Kashmir-Quantum-Valley)",
                "Accept": "application/zip,*/*",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                data = resp.read()
                if not data:
                    last_error = f"Received an empty archive for branch '{branch}'."
                    continue
                if not zipfile.is_zipfile(io.BytesIO(data)):
                    last_error = f"Downloaded response for branch '{branch}' was not a valid ZIP archive."
                    continue
                return data, branch, f"{owner}/{repo} ({branch})"
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                last_error = (
                    f"Branch '{branch}' not found or repository is private/non-existent (HTTP 404)."
                )
                continue
            if exc.code == 403:
                raise RuntimeError(
                    "GitHub rate limit or access restriction encountered (HTTP 403). Try again later or upload a .zip file."
                ) from exc
            last_error = f"GitHub HTTP error {exc.code} while fetching '{branch}'."
        except urllib.error.URLError as exc:
            raise RuntimeError(f"Network error while contacting GitHub: {exc.reason}") from exc
        except TimeoutError as exc:
            raise RuntimeError("Timed out while downloading repository archive from GitHub.") from exc

    raise RuntimeError(
        f"Could not download public repository '{owner}/{repo}' from 'main' or 'master'. "
        f"Verify the URL is public and spelled correctly. Details: {last_error}"
    )


def _build_fintech_demo_zip() -> bytes:
    """Create a realistic in-memory vulnerable FinTech sample codebase zip for instant demo scans."""
    buf = io.BytesIO()
    sample_files = {
        "kqv_fintech_demo/payments/signer.py": (
            "import hashlib\n"
            "from cryptography.hazmat.primitives.asymmetric import rsa, ec, dsa\n\n"
            "def issue_payment_token(payload: bytes) -> str:\n"
            "    # Legacy hash and asymmetric key generation example\n"
            "    digest = hashlib.md5(payload).hexdigest()\n"
            "    legacy_sha1 = hashlib.sha1(payload).hexdigest()\n"
            "    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
            "    ec_key = ec.generate_private_key(ec.SECP256R1())\n"
            "    dsa_key = dsa.generate_private_key(key_size=2048)\n"
            "    return f'{digest}:{legacy_sha1}:{bool(rsa_key and ec_key and dsa_key)}'\n"
        ),
        "kqv_fintech_demo/settlement/key_exchange.ts": (
            "import crypto from 'crypto';\n\n"
            "export function establishLedgerSession() {\n"
            "  const ecdh = crypto.createECDH('secp256k1');\n"
            "  ecdh.generateKeys();\n"
            "  const dh = crypto.createDiffieHellman(2048);\n"
            "  dh.generateKeys();\n"
            "  const signatureHash = crypto.createHash('sha1').update('tx').digest('hex');\n"
            "  return { ecdh, dh, signatureHash };\n"
            "}\n"
        ),
        "kqv_fintech_demo/auth/JwtVerifier.java": (
            "package com.kqv.fintech.auth;\n\n"
            "import java.security.KeyPairGenerator;\n"
            "import java.security.MessageDigest;\n"
            "import java.security.Signature;\n\n"
            "public class JwtVerifier {\n"
            "    public void initCrypto() throws Exception {\n"
            "        KeyPairGenerator rsaGen = KeyPairGenerator.getInstance(\"RSA\");\n"
            "        Signature ecdsaSig = Signature.getInstance(\"SHA256withECDSA\");\n"
            "        MessageDigest md5 = MessageDigest.getInstance(\"MD5\");\n"
            "        System.out.println(rsaGen.getAlgorithm() + ecdsaSig.getAlgorithm() + md5.getAlgorithm());\n"
            "    }\n"
            "}\n"
        ),
    }

    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path, content in sample_files.items():
            zf.writestr(path, content)

    return buf.getvalue()


def _render_sidebar() -> None:
    """Render Kashmir Quantum Valley branding, NIST PQC reference, and enterprise upgrade info."""
    with st.sidebar:
        st.markdown("### 🛡️ Kashmir Quantum Valley")
        st.caption("PQC-Guard Commercial Compliance Platform")
        st.divider()

        st.markdown("#### NIST Post-Quantum Standards")
        st.markdown(
            "- **ML-KEM (FIPS 203):** Quantum-resistant key encapsulation replacing RSA, ECC, and Diffie-Hellman key exchange."
        )
        st.markdown(
            "- **ML-DSA (FIPS 204):** Lattice-based digital signatures replacing ECDSA, DSA, and legacy RSA signing."
        )
        st.markdown(
            "- **SLH-DSA (FIPS 205):** Stateless hash-based digital signatures providing conservative long-term assurance."
        )

        st.divider()
        st.markdown(
            """
            <div class="kqv-cta-card">
                <div class="kqv-cta-title">Enterprise PQC Advisory & Auto-Remediation</div>
                <p class="kqv-cta-copy">
                    Need automated code refactoring, hybrid TLS/PKI rollout, or formal compliance certification?
                    Partner with <strong>Kashmir Quantum Valley (KQV)</strong> for end-to-end migration engineering.
                </p>
            </div>
            """,
            unsafe_allow_html=True,
        )
        st.link_button(
            "Request Enterprise Audit",
            url="https://github.com",
            use_container_width=True,
        )


def _render_results(results: Dict[str, Any]) -> None:
    """Render metric cards, interactive findings table, and 4-page executive PDF download."""
    st.divider()
    st.subheader(f"Scan Results — `{results.get('project_name', 'Project')}`")

    findings: List[Dict[str, Any]] = list(results.get("findings") or [])
    risk_score = int(results.get("risk_score", 100))
    risk_level = str(results.get("risk_level", "LOW")).upper()
    total_files = int(results.get("total_files_scanned", 0))

    m1, m2, m3, m4 = st.columns(4)
    with m1:
        st.metric("Quantum Risk Score (0-100)", f"{risk_score} / 100")
    with m2:
        st.metric("Risk Level", risk_level)
    with m3:
        st.metric("Files Scanned", total_files)
    with m4:
        st.metric("Vulnerabilities Found", len(findings))

    if risk_level in ("CRITICAL", "HIGH"):
        st.warning(
            f"**{risk_level} Quantum Exposure:** Cryptographic primitives vulnerable to quantum attacks or hash collisions "
            "were detected. Prioritize key establishment and signature migration to NIST FIPS 203 / 204."
        )
    elif risk_level == "MODERATE":
        st.info(
            "**MODERATE Exposure:** Some cryptographic weaknesses were identified. Plan phased remediation to NIST PQC standards."
        )
    else:
        st.success("**LOW Exposure:** No targeted quantum-vulnerable or legacy hash primitives were detected.")

    st.markdown("#### Detected Cryptographic Vulnerabilities")
    if findings:
        table_rows = [
            {
                "File": f.get("file_path", ""),
                "Line": f.get("line_number", ""),
                "Algorithm": f.get("algorithm", ""),
                "Severity": f.get("severity", ""),
                "NIST Replacement": f.get("nist_replacement", ""),
            }
            for f in findings
        ]
        st.dataframe(table_rows, use_container_width=True, hide_index=True)
    else:
        st.write("No vulnerabilities to display in the findings table.")

    st.markdown("#### Executive Compliance Reporting")
    try:
        pdf_bytes = generate_pqc_pdf(results)
        safe_slug = re.sub(r"[^A-Za-z0-9_-]+", "_", str(results.get("project_name", "pqc_audit"))).strip("_") or "pqc_audit"
        st.download_button(
            label="📄 Download 4-Page Executive PDF Compliance Report",
            data=pdf_bytes,
            file_name=f"PQC_Guard_Report_{safe_slug}.pdf",
            mime="application/pdf",
            type="primary",
            use_container_width=False,
        )
    except Exception as exc:
        st.error(f"Could not generate PDF report: {exc}")


def main() -> None:
    _inject_saas_styles()
    _render_sidebar()

    st.markdown(
        """
        <div class="kqv-hero">
            <div class="kqv-badge">KASHMIR QUANTUM VALLEY (KQV) • PQC-GUARD</div>
            <h1>Post-Quantum Cryptography Compliance Scanner</h1>
            <p>
                Detect quantum-vulnerable algorithms (RSA, ECC, ECDSA, DSA, Diffie-Hellman) and legacy hashes
                (MD5, SHA-1) across your source code, map NIST FIPS replacements, and export an executive audit report.
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if "scan_results" not in st.session_state:
        st.session_state["scan_results"] = None

    tab_github, tab_zip, tab_demo = st.tabs(
        [
            "🔗 GitHub Repository URL",
            "📦 Upload Codebase (.zip)",
            "⚡ Live Demo / Sample Vulnerable Project",
        ]
    )

    with tab_github:
        st.markdown("Scan any **public** GitHub repository by pasting its URL below.")
        with st.form("github_scan_form", clear_on_submit=False):
            gh_url = st.text_input(
                "Public GitHub Repository URL",
                placeholder="https://github.com/owner/repository",
            )
            submitted_gh = st.form_submit_button("Scan GitHub Repository", type="primary")

        if submitted_gh:
            parsed = _parse_github_repo(gh_url)
            if not parsed:
                st.error(
                    "Please enter a valid public GitHub repository URL (for example: `https://github.com/psf/requests`)."
                )
            else:
                owner, repo = parsed
                try:
                    with st.spinner(f"Downloading `{owner}/{repo}` archive from GitHub..."):
                        zip_bytes, branch_used, proj_label = _download_github_zip(owner, repo)
                    with st.spinner(f"Running AST & regex PQC scan on `{proj_label}`..."):
                        results = scan_target(zip_bytes, project_name=f"{owner}/{repo}@{branch_used}")
                    st.session_state["scan_results"] = results
                except Exception as exc:
                    st.error(f"GitHub scan failed: {exc}")

    with tab_zip:
        st.markdown("Upload a `.zip` archive of your project to scan locally in memory without persisting source files.")
        with st.form("zip_scan_form", clear_on_submit=False):
            uploaded_zip = st.file_uploader("Choose a `.zip` codebase archive", type=["zip"])
            submitted_zip = st.form_submit_button("Scan Uploaded ZIP", type="primary")

        if submitted_zip:
            if uploaded_zip is None:
                st.error("Please select a `.zip` file before starting the scan.")
            else:
                try:
                    raw_zip = uploaded_zip.getvalue()
                    if not raw_zip or not zipfile.is_zipfile(io.BytesIO(raw_zip)):
                        st.error("The uploaded file is empty or corrupted and cannot be read as a valid `.zip` archive.")
                    else:
                        project_title = uploaded_zip.name.rsplit(".", 1)[0] or "uploaded_project"
                        with st.spinner(f"Scanning `{uploaded_zip.name}` for quantum vulnerabilities..."):
                            results = scan_target(raw_zip, project_name=project_title)
                        st.session_state["scan_results"] = results
                except Exception as exc:
                    st.error(f"ZIP scan failed: {exc}")

    with tab_demo:
        st.markdown(
            "Test **PQC-Guard** immediately against a simulated **FinTech Payment & Settlement** codebase containing "
            "RSA, ECC/ECDH, ECDSA, DSA, Diffie-Hellman, MD5, and SHA-1 usages."
        )
        if st.button("Run Instant Demo Scan", type="primary"):
            try:
                with st.spinner("Running instant PQC scan on sample FinTech codebase..."):
                    demo_zip = _build_fintech_demo_zip()
                    results = scan_target(demo_zip, project_name="KQV-FinTech-Sample-Vault")
                st.session_state["scan_results"] = results
            except Exception as exc:
                st.error(f"Demo scan failed: {exc}")

    if st.session_state.get("scan_results") is not None:
        _render_results(st.session_state["scan_results"])


if __name__ == "__main__":
    main()
  
