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

from pdf_report import generate_pdf_report
from scanner import get_demo_zip_bytes, scan_zip_bytes
from v2_engine import auto_fix_codebase, generate_github_badge, generate_investor_cbom, simulate_quantum_breach

MAX_ZIP_BYTES = 50 * 1024 * 1024

st.set_page_config(page_title="PQC-Guard | Kashmir Quantum Valley", page_icon="🛡️", layout="wide")


def _inject_styles() -> None:
    st.markdown(
        """
        <style>
        .main .block-container { max-width: 1200px; padding-top: 1.5rem; padding-bottom: 2.5rem; }
        .kqv-banner {
            background: linear-gradient(125deg, #0f172a 0%, #115e59 100%);
            color: #f8fafc; border-radius: 12px; padding: 1.35rem 1.6rem; margin-bottom: 1.2rem;
            border: 1px solid #1e293b;
        }
        .kqv-kicker { color: #5eead4; font-size: 0.8rem; font-weight: 700; letter-spacing: 0.05em; }
        .kqv-sub { color: #e2e8f0; font-size: 0.98rem; margin-top: 0.35rem; }
        .kqv-sim {
            background: #fff7ed; border: 1px solid #fdba74; border-left: 5px solid #ea580c;
            color: #1e293b; border-radius: 8px; padding: 0.9rem 1.1rem; margin: 0.8rem 0 1.2rem 0;
        }
        .kqv-footer { color: #475569; font-size: 0.86rem; text-align: center; margin-top: 2rem; }
        </style>
        """,
        unsafe_allow_html=True,
    )


def _parse_gh(url: str) -> Optional[Tuple[str, str]]:
    u = url.strip()
    if not u:
        return None
    if not u.startswith(("http://", "https://")):
        u = f"https://{u}"
    p = urlparse(u)
    host = p.netloc.lower().removeprefix("www.")
    if host != "github.com":
        return None
    parts = [x for x in p.path.split("/") if x]
    if len(parts) < 2:
        return None
    owner, repo = parts[0], parts[1].removesuffix(".git")
    if re.match(r"^[A-Za-z0-9_.-]+$", owner) and re.match(r"^[A-Za-z0-9_.-]+$", repo):
        return owner, repo
    return None


def _fetch_gh_zip(owner: str, repo: str) -> Tuple[bytes, str]:
    last_err = "Repository not found or private."
    for br in ("main", "master"):
        dl_url = f"https://codeload.github.com/{urllib.parse.quote(owner)}/{urllib.parse.quote(repo)}/zip/refs/heads/{urllib.parse.quote(br)}"
        req = urllib.request.Request(dl_url, headers={"User-Agent": "PQC-Guard-v2/2.0 (KQV)"})
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                data = resp.read(MAX_ZIP_BYTES + 1)
                if len(data) > MAX_ZIP_BYTES:
                    raise RuntimeError("Repository archive exceeds the 50 MB size limit.")
                if data and zipfile.is_zipfile(io.BytesIO(data)):
                    return data, f"{owner}/{repo}@{br}"
                last_err = f"Invalid archive on branch '{br}'."
        except urllib.error.HTTPError as exc:
            last_err = f"GitHub HTTP {exc.code} on branch '{br}'."
        except urllib.error.URLError as exc:
            raise RuntimeError(f"Network error: {exc.reason}") from exc
    raise RuntimeError(f"Unable to fetch public repo '{owner}/{repo}' ({last_err}).")


def _store_scan(zip_bytes: bytes, project_name: str) -> None:
    res = scan_zip_bytes(zip_bytes, project_name)
    st.session_state["zip_bytes"] = zip_bytes
    st.session_state["project_name"] = project_name
    st.session_state["scan_result"] = res


def _render_dashboard(res: Dict[str, Any], zip_bytes: bytes, proj_name: str) -> None:
    st.divider()
    st.subheader(f"Scan Report: {proj_name}")

    findings: List[Dict[str, Any]] = list(res.get("findings") or [])
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Quantum Risk Score (0-100)", f"{res.get('risk_score', 100)} / 100")
    c2.metric("Risk Level", str(res.get("risk_level", "LOW")))
    c3.metric("Files Scanned", int(res.get("files_scanned", 0)))
    c4.metric("Vulnerabilities Found", int(res.get("total_findings", len(findings))))

    sim = simulate_quantum_breach(res)
    st.markdown(
        f"""
        <div class="kqv-sim">
            <strong>Quantum Breach &amp; Financial Loss Simulator</strong><br/>
            Estimated Crack Time: <strong>{sim['crack_time']}</strong> |
            Estimated Exposure: <strong>{sim['estimated_fine']}</strong> |
            Sensitive Files Affected: <strong>{sim['sensitive_files_count']}</strong><br/>
            <span>{sim['threat_summary']}</span>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if findings:
        st.dataframe(findings, use_container_width=True, hide_index=True)
    else:
        st.success("No quantum-vulnerable algorithms detected in scanned source files.")

    st.markdown("#### Action & Remediation Suite")
    slug = re.sub(r"[^A-Za-z0-9_-]+", "_", proj_name).strip("_") or "pqc_guard"
    try:
        pdf_bytes = generate_pdf_report(res)
        patched_zip, patch_text, fix_count = auto_fix_codebase(zip_bytes, proj_name)
        cbom_json = generate_investor_cbom(res)

        b1, b2, b3, b4 = st.columns(4)
        b1.download_button(
            "📄 4-Page Executive PDF Report",
            data=pdf_bytes,
            file_name=f"{slug}_PQC_Report.pdf",
            mime="application/pdf",
            use_container_width=True,
        )
        b2.download_button(
            f"🛠️ Auto-Fixed Codebase (.zip) [{fix_count}]",
            data=patched_zip,
            file_name=f"{slug}_PQC_Fixed.zip",
            mime="application/zip",
            use_container_width=True,
        )
        b3.download_button(
            "🩹 Git Migration Patch (.patch)",
            data=patch_text.encode("utf-8"),
            file_name=f"{slug}_PQC_Migration.patch",
            mime="text/x-diff",
            use_container_width=True,
        )
        b4.download_button(
            "🏦 Investor CBOM (.json)",
            data=cbom_json.encode("utf-8"),
            file_name=f"{slug}_CBOM.json",
            mime="application/json",
            use_container_width=True,
        )
    except Exception as exc:
        st.error(f"Remediation export error: {exc}")

    st.markdown("#### GitHub README Badge")
    st.code(generate_github_badge(res), language="markdown")


def main() -> None:
    _inject_styles()
    st.markdown(
        """
        <div class="kqv-banner">
            <div class="kqv-kicker">KASHMIR QUANTUM VALLEY (KQV) &bull; PQC-GUARD v2.0</div>
            <div class="kqv-sub">Post-Quantum Cryptography Compliance, Breach Simulator &amp; Automated Remediation Engine</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    for key in ("zip_bytes", "project_name", "scan_result"):
        st.session_state.setdefault(key, None)

    t1, t2, t3 = st.tabs([
        "🔗 GitHub Repository URL",
        "📦 Upload Codebase (.zip)",
        "⚡ Live Demo / Sample Vulnerable Project",
    ])

    with t1:
        with st.form("gh_form"):
            gh_url = st.text_input("Public GitHub URL", placeholder="https://github.com/owner/repo")
            go_gh = st.form_submit_button("Scan Repository", type="primary")
        if go_gh:
            parsed = _parse_gh(gh_url)
            if not parsed:
                st.error("Enter a valid public GitHub repository URL (e.g., https://github.com/owner/repo).")
            else:
                try:
                    with st.spinner("Downloading repository archive..."):
                        z_data, label = _fetch_gh_zip(*parsed)
                    _store_scan(z_data, label)
                except Exception as exc:
                    st.error(f"GitHub scan failed: {exc}")

    with t2:
        with st.form("zip_form"):
            up = st.file_uploader("Upload project .zip (max 50 MB)", type=["zip"])
            go_zip = st.form_submit_button("Scan ZIP Archive", type="primary")
        if go_zip:
            if up is None:
                st.error("Please select a .zip file first.")
            elif up.size > MAX_ZIP_BYTES:
                st.error("File exceeds the 50 MB limit.")
            else:
                try:
                    raw = up.getvalue()
                    if not zipfile.is_zipfile(io.BytesIO(raw)):
                        st.error("Uploaded file is not a valid ZIP archive.")
                    else:
                        _store_scan(raw, up.name.removesuffix(".zip"))
                except Exception as exc:
                    st.error(f"ZIP scan failed: {exc}")

    with t3:
        st.write("Run an instant scan on a sample FinTech codebase with RSA, ECC, ECDSA, Diffie-Hellman, MD5, and SHA-1.")
        if st.button("Run Instant Demo Scan", type="primary"):
            try:
                _store_scan(get_demo_zip_bytes(), "KQV-FinTech-Demo-v2")
            except Exception as exc:
                st.error(f"Demo scan failed: {exc}")

    if st.session_state["scan_result"] is not None and st.session_state["zip_bytes"] is not None:
        _render_dashboard(
            st.session_state["scan_result"],
            st.session_state["zip_bytes"],
            st.session_state["project_name"] or "Codebase",
        )

    st.markdown(
        '<div class="kqv-footer">Kashmir Quantum Valley (KQV) &bull; Contact: kqvsecurity@gmail.com</div>',
        unsafe_allow_html=True,
    )


if __name__ == "__main__":
    main()

