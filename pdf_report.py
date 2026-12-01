from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple

from fpdf import FPDF


def _safe(val: Any) -> str:
    if val is None:
        return ""
    s = str(val)
    for src, dst in [
        ("\u2014", "-"), ("\u2013", "-"), ("\u2018", "'"), ("\u2019", "'"),
        ("\u201c", '"'), ("\u201d", '"'), ("\u2022", "*"), ("\u2192", "->"),
    ]:
        s = s.replace(src, dst)
    return s.encode("latin-1", errors="replace").decode("latin-1")


def _badge_rgb(level: str) -> Tuple[Tuple[int, int, int], Tuple[int, int, int]]:
    u = level.upper()
    if u in ("CRITICAL", "HIGH"):
        return (254, 226, 226), (127, 29, 29)
    if u == "MODERATE":
        return (254, 243, 199), (120, 53, 15)
    return (209, 250, 229), (6, 78, 59)


def _lines(text: str, width: int) -> List[str]:
    clean = " ".join(_safe(text).split())
    if not clean:
        return [""]
    out: List[str] = []
    cur = ""
    for word in clean.split(" "):
        parts = [word[i : i + width] for i in range(0, len(word), width)] or [""]
        for p in parts:
            if not cur:
                cur = p
            elif len(cur) + 1 + len(p) <= width:
                cur = f"{cur} {p}"
            else:
                out.append(cur)
                cur = p
    if cur:
        out.append(cur)
    return out


class _AuditPDF(FPDF):
    INK = (17, 24, 39)
    NAVY = (15, 23, 42)
    TEAL = (13, 148, 136)
    ROW_ALT = (241, 245, 249)
    LINE = (148, 163, 184)

    def __init__(self, project: str) -> None:
        super().__init__(orientation="P", unit="mm", format="A4")
        self.project = _safe(project)
        self.set_auto_page_break(auto=False)
        self.set_margins(14, 14, 14)

    def header(self) -> None:
        self.set_fill_color(*self.NAVY)
        self.rect(0, 0, 210, 12, "F")
        self.set_fill_color(*self.TEAL)
        self.rect(0, 12, 210, 1.2, "F")
        self.set_xy(14, 3)
        self.set_font("helvetica", "B", 9.0)
        self.set_text_color(255, 255, 255)
        self.cell(122, 6, _safe("KASHMIR QUANTUM VALLEY (KQV) | PQC-GUARD SECURITY AUDIT"))
        self.set_font("helvetica", "", 9.0)
        self.cell(60, 6, _safe(self.project[:26]), align="R", ln=1)

    def footer(self) -> None:
        self.set_draw_color(*self.LINE)
        self.line(14, 281, 196, 281)
        self.set_xy(14, 283)
        self.set_font("helvetica", "", 8.5)
        self.set_text_color(*self.INK)
        self.cell(145, 6, _safe("Contact: kqvsecurity@gmail.com | Web: https://kqv-pqc-guard.streamlit.app"))
        self.cell(37, 6, _safe(f"Page {self.page_no()} of 4"), align="R", ln=1)

    def sec_head(self, title: str, sub: str) -> float:
        self.add_page()
        self.set_xy(14, 18)
        self.set_font("helvetica", "B", 15.0)
        self.set_text_color(*self.INK)
        self.cell(0, 8, _safe(title), ln=1)
        self.set_xy(14, 26.5)
        self.set_font("helvetica", "", 9.5)
        self.set_text_color(*self.INK)
        self.cell(0, 5.5, _safe(sub), ln=1)
        self.set_draw_color(*self.LINE)
        self.line(14, 33.5, 196, 33.5)
        return 38.0


def generate_pdf_report(scan_result: dict) -> bytes:
    """Render a 4-page executive PQC compliance PDF report and return raw PDF bytes."""
    project = _safe(scan_result.get("project_name") or "Codebase")
    scanned = int(scan_result.get("files_scanned") or 0)
    total_hits = int(scan_result.get("total_findings") or 0)
    score = max(0, min(100, int(scan_result.get("risk_score") if scan_result.get("risk_score") is not None else 100)))
    level = _safe(str(scan_result.get("risk_level") or "LOW").upper())
    findings: List[Dict[str, Any]] = list(scan_result.get("findings") or [])
    comp = "NON-COMPLIANT" if total_hits > 0 else "COMPLIANT"
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    pdf = _AuditPDF(project)

    # Page 1: Executive Summary & Risk Score
    y = pdf.sec_head("Executive Summary", "Post-Quantum Readiness & Harvest Now, Decrypt Later Risk")
    pdf.set_fill_color(248, 250, 252)
    pdf.set_draw_color(*pdf.LINE)
    pdf.rect(14, y, 118, 44, "DF")
    for idx, (k, v) in enumerate([
        ("Project:", project[:38]),
        ("Date (UTC):", stamp),
        ("Files Scanned:", str(scanned)),
        ("Total Findings:", str(total_hits)),
    ]):
        pdf.set_xy(18, y + 3.5 + idx * 9.8)
        pdf.set_font("helvetica", "B", 9.5)
        pdf.set_text_color(*pdf.INK)
        pdf.cell(34, 7, _safe(k))
        pdf.set_font("helvetica", "", 9.5)
        pdf.cell(80, 7, _safe(v), ln=1)

    b_fill, b_fg = _badge_rgb(level)
    pdf.set_fill_color(*b_fill)
    pdf.set_draw_color(*b_fg)
    pdf.rect(137, y, 59, 44, "DF")
    pdf.set_xy(137, y + 4)
    pdf.set_font("helvetica", "B", 9.5)
    pdf.set_text_color(*b_fg)
    pdf.cell(59, 6, _safe("RISK SCORE"), align="C", ln=1)
    pdf.set_xy(137, y + 12)
    pdf.set_font("helvetica", "B", 18.0)
    pdf.cell(59, 12, _safe(f"{score}/100"), align="C", ln=1)
    pdf.set_xy(137, y + 28)
    pdf.set_font("helvetica", "B", 10.5)
    pdf.cell(59, 8, _safe(level), align="C", ln=1)

    y += 50
    c_fill, c_fg = _badge_rgb("CRITICAL" if comp == "NON-COMPLIANT" else "LOW")
    pdf.set_fill_color(*c_fill)
    pdf.set_draw_color(*c_fg)
    pdf.rect(14, y, 182, 14, "DF")
    pdf.set_xy(18, y + 3.5)
    pdf.set_font("helvetica", "B", 10.0)
    pdf.set_text_color(*c_fg)
    pdf.cell(174, 7, _safe(f"COMPLIANCE STATUS: {comp}"), ln=1)

    y += 22
    pdf.set_xy(14, y)
    pdf.set_font("helvetica", "B", 11.5)
    pdf.set_text_color(*pdf.INK)
    pdf.cell(0, 7, _safe("Harvest Now, Decrypt Later (HNDL) Threat Brief"), ln=1)
    y += 8
    hndl = (
        "Threat actors collect encrypted archives and traffic today to decrypt them later once "
        "quantum computers reach cryptographic scale. Shor's algorithm breaks RSA, ECC, ECDSA, DSA, "
        "and Diffie-Hellman, while MD5 and SHA-1 suffer practical collision flaws. Transitioning to "
        "NIST post-quantum standards protects sensitive data across its full lifecycle."
    )
    pdf.set_font("helvetica", "", 9.5)
    pdf.set_text_color(*pdf.INK)
    for line in _lines(hndl, 86):
        pdf.set_xy(14, y)
        pdf.cell(0, 5.5, _safe(line), ln=1)
        y += 5.5

    # Page 2: Detailed Vulnerability Breakdown Table
    y = pdf.sec_head("Detailed Vulnerability Breakdown", f"Showing up to 28 of {len(findings)} finding(s)")
    cols = (64.0, 30.0, 24.0, 64.0)
    pdf.set_fill_color(*pdf.NAVY)
    pdf.rect(14, y, 182, 8.0, "F")
    pdf.set_font("helvetica", "B", 9.0)
    pdf.set_text_color(255, 255, 255)
    cx = 14.0
    for w, hdr in zip(cols, ("File & Line", "Algorithm", "Severity", "NIST Replacement")):
        pdf.set_xy(cx + 1.5, y + 1.5)
        pdf.cell(w - 3, 5, _safe(hdr))
        cx += w
    y += 8.0

    if not findings:
        pdf.set_xy(14, y + 6)
        pdf.set_font("helvetica", "", 10.0)
        pdf.set_text_color(*pdf.INK)
        pdf.cell(0, 7, _safe("No quantum-vulnerable cryptographic findings detected."), ln=1)
    else:
        shown = findings[:28]
        for idx, item in enumerate(shown):
            loc = f"{item.get('file', '')}:{item.get('line', '')}"
            algo = str(item.get("algorithm") or "")
            sev = str(item.get("severity") or "HIGH").upper()
            repl = str(item.get("nist_replacement") or "")
            c1, c2, c4 = _lines(loc, 30), _lines(algo, 13), _lines(repl, 30)
            rh = max(7.0, max(len(c1), len(c2), len(c4)) * 4.8 + 2.2)
            if y + rh > 274.0:
                break
            if idx % 2 == 1:
                pdf.set_fill_color(*pdf.ROW_ALT)
                pdf.rect(14, y, 182, rh, "F")
            pdf.set_draw_color(*pdf.LINE)
            pdf.rect(14, y, 182, rh, "D")
            pdf.set_font("helvetica", "", 9.0)
            pdf.set_text_color(*pdf.INK)
            for i, t in enumerate(c1):
                pdf.set_xy(15.5, y + 1.3 + i * 4.8)
                pdf.cell(cols[0] - 3, 4.5, _safe(t))
            pdf.set_font("helvetica", "B", 9.0)
            for i, t in enumerate(c2):
                pdf.set_xy(79.5, y + 1.3 + i * 4.8)
                pdf.cell(cols[1] - 3, 4.5, _safe(t))
            _, s_fg = _badge_rgb(sev)
            pdf.set_text_color(*s_fg)
            pdf.set_xy(109.5, y + 1.3)
            pdf.cell(cols[2] - 3, 4.5, _safe(sev))
            pdf.set_font("helvetica", "", 9.0)
            pdf.set_text_color(*pdf.INK)
            for i, t in enumerate(c4):
                pdf.set_xy(133.5, y + 1.3 + i * 4.8)
                pdf.cell(cols[3] - 3, 4.5, _safe(t))
            y += rh
        if len(findings) > len(shown):
            pdf.set_xy(14, min(y + 2, 275.0))
            pdf.set_font("helvetica", "B", 9.0)
            pdf.set_text_color(*pdf.INK)
            pdf.cell(0, 5, _safe(f"Summary note: {len(findings) - len(shown)} additional finding(s) omitted."), ln=1)

    # Page 3: NIST Post-Quantum Replacement Matrix
    y = pdf.sec_head("NIST Post-Quantum Replacement Matrix", "Standardized Algorithms for PQC Migration")
    matrix = [
        ("ML-KEM-768 (FIPS 203)", "Replaces RSA, ECC, and Diffie-Hellman for quantum-safe key encapsulation."),
        ("ML-DSA-65 (FIPS 204)", "Replaces ECDSA, DSA, and legacy RSA signing with lattice-based signatures."),
        ("SLH-DSA (FIPS 205)", "Stateless hash-based digital signatures for high-assurance signing workloads."),
        ("SHA-3-256 (FIPS 202)", "Replaces broken MD5 and SHA-1 digests; pair with Argon2id for passwords."),
    ]
    for std_name, std_desc in matrix:
        pdf.set_fill_color(248, 250, 252)
        pdf.set_draw_color(*pdf.LINE)
        pdf.rect(14, y, 182, 24, "DF")
        pdf.set_fill_color(*pdf.TEAL)
        pdf.rect(14, y, 3.0, 24, "F")
        pdf.set_xy(19, y + 2.5)
        pdf.set_font("helvetica", "B", 10.0)
        pdf.set_text_color(*pdf.INK)
        pdf.cell(174, 6, _safe(std_name), ln=1)
        pdf.set_font("helvetica", "", 9.5)
        for i, line in enumerate(_lines(std_desc, 84)):
            pdf.set_xy(19, y + 9.5 + i * 5.2)
            pdf.cell(174, 5, _safe(line), ln=1)
        y += 29

    # Page 4: 3-Phase Roadmap & KQV Enterprise Audit CTA
    y = pdf.sec_head("Action Roadmap & Enterprise Audit", "3-Phase Quantum Migration Plan & KQV Advisory")
    phases = [
        ("Immediate (0-30 Days)", "Build a cryptographic inventory and block new MD5, SHA-1, and legacy key usage."),
        ("Short-Term (30-90 Days)", "Pilot ML-KEM-768 and ML-DSA-65 or hybrid PQC in staging and key services."),
        ("Long-Term (90-180 Days)", "Retire legacy keys, re-scan repositories with PQC-Guard, and enforce CI gates."),
    ]
    for p_title, p_desc in phases:
        pdf.set_xy(14, y)
        pdf.set_font("helvetica", "B", 10.0)
        pdf.set_text_color(*pdf.INK)
        pdf.cell(0, 6, _safe(p_title), ln=1)
        pdf.set_font("helvetica", "", 9.5)
        for i, line in enumerate(_lines(p_desc, 84)):
            pdf.set_xy(18, y + 6.5 + i * 5.0)
            pdf.cell(176, 5, _safe(line), ln=1)
        y += 19

    y = max(y + 6, 188.0)
    pdf.set_fill_color(*pdf.NAVY)
    pdf.set_draw_color(*pdf.TEAL)
    pdf.rect(14, y, 182, 62, "DF")
    pdf.set_xy(20, y + 6)
    pdf.set_font("helvetica", "B", 12.0)
    pdf.set_text_color(255, 255, 255)
    pdf.cell(170, 7, _safe("Kashmir Quantum Valley (KQV) Enterprise PQC Audit"), ln=1)
    cta = (
        "Request an assisted codebase remediation review, hybrid PQC architecture blueprint, "
        "and compliance readiness sign-off from the Kashmir Quantum Valley security team."
    )
    pdf.set_font("helvetica", "", 9.5)
    pdf.set_text_color(241, 245, 249)
    for i, line in enumerate(_lines(cta, 82)):
        pdf.set_xy(20, y + 16 + i * 5.2)
        pdf.cell(170, 5, _safe(line), ln=1)
    pdf.set_xy(20, y + 45)
    pdf.set_font("helvetica", "B", 9.5)
    pdf.set_text_color(94, 234, 212)
    pdf.cell(170, 6, _safe("Start your enterprise migration assessment with KQV today."), ln=1)

    raw = pdf.output()
    return bytes(raw) if isinstance(raw, (bytes, bytearray)) else str(raw).encode("latin-1")

