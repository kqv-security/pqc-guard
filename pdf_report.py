from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple

from fpdf import FPDF


def _ascii(val: Any) -> str:
    if val is None:
        return ""
    s = str(val)
    for a, b in [
        ("\u2014", "-"), ("\u2013", "-"), ("\u2018", "'"), ("\u2019", "'"),
        ("\u201c", '"'), ("\u201d", '"'), ("\u2022", "*"), ("\u2192", "->"),
    ]:
        s = s.replace(a, b)
    return s.encode("latin-1", errors="replace").decode("latin-1")


def _palette(level: str) -> Tuple[Tuple[int, int, int], Tuple[int, int, int]]:
    u = level.upper()
    if u == "CRITICAL":
        return (254, 226, 226), (153, 27, 27)
    if u == "HIGH":
        return (255, 237, 213), (154, 52, 18)
    if u == "MODERATE":
        return (254, 249, 195), (133, 77, 14)
    return (220, 252, 231), (22, 101, 52)


def _wrap(text: str, width: int) -> List[str]:
    clean = " ".join(_ascii(text).split())
    if not clean:
        return [""]
    out: List[str] = []
    cur = ""
    for word in clean.split(" "):
        chunks = [word[i : i + width] for i in range(0, len(word), width)] or [""]
        for ch in chunks:
            if not cur:
                cur = ch
            elif len(cur) + 1 + len(ch) <= width:
                cur = f"{cur} {ch}"
            else:
                out.append(cur)
                cur = ch
    if cur:
        out.append(cur)
    return out


class _ReportPDF(FPDF):
    NAVY = (15, 23, 42)
    TEAL = (13, 148, 136)
    SLATE = (71, 85, 105)
    LIGHT = (248, 250, 252)
    BORDER = (203, 213, 225)

    def __init__(self, project: str) -> None:
        super().__init__(orientation="P", unit="mm", format="A4")
        self.project = _ascii(project)
        self.set_auto_page_break(auto=False)
        self.set_margins(15, 15, 15)

    def header(self) -> None:
        self.set_fill_color(*self.NAVY)
        self.rect(0, 0, 210, 12, "F")
        self.set_fill_color(*self.TEAL)
        self.rect(0, 12, 210, 1, "F")
        self.set_xy(15, 3)
        self.set_font("Helvetica", "B", 8)
        self.set_text_color(255, 255, 255)
        self.cell(120, 6, _ascii("KASHMIR QUANTUM VALLEY (KQV) | PQC-GUARD SECURITY AUDIT"))
        self.set_font("Helvetica", "", 8)
        self.cell(60, 6, _ascii(self.project[:30]), align="R", ln=1)

    def footer(self) -> None:
        self.set_draw_color(*self.BORDER)
        self.line(15, 281, 195, 281)
        self.set_xy(15, 283)
        self.set_font("Helvetica", "", 8)
        self.set_text_color(*self.SLATE)
        self.cell(130, 6, _ascii("Kashmir Quantum Valley - Post-Quantum Compliance"))
        self.cell(50, 6, _ascii(f"Page {self.page_no()} of 4"), align="R", ln=1)

    def page_head(self, title: str, sub: str) -> float:
        self.add_page()
        self.set_xy(15, 19)
        self.set_font("Helvetica", "B", 15)
        self.set_text_color(*self.NAVY)
        self.cell(0, 8, _ascii(title), ln=1)
        self.set_xy(15, 27)
        self.set_font("Helvetica", "", 9)
        self.set_text_color(*self.SLATE)
        self.cell(0, 5, _ascii(sub), ln=1)
        self.set_draw_color(*self.BORDER)
        self.line(15, 34, 195, 34)
        return 39.0


def generate_pqc_pdf(scan_results: dict) -> bytes:
    """Generate a 4-page executive PQC compliance report PDF from scanner output."""
    project = _ascii(scan_results.get("project_name") or "Codebase")
    files_scanned = int(scan_results.get("total_files_scanned") or 0)
    score = max(0, min(100, int(scan_results.get("risk_score") if scan_results.get("risk_score") is not None else 100)))
    level = _ascii(str(scan_results.get("risk_level") or "LOW").upper())
    findings: List[Dict[str, Any]] = list(scan_results.get("findings") or [])
    status = "NON-COMPLIANT" if findings else "COMPLIANT"
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    pdf = _ReportPDF(project)

    # Page 1: Executive Summary & Risk Score
    y = pdf.page_head("Executive Summary", "Post-Quantum Cryptography Readiness & HNDL Risk Overview")
    pdf.set_fill_color(*pdf.LIGHT)
    pdf.set_draw_color(*pdf.BORDER)
    pdf.rect(15, y, 115, 42, "DF")
    for idx, (k, v) in enumerate([
        ("Project:", project[:44]),
        ("Scan Date:", stamp),
        ("Files Scanned:", str(files_scanned)),
        ("Findings:", str(len(findings))),
    ]):
        pdf.set_xy(19, y + 3.5 + idx * 9)
        pdf.set_font("Helvetica", "B", 9)
        pdf.set_text_color(*pdf.SLATE)
        pdf.cell(32, 7, _ascii(k))
        pdf.set_font("Helvetica", "", 9)
        pdf.set_text_color(*pdf.NAVY)
        pdf.cell(78, 7, _ascii(v), ln=1)

    fill_rgb, fg_rgb = _palette(level)
    pdf.set_fill_color(*fill_rgb)
    pdf.set_draw_color(*fg_rgb)
    pdf.rect(135, y, 60, 42, "DF")
    pdf.set_xy(135, y + 4)
    pdf.set_font("Helvetica", "B", 8)
    pdf.set_text_color(*fg_rgb)
    pdf.cell(60, 5, _ascii("RISK SCORE"), align="C", ln=1)
    pdf.set_xy(135, y + 12)
    pdf.set_font("Helvetica", "B", 19)
    pdf.cell(60, 11, _ascii(f"{score}/100"), align="C", ln=1)
    pdf.set_xy(135, y + 26)
    pdf.set_font("Helvetica", "B", 9.5)
    pdf.cell(60, 6, _ascii(level), align="C", ln=1)

    y += 48
    st_fill, st_fg = _palette("CRITICAL" if status == "NON-COMPLIANT" else "LOW")
    pdf.set_fill_color(*st_fill)
    pdf.set_draw_color(*st_fg)
    pdf.rect(15, y, 180, 13, "DF")
    pdf.set_xy(19, y + 3.5)
    pdf.set_font("Helvetica", "B", 9.5)
    pdf.set_text_color(*st_fg)
    pdf.cell(172, 6, _ascii(f"NIST COMPLIANCE STATUS: {status}"), ln=1)

    y += 20
    pdf.set_xy(15, y)
    pdf.set_font("Helvetica", "B", 11)
    pdf.set_text_color(*pdf.NAVY)
    pdf.cell(0, 6, _ascii("Harvest Now, Decrypt Later (HNDL) Threat Brief"), ln=1)
    y += 8
    brief = (
        "Adversaries harvest encrypted data today to decrypt later once quantum computers mature. "
        "Shor's algorithm threatens RSA, ECC, ECDSA, DSA, and Diffie-Hellman, while MD5 and SHA-1 "
        "suffer from collision weaknesses. Migrating to NIST post-quantum cryptography protects "
        "long-lived enterprise secrets and active production systems."
    )
    pdf.set_font("Helvetica", "", 9.2)
    pdf.set_text_color(*pdf.SLATE)
    for line in _wrap(brief, 94):
        pdf.set_xy(15, y)
        pdf.cell(0, 5, _ascii(line), ln=1)
        y += 5

    # Page 2: Vulnerability Table
    y = pdf.page_head("Detailed Vulnerability Breakdown", f"{len(findings)} finding(s) across {files_scanned} file(s)")
    cols = (64.0, 34.0, 22.0, 60.0)
    pdf.set_fill_color(*pdf.NAVY)
    pdf.rect(15, y, 180, 7.5, "F")
    pdf.set_font("Helvetica", "B", 8.5)
    pdf.set_text_color(255, 255, 255)
    cx = 15.0
    for w, h_txt in zip(cols, ("File & Line", "Algorithm", "Severity", "Risk Impact")):
        pdf.set_xy(cx + 1.5, y + 1.5)
        pdf.cell(w - 3, 4.5, _ascii(h_txt))
        cx += w
    y += 7.5

    if not findings:
        pdf.set_xy(15, y + 5)
        pdf.set_font("Helvetica", "", 9.5)
        pdf.set_text_color(*pdf.NAVY)
        pdf.cell(0, 6, _ascii("No quantum-vulnerable algorithms detected in scanned files."), ln=1)
    else:
        for idx, item in enumerate(findings):
            loc = f"{item.get('file_path', '')}:{item.get('line_number', '')}"
            algo = str(item.get("algorithm") or "")
            sev = str(item.get("severity") or "HIGH").upper()
            impact = str(item.get("description") or item.get("nist_replacement") or "")
            l1, l2, l4 = _wrap(loc, 34), _wrap(algo, 17), _wrap(impact, 33)
            rh = max(7.0, max(len(l1), len(l2), len(l4)) * 4.2 + 2.0)
            if y + rh > 274.0:
                break
            if idx % 2 == 1:
                pdf.set_fill_color(*pdf.LIGHT)
                pdf.rect(15, y, 180, rh, "F")
            pdf.set_draw_color(*pdf.BORDER)
            pdf.rect(15, y, 180, rh, "D")
            pdf.set_font("Helvetica", "", 8)
            pdf.set_text_color(*pdf.NAVY)
            for i, t in enumerate(l1):
                pdf.set_xy(16.5, y + 1.2 + i * 4.2)
                pdf.cell(cols[0] - 3, 4, _ascii(t))
            pdf.set_font("Helvetica", "B", 8)
            for i, t in enumerate(l2):
                pdf.set_xy(80.5, y + 1.2 + i * 4.2)
                pdf.cell(cols[1] - 3, 4, _ascii(t))
            _, s_fg = _palette(sev)
            pdf.set_text_color(*s_fg)
            pdf.set_xy(114.5, y + 1.2)
            pdf.cell(cols[2] - 3, 4, _ascii(sev))
            pdf.set_font("Helvetica", "", 8)
            pdf.set_text_color(*pdf.SLATE)
            for i, t in enumerate(l4):
                pdf.set_xy(136.5, y + 1.2 + i * 4.2)
                pdf.cell(cols[3] - 3, 4, _ascii(t))
            y += rh

    # Page 3: NIST PQC Replacements
    y = pdf.page_head("NIST Post-Quantum Remediation Guide", "Target Cryptographic Standards for Migration")
    guides = [
        ("RSA, ECC, Diffie-Hellman -> ML-KEM / Kyber-768 (FIPS 203)",
         "Replace key encapsulation and key exchange with ML-KEM / Kyber-768 (or approved hybrid PQ/T exchanges) to defeat quantum decryption."),
        ("ECDSA, DSA -> ML-DSA / Dilithium-3 (FIPS 204)",
         "Replace digital signature and authentication schemes with ML-DSA / Dilithium-3 (or SLH-DSA / FIPS 205) for quantum-resilient signing."),
        ("MD5, SHA-1 -> SHA-3 / Argon2id (FIPS 202 & Modern KDFs)",
         "Eliminate broken MD5 and SHA-1 hashes; use SHA-3 (or SHA-256/512) for digests and Argon2id for password hashing."),
    ]
    for title, desc in guides:
        pdf.set_fill_color(*pdf.LIGHT)
        pdf.set_draw_color(*pdf.BORDER)
        pdf.rect(15, y, 180, 28, "DF")
        pdf.set_fill_color(*pdf.TEAL)
        pdf.rect(15, y, 2.5, 28, "F")
        pdf.set_xy(20, y + 3)
        pdf.set_font("Helvetica", "B", 9.5)
        pdf.set_text_color(*pdf.NAVY)
        pdf.cell(170, 5.5, _ascii(title), ln=1)
        pdf.set_font("Helvetica", "", 8.8)
        pdf.set_text_color(*pdf.SLATE)
        for i, line in enumerate(_wrap(desc, 90)):
            pdf.set_xy(20, y + 10 + i * 4.6)
            pdf.cell(170, 4.5, _ascii(line), ln=1)
        y += 34

    # Page 4: Action Roadmap & Kashmir Quantum Valley CTA
    y = pdf.page_head("Action Roadmap & Enterprise Upgrade", "3-Phase Migration Plan & Kashmir Quantum Valley Advisory")
    phases = [
        ("Phase 1 (Days 1-30): Inventory & Triage", "[ ] Catalog vulnerable keys/hashes and prioritize high-risk endpoints."),
        ("Phase 2 (Days 31-90): PQC Refactoring", "[ ] Adopt ML-KEM / Kyber-768, ML-DSA / Dilithium-3, SHA-3, and Argon2id."),
        ("Phase 3 (Days 91-180): Cutover & Audit", "[ ] Retire legacy primitives, re-scan with PQC-Guard, and enforce CI policy."),
    ]
    for p_title, p_step in phases:
        pdf.set_xy(15, y)
        pdf.set_font("Helvetica", "B", 9.8)
        pdf.set_text_color(*pdf.NAVY)
        pdf.cell(0, 5.5, _ascii(p_title), ln=1)
        pdf.set_xy(19, y + 6)
        pdf.set_font("Helvetica", "", 8.8)
        pdf.set_text_color(*pdf.SLATE)
        pdf.cell(0, 5, _ascii(p_step), ln=1)
        y += 15

    y = max(y + 6, 195.0)
    pdf.set_fill_color(*pdf.NAVY)
    pdf.set_draw_color(*pdf.TEAL)
    pdf.rect(15, y, 180, 62, "DF")
    pdf.set_xy(21, y + 6)
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(255, 255, 255)
    pdf.cell(168, 7, _ascii("Full Codebase Auto-Remediation & Compliance Certification"), ln=1)
    cta = (
        "Book a tailored PQC migration engagement with Kashmir Quantum Valley (KQV) for "
        "automated code refactoring, hybrid PQC deployment, and formal compliance verification."
    )
    pdf.set_font("Helvetica", "", 9)
    pdf.set_text_color(226, 232, 240)
    for i, line in enumerate(_wrap(cta, 88)):
        pdf.set_xy(21, y + 16 + i * 5)
        pdf.cell(168, 5, _ascii(line), ln=1)
    pdf.set_xy(21, y + 46)
    pdf.set_font("Helvetica", "B", 9)
    pdf.set_text_color(94, 234, 212)
    pdf.cell(168, 6, _ascii("Contact Kashmir Quantum Valley (KQV) to schedule your PQC upgrade."), ln=1)

    out = pdf.output()
    return bytes(out) if isinstance(out, (bytes, bytearray)) else str(out).encode("latin-1")
        
