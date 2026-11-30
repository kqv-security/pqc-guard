from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple

from fpdf import FPDF


def _ascii_safe(text: Any) -> str:
    """Convert text to clean Latin-1 / ASCII-safe strings for built-in Helvetica fonts."""
    if text is None:
        return ""
    s = str(text)
    replacements = {
        "\u2014": "-",
        "\u2013": "-",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u2022": "*",
        "\u2192": "->",
        "\u2264": "<=",
        "\u2265": ">=",
        "\u00a0": " ",
    }
    for src, dst in replacements.items():
        s = s.replace(src, dst)
    return s.encode("latin-1", errors="replace").decode("latin-1")


def _risk_colors(risk_level: str) -> Tuple[Tuple[int, int, int], Tuple[int, int, int], Tuple[int, int, int]]:
    """Return (fill_rgb, border_rgb, text_rgb) for a given risk or severity level."""
    lvl = risk_level.upper()
    if lvl == "CRITICAL":
        return (254, 226, 226), (185, 28, 28), (153, 27, 27)
    if lvl == "HIGH":
        return (255, 237, 213), (194, 65, 12), (154, 52, 18)
    if lvl == "MODERATE":
        return (254, 249, 195), (161, 98, 7), (133, 77, 14)
    return (220, 252, 231), (21, 128, 61), (22, 101, 52)


def _wrap_token(token: str, max_chars: int) -> List[str]:
    """Break long unbroken tokens (such as deep paths) so they never overflow cells."""
    if len(token) <= max_chars:
        return [token]
    return [token[i : i + max_chars] for i in range(0, len(token), max_chars)]


def _wrap_text(text: str, max_chars: int) -> List[str]:
    """Word-wrap text into lines of at most max_chars characters."""
    clean = _ascii_safe(text).strip()
    if not clean:
        return [""]
    lines: List[str] = []
    for paragraph in clean.splitlines():
        words = paragraph.split()
        if not words:
            lines.append("")
            continue
        current = ""
        for word in words:
            for chunk in _wrap_token(word, max_chars):
                if not current:
                    current = chunk
                elif len(current) + 1 + len(chunk) <= max_chars:
                    current = f"{current} {chunk}"
                else:
                    lines.append(current)
                    current = chunk
        if current:
            lines.append(current)
    return lines or [""]


class _PQCExecutivePDF(FPDF):
    """Corporate 4-page PDF report generator for PQC-Guard."""

    NAVY = (15, 23, 42)
    SLATE = (71, 85, 105)
    MUTED = (100, 116, 139)
    LIGHT_BG = (248, 250, 252)
    ALT_ROW = (241, 245, 249)
    BORDER = (203, 213, 225)
    TEAL = (13, 148, 136)
    WHITE = (255, 255, 255)

    def __init__(self, project_name: str, total_pages: int = 4) -> None:
        super().__init__(orientation="P", unit="mm", format="A4")
        self.project_name = _ascii_safe(project_name)
        self.total_pages = total_pages
        self.set_auto_page_break(auto=False)
        self.set_margins(left=15, top=15, right=15)

    def header(self) -> None:
        self.set_fill_color(*self.NAVY)
        self.rect(0, 0, 210, 13, style="F")
        self.set_fill_color(*self.TEAL)
        self.rect(0, 13, 210, 1.2, style="F")

        self.set_xy(15, 3.5)
        self.set_font("Helvetica", "B", 8.5)
        self.set_text_color(*self.WHITE)
        self.cell(125, 6, _ascii_safe("KASHMIR QUANTUM VALLEY (KQV) | PQC-GUARD SECURITY AUDIT"), ln=0)

        self.set_font("Helvetica", "", 8.0)
        self.set_text_color(203, 213, 225)
        self.cell(55, 6, _ascii_safe(f"Project: {self.project_name[:28]}"), align="R", ln=1)
        self.set_xy(15, 20)

    def footer(self) -> None:
        y_line = 281.0
        self.set_draw_color(*self.BORDER)
        self.set_line_width(0.3)
        self.line(15, y_line, 195, y_line)

        self.set_xy(15, 283)
        self.set_font("Helvetica", "", 8.0)
        self.set_text_color(*self.MUTED)
        self.cell(
            120,
            6,
            _ascii_safe("Confidential - Kashmir Quantum Valley Post-Quantum Cryptography Practice"),
            ln=0,
        )
        self.cell(
            60,
            6,
            _ascii_safe(f"Page {self.page_no()} of {self.total_pages}"),
            align="R",
            ln=1,
        )

    def start_report_page(self, page_title: str, subtitle: str) -> float:
        """Add a page and render a consistent page banner, returning starting Y coordinate."""
        self.add_page()
        y = 20.0
        self.set_xy(15, y)
        self.set_font("Helvetica", "B", 16.0)
        self.set_text_color(*self.NAVY)
        self.cell(0, 8, _ascii_safe(page_title), ln=1)

        y += 8.5
        self.set_xy(15, y)
        self.set_font("Helvetica", "", 9.5)
        self.set_text_color(*self.SLATE)
        self.cell(0, 5.5, _ascii_safe(subtitle), ln=1)

        y += 7.0
        self.set_draw_color(*self.BORDER)
        self.set_line_width(0.4)
        self.line(15, y, 195, y)
        return y + 5.0


def generate_pqc_pdf(scan_results: Dict[str, Any]) -> bytes:
    """
    Generate a 4-page executive PQC compliance PDF report from scanner.py output.

    Args:
        scan_results: Dictionary returned by scan_target() in scanner.py.

    Returns:
        Raw PDF document bytes.
    """
    project_name = _ascii_safe(scan_results.get("project_name") or "Unnamed Project")
    total_files = int(scan_results.get("total_files_scanned") or 0)
    risk_score = int(scan_results.get("risk_score") if scan_results.get("risk_score") is not None else 100)
    risk_score = max(0, min(100, risk_score))
    risk_level = _ascii_safe(str(scan_results.get("risk_level") or "LOW").upper())
    raw_findings: List[Dict[str, Any]] = list(scan_results.get("findings") or [])

    scan_date = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    compliance_status = "NON-COMPLIANT" if len(raw_findings) > 0 else "COMPLIANT"

    pdf = _PQCExecutivePDF(project_name=project_name, total_pages=4)

    # =========================================================================
    # PAGE 1: EXECUTIVE SUMMARY
    # =========================================================================
    y = pdf.start_report_page(
        "Executive PQC Readiness Summary",
        "Post-Quantum Cryptography Vulnerability & Compliance Assessment",
    )

    # Metadata grid (left) + Risk Score card (right)
    left_w = 114.0
    right_x = 133.0
    right_w = 62.0
    box_h = 44.0

    pdf.set_fill_color(*pdf.LIGHT_BG)
    pdf.set_draw_color(*pdf.BORDER)
    pdf.set_line_width(0.35)
    pdf.rect(15, y, left_w, box_h, style="DF")

    meta_rows = [
        ("Project Name:", project_name),
        ("Scan Date:", scan_date),
        ("Files Scanned:", str(total_files)),
        ("Vulnerable Hits:", str(len(raw_findings))),
    ]
    meta_y = y + 4.0
    for label, val in meta_rows:
        pdf.set_xy(19, meta_y)
        pdf.set_font("Helvetica", "B", 9.0)
        pdf.set_text_color(*pdf.SLATE)
        pdf.cell(34, 8.5, _ascii_safe(label), ln=0)

        pdf.set_font("Helvetica", "", 9.0)
        pdf.set_text_color(*pdf.NAVY)
        pdf.cell(73, 8.5, _ascii_safe(val)[:46], ln=1)
        meta_y += 9.2

    r_fill, r_border, r_text = _risk_colors(risk_level)
    pdf.set_fill_color(*r_fill)
    pdf.set_draw_color(*r_border)
    pdf.set_line_width(0.6)
    pdf.rect(right_x, y, right_w, box_h, style="DF")

    pdf.set_xy(right_x, y + 4.5)
    pdf.set_font("Helvetica", "B", 8.0)
    pdf.set_text_color(*r_text)
    pdf.cell(right_w, 5, _ascii_safe("QUANTUM RISK SCORE"), align="C", ln=1)

    pdf.set_xy(right_x, y + 11.5)
    pdf.set_font("Helvetica", "B", 20.0)
    pdf.set_text_color(*r_text)
    pdf.cell(right_w, 12, _ascii_safe(f"{risk_score}/100"), align="C", ln=1)

    pdf.set_xy(right_x, y + 26.5)
    pdf.set_font("Helvetica", "B", 9.5)
    pdf.cell(right_w, 6, _ascii_safe(f"LEVEL: {risk_level}"), align="C", ln=1)

    pdf.set_xy(right_x, y + 34.0)
    pdf.set_font("Helvetica", "", 7.5)
    pdf.set_text_color(*pdf.SLATE)
    pdf.cell(right_w, 5, _ascii_safe("100 = Quantum-Safe Baseline"), align="C", ln=1)

    y += box_h + 7.0

    # NIST Compliance Status Banner
    if compliance_status == "NON-COMPLIANT":
        c_fill, c_border, c_text = (254, 226, 226), (185, 28, 28), (153, 27, 27)
        c_detail = "Quantum-vulnerable primitives detected. Immediate PQC migration planning is required."
    else:
        c_fill, c_border, c_text = (220, 252, 231), (21, 128, 61), (22, 101, 52)
        c_detail = "No targeted quantum-vulnerable or legacy hash primitives detected in scanned files."

    pdf.set_fill_color(*c_fill)
    pdf.set_draw_color(*c_border)
    pdf.set_line_width(0.45)
    pdf.rect(15, y, 180, 16.5, style="DF")

    pdf.set_xy(19, y + 2.5)
    pdf.set_font("Helvetica", "B", 9.5)
    pdf.set_text_color(*c_text)
    pdf.cell(172, 5.5, _ascii_safe(f"NIST PQC COMPLIANCE STATUS: {compliance_status}"), ln=1)

    pdf.set_xy(19, y + 8.5)
    pdf.set_font("Helvetica", "", 8.5)
    pdf.set_text_color(*pdf.NAVY)
    pdf.cell(172, 5.5, _ascii_safe(c_detail), ln=1)

    y += 23.5

    # Executive Summary & "Harvest Now, Decrypt Later" Threat Brief
    pdf.set_xy(15, y)
    pdf.set_font("Helvetica", "B", 11.5)
    pdf.set_text_color(*pdf.NAVY)
    pdf.cell(0, 7, _ascii_safe("Executive Summary & Harvest Now, Decrypt Later (HNDL) Threat"), ln=1)
    y += 8.0

    hndl_paragraphs = [
        "Adversaries are actively capturing encrypted traffic, source repositories, backups, and sensitive enterprise records today under a Harvest Now, Decrypt Later (HNDL) strategy. Once cryptographically relevant quantum computers (CRQCs) mature, Shor's algorithm will break widely deployed asymmetric schemes including RSA, ECC, ECDSA, DSA, and Diffie-Hellman, exposing historically intercepted data.",
        "In parallel, legacy hash functions such as MD5 and SHA-1 suffer from practical collision vulnerabilities and weakened cryptographic margins. Replacing vulnerable key establishment, digital signature, and hashing primitives with NIST-standardized post-quantum cryptography (PQC) and modern cryptographic hashes protects both long-lived secrets and active production systems.",
        "This audit evaluates your codebase across supported source files to prioritize remediation by risk severity, map affected modules to NIST FIPS standards, and establish a structured transition roadmap toward quantum resilience.",
    ]

    for para in hndl_paragraphs:
        wrapped = _wrap_text(para, max_chars=96)
        line_h = 4.6
        block_h = len(wrapped) * line_h + 2.0
        if y + block_h > 274.0:
            break
        pdf.set_font("Helvetica", "", 9.0)
        pdf.set_text_color(*pdf.NAVY)
        for line in wrapped:
            pdf.set_xy(15, y)
            pdf.cell(0, line_h, _ascii_safe(line), ln=1)
            y += line_h
        y += 2.5

    # =========================================================================
    # PAGE 2: DETAILED VULNERABILITY BREAKDOWN
    # =========================================================================
    y = pdf.start_report_page(
        "Detailed Vulnerability Breakdown",
        f"Detected Cryptographic Findings ({len(raw_findings)} total across {total_files} scanned files)",
    )

    col_widths = (64.0, 34.0, 22.0, 60.0)
    col_headers = ("File & Line", "Algorithm", "Severity", "Risk Impact")

    def _draw_table_header(pos_y: float) -> float:
        pdf.set_fill_color(*pdf.NAVY)
        pdf.set_draw_color(*pdf.NAVY)
        pdf.set_line_width(0.3)
        pdf.rect(15, pos_y, 180.0, 8.0, style="FD")

        x_cursor = 15.0
        pdf.set_font("Helvetica", "B", 8.5)
        pdf.set_text_color(*pdf.WHITE)
        for w, title in zip(col_widths, col_headers):
            pdf.set_xy(x_cursor + 1.5, pos_y + 1.5)
            pdf.cell(w - 3.0, 5.0, _ascii_safe(title), ln=0)
            x_cursor += w
        return pos_y + 8.0

    if not raw_findings:
        pdf.set_fill_color(220, 252, 231)
        pdf.set_draw_color(21, 128, 61)
        pdf.rect(15, y, 180.0, 18.0, style="DF")
        pdf.set_xy(19, y + 4.0)
        pdf.set_font("Helvetica", "B", 10.0)
        pdf.set_text_color(22, 101, 52)
        pdf.cell(172, 6.0, _ascii_safe("No Quantum-Vulnerable Algorithms Detected"), ln=1)
        pdf.set_xy(19, y + 10.0)
        pdf.set_font("Helvetica", "", 8.8)
        pdf.set_text_color(*pdf.NAVY)
        pdf.cell(
            172,
            5.0,
            _ascii_safe("All scanned source files passed checks for RSA, ECC, ECDSA, DSA, DH, MD5, and SHA-1."),
            ln=1,
        )
    else:
        y = _draw_table_header(y)
        max_table_y = 274.0
        omitted_count = 0

        for idx, item in enumerate(raw_findings):
            file_path = _ascii_safe(item.get("file_path") or "unknown")
            line_no = item.get("line_number")
            file_and_line = f"{file_path}:{line_no}" if line_no is not None else file_path
            algo = _ascii_safe(item.get("algorithm") or "UNKNOWN")
            sev = _ascii_safe(str(item.get("severity") or "HIGH").upper())
            impact = _ascii_safe(
                item.get("description") or item.get("nist_replacement") or "Quantum or collision vulnerability."
            )

            loc_lines = _wrap_text(file_and_line, max_chars=34)
            algo_lines = _wrap_text(algo, max_chars=17)
            sev_lines = [sev]
            impact_lines = _wrap_text(impact, max_chars=33)

            row_line_count = max(len(loc_lines), len(algo_lines), len(sev_lines), len(impact_lines))
            row_h = max(7.0, row_line_count * 4.2 + 2.4)

            if y + row_h > max_table_y:
                omitted_count = len(raw_findings) - idx
                break

            bg = pdf.WHITE if idx % 2 == 0 else pdf.ALT_ROW
            pdf.set_fill_color(*bg)
            pdf.set_draw_color(*pdf.BORDER)
            pdf.set_line_width(0.25)
            pdf.rect(15, y, 180.0, row_h, style="FD")

            # Vertical cell dividers
            x_div = 15.0
            for w in col_widths[:-1]:
                x_div += w
                pdf.line(x_div, y, x_div, y + row_h)

            # Column 1: File & Line
            pdf.set_font("Helvetica", "", 8.0)
            pdf.set_text_color(*pdf.NAVY)
            for l_idx, txt in enumerate(loc_lines):
                pdf.set_xy(16.5, y + 1.4 + l_idx * 4.2)
                pdf.cell(col_widths[0] - 3.0, 4.0, _ascii_safe(txt), ln=0)

            # Column 2: Algorithm
            c2_x = 15.0 + col_widths[0]
            pdf.set_font("Helvetica", "B", 8.0)
            pdf.set_text_color(*pdf.NAVY)
            for l_idx, txt in enumerate(algo_lines):
                pdf.set_xy(c2_x + 1.5, y + 1.4 + l_idx * 4.2)
                pdf.cell(col_widths[1] - 3.0, 4.0, _ascii_safe(txt), ln=0)

            # Column 3: Severity badge text
            c3_x = c2_x + col_widths[1]
            _, _, s_text = _risk_colors(sev)
            pdf.set_font("Helvetica", "B", 8.0)
            pdf.set_text_color(*s_text)
            pdf.set_xy(c3_x + 1.5, y + 1.4)
            pdf.cell(col_widths[2] - 3.0, 4.0, _ascii_safe(sev), ln=0)

            # Column 4: Risk Impact
            c4_x = c3_x + col_widths[2]
            pdf.set_font("Helvetica", "", 8.0)
            pdf.set_text_color(*pdf.SLATE)
            for l_idx, txt in enumerate(impact_lines):
                pdf.set_xy(c4_x + 1.5, y + 1.4 + l_idx * 4.2)
                pdf.cell(col_widths[3] - 3.0, 4.0, _ascii_safe(txt), ln=0)

            y += row_h

        if omitted_count > 0:
            pdf.set_xy(15, min(y + 2.0, 275.0))
            pdf.set_font("Helvetica", "I", 8.0)
            pdf.set_text_color(*pdf.SLATE)
            pdf.cell(
                0,
                4.5,
                _ascii_safe(f"Note: {omitted_count} additional finding(s) truncated on Page 2 to preserve layout integrity."),
                ln=1,
            )

    # =========================================================================
    # PAGE 3: NIST POST-QUANTUM REMEDIATION GUIDE
    # =========================================================================
    y = pdf.start_report_page(
        "NIST Post-Quantum Remediation Guide",
        "Recommended Cryptographic Standards & Migration Targets",
    )

    remediation_cards = [
        (
            "Key Encapsulation & Key Exchange (RSA, ECC, Diffie-Hellman)",
            "Target Standard: ML-KEM / Kyber-768 (FIPS 203)",
            "Replace quantum-vulnerable key agreement and public-key encryption (RSA, ECDH, DH) with ML-KEM / Kyber-768 (or approved hybrid PQ/T key exchange during transition). Avoid unauthenticated static key exchange and enforce ephemeral key establishment with forward secrecy.",
        ),
        (
            "Digital Signatures & Authentication (ECDSA, DSA, RSA Signing)",
            "Target Standard: ML-DSA / Dilithium-3 (FIPS 204)",
            "Migrate signing workflows, tokens, firmware verification, and certificate chains from ECDSA, DSA, and legacy RSA signatures to ML-DSA / Dilithium-3 (or SLH-DSA / FIPS 205 where stateless hash-based signatures are preferred). Verify library support across TLS, JWT/JWS, and CI/CD signing keys.",
        ),
        (
            "Cryptographic Hashing & Password Storage (MD5, SHA-1)",
            "Target Standard: SHA-3 / Argon2id (FIPS 202 & Modern KDFs)",
            "Eliminate MD5 and SHA-1 across integrity checks, content addressing, HMACs, and signature digests. Use SHA-3 (such as SHA3-256/SHA3-512) or SHA-256/SHA-512 for general cryptographic hashing, and use Argon2id (with strong memory/iteration parameters) rather than raw hashes for password storage.",
        ),
    ]

    for card_title, standard_badge, guidance in remediation_cards:
        wrapped_g = _wrap_text(guidance, max_chars=92)
        card_h = max(34.0, 15.0 + len(wrapped_g) * 4.5 + 3.0)

        pdf.set_fill_color(*pdf.LIGHT_BG)
        pdf.set_draw_color(*pdf.BORDER)
        pdf.set_line_width(0.35)
        pdf.rect(15, y, 180.0, card_h, style="DF")

        # Left accent bar
        pdf.set_fill_color(*pdf.TEAL)
        pdf.rect(15, y, 2.5, card_h, style="F")

        pdf.set_xy(20, y + 2.5)
        pdf.set_font("Helvetica", "B", 10.0)
        pdf.set_text_color(*pdf.NAVY)
        pdf.cell(171, 5.5, _ascii_safe(card_title), ln=1)

        pdf.set_xy(20, y + 8.5)
        pdf.set_font("Helvetica", "B", 8.8)
        pdf.set_text_color(15, 118, 110)
        pdf.cell(171, 5.0, _ascii_safe(standard_badge), ln=1)

        gy = y + 14.5
        pdf.set_font("Helvetica", "", 8.7)
        pdf.set_text_color(*pdf.SLATE)
        for g_line in wrapped_g:
            pdf.set_xy(20, gy)
            pdf.cell(171, 4.5, _ascii_safe(g_line), ln=1)
            gy += 4.5

        y += card_h + 6.0

    # =========================================================================
    # PAGE 4: ACTION ROADMAP & ENTERPRISE UPGRADE
    # =========================================================================
    y = pdf.start_report_page(
        "Action Roadmap & Enterprise Upgrade",
        "3-Phase Migration Checklist & Kashmir Quantum Valley Advisory",
    )

    phases = [
        (
            "Phase 1 (Days 1-30): Cryptographic Bill of Materials (CBOM) & Triage",
            [
                "Catalog all RSA, ECC, ECDSA, DSA, DH, MD5, and SHA-1 usages across repos and configs.",
                "Prioritize internet-facing TLS endpoints, long-lived data stores, and signing keys.",
                "Block new introductions of MD5, SHA-1, and non-approved primitives in CI checks.",
            ],
        ),
        (
            "Phase 2 (Days 31-90): Hybrid PQC Rollout & Algorithm Refactoring",
            [
                "Deploy ML-KEM / Kyber-768 key encapsulation and ML-DSA / Dilithium-3 signing in staging.",
                "Migrate legacy hashes and password verifiers to SHA-3 / SHA-2 and Ar
