from __future__ import annotations

import ast
import io
import os
import re
import zipfile
from typing import Any, Dict, List, Tuple

EXTS = {".py", ".js", ".ts", ".java", ".go"}
SKIP_DIRS = {"doc", "docs", "test", "tests", "examples", ".git", "node_modules", "venv", ".venv", "__pycache__"}

RULES: List[Tuple[str, str, str, str, re.Pattern[str]]] = [
    ("RSA", "CRITICAL", "FIPS 203 ML-KEM-768 / FIPS 204 ML-DSA-65",
     "Shor's algorithm breaks RSA key exchange and signatures on quantum computers.",
     re.compile(r"(?i)\b(rsa|pkcs1|oaep|pss|generate_private_key)\b")),
    ("ECC", "CRITICAL", "FIPS 203 ML-KEM-768",
     "Quantum discrete-log attacks compromise ECC keys and key agreement.",
     re.compile(r"(?i)\b(ecc|ecdh|secp\w+|curve25519|x25519|x448)\b")),
    ("ECDSA", "CRITICAL", "FIPS 204 ML-DSA-65",
     "Quantum cryptanalysis can forge ECDSA digital signatures.",
     re.compile(r"(?i)\b(ecdsa|es256|es384|es512)\b")),
    ("DSA", "CRITICAL", "FIPS 204 ML-DSA-65",
     "DSA relies on discrete logarithms vulnerable to quantum algorithms.",
     re.compile(r"(?i)\b(dsa|dss)\b")),
    ("Diffie-Hellman", "CRITICAL", "FIPS 203 ML-KEM-768",
     "Diffie-Hellman key exchange faces quantum breaks and harvest-now-decrypt-later risk.",
     re.compile(r"(?i)\b(diffie[-_]?hellman|dhe|dh_key)\b")),
    ("MD5", "HIGH", "SHA-3-256 / SHA-256",
     "MD5 has severe collision weaknesses and lacks post-quantum hash margin.",
     re.compile(r"(?i)\bmd5\b")),
    ("SHA-1", "HIGH", "SHA-3-256 / SHA-256",
     "SHA-1 suffers practical collision attacks and is deprecated for security.",
     re.compile(r"(?i)\bsha[-_]?1\b")),
]


def _skip_path(rel_path: str) -> bool:
    parts = {p.lower() for p in rel_path.replace("\\", "/").split("/") if p and p != "."}
    return bool(parts & SKIP_DIRS)


def _score_and_level(findings: List[Dict[str, Any]], files_scanned: int) -> Tuple[int, str]:
    if not findings:
        return 100, "LOW"
    weighted = sum(3.0 if f["severity"] == "CRITICAL" else 1.5 for f in findings)
    density = weighted / max(1, files_scanned)
    score = max(8, min(95, int(round(100.0 / (1.0 + 0.18 * density)))))
    if score >= 80:
        level = "LOW"
    elif score >= 50:
        level = "MODERATE"
    elif score >= 25:
        level = "HIGH"
    else:
        level = "CRITICAL"
    return score, level


def _scan_text(text: str, rel_path: str, is_py: bool) -> List[Dict[str, Any]]:
    hits: List[Dict[str, Any]] = []
    seen: set[Tuple[int, str]] = set()
    lines = text.splitlines()

    if is_py:
        try:
            tree = ast.parse(text)
            for node in ast.walk(tree):
                ln = getattr(node, "lineno", None)
                if not isinstance(ln, int) or ln < 1 or ln > len(lines):
                    continue
                if lines[ln - 1].strip().startswith("#"):
                    continue
                tokens: List[str] = []
                if isinstance(node, ast.Import):
                    tokens.extend(a.name for a in node.names)
                elif isinstance(node, ast.ImportFrom):
                    if node.module:
                        tokens.append(node.module)
                    tokens.extend(a.name for a in node.names)
                elif isinstance(node, ast.Name):
                    tokens.append(node.id)
                elif isinstance(node, ast.Attribute):
                    tokens.append(node.attr)
                elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                    tokens.append(node.value)
                blob = " ".join(tokens)
                for algo, sev, repl, impact, pat in RULES:
                    if pat.search(blob) and (ln, algo) not in seen:
                        seen.add((ln, algo))
                        hits.append({
                            "file": rel_path, "line": ln, "algorithm": algo,
                            "severity": sev, "nist_replacement": repl, "impact": impact,
                        })
        except SyntaxError:
            pass

    for idx, raw_line in enumerate(lines, start=1):
        s = raw_line.strip()
        if not s or s.startswith("#") or s.startswith("//"):
            continue
        for algo, sev, repl, impact, pat in RULES:
            if pat.search(raw_line) and (idx, algo) not in seen:
                seen.add((idx, algo))
                hits.append({
                    "file": rel_path, "line": idx, "algorithm": algo,
                    "severity": sev, "nist_replacement": repl, "impact": impact,
                })

    hits.sort(key=lambda x: (x["line"], x["algorithm"]))
    return hits


def scan_zip_bytes(zip_bytes: bytes, project_name: str) -> dict:
    """Scan a ZIP archive in memory for quantum-vulnerable cryptographic primitives."""
    findings: List[Dict[str, Any]] = []
    files_scanned = 0
    with zipfile.ZipFile(io.BytesIO(zip_bytes), mode="r") as zf:
        for info in sorted(zf.infolist(), key=lambda m: m.filename):
            if info.is_dir():
                continue
            rel = info.filename.replace("\\", "/").lstrip("./")
            if _skip_path(rel):
                continue
            ext = os.path.splitext(rel)[1].lower()
            if ext not in EXTS:
                continue
            files_scanned += 1
            raw = zf.read(info).decode("utf-8", errors="replace")
            findings.extend(_scan_text(raw, rel, ext == ".py"))

    findings.sort(key=lambda x: (x["file"], x["line"], x["algorithm"]))
    risk_score, risk_level = _score_and_level(findings, files_scanned)
    return {
        "project_name": project_name or "codebase",
        "files_scanned": files_scanned,
        "total_findings": len(findings),
        "risk_score": risk_score,
        "risk_level": risk_level,
        "findings": findings,
    }


def get_demo_zip_bytes() -> bytes:
    """Return a small sample FinTech ZIP archive with quantum-vulnerable primitives."""
    buf = io.BytesIO()
    samples = {
        "demo_fintech/auth.py": (
            "import hashlib\n"
            "from cryptography.hazmat.primitives.asymmetric import rsa, ec\n\n"
            "def sign_tx(data: bytes):\n"
            "    h1 = hashlib.md5(data).hexdigest()\n"
            "    h2 = hashlib.sha1(data).hexdigest()\n"
            "    k1 = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
            "    k2 = ec.generate_private_key(ec.SECP256R1())\n"
            "    return h1, h2, k1, k2\n"
        ),
        "demo_fintech/exchange.ts": (
            "import crypto from 'crypto';\n"
            "export function dhSession() {\n"
            "  const dh = crypto.createDiffieHellman(2048);\n"
            "  const ecdsa = 'ecdsa-with-SHA256';\n"
            "  return { dh, ecdsa };\n"
            "}\n"
        ),
        "demo_fintech/tests/test_ignored.py": (
            "import hashlib\n"
            "def test_ok():\n"
            "    return hashlib.md5(b'ignored').hexdigest()\n"
        ),
    }
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path, content in samples.items():
            zf.writestr(path, content)
    return buf.getvalue()

