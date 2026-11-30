from __future__ import annotations

import ast
import io
import os
import re
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union


SUPPORTED_EXTENSIONS = {".py", ".js", ".ts", ".java", ".go"}
SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "env",
    "dist",
    "build",
    "target",
    ".next",
    ".nuxt",
    "vendor",
}


@dataclass(frozen=True)
class AlgorithmRule:
    algorithm: str
    severity: str
    description: str
    nist_replacement: str
    pattern: re.Pattern[str]
    ast_names: Tuple[str, ...]
    ast_substrings: Tuple[str, ...]


ALGORITHM_RULES: Tuple[AlgorithmRule, ...] = (
    AlgorithmRule(
        algorithm="RSA",
        severity="CRITICAL",
        description="RSA public-key cryptography is vulnerable to Shor's algorithm on cryptographically relevant quantum computers.",
        nist_replacement="ML-KEM (FIPS 203) for key establishment; ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for digital signatures",
        pattern=re.compile(
            r"(?i)(?:\brsa\b|rsa[-_]?oaep|rsa[-_]?pss|pkcs1_v1_5|generate_private_key\s*\(\s*public_exponent\s*=|\bKeyPairGenerator\.getInstance\s*\(\s*[\"']RSA[\"']|\bCipher\.getInstance\s*\(\s*[\"']RSA(?:/[^\"']*)?[\"']|\bx509\.load_pem_x509_certificate|\bcrypto\.generateKeyPairSync\s*\(\s*[\"']rsa[\"'])"
        ),
        ast_names=("rsa", "generate_private_key", "pkcs1v15", "oaep", "pss"),
        ast_substrings=("rsa",),
    ),
    AlgorithmRule(
        algorithm="ECC",
        severity="CRITICAL",
        description="Elliptic Curve Cryptography (ECC) public keys and key exchanges face polynomial-time quantum factorization/discrete-log attacks.",
        nist_replacement="ML-KEM (FIPS 203) for key encapsulation; ML-DSA (FIPS 204) for signatures",
        pattern=re.compile(
            r"(?i)(?:\becc\b|\becdh\b|secp256k1|secp256r1|secp384r1|secp521r1|prime256v1|curve25519|x25519|x448|elliptic\s*\.\s*(?:P224|P256|P384|P521)\s*\(\)|getInstance\s*\(\s*[\"']ECDH[\"'])"
        ),
        ast_names=("ec", "ecdh", "secp256r1", "secp256k1", "secp384r1", "secp521r1", "x25519", "x448"),
        ast_substrings=("ecdh", "secp", "curve25519", "x25519", "x448", "elliptic"),
    ),
    AlgorithmRule(
        algorithm="ECDSA",
        severity="CRITICAL",
        description="Elliptic Curve Digital Signature Algorithm (ECDSA) signatures can be forged under quantum cryptanalysis.",
        nist_replacement="ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)",
        pattern=re.compile(
            r"(?i)(?:\becdsa\b|es256|es384|es512|ecdsa[-_]?sha\d+|Signature\.getInstance\s*\(\s*[\"'][^\"']*ECDSA[^\"']*[\"']|\becdsa\.sign\b|\becdsa\.verify\b)"
        ),
        ast_names=("ecdsa", "es256", "es384", "es512"),
        ast_substrings=("ecdsa",),
    ),
    AlgorithmRule(
        algorithm="DSA",
        severity="CRITICAL",
        description="Digital Signature Algorithm (DSA) relies on the discrete logarithm problem, which is broken by quantum algorithms.",
        nist_replacement="ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)",
        pattern=re.compile(
            r"(?i)(?:\bdss\b|\bdsa\b|generate_dsa_parameters|KeyPairGenerator\.getInstance\s*\(\s*[\"']DSA[\"']|Signature\.getInstance\s*\(\s*[\"'][^\"']*DSA[^\"']*[\"'])"
        ),
        ast_names=("dsa", "generate_dsa_parameters"),
        ast_substrings=("dsa",),
    ),
    AlgorithmRule(
        algorithm="Diffie-Hellman",
        severity="CRITICAL",
        description="Classic Diffie-Hellman (DH / DHE) key agreement is vulnerable to quantum discrete-logarithm attacks and harvest-now-decrypt-later threats.",
        nist_replacement="ML-KEM (FIPS 203)",
        pattern=re.compile(
            r"(?i)(?:diffie[-_]?hellman|\bdhe\b|\bdh\s*key\b|KeyAgreement\.getInstance\s*\(\s*[\"']DH(?:IE)?[\"']|KeyPairGenerator\.getInstance\s*\(\s*[\"']DiffieHellman[\"']|generate_dh_parameters)"
        ),
        ast_names=("dh", "dhe", "generate_dh_parameters", "diffiehellman"),
        ast_substrings=("diffie", "dhe"),
    ),
    AlgorithmRule(
        algorithm="MD5",
        severity="HIGH",
        description="MD5 is cryptographically broken due to severe collision weaknesses and is unsuitable for integrity or digital signatures.",
        nist_replacement="SHA-256 / SHA-384 / SHA-512 (FIPS 180-4) or SHA3-256 (FIPS 202)",
        pattern=re.compile(
            r"(?i)(?:\bmd5\b|hashlib\.md5\b|MessageDigest\.getInstance\s*\(\s*[\"']MD5[\"']|crypto\.createHash\s*\(\s*[\"']md5[\"']|md5\.New\s*\(\s*\))"
        ),
        ast_names=("md5",),
        ast_substrings=("md5",),
    ),
    AlgorithmRule(
        algorithm="SHA-1",
        severity="HIGH",
        description="SHA-1 suffers from practical collision attacks and is deprecated for security-critical signatures and certificates.",
        nist_replacement="SHA-256 / SHA-384 / SHA-512 (FIPS 180-4) or SHA3-256 (FIPS 202)",
        pattern=re.compile(
            r"(?i)(?:\bsha[-_]?1\b|hashlib\.sha1\b|MessageDigest\.getInstance\s*\(\s*[\"']SHA-?1[\"']|crypto\.createHash\s*\(\s*[\"']sha1[\"']|sha1\.New\s*\(\s*\))"
        ),
        ast_names=("sha1",),
        ast_substrings=("sha1", "sha_1"),
    ),
)


def _compute_risk_score(findings: List[Dict[str, Any]]) -> int:
    """Compute risk score from 5 to 100 (100 = completely safe)."""
    score = 100
    for item in findings:
        severity = str(item.get("severity", "")).upper()
        if severity == "CRITICAL":
            score -= 15
        elif severity == "HIGH":
            score -= 8
    return max(5, min(100, score))


def _compute_risk_level(risk_score: int, findings: List[Dict[str, Any]]) -> str:
    """Map risk score and severity distribution to CRITICAL, HIGH, MODERATE, or LOW."""
    critical_count = sum(1 for f in findings if str(f.get("severity", "")).upper() == "CRITICAL")
    if risk_score <= 40 or critical_count >= 4:
        return "CRITICAL"
    if risk_score <= 70 or critical_count >= 1:
        return "HIGH"
    if risk_score <= 89:
        return "MODERATE"
    return "LOW"


def _safe_extract_zip(zip_bytes: bytes, destination: Path) -> None:
    """Safely extract zip contents while preventing Zip Slip path traversal."""
    resolved_dest = destination.resolve()
    with zipfile.ZipFile(io.BytesIO(zip_bytes), mode="r") as zf:
        for member in zf.infolist():
            if member.is_dir():
                continue
            target_path = (destination / member.filename).resolve()
            if not target_path.is_relative_to(resolved_dest):
                raise ValueError(f"Unsafe zip member path detected: {member.filename}")
            target_path.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(member, mode="rb") as src, open(target_path, mode="wb") as dst:
                dst.write(src.read())


def _extract_attr_chain(node: ast.AST) -> str:
    """Reconstruct dotted attribute chain like 'hashlib.md5' or 'cryptography.hazmat.primitives.asymmetric.rsa'."""
    parts: List[str] = []
    curr: Optional[ast.AST] = node
    while curr is not None:
        if isinstance(curr, ast.Attribute):
            parts.append(curr.attr)
            curr = curr.value
        elif isinstance(curr, ast.Name):
            parts.append(curr.id)
            curr = None
        else:
            break
    parts.reverse()
    return ".".join(parts)


def _scan_python_ast(source: str, rel_path: str) -> List[Dict[str, Any]]:
    """Scan Python source using AST inspection, with regex fallback if syntax parsing fails."""
    findings: List[Dict[str, Any]] = []
    seen_keys: set[Tuple[str, int, str]] = set()

    try:
        tree = ast.parse(source)
    except SyntaxError:
        return _scan_with_regex(source, rel_path)

    for node in ast.walk(tree):
        lineno = getattr(node, "lineno", None)
        if not isinstance(lineno, int) or lineno <= 0:
            continue

        candidate_tokens: List[str] = []

        if isinstance(node, ast.Import):
            for alias in node.names:
                candidate_tokens.append(alias.name)
                if alias.asname:
                    candidate_tokens.append(alias.asname)
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                candidate_tokens.append(node.module)
            for alias in node.names:
                candidate_tokens.append(alias.name)
                if node.module:
                    candidate_tokens.append(f"{node.module}.{alias.name}")
        elif isinstance(node, ast.Call):
            chain = _extract_attr_chain(node.func)
            if chain:
                candidate_tokens.append(chain)
            for arg in node.args:
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    candidate_tokens.append(arg.value)
            for kw in node.keywords:
                if kw.arg:
                    candidate_tokens.append(kw.arg)
                if isinstance(kw.value, ast.Constant) and isinstance(kw.value, str):
                    candidate_tokens.append(kw.value)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            candidate_tokens.append(node.value)
        elif isinstance(node, ast.Name):
            candidate_tokens.append(node.id)
        elif isinstance(node, ast.Attribute):
            chain = _extract_attr_chain(node)
            if chain:
                candidate_tokens.append(chain)

        if not candidate_tokens:
            continue

        for rule in ALGORITHM_RULES:
            matched = False
            for token in candidate_tokens:
                lowered = token.lower()
                leaf = lowered.rsplit(".", 1)[-1]
                if leaf in rule.ast_names or any(sub in lowered for sub in rule.ast_substrings):
                    matched = True
                    break

            if matched:
                key = (rel_path, lineno, rule.algorithm)
                if key not in seen_keys:
                    seen_keys.add(key)
                    findings.append(
                        {
                            "file_path": rel_path,
                            "line_number": lineno,
                            "algorithm": rule.algorithm,
                            "severity": rule.severity,
                            "description": rule.description,
                            "nist_replacement": rule.nist_replacement,
                        }
                    )

    # Supplement AST with high-precision regex on lines to catch dynamic/comment/string patterns
    for item in _scan_with_regex(source, rel_path):
        key = (item["file_path"], item["line_number"], item["algorithm"])
        if key not in seen_keys:
            seen_keys.add(key)
            findings.append(item)

    findings.sort(key=lambda f: (f["line_number"], f["algorithm"]))
    return findings


def _scan_with_regex(source: str, rel_path: str) -> List[Dict[str, Any]]:
    """Scan source line-by-line using high-precision algorithm rules."""
    findings: List[Dict[str, Any]] = []
    lines = source.splitlines()

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped:
            continue

        matched_algorithms_on_line: set[str] = set()
        for rule in ALGORITHM_RULES:
            if rule.pattern.search(line):
                # Avoid misclassifying ECDSA as ECC unless explicit ECC/ECDH/curve reference is also present
                if rule.algorithm == "ECC" and "ECDSA" in matched_algorithms_on_line:
                    if not re.search(r"(?i)(?:\becc\b|\becdh\b|secp|curve25519|x25519|x448|elliptic)", line):
                        continue

                matched_algorithms_on_line.add(rule.algorithm)
                findings.append(
                    {
                        "file_path": rel_path,
                        "line_number": idx,
                        "algorithm": rule.algorithm,
                        "severity": rule.severity,
                        "description": rule.description,
                        "nist_replacement": rule.nist_replacement,
                    }
                )

    return findings


def _collect_supported_files(root_dir: Path) -> List[Tuple[Path, str]]:
    """Recursively collect supported source files while skipping dependency and build directories."""
    collected: List[Tuple[Path, str]] = []
    for current_root, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        current_path = Path(current_root)
        for filename in sorted(filenames):
            file_path = current_path / filename
            if file_path.suffix.lower() in SUPPORTED_EXTENSIONS:
                rel_path = file_path.relative_to(root_dir).as_posix()
                collected.append((file_path, rel_path))
    collected.sort(key=lambda pair: pair[1])
    return collected


def scan_target(
    target: Union[str, os.PathLike[str], bytes, bytearray, io.BytesIO],
    project_name: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Scan a local extracted directory path or a zip file bytes object for quantum-vulnerable cryptography.

    Returns a dictionary containing:
      - project_name: str
      - total_files_scanned: int
      - risk_score: int (5 to 100; 100 = completely safe)
      - risk_level: "CRITICAL" | "HIGH" | "MODERATE" | "LOW"
      - findings: List[Dict[str, Any]]
    """
    if isinstance(target, (bytes, bytearray, io.BytesIO)):
        raw_bytes = target.getvalue() if isinstance(target, io.BytesIO) else bytes(target)
        resolved_project_name = project_name or "uploaded_archive"
        with tempfile.TemporaryDirectory(prefix="pqc_guard_") as tmp_dir:
            extract_root = Path(tmp_dir)
            _safe_extract_zip(raw_bytes, extract_root)
            # If zip contains a single top-level directory, unwrap for cleaner relative paths
            entries = [p for p in extract_root.iterdir() if not p.name.startswith("__MACOSX")]
            scan_root = entries[0] if (len(entries) == 1 and entries[0].is_dir()) else extract_root
            if project_name is None and len(entries) == 1 and entries[0].is_dir():
                resolved_project_name = entries[0].name
            return _scan_directory(scan_root, resolved_project_name)

    if isinstance(target, (str, os.PathLike)):
        dir_path = Path(target)
        if not dir_path.exists() or not dir_path.is_dir():
            raise FileNotFoundError(f"Target directory does not exist: {dir_path}")
        resolved_project_name = project_name or dir_path.resolve().name
        return _scan_directory(dir_path.resolve(), resolved_project_name)

    raise TypeError("target must be a local directory path or zip file bytes/BytesIO.")


def _scan_directory(scan_root: Path, project_name: str) -> Dict[str, Any]:
    """Execute scanning across all supported source files in scan_root."""
    files = _collect_supported_files(scan_root)
    all_findings: List[Dict[str, Any]] = []

    for file_path, rel_path in files:
        try:
            content = file_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        if file_path.suffix.lower() == ".py":
            file_findings = _scan_python_ast(content, rel_path)
        else:
            file_findings = _scan_with_regex(content, rel_path)

        all_findings.extend(file_findings)

    all_findings.sort(key=lambda f: (f["file_path"], f["line_number"], f["algorithm"]))
    risk_score = _compute_risk_score(all_findings)
    risk_level = _compute_risk_level(risk_score, all_findings)

    return {
        "project_name": project_name,
        "total_files_scanned": len(files),
        "risk_score": risk_score,
        "risk_level": risk_level,
        "findings": all_findings,
}
