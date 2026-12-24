"""report_audit.py - Deterministic Report vs. Code cross-checker (no LLM required)."""
from __future__ import annotations

import re
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

CLAIM_RULES: list[dict[str, Any]] = [
    {
        "id": "JWT_AUTH",
        "claim": "JWT / token authentication",
        "report_patterns": [r"\bjwt\b", r"\bjson web token\b", r"\bbearer token\b", r"\boauth2?\b"],
        "code_patterns": [
            r"\bimport\s+jwt\b",
            r"\bfrom\s+jwt\b",
            r"\bpyjwt\b",
            r"\bjsonwebtoken\b",
            r"\bflask_jwt_extended\b",
            r"\bjwt\.decode\b",
            r"\bjwt\.encode\b",
            r"\boauth2\b",
        ],
        "question": "Your report mentions JWT/token auth—which module verifies signatures, expiration, and refresh tokens?",
        "answer": "Point to token decoding/verification middleware and confirm error handling on expired/invalid tokens.",
    },
    {
        "id": "POSTGRES_DB",
        "claim": "PostgreSQL database usage",
        "report_patterns": [r"\bpostgres(?:ql)?\b", r"\bpsycopg2?\b", r"\basyncpg\b"],
        "code_patterns": [
            r"\bpsycopg2?\b",
            r"\basyncpg\b",
            r"\bpostgresql://",
            r"\bpostgres://",
            r"\bcreate_engine\(",
        ],
        "question": "Your report cites PostgreSQL—where are connection pooling, transactions, and rollbacks handled?",
        "answer": "Identify the DB pool/session layer and explain rollback behavior on failed writes.",
    },
    {
        "id": "DOCKER_DEPLOY",
        "claim": "Docker / containerized deployment",
        "report_patterns": [r"\bdocker\b", r"\bcontainer(?:ized|ization)?\b", r"\bdocker-compose\b"],
        "code_files": {"dockerfile", "docker-compose.yml", "docker-compose.yaml"},
        "code_patterns": [r"(?m)^\s*FROM\s+\w+", r"(?m)^\s*services:\s*$"],
        "question": "Your report describes containerized deployment—how are secrets and non-root users configured?",
        "answer": "Show Dockerfile/compose setup, env injection, and privilege boundaries.",
    },
    {
        "id": "UNIT_TESTS",
        "claim": "Automated unit/integration tests",
        "report_patterns": [r"\bunit test(?:s|ing)?\b", r"\bpytest\b", r"\bjest\b", r"\bjunit\b", r"\btest coverage\b"],
        "code_files_prefix": ("test_", "spec_"),
        "code_files_suffix": ("_test.py", ".test.js", ".spec.js", ".test.ts", ".spec.ts"),
        "code_patterns": [r"(?m)^\s*def\s+test_\w+\(", r"\bdescribe\s*\(", r"\bit\s*\(", r"@Test\b"],
        "question": "Your report claims test coverage—which critical failure paths are actually asserted?",
        "answer": "Name concrete test files and explain what edge cases are still untested.",
    },
    {
        "id": "RATE_LIMIT",
        "claim": "Rate limiting / abuse protection",
        "report_patterns": [r"\brate limit(?:ing|er)?\b", r"\bthrottl(?:e|ing)\b", r"\bbrute.?force\b"],
        "code_patterns": [r"\bflask_limiter\b", r"\bslowapi\b", r"\brate_limit\b", r"\blimiter\.", r"\b429\b"],
        "question": "Your report claims rate limiting—is it enforced per IP, per user, or only at a reverse proxy?",
        "answer": "Locate enforcement logic and note bypass risks (e.g., spoofed headers behind proxies).",
    },
    {
        "id": "WEBSOCKETS",
        "claim": "Real-time WebSockets / streaming",
        "report_patterns": [r"\bwebsocket(?:s)?\b", r"\bsocket\.io\b", r"\breal-?time\b"],
        "code_patterns": [r"\bwebsocket\b", r"\bsocket\.io\b", r"\bflask_socketio\b", r"\bws://", r"\bwss://"],
        "question": "Your report claims real-time communication—how do you handle reconnects, auth, and backpressure?",
        "answer": "Show socket lifecycle handlers and explain dropped-connection recovery.",
    },
]


def extract_report_text(path: Path) -> tuple[str, str]:
    suffix = path.suffix.lower()
    if suffix in {".md", ".txt", ".rst"}:
        return path.read_text(encoding="utf-8", errors="replace"), "text"

    if suffix == ".docx":
        try:
            with zipfile.ZipFile(path) as zf:
                xml_bytes = zf.read("word/document.xml")
            root = ET.fromstring(xml_bytes)
            ns = {"w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main"}
            paras = ["".join(p.itertext()) for p in root.findall(".//w:p", ns)]
            return "\n".join(t.strip() for t in paras if t.strip()), "docx"
        except Exception as exc:
            return "", f"docx_error:{exc}"

    if suffix == ".pdf":
        try:
            raw = path.read_bytes()
            chunks = re.findall(rb"\(([^()]{4,200})\)", raw)
            text = " ".join(c.decode("latin-1", errors="ignore") for c in chunks)
            cleaned = re.sub(r"\s+", " ", text).strip()
            if len(cleaned) >= 40:
                return cleaned, "pdf_fallback"
            return "", "pdf_unreadable_or_scanned"
        except Exception as exc:
            return "", f"pdf_error:{exc}"

    return "", "unsupported_format"


def _collect_code_files(root: Path, max_files: int = 400, max_bytes: int = 2_000_000) -> list[tuple[str, str]]:
    skip_dirs = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
    exts = {
        ".py", ".js", ".ts", ".tsx", ".jsx", ".java", ".php", ".cs",
        ".sql", ".yml", ".yaml", ".json", ".toml",
    }
    files: list[tuple[str, str]] = []
    used = 0

    for p in root.rglob("*"):
        if not p.is_file() or (set(p.parts) & skip_dirs):
            continue
        rel = p.relative_to(root).as_posix()
        lower_name = p.name.lower()
        if p.suffix.lower() not in exts and lower_name not in {"dockerfile"}:
            continue
        if len(files) >= max_files:
            break
        try:
            data = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        snippet = data[:12000]
        used += len(snippet)
        files.append((rel, snippet))
        if used >= max_bytes:
            break

    return files


def _find_evidence(rule: dict[str, Any], files: list[tuple[str, str]]) -> list[dict[str, Any]]:
    evidence: list[dict[str, Any]] = []
    target_files = {f.lower() for f in rule.get("code_files", set())}
    prefixes = tuple(p.lower() for p in rule.get("code_files_prefix", ()))
    suffixes = tuple(s.lower() for s in rule.get("code_files_suffix", ()))
    patterns = [re.compile(pat, re.I) for pat in rule.get("code_patterns", [])]

    for rel, content in files:
        base = Path(rel).name.lower()
        if base in target_files or base.startswith(prefixes) or base.endswith(suffixes):
            evidence.append({"file": rel, "line": 1, "match": base})
            if len(evidence) >= 3:
                return evidence

        for line_no, line in enumerate(content.splitlines(), 1):
            if any(rx.search(line) for rx in patterns):
                evidence.append({"file": rel, "line": line_no, "match": line.strip()[:120]})
                if len(evidence) >= 3:
                    return evidence

    return evidence


def audit_report_against_code(report_path: Path, code_root: Path) -> dict[str, Any]:
    text, mode = extract_report_text(report_path)
    if not text:
        return {
            "report_file": report_path.name,
            "mode": mode,
            "matched_claims": [],
            "evidence": [],
            "mismatches": [],
            "viva_questions": [],
            "warning": f"Could not extract text from `{report_path.name}` ({mode}). Upload `.md`/`.txt` or export DOCX as text.",
        }

    files = _collect_code_files(code_root)
    matched: list[str] = []
    evidence: list[dict[str, Any]] = []
    mismatches: list[dict[str, str]] = []
    viva: list[dict[str, str]] = []

    for rule in CLAIM_RULES:
        claimed = any(re.search(pat, text, re.I) for pat in rule["report_patterns"])
        if not claimed:
            continue
        matched.append(rule["claim"])

        hits = _find_evidence(rule, files)
        if hits:
            for hit in hits:
                evidence.append({"claim": rule["claim"], **hit})
        else:
            mismatches.append(
                {
                    "id": rule["id"],
                    "claim": rule["claim"],
                    "reason": "Claimed in report, but no matching files/imports/symbols found in scanned code.",
                }
            )
            viva.append({"question": rule["question"], "answer": rule["answer"]})

    return {
        "report_file": report_path.name,
        "mode": mode,
        "matched_claims": matched,
        "evidence": evidence,
        "mismatches": mismatches,
        "viva_questions": viva,
        "warning": None,
    }