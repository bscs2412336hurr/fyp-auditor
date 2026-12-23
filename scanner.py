"""scanner.py - a small rule-based code auditor and viva question generator.

Usage:  python scanner.py [file_or_folder] [--out report.json] [--html report.html] [--skip-tests]
"""
import argparse
import ast
import hashlib
import html
import json
import os
import re
import sys
from pathlib import Path

# ---------- SETTINGS ----------
SKIP_FOLDERS = {".git", "__pycache__", "node_modules", "venv", ".venv", "dist", "build"}
EXTENSIONS = {".py", ".js", ".ts", ".java", ".php", ".cs", ".sql"}
COMMENT_STARTS = ("#", "//", "/*", "*", "--")

# Severity by issue type. Anything not listed here is MEDIUM.
HIGH_TYPES = {"password", "api_key", "dangerous"}
LOW_TYPES = {"duplicate"}

# Lines too small to count as copy-pasted logic (compared without a final ;).
TINY_LINES = {"return", "pass", "break", "continue", "else:", "else {",
              "try:", "try {", "} else {", "<?php", "?>"}
TEST_FOLDERS = {"tests", "test", "__tests__"}
MIN_DUPLICATE_LENGTH = 25

# ---------- PATTERNS ----------
# A password-like name given a non-empty quoted value.
PASSWORD_PATTERNS = [
    re.compile(
        r"""(password|passwd|pwd)\w*['"]?\]?\s*(===|==|=>|=|:)\s*"""
        r"""[rbu]?(['"`])(?!\3).+?\3""",
        re.IGNORECASE,
    ),
]

# A key-like name with a long quoted value, or a well-known key prefix.
API_KEY_PATTERNS = [
    re.compile(
        r"""(api[_-]?key|secret|token)\w*['"]?\]?\s*(===|==|=>|=|:)\s*"""
        r"""[rbu]?(['"`])[^'"`\s]{8,}\3""",
        re.IGNORECASE,
    ),
    re.compile(r"\b(sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{30,}|AKIA[0-9A-Z]{16})"),
]

# (?<![\w.]) stops matches on names like regex.exec() or my_eval().
DANGEROUS_PATTERNS = [
    re.compile(r"(?<![\w.])(eval|exec)\s*\("),
    re.compile(r"\bpickle\.loads?\s*\("),
    re.compile(r"\bshell\s*=\s*True\b"),
]

DEBUG_PATTERNS = [
    # DEBUG or DEBUG_MODE switched on with True/true or 1.
    re.compile(r"""\bDEBUG(_MODE)?['"]?\]?\s*(=>|=|:)\s*(true\b|1(?![\w.]))""", re.IGNORECASE),
    # Express style: app.set('debug', true)
    re.compile(r"""\.set\(\s*['"]debug['"]\s*,\s*true\b""", re.IGNORECASE),
]

# SQL injection needs BOTH SQL words and unsafe string building.
SQL_PATTERN = re.compile(
    r"\b(SELECT\b.*\bFROM|INSERT\s+INTO|UPDATE\b.*\bSET|DELETE\s+FROM|WHERE)\b",
    re.IGNORECASE,
)
UNSAFE_BUILD_PATTERNS = [
    re.compile(r"""['"]\s*\+\s*[A-Za-z_$]"""),     # "..." + name
    re.compile(r"""[\w\]\)]\s*\+\s*['"]"""),       # name + "..."
    re.compile(r"""(\bf|\$@?)(['"]).*\{.+\}.*\2"""),  # Python f"", C# $""
    re.compile(r"`.*\$\{.+\}.*`"),                 # JS template string
    re.compile(r"""['"]\s*%\s*[A-Za-z_(]"""),      # "..." % name
    re.compile(r"""['"]\.format\("""),             # "...".format(name)
]
# PHP joins strings with a dot and can put $variables inside double quotes.
PHP_BUILD_PATTERNS = [
    re.compile(r"""['"]\s*\.\s*\$"""),
    re.compile(r'"[^"]*\$[A-Za-z_{][^"]*"'),
]

# ---------- QUESTION BANK ----------
QUESTION_BANK = {
    "bare_except": {
        "title": "Bare except",
        "question": "If something unexpected fails inside this try block, how would you ever find out what went wrong?",
        "answer": "A bare except also catches KeyboardInterrupt and SystemExit and can hide bugs, so catch specific exceptions and log or re-raise them.",
    },
    "duplicate": {
        "title": "Duplicate line",
        "question": "This logic appears more than once, so what happens if you fix a bug in only one copy?",
        "answer": "The copies drift apart and the bug survives, so repeated logic should move into one reusable function, loop or constant.",
    },
    "password": {
        "title": "Hardcoded password",
        "question": "If I can read your code or Git history, what can I now access, and how would you fix it?",
        "answer": "The password is exposed, so change it, load it from outside the code, and store user passwords as salted hashes.",
    },
    "api_key": {
        "title": "Hardcoded API key or token",
        "question": "If this key was pushed to GitHub, why is deleting the line not enough?",
        "answer": "It stays in Git history, so the key must be revoked and replaced, then loaded from an environment variable or secret store.",
    },
    "dangerous": {
        "title": "Dangerous execution",
        "question": "If an attacker controls the data reaching this line, what can they make your machine do?",
        "answer": "They may run their own code or commands, so use safer options (ast.literal_eval for literals, JSON for data, argument lists with shell=False).",
    },
    "debug": {
        "title": "Debug mode enabled",
        "question": "What could a stranger learn or do if you deployed with debug mode on?",
        "answer": "Detailed errors can leak code and settings (some debuggers even run code), so debug must be off in production.",
    },
    "sql": {
        "title": "SQL injection risk",
        "question": "What input could you type here to change what this query does, and how would you stop it?",
        "answer": "Input like ' OR '1'='1 can become part of the command, and parameterised queries send values separately from the SQL.",
    },
}

# ---------- CHECKING ONE LINE ----------
def matches_any(patterns, text):
    """Return True if at least one pattern is found in the text."""
    for pattern in patterns:
        if pattern.search(text):
            return True
    return False

def is_sql_risk(code, extension):
    """Check for SQL text that has a variable glued into it."""
    if not SQL_PATTERN.search(code):
        return False
    if extension == ".php" and matches_any(PHP_BUILD_PATTERNS, code):
        return True
    return matches_any(UNSAFE_BUILD_PATTERNS, code)

def check_line(code, extension):
    """Return the list of issue types found on one line."""
    kinds = []
    if matches_any(PASSWORD_PATTERNS, code):
        kinds.append("password")
    if matches_any(API_KEY_PATTERNS, code):
        kinds.append("api_key")
    if matches_any(DANGEROUS_PATTERNS, code):
        kinds.append("dangerous")
    if matches_any(DEBUG_PATTERNS, code):
        kinds.append("debug")
    if is_sql_risk(code, extension):
        kinds.append("sql")
    return kinds

def hide_secrets(code, kinds):
    """Mask quoted values so the report does not leak the secret again."""
    if "password" not in kinds and "api_key" not in kinds:
        return code
    # Mask quoted text, allowing for escaped quotes such as \" inside it.
    masked = re.sub(r"""(['"`])(?:\\.|(?!\1).)+\1""", r"\1****\1", code)
    # Also mask recognisable keys that are not inside quotes.
    for pattern in API_KEY_PATTERNS[1:]:
        masked = pattern.sub("****", masked)
    return masked

# ---------- SCANNING ----------
def find_files(target, skip_tests=False):
    """Return the files to scan from a file path or a folder path."""
    if target.is_file():
        if target.suffix.lower() in EXTENSIONS:
            return [target]
        return []

    skip = SKIP_FOLDERS | TEST_FOLDERS if skip_tests else SKIP_FOLDERS
    files = []
    for folder, subfolders, names in os.walk(target):
        # Editing subfolders in place stops os.walk entering skipped ones.
        subfolders[:] = sorted(n for n in subfolders if n.lower() not in skip)
        for name in sorted(names):
            if skip_tests and name.lower().startswith("test_"):
                continue
            path = Path(folder) / name
            if path.suffix.lower() in EXTENSIONS:
                files.append(path)
    return files

def is_trivial(code):
    """True for blank, comment and tiny syntax lines."""
    if code == "" or code.startswith(COMMENT_STARTS):
        return True
    if code.rstrip("; ").lower() in TINY_LINES:
        return True
    # Lines made only of punctuation, such as { } ) or });
    return not any(char.isalnum() for char in code)

def group_lines(lines):
    """Return a dictionary of line text -> line numbers where it appears."""
    positions = {}
    for number, line in enumerate(lines, start=1):
        code = line.strip()
        if not is_trivial(code):
            positions.setdefault(code, []).append(number)
    return positions

def find_duplicates(lines, extension, shown_name):
    """Make one finding for each line that repeats within a file."""
    findings = []
    for code, numbers in group_lines(lines).items():
        if len(numbers) < 2:
            continue
        if len(code) < MIN_DUPLICATE_LENGTH:
            continue
        safe_code = hide_secrets(code, check_line(code, extension))
        finding = make_finding(shown_name, numbers[0], safe_code, "duplicate")
        finding["repeated_on"] = numbers
        listed = ", ".join(str(n) for n in numbers)
        finding["title"] += f" (lines {listed})"
        findings.append(finding)
    return findings

# ---------- AST CHECK (Python files only) ----------
def parse_python(text, shown_name):
    """Return the syntax tree, or None if the file cannot be parsed."""
    try:
        return ast.parse(text)
    except (SyntaxError, ValueError, RecursionError) as error:
        print(f"Warning: AST check skipped for {shown_name}: {error}")
        return None

def bare_except_lines(tree):
    """Return the line numbers of all handlers with no exception type."""
    numbers = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler) and node.type is None:
            numbers.append(node.lineno)
    return sorted(numbers)

def find_bare_excepts(text, shown_name):
    """Make one finding for each bare except in a Python file."""
    tree = parse_python(text, shown_name)
    if tree is None:
        return []

    # Split on newlines only, so numbering matches what ast reports.
    lines = text.split("\n")
    findings = []
    for number in bare_except_lines(tree):
        code = lines[number - 1].strip()
        safe_code = hide_secrets(code, check_line(code, ".py"))
        findings.append(make_finding(shown_name, number, safe_code, "bare_except"))
    return findings

def scan_file(path, shown_name):
    """Check every line of one file and return its findings."""
    text = path.read_text(encoding="utf-8-sig", errors="replace")
    findings = []
    lines = text.splitlines()
    for number, line in enumerate(lines, start=1):
        code = line.strip()
        if code.startswith(COMMENT_STARTS):
            continue
        kinds = check_line(code, path.suffix.lower())
        for kind in kinds:
            findings.append(make_finding(shown_name, number, hide_secrets(code, kinds), kind))
    findings.extend(find_duplicates(lines, path.suffix.lower(), shown_name))
    if path.suffix.lower() == ".py":
        findings.extend(find_bare_excepts(text, shown_name))
    return findings

def severity_of(kind):
    """Return the severity for one issue type."""
    if kind in HIGH_TYPES:
        return "HIGH"
    if kind in LOW_TYPES:
        return "LOW"
    return "MEDIUM"

def make_finding(file_name, number, code, kind):
    """Bundle one issue with its viva question and answer key."""
    finding = {"file": file_name, "line": number, "code": code, "type": kind,
               "severity": severity_of(kind)}
    finding.update(QUESTION_BANK[kind])
    return finding

def scan_target(target, skip_tests=False):
    """Scan all files and return (findings, number of files scanned)."""
    base = target if target.is_dir() else target.parent
    findings = []
    scanned = 0
    for path in find_files(target, skip_tests):
        shown_name = path.relative_to(base).as_posix()
        try:
            findings.extend(scan_file(path, shown_name))
            scanned += 1
        except OSError as error:
            print(f"Warning: could not read {shown_name}: {error}")
    return findings, scanned

# ---------- SUMMARY ----------
def group_by_file(findings):
    """Return a dictionary of file name -> list of its findings."""
    groups = {}
    for item in findings:
        groups.setdefault(item["file"], []).append(item)
    return groups

def summarise_file(file_name, items):
    """Count one file's findings and give it an overall severity."""
    counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for item in items:
        counts[item["severity"]] += 1
    # The first level with any findings becomes the file's severity.
    for level in ("HIGH", "MEDIUM", "LOW"):
        if counts[level] > 0:
            break
    return {"file": file_name, "severity": level, "high": counts["HIGH"],
            "medium": counts["MEDIUM"], "low": counts["LOW"], "total": len(items)}

def risk_order(row):
    """Sort key: most HIGH issues first, then MEDIUM, then LOW."""
    # Minus signs put bigger counts first. The name settles any ties.
    return (-row["high"], -row["medium"], -row["low"], row["file"])

def build_summary(findings, scanned):
    """Build the File Risk Summary, riskiest file first."""
    rows = []
    for file_name, items in group_by_file(findings).items():
        rows.append(summarise_file(file_name, items))
    rows.sort(key=risk_order)
    return {"files_scanned": scanned, "files_with_issues": len(rows),
            "total_findings": len(findings), "files": rows}

# ---------- OUTPUT ----------
def print_summary(summary):
    """Print one table row for each file that has issues."""
    print("=" * 60)
    print("FILE RISK SUMMARY")
    print("=" * 60)
    if not summary["files"]:
        print("No issues matched these rules.")
        return
    print(f"{'RISK':<8}{'HIGH':>5}{'MED':>5}{'LOW':>5}{'TOTAL':>7}  FILE")
    for row in summary["files"]:
        print(f"{row['severity']:<8}{row['high']:>5}{row['medium']:>5}{row['low']:>5}"
              f"{row['total']:>7}  {row['file']}")

# ---------- DETAILS ----------
def print_report(findings, scanned):
    """Print the findings in the terminal."""
    print("\n" + "=" * 60)
    print("DETAILED FINDINGS")
    print("=" * 60)
    for count, item in enumerate(findings, start=1):
        print(f"\n[{count}] {item['file']}:{item['line']}  [{item['severity']}] {item['title']}")
        print(f"    Code:       {item['code']}")
        print(f"    Viva Q:     {item['question']}")
        print(f"    Listen for: {item['answer']}")
    print("\n" + "-" * 60)
    print(f"Files scanned: {scanned}   Issues found: {len(findings)}")

def save_json(out_path, findings, summary):
    """Write the same results to a JSON file."""
    report = {"summary": summary, "findings": findings}
    try:
        with open(out_path, "w", encoding="utf-8") as handle:
            json.dump(report, handle, indent=2)
    except OSError as error:
        sys.exit(f"Error: could not save the report: {error}")
    print(f"JSON report saved to {out_path}")

# ---------- HTML REPORT ----------
PAGE_STYLE = """
body { font-family: system-ui, sans-serif; background: #f3f5f8; color: #182230;
       max-width: 60rem; margin: 0 auto; padding: 1.5rem; line-height: 1.5; }
.cards { display: flex; flex-wrap: wrap; gap: .75rem; }
.card { flex: 1 1 8rem; background: white; border: 1px solid #d5dbe3;
        border-radius: .4rem; padding: .75rem 1rem; }
.card strong { display: block; font-size: 1.8rem; }
.scroll { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; background: white; }
th, td { border: 1px solid #d5dbe3; padding: .4rem .6rem; text-align: left; }
article { background: white; border: 1px solid #d5dbe3; border-radius: .4rem;
          padding: 0 1rem; margin-bottom: 1rem; overflow-wrap: anywhere; }
pre { background: #182230; color: #f3f5f8; padding: .75rem; white-space: pre-wrap; }
.badge { display: inline-block; padding: 0 .5rem; border-radius: .25rem;
         font-size: .85rem; font-weight: bold; }
.high { background: #a81c1c; color: white; }
.medium { background: #f2b33d; color: #182230; }
.low { background: #cfe0f5; color: #182230; }
.filters { display: flex; flex-wrap: wrap; gap: .5rem; align-items: center; margin-bottom: 1rem; }
button { font: inherit; padding: .3rem .9rem; border: 1px solid #182230;
         border-radius: .3rem; background: white; color: #182230; cursor: pointer; }
button[aria-pressed="true"] { background: #182230; color: white; }
"""

# This script is fixed text: no scanned data is ever placed inside it.
PAGE_SCRIPT = """
const cards = document.querySelectorAll("article");
const buttons = document.querySelectorAll("button[data-filter]");
const statusLabel = document.getElementById("status");

// Show the cards of one severity and hide the others.
function applyFilter(level) {
  let visible = 0;
  cards.forEach(function (card) {
    card.hidden = level !== "All" && card.dataset.severity !== level;
    if (!card.hidden) { visible += 1; }
  });
  buttons.forEach(function (button) {
    button.setAttribute("aria-pressed", String(button.dataset.filter === level));
  });
  statusLabel.textContent = "Showing " + visible + " of " + cards.length + " findings";
}

buttons.forEach(function (button) {
  button.addEventListener("click", function () { applyFilter(button.dataset.filter); });
});

// Reset before the browser jumps, so the target card is visible.
document.querySelectorAll("a[data-jump]").forEach(function (link) {
  link.addEventListener("click", function () { applyFilter("All"); });
});

applyFilter("All");
"""

def safe(value):
    """Escape any value so the browser shows it as text, not as HTML."""
    return html.escape(str(value))

def file_anchor(name):
    """Turn a file name into a safe, unique id for jump links."""
    readable = re.sub(r"[^A-Za-z0-9]+", "-", name).strip("-")
    # The short hash keeps names like a-b.py and a_b.py different.
    digest = hashlib.sha256(name.encode("utf-8", errors="replace")).hexdigest()[:8]
    return f"file-{readable}-{digest}"

def badge(severity):
    """Return a coloured severity label."""
    return f'<span class="badge {safe(severity.lower())}">{safe(severity)}</span>'

def count_severity(findings, level):
    """Count the findings that have one severity level."""
    count = 0
    for item in findings:
        if item["severity"] == level:
            count += 1
    return count

def html_cards(findings, summary):
    """Build the number cards at the top of the page."""
    values = [
        ("Files scanned", summary["files_scanned"]),
        ("Files with issues", summary["files_with_issues"]),
        ("Total findings", summary["total_findings"]),
    ]
    for level in ("HIGH", "MEDIUM", "LOW"):
        values.append((f"{level} findings", count_severity(findings, level)))

    parts = ['<div class="cards">']
    for label, number in values:
        parts.append(f'<div class="card"><strong>{safe(number)}</strong>{safe(label)}</div>')
    parts.append("</div>")
    return "\n".join(parts)

def html_row(row):
    """Build one row of the summary table."""
    cells = [badge(row["severity"])]
    for key in ("high", "medium", "low", "total"):
        cells.append(safe(row[key]))
    link = safe("#" + file_anchor(row["file"]))
    cells.append(f'<a href="{link}" data-jump>{safe(row["file"])}</a>')
    return "<tr><td>" + "</td><td>".join(cells) + "</td></tr>"

def html_table(summary):
    """Build the File Risk Summary, already sorted by build_summary()."""
    if not summary["files"]:
        return "<p>No issues matched these rules. This does not prove the code is safe.</p>"
    parts = ['<div class="scroll"><table>',
             "<tr><th>Risk</th><th>High</th><th>Medium</th>"
             "<th>Low</th><th>Total</th><th>File</th></tr>"]
    for row in summary["files"]:
        parts.append(html_row(row))
    parts.append("</table></div>")
    return "\n".join(parts)

def html_filters():
    """Build the severity buttons and the visible-card label."""
    parts = ['<div class="filters">']
    for level in ("All", "HIGH", "MEDIUM", "LOW"):
        parts.append(f'<button type="button" data-filter="{safe(level)}">{safe(level)}</button>')
    parts.append('<span id="status" role="status"></span>')
    parts.append("</div>")
    return "\n".join(parts)

def article_tag(item, is_first):
    """Build the opening tag; a file's first card also gets the id."""
    anchor = file_anchor(item["file"])
    attributes = (f'data-file="{safe(anchor)}" '
                  f'data-severity="{safe(item["severity"])}"')
    if is_first:
        attributes = f'id="{safe(anchor)}" ' + attributes
    return f"<article {attributes}>"

def html_finding(item, is_first):
    """Build the card for one finding."""
    parts = [
        article_tag(item, is_first),
        f"<h3>{badge(item['severity'])} {safe(item['title'])}</h3>",
        f"<p>{safe(item['file'])}, line {safe(item['line'])}</p>",
        f"<pre><code>{safe(item['code'])}</code></pre>",
    ]
    # Only duplicate findings have this key.
    if "repeated_on" in item:
        numbers = ", ".join(str(n) for n in item["repeated_on"])
        parts.append(f"<p>Repeated on lines: {safe(numbers)}</p>")
    parts.append(f"<p><b>Viva question:</b> {safe(item['question'])}</p>")
    parts.append(f"<p><b>Expected answer:</b> {safe(item['answer'])}</p>")
    parts.append("</article>")
    return "\n".join(parts)

def html_findings(findings):
    """Build every card, noting the first card of each file."""
    cards = []
    seen_files = set()
    for item in findings:
        cards.append(html_finding(item, item["file"] not in seen_files))
        seen_files.add(item["file"])
    return cards

def build_page(findings, summary):
    """Join all the sections into one complete HTML document."""
    parts = [
        "<!DOCTYPE html>",
        '<html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>Code Audit Report</title><style>{PAGE_STYLE}</style></head><body>",
        "<h1>Code Audit Report</h1>",
        html_cards(findings, summary),
        "<h2>File Risk Summary</h2>",
        html_table(summary),
        html_filters(),
        "<h2>Detailed findings</h2>",
    ]
    parts.extend(html_findings(findings))
    parts.append(f"<script>{PAGE_SCRIPT}</script></body></html>")
    return "\n".join(parts)

def save_html(out_path, findings, summary):
    """Write the self-contained HTML report."""
    try:
        with open(out_path, "w", encoding="utf-8", errors="replace") as handle:
            handle.write(build_page(findings, summary))
    except OSError as error:
        sys.exit(f"Error: could not save the report: {error}")
    print(f"HTML report saved to {out_path}")

# ---------- MAIN ----------
def read_arguments():
    """Read the command-line options."""
    default_target = Path(__file__).parent / "sample_bad_code.py"
    parser = argparse.ArgumentParser(description="Rule-based code auditor")
    parser.add_argument("target", nargs="?", type=Path, default=default_target,
                        help="file or folder to scan")
    parser.add_argument("--out", type=Path, help="also save a JSON report here")
    parser.add_argument("--html", type=Path, help="also save an HTML report here")
    parser.add_argument("--skip-tests", action="store_true",
                        help="skip test folders and test_*.py files")
    return parser.parse_args()

def main():
    args = read_arguments()
    if not args.target.exists():
        sys.exit(f"Error: could not find {args.target}")

    findings, scanned = scan_target(args.target.resolve(), args.skip_tests)
    summary = build_summary(findings, scanned)
    print_summary(summary)
    print_report(findings, scanned)
    if args.out:
        save_json(args.out, findings, summary)
    if args.html:
        save_html(args.html, findings, summary)

if __name__ == "__main__":
    main()