# fyp-auditor

Offline, standard-library Python static code auditor and viva question generator.

## Features
- Regex-based checks for hardcoded passwords, API keys/tokens, dangerous execution, debug flags, and SQL injection risk (with secret masking in reports).
- Python AST check for bare `except:` handlers.
- Within-file duplicate line detection with `TINY_LINES` and `MIN_DUPLICATE_LENGTH` filtering.
- `--skip-tests` flag to skip `tests/`, `test/`, `__tests__/`, and `test_*.py`.
- Terminal output plus optional JSON (`--out`) and interactive HTML (`--html`) reports with severity filters and jump links.

## Usage
```bash
python scanner.py sample_bad_code.py --out report.json --html report.html
python scanner.py path\to\repo --skip-tests --out clean.json --html clean.html