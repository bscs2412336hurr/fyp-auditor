"""app.py - ChatGPT-style GUI wrapper for scanner.py."""
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

import streamlit as st
import scanner  # Reuses your existing rules, AST check, summary, and HTML builder

st.set_page_config(page_title="FYP Code Auditor", page_icon="🔍", layout="centered")
st.title("🔍 FYP Code Auditor & Viva Generator")
st.caption("Paste a GitHub repo URL or drop a project folder / .zip / code file below.")

# Sidebar toggle so graders can flip --skip-tests on or off
skip_tests = st.sidebar.toggle("Skip test folders & test_*.py", value=True)
st.sidebar.markdown("---")
st.sidebar.info("Supports `.py`, `.js`, `.ts`, `.java`, `.php`, `.cs`, `.sql`, `.zip`, folders, and GitHub URLs.")

if "messages" not in st.session_state:
    st.session_state.messages = [
        {
            "role": "assistant",
            "content": "Drop a **GitHub link**, a **`.zip` project**, or **source files** below and I'll scan them for bugs, security risks, and viva questions.",
            "html": None,
        }
    ]


def clone_github_repo(url: str, dest: Path) -> Path:
    """Shallow-clone a public GitHub repo into a temporary folder."""
    repo_dir = dest / "repo"
    result = subprocess.run(
        ["git", "clone", "--depth", "1", url, str(repo_dir)],
        capture_output=True,
        text=True,
        timeout=120,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "Git clone failed.")
    return repo_dir


def format_report_markdown(findings, summary) -> str:
    """Turn scanner findings into a clean chat message."""
    lines = [
        "### Audit Complete",
        f"- **Files scanned:** {summary['files_scanned']}",
        f"- **Files with issues:** {summary['files_with_issues']}",
        f"- **Total findings:** {summary['total_findings']}",
        "",
    ]
    if not summary["files"]:
        lines.append("✅ No issues matched the current rules.")
        return "\n".join(lines)

    lines.append("#### File Risk Summary (Top 10)")
    lines.append("| Risk | High | Med | Low | Total | File |")
    lines.append("| :--- | ---: | ---: | ---: | ---: | :--- |")
    for row in summary["files"][:10]:
        lines.append(
            f"| **{row['severity']}** | {row['high']} | {row['medium']} | {row['low']} | {row['total']} | `{row['file']}` |"
        )

    lines.append("\n#### Top Findings & Viva Questions")
    for item in findings[:8]:
        lines.append(f"**[{item['severity']}] `{item['file']}:{item['line']}` — {item['title']}**")
        lines.append(f"```python\n{item['code']}\n```")
        lines.append(f"- **Viva Q:** {item['question']}")
        lines.append(f"- **Listen for:** {item['answer']}\n")

    if len(findings) > 8:
        lines.append(f"_Showing 8 of {len(findings)} findings in chat. Download the HTML report below for the full interactive view._")
    return "\n".join(lines)


# Render chat history
for i, msg in enumerate(st.session_state.messages):
    with st.chat_message(msg["role"]):
        st.markdown(msg["content"])
        if msg.get("html"):
            st.download_button(
                "📄 Download Interactive HTML Report",
                data=msg["html"],
                file_name="audit_report.html",
                mime="text/html",
                key=f"dl_{i}",
            )

# ChatGPT-style bottom input supporting text + file/folder uploads
prompt = st.chat_input(
    "Paste a GitHub URL or attach a .zip / code file...",
    accept_file="multiple",
)

if prompt:
    user_text = (prompt.text or "").strip()
    uploaded_files = prompt.files or []

    label = user_text or ""
    if uploaded_files:
        names = ", ".join(f"`{f.name}`" for f in uploaded_files)
        label = (label + "\n\n" if label else "") + f"Uploaded: {names}"

    st.session_state.messages.append({"role": "user", "content": label, "html": None})
    with st.chat_message("user"):
        st.markdown(label)

    with st.chat_message("assistant"):
        with st.spinner("Scanning codebase..."):
            tmp_dir = Path(tempfile.mkdtemp(prefix="fyp_audit_"))
            try:
                target = tmp_dir
                if user_text.startswith(("https://github.com/", "http://github.com/")):
                    target = clone_github_repo(user_text.split()[0], tmp_dir)
                elif uploaded_files:
                    for up in uploaded_files:
                        dest_path = tmp_dir / up.name
                        dest_path.write_bytes(up.getvalue())
                        if dest_path.suffix.lower() == ".zip":
                            with zipfile.ZipFile(dest_path, "r") as zf:
                                zf.extractall(tmp_dir / dest_path.stem)
                            dest_path.unlink()
                else:
                    raise ValueError("Paste a GitHub URL (`https://github.com/...`) or attach a `.zip` / source file.")

                findings, scanned = scanner.scan_target(target, skip_tests=skip_tests)
                summary = scanner.build_summary(findings, scanned)
                reply = format_report_markdown(findings, summary)
                html_report = scanner.build_page(findings, summary)

                st.markdown(reply)
                st.download_button(
                    "📄 Download Interactive HTML Report",
                    data=html_report,
                    file_name="audit_report.html",
                    mime="text/html",
                    key=f"dl_new_{len(st.session_state.messages)}",
                )
                st.session_state.messages.append(
                    {"role": "assistant", "content": reply, "html": html_report}
                )
            except Exception as err:
                err_msg = f"❌ *Scan error:* {err}"
                st.error(err_msg)
                st.session_state.messages.append({"role": "assistant", "content": err_msg, "html": None})
            finally:
                shutil.rmtree(tmp_dir, ignore_errors=True)