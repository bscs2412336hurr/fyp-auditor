"""app.py - Gemini-style GUI wrapper for scanner.py with Tested Chats, Archive, and Delete."""
import shutil
import subprocess
import tempfile
import uuid
import zipfile
from datetime import datetime
from pathlib import Path

import streamlit as st
import scanner
import report_audit  # Deterministic Report vs. Code claim checker  # Reuses your existing rules, AST check, summary, and HTML builder

st.set_page_config(
    page_title="FYP Code Auditor",
    page_icon="🔍",
    layout="wide",
    initial_sidebar_state="expanded",
)

# --- Serendale-inspired dark radial theme ---
st.markdown(
    """
    <style>
    .stApp {
        background:
            radial-gradient(ellipse 75% 45% at 50% 100%, rgba(124, 58, 237, 0.34), rgba(59, 130, 246, 0.14) 48%, transparent 75%),
            radial-gradient(circle at 18% 88%, rgba(217, 70, 239, 0.18), transparent 35%),
            radial-gradient(circle at 82% 88%, rgba(99, 102, 241, 0.22), transparent 38%),
            #050508;
        color: #f5f5f7;
    }
    [data-testid="stSidebar"] {
        background: rgba(10, 10, 16, 0.92);
        border-right: 1px solid rgba(168, 85, 247, 0.18);
    }
    [data-testid="stBottom"] > div {
        background: transparent;
    }
    .block-container {
        padding-top: 2.2rem;
        max-width: 940px;
        position: relative;
        z-index: 1;
    }
    .hero-wrap {
        text-align: center;
        padding: 4.5rem 1rem 2rem 1rem;
    }
    .hero-title {
        font-size: 2.6rem;
        font-weight: 700;
        letter-spacing: -0.02em;
        background: linear-gradient(90deg, #e879f9 0%, #a855f7 48%, #60a5fa 100%);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        margin-bottom: 0.6rem;
    }
    .hero-sub {
        color: #b8b8c7;
        font-size: 1.04rem;
        max-width: 640px;
        margin: 0 auto;
        line-height: 1.6;
    }
    div[data-testid="stSidebar"] button[kind="primary"] {
        background: linear-gradient(90deg, #9333ea 0%, #4f46e5 100%) !important;
        border: 1px solid rgba(192, 132, 252, 0.45) !important;
        color: #ffffff !important;
    }
    div[data-testid="stSidebar"] button {
        text-align: left;
        border-radius: 12px !important;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


def new_chat_obj(title: str = "New Audit") -> dict:
    return {
        "id": str(uuid.uuid4())[:8],
        "title": title,
        "created_at": datetime.now().strftime("%b %d, %H:%M"),
        "archived": False,
        "messages": [],
    }


def init_state():
    if "chats" not in st.session_state:
        first = new_chat_obj("New Audit")
        st.session_state.chats = {first["id"]: first}
        st.session_state.active_chat_id = first["id"]
    if "show_archived" not in st.session_state:
        st.session_state.show_archived = False


def get_active_chat() -> dict:
    cid = st.session_state.active_chat_id
    if cid not in st.session_state.chats or st.session_state.chats[cid]["archived"]:
        active = [c for c in st.session_state.chats.values() if not c["archived"]]
        if active:
            st.session_state.active_chat_id = active[0]["id"]
        else:
            fresh = new_chat_obj("New Audit")
            st.session_state.chats[fresh["id"]] = fresh
            st.session_state.active_chat_id = fresh["id"]
    return st.session_state.chats[st.session_state.active_chat_id]


def clone_github_repo(url: str, dest: Path) -> Path:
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


def format_report_markdown(findings, summary, source_label: str) -> str:
    lines = [
        f"### Audit Complete — `{source_label}`",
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
        lines.append(
            f"_Showing 8 of {len(findings)} findings in chat. Download the HTML report below for the full interactive view._"
        )
    return "\n".join(lines)


def derive_title(text: str, files) -> str:
    if text.startswith(("https://github.com/", "http://github.com/")):
        parts = text.rstrip("/").split("/")
        return f"{parts[-2]}/{parts[-1]}" if len(parts) >= 2 else text[:24]
    if files:
        return files[0].name[:24]
    return (text[:24] + "…") if len(text) > 24 else (text or "Audit")


REPORT_SECTIONS = (
    ("Abstract / Introduction", r"(?im)^#+\s*(abstract|introduction)\b|\babstract\b"),
    ("System Architecture", r"(?im)^#+\s*(system\s+)?architecture\b|\barchitecture\b"),
    ("Implementation", r"(?im)^#+\s*(implementation|methodology)\b|\bimplementation\b"),
    ("Testing / Evaluation", r"(?im)^#+\s*(testing|evaluation|results)\b|\btest(ing|s)?\b"),
    ("Limitations / Security", r"(?im)^#+\s*(limitations?|security|risks?)\b|\blimitations?\b"),
    ("Deployment", r"(?im)^#+\s*(deployment|setup)\b|\bdeployment\b"),
)


def _missing_report_sections(report_path: Path) -> list[str]:
    text, mode = report_audit.extract_report_text(report_path)
    if not text or mode.endswith("_error") or mode == "unsupported_format":
        return []
    return [label for label, pattern in REPORT_SECTIONS if not re.search(pattern, text)]


def run_audit(chat: dict, user_text: str, uploaded_files, skip_tests: bool):
    try:
        uploaded_files = list(uploaded_files or [])
        if uploaded_files:
            names = ", ".join(f"`{f.name}`" for f in uploaded_files)
            chat["title"] = derive_title(user_text, uploaded_files)
            user_content = f"{user_text}\n\n*Attached:* {names}" if user_text else f"*Attached:* {names}"
        else:
            chat["title"] = derive_title(user_text, [])
            user_content = user_text

        chat["messages"].append({"role": "user", "content": user_content, "html": None})
        with st.chat_message("user"):
            st.markdown(user_content)

        with st.chat_message("assistant"):
            with st.spinner("Auditing codebase..."):
                tmp_dir = Path(tempfile.mkdtemp(prefix="fyp_audit_"))
                target = tmp_dir
                source_label = "upload"
                report_path = None
                report_exts = {".md", ".txt", ".rst", ".docx", ".pdf"}

                if user_text.startswith(("https://github.com/", "http://github.com/")):
                    url = user_text.split()[0]
                    source_label = url.rstrip("/").split("/")[-1]
                    target = clone_github_repo(url, tmp_dir)
                    for up in uploaded_files:
                        if Path(up.name).suffix.lower() in report_exts:
                            rp = tmp_dir / up.name
                            rp.write_bytes(up.getvalue())
                            report_path = rp
                elif uploaded_files:
                    code_files = []
                    for up in uploaded_files:
                        dest_path = tmp_dir / up.name
                        dest_path.write_bytes(up.getvalue())
                        if dest_path.suffix.lower() == ".zip":
                            extract_dir = tmp_dir / dest_path.stem
                            with zipfile.ZipFile(dest_path, "r") as zf:
                                zf.extractall(extract_dir)
                            dest_path.unlink()
                            code_files.append(extract_dir)
                        elif dest_path.suffix.lower() in report_exts:
                            report_path = dest_path
                        else:
                            code_files.append(dest_path)
                    source_label = code_files[0].name if code_files else uploaded_files[0].name
                    if len(code_files) == 1 and code_files[0].is_dir():
                        target = code_files[0]
                else:
                    raise ValueError(
                        "Paste a GitHub URL (`https://github.com/...`) or attach a `.zip` / source file."
                    )

                findings, scanned = scanner.scan_target(target, skip_tests=skip_tests)
                summary = scanner.build_summary(findings, scanned)
                reply = format_report_markdown(findings, summary, source_label)

                if report_path and report_path.exists():
                    ra = report_audit.audit_report_against_code(report_path, target)
                    missing_sections = _missing_report_sections(report_path)
                    extra = [f"\n\n#### Report vs. Code Check (`{ra['report_file']}`)"]
                    if ra.get("warning"):
                        extra.append(f"- ⚠️ {ra['warning']}")
                    else:
                        extra.append(f"- **Claims detected:** {', '.join(ra['matched_claims']) or 'None'}")
                        extra.append(f"- **Mismatches found:** {len(ra['mismatches'])}")
                        if ra.get("evidence"):
                            extra.append("- **Verified evidence:**")
                            for ev in ra["evidence"]:
                                extra.append(
                                    f"  - **{ev['claim']}:** `{ev['file']}:{ev['line']}` (`{ev['match']}`)"
                                )
                        for m in ra["mismatches"]:
                            extra.append(f"  - **{m['claim']}:** {m['reason']}")
                        if missing_sections:
                            extra.append(
                                f"- **Missing report sections:** {', '.join(missing_sections)}"
                            )
                        for v in ra["viva_questions"]:
                            extra.append(f"  - *Viva Q:* {v['question']} (Listen for: {v['answer']})")
                    reply += "\n".join(extra)

                html_report = scanner.build_page(findings, summary)

            st.markdown(reply)
            st.download_button(
                "📄 Download Interactive HTML Report",
                data=html_report,
                file_name=f"{source_label}_audit_report.html",
                mime="text/html",
                key=f"dl_{chat['id']}_{len(chat['messages'])}",
            )
            chat["messages"].append(
                {"role": "assistant", "content": reply, "html": html_report}
            )
    except Exception as err:
        err_msg = f"❌ *Scan error:* {err}"
        st.error(err_msg)
        chat["messages"].append(
            {"role": "assistant", "content": err_msg, "html": None}
        )
    finally:
        if "tmp_dir" in locals() and tmp_dir.exists():
            shutil.rmtree(tmp_dir, ignore_errors=True)

# --- App Boot ---
init_state()
active_chat = get_active_chat()

# --- Sidebar: Tested Chats + Archive + Delete ---
with st.sidebar:
    st.markdown("### 🔍 FYP Code Auditor")
    if st.button("＋ New Audit", use_container_width=True, type="primary"):
        fresh = new_chat_obj("New Audit")
        st.session_state.chats[fresh["id"]] = fresh
        st.session_state.active_chat_id = fresh["id"]
        st.rerun()

    skip_tests = st.toggle("Skip test folders & test_*.py", value=True)
    st.divider()

    st.markdown("##### Tested Chats")
    active_list = [c for c in st.session_state.chats.values() if not c["archived"]]
    for c in reversed(active_list):
        is_current = c["id"] == st.session_state.active_chat_id
        col_title, col_menu = st.columns([5, 1])
        with col_title:
            btn_label = f"● {c['title']}" if is_current else c["title"]
            if st.button(btn_label, key=f"open_{c['id']}", use_container_width=True):
                st.session_state.active_chat_id = c["id"]
                st.rerun()
        with col_menu:
            with st.popover("⋮"):
                new_name = st.text_input("Rename", value=c["title"], key=f"ren_{c['id']}")
                if st.button("Save name", key=f"save_{c['id']}", use_container_width=True):
                    c["title"] = new_name.strip() or c["title"]
                    st.rerun()
                if st.button("Archive", key=f"arch_{c['id']}", use_container_width=True):
                    c["archived"] = True
                    st.rerun()
                if st.button("Delete", key=f"del_{c['id']}", use_container_width=True):
                    del st.session_state.chats[c["id"]]
                    st.rerun()

    archived_list = [c for c in st.session_state.chats.values() if c["archived"]]
    if archived_list:
        st.divider()
        with st.expander(f"Archived ({len(archived_list)})", expanded=st.session_state.show_archived):
            for c in reversed(archived_list):
                st.caption(f"{c['title']} • {c['created_at']}")
                a1, a2 = st.columns(2)
                with a1:
                    if st.button("Restore", key=f"res_{c['id']}", use_container_width=True):
                        c["archived"] = False
                        st.session_state.active_chat_id = c["id"]
                        st.rerun()
                with a2:
                    if st.button("Delete", key=f"perm_del_{c['id']}", use_container_width=True):
                        del st.session_state.chats[c["id"]]
                        st.rerun()

    st.divider()
    st.caption("Supports `.py`, `.js`, `.ts`, `.java`, `.php`, `.cs`, `.sql`, `.zip`, `.md`, `.txt`, `.docx`, `.pdf`, and public GitHub URLs.")

# --- Main Area: Entry Page OR Active Chat ---
if not active_chat["messages"]:
    st.markdown(
        """
        <div class="hero-wrap">
            <div class="hero-title">Ready to audit a codebase?</div>
            <div class="hero-sub">Drop a public GitHub repo URL, a .zip project, or source files below to detect bugs, security risks, and generate viva questions.</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
else:
    for i, msg in enumerate(active_chat["messages"]):
        with st.chat_message(msg["role"]):
            st.markdown(msg["content"])
            if msg.get("html"):
                st.download_button(
                    "📄 Download Interactive HTML Report",
                    data=msg["html"],
                    file_name=f"{active_chat['title'].replace('/', '_')}_report.html",
                    mime="text/html",
                    key=f"dl_hist_{active_chat['id']}_{i}",
                )

# Pinned bottom chat input (stays in the same chat until + New Audit is clicked)
prompt = st.chat_input(
    "Paste a GitHub URL or attach a zip, code, or report (.md/.txt/.docx/.pdf)...",
    accept_file="multiple",
)

if prompt:
    run_audit(
        active_chat,
        (prompt.text or "").strip(),
        prompt.files or [],
        skip_tests,
    )
    st.rerun()