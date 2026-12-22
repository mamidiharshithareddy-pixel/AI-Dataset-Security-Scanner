"""Streamlit browser interface for the scanner."""
import json
import tempfile
from pathlib import Path
import streamlit as st
from scanner.scanner import load_dataset, scan_dataset, auto_clean
from scanner.report import write_pdf

st.set_page_config(page_title="AI Dataset Security Scanner", page_icon="🛡️", layout="wide")
st.title("🛡️ Website AI Dataset Security Scanner")
st.caption("Rule-based screening for privacy, prompt-poisoning indicators and dataset quality.")
st.warning("Educational prototype only. Do not upload real personal data, credentials or confidential datasets.")

uploaded = st.file_uploader("Upload a dataset", type=["csv", "json", "jsonl", "txt"])
if uploaded:
    suffix = Path(uploaded.name).suffix.lower()
    with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as temp:
        temp.write(uploaded.getvalue())
        temp_path = temp.name
    try:
        rows = load_dataset(temp_path)
        st.write(f"Loaded **{len(rows)}** records from `{uploaded.name}`.")
        if st.button("Scan dataset", type="primary"):
            scan = scan_dataset(rows)
            cleaned, clean_stats = auto_clean(scan["results"])
            st.session_state["scan"] = scan
            st.session_state["cleaned"] = cleaned
            st.session_state["clean_stats"] = clean_stats
            st.session_state["input_name"] = uploaded.name
    except Exception as exc:
        st.error(f"Could not read this file: {exc}")

if "scan" in st.session_state:
    scan = st.session_state["scan"]
    counts = scan["counts"]
    st.subheader("Scan result")
    st.metric("Verdict", scan["verdict"])
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Records", counts["total"])
    c2.metric("PII findings", counts["pii"])
    c3.metric("Poisoning findings", counts["poison"])
    c4.metric("Average quality", f"{scan['avg_quality']}/100")
    st.write("### Finding counts")
    st.json(counts)
    flagged = [r for r in scan["results"] if r["issues"]]
    if flagged:
        st.write("### Flagged records")
        st.dataframe([{"ID": r["id"], "Score": r["quality_score"],
                       "Issues": "; ".join(i["description"] for i in r["issues"])}
                      for r in flagged], use_container_width=True)
    else:
        st.success("No rule-based findings were detected.")
    cleaned = st.session_state["cleaned"]
    clean_stats = st.session_state["clean_stats"]
    st.write("### Auto-clean summary")
    st.write(clean_stats)
    report_json = json.dumps(scan, indent=2, ensure_ascii=False).encode("utf-8")
    cleaned_jsonl = "".join(json.dumps(x, ensure_ascii=False) + "\n" for x in cleaned).encode("utf-8")
    with tempfile.NamedTemporaryFile(delete=False, suffix=".pdf") as pdf_file:
        pdf_path = pdf_file.name
    write_pdf(pdf_path, scan, clean_stats, st.session_state.get("input_name", "Uploaded dataset"))
    pdf_bytes = Path(pdf_path).read_bytes()
    b1, b2, b3 = st.columns(3)
    b1.download_button("Download JSON report", report_json, "report.json", "application/json")
    b2.download_button("Download cleaned JSONL", cleaned_jsonl, "cleaned_dataset.jsonl", "application/json")
    b3.download_button("Download PDF report", pdf_bytes, "report.pdf", "application/pdf")
    st.caption("Review and correct flagged records manually before using any dataset for model training.")
