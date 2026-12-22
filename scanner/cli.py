"""Command-line interface."""
import argparse
import json
import os
from .scanner import load_dataset, scan_dataset, auto_clean
from .report import write_pdf

def main():
    parser = argparse.ArgumentParser(description="Website AI Dataset Security Scanner")
    sub = parser.add_subparsers(dest="command", required=True)
    scan_parser = sub.add_parser("scan", help="Scan a dataset")
    scan_parser.add_argument("--input", required=True)
    scan_parser.add_argument("--auto-clean", action="store_true")
    scan_parser.add_argument("--pdf", action="store_true")
    scan_parser.add_argument("--out", default="output")
    approve_parser = sub.add_parser("approve", help="Human approval gate")
    approve_parser.add_argument("--report", default="output/report.json")
    approve_parser.add_argument("--out", default="output")

    args = parser.parse_args()
    os.makedirs(args.out, exist_ok=True)
    if args.command == "scan":
        rows = load_dataset(args.input)
        scan = scan_dataset(rows)
        stats = None
        if args.auto_clean:
            cleaned, stats = auto_clean(scan["results"])
            with open(os.path.join(args.out, "cleaned_dataset.jsonl"), "w", encoding="utf-8") as handle:
                for item in cleaned:
                    handle.write(json.dumps(item, ensure_ascii=False) + "\n")
        with open(os.path.join(args.out, "report.json"), "w", encoding="utf-8") as handle:
            json.dump(scan, handle, indent=2, ensure_ascii=False)
        if args.pdf:
            write_pdf(os.path.join(args.out, "report.pdf"), scan, stats, args.input)
        print(f"TOTAL={scan['counts']['total']} CLEAN={scan['counts']['clean']} "
              f"PII={scan['counts']['pii']} POISON={scan['counts']['poison']} "
              f"VERDICT={scan['verdict']} AVG_Q={scan['avg_quality']}")
        if stats:
            print(f"CLEANED kept={stats['kept']} removed={stats['removed']} pii_redacted={stats['fixed_pii']}")
    else:
        with open(args.report, encoding="utf-8") as handle:
            scan = json.load(handle)
        print(f"VERDICT: {scan['verdict']}")
        if scan["verdict"] == "BLOCKED":
            print("DENIED: critical findings remain. Fix and rescan; no approval created.")
            return
        answer = input("Review the report. Type YES to record human approval: ").strip()
        approval = {"approved": answer == "YES", "verdict": scan["verdict"],
                    "avg_quality": scan["avg_quality"],
                    "note": "Human decision recorded; automated scan is not a safety guarantee."}
        with open(os.path.join(args.out, "approval.json"), "w", encoding="utf-8") as handle:
            json.dump(approval, handle, indent=2)
        print("Saved approval.json" if approval["approved"] else "Approval not granted.")

if __name__ == "__main__":
    main()
