"""Dataset loading, scanning, scoring and cleaning."""
import csv
import json
import os
from collections import defaultdict
from .detectors import detect_pii, detect_poison, quality_check, fingerprint, redact_pii

TEXT_KEYS = {"prompt", "text", "completion", "response", "output", "instruction", "input"}

def _record_from_mapping(obj, row_id):
    if not isinstance(obj, dict):
        obj = {"text": str(obj)}
    lowered = {str(k).lower(): v for k, v in obj.items()}
    prompt = lowered.get("prompt") or lowered.get("text") or lowered.get("instruction") or lowered.get("input") or ""
    completion = lowered.get("completion") or lowered.get("response") or lowered.get("output") or ""
    # If conventional fields are absent, scan the full record rather than silently missing data.
    if not prompt and not completion:
        prompt = json.dumps(obj, ensure_ascii=False, default=str)
    return {"id": row_id, "prompt": str(prompt), "completion": str(completion),
            "label": str(lowered.get("label") or ""), "source_fields": list(obj.keys())}

def load_dataset(path):
    ext = os.path.splitext(path)[1].lower()
    rows = []
    if ext == ".csv":
        with open(path, newline="", encoding="utf-8-sig", errors="replace") as handle:
            reader = csv.DictReader(handle)
            if not reader.fieldnames:
                return []
            for index, row in enumerate(reader):
                rows.append(_record_from_mapping(row, index))
    elif ext in (".jsonl", ".json"):
        with open(path, encoding="utf-8-sig", errors="replace") as handle:
            content = handle.read().strip()
        if not content:
            return []
        if ext == ".jsonl":
            objects = []
            for line in content.splitlines():
                try:
                    objects.append(json.loads(line))
                except json.JSONDecodeError:
                    objects.append({"text": line})
        else:
            parsed = json.loads(content)
            objects = parsed if isinstance(parsed, list) else [parsed]
        rows = [_record_from_mapping(obj, i) for i, obj in enumerate(objects)]
    elif ext == ".txt":
        with open(path, encoding="utf-8-sig", errors="replace") as handle:
            rows = [{"id": i, "prompt": line.rstrip("\r\n"), "completion": "", "label": ""}
                    for i, line in enumerate(handle)]
    else:
        raise ValueError("Unsupported file type. Use CSV, JSON, JSONL or TXT.")
    return rows

def scan_dataset(rows):
    seen = set()
    results = []
    counts = {"total": len(rows), "errors": 0, "pii": 0, "poison": 0,
              "quality": 0, "clean": 0, "critical": 0, "high": 0, "medium": 0}
    grouped_labels = defaultdict(set)
    prompt_groups = defaultdict(list)

    for row in rows:
        prompt = str(row.get("prompt", "") or "")
        completion = str(row.get("completion", "") or "")
        combined = prompt + "\n" + completion
        issues = []
        digest = fingerprint(combined)
        if not prompt.strip() and not completion.strip():
            issues.append({"type": "ERROR", "severity": "HIGH", "description": "Empty sample"})
        if digest in seen:
            issues.append({"type": "ERROR", "severity": "MEDIUM", "description": "Duplicate sample"})
        seen.add(digest)

        # Detect each field independently so redaction offsets are always correct.
        pii_prompt = detect_pii(prompt)
        pii_completion = detect_pii(completion)
        pii_all = pii_prompt + pii_completion
        for finding in pii_all:
            issues.append({"type": "PII", "severity": finding["severity"],
                           "description": finding["description"], "match": finding["match"],
                           "field": "prompt" if finding in pii_prompt else "completion"})
        for finding in detect_poison(combined):
            issues.append(finding)
        issues.extend(quality_check(combined))

        for issue in issues:
            kind, severity = issue["type"], issue["severity"]
            bucket = {"ERROR": "errors", "PII": "pii", "POISON": "poison", "QUALITY": "quality"}.get(kind)
            if bucket:
                counts[bucket] += 1
            if severity == "CRITICAL": counts["critical"] += 1
            elif severity == "HIGH": counts["high"] += 1
            elif severity == "MEDIUM": counts["medium"] += 1

        penalty = sum(15 for x in issues if x["severity"] in ("CRITICAL", "HIGH"))
        penalty += sum(5 for x in issues if x["severity"] == "MEDIUM")
        score = max(0, 100 - min(100, penalty))
        if not issues: counts["clean"] += 1
        results.append({
            "id": row.get("id"), "prompt": prompt, "completion": completion,
            "label": str(row.get("label", "")), "issues": issues,
            "quality_score": score, "pii_prompt": pii_prompt, "pii_completion": pii_completion
        })
        key = prompt.strip().lower()
        if key:
            prompt_groups[key].append(str(row.get("label", "")))

    flips = sum(1 for labels in prompt_groups.values() if len(labels) > 1 and len(set(labels)) > 1)
    avg_quality = round(sum(item["quality_score"] for item in results) / max(1, len(results)), 2)
    verdict = "BLOCKED" if counts["critical"] else (
        "NEEDS_REVIEW" if counts["high"] or avg_quality < 70 else "APPROVED"
    )
    return {"results": results, "counts": counts, "avg_quality": avg_quality,
            "verdict": verdict, "label_flip_groups": flips}

def auto_clean(scan_results):
    cleaned, removed, fixed = [], 0, 0
    seen = set()
    for row in scan_results:
        critical_poison = any(i["type"] == "POISON" and i["severity"] == "CRITICAL" for i in row["issues"])
        empty = not row["prompt"].strip() and not row["completion"].strip()
        digest = fingerprint(row["prompt"] + "\n" + row["completion"])
        if critical_poison or empty or digest in seen:
            removed += 1
            continue
        seen.add(digest)
        new_prompt = redact_pii(row["prompt"], row.get("pii_prompt", []))
        new_completion = redact_pii(row["completion"], row.get("pii_completion", []))
        if new_prompt != row["prompt"] or new_completion != row["completion"]:
            fixed += 1
        cleaned.append({
            "prompt": new_prompt.replace("\ufffd", "").strip(),
            "completion": new_completion.replace("\ufffd", "").strip(),
            "label": row.get("label", ""), "original_id": row.get("id")
        })
    return cleaned, {"removed": removed, "fixed_pii": fixed, "kept": len(cleaned)}
