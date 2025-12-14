import csv
import json
from typing import List, Dict, Any

def build_report(
    findings: List[Dict[str, Any]],
    fmt: str = "csv",
    out_path: str = "report.csv"
) -> str:
    if fmt == "json":
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(findings, f, ensure_ascii=False, indent=2)
    else:  # csv
        with open(out_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(
                f,
                fieldnames=["value", "type", "malicious", "suspicious",
                            "harmless", "undetected", "date"]
            )
            writer.writeheader()
            for item in findings:
                row = {
                    "value": item["value"],
                    "type": item["type"],
                    "malicious": item["result"]["malicious"],
                    "suspicious": item["result"]["suspicious"],
                    "harmless": item["result"]["harmless"],
                    "undetected": item["result"]["undetected"],
                    "date": item["date"]
                }
                writer.writerow(row)
    return out_path
