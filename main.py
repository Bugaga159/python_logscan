import argparse
import logging
import sys
from pathlib import Path
from datetime import datetime

from modules.log_parser import extract_ip_and_hashes
from modules.virustotal import VirusTotalClient
from modules.report_generator import build_report

logging.basicConfig(
    filename="logscan.log",
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)


def run_analysis(
        log_file: Path,
        api_key: str,
        output_dir: Path,
        fmt: str = "csv",
        mock: bool = False,
) -> Path:
    logging.info(f"Start analysis of {log_file}")

    try:
        text = log_file.read_text(encoding="utf-8", errors="ignore")
    except FileNotFoundError:
        logging.critical(f"Log file not found: {log_file}")
        raise
    except PermissionError:
        logging.critical(f"Permission denied to read file: {log_file}")
        raise
    except Exception as e:
        logging.critical(f"Unexpected error reading file {log_file}: {e}")
        raise

    items = extract_ip_and_hashes(text)

    client = VirusTotalClient(api_key=api_key, mock=mock)
    findings = []
    for value, typ in items:
        try:
            resp = client.check(value, typ)
            attributes = resp.get("data", {}).get("attributes", {})
            stats = attributes.get("last_analysis_stats", {})
            if not stats:
                logging.warning(f"No 'last_analysis_stats' found for {value}. Using defaults.")
                stats = {"malicious": 0, "suspicious": 0, "harmless": 0, "undetected": 0}
        except Exception as exc:
            logging.error(f"VT error for {value}: {exc}")
            stats = {"malicious": 0, "suspicious": 0,
                     "harmless": 0, "undetected": 0}

        findings.append({
            "value": value,
            "type": typ,
            "result": stats,
            "date": datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
        })

    report_filename = f"report.{fmt}"
    report_path = output_dir / report_filename

    output_dir.mkdir(parents=True, exist_ok=True)

    final_path = build_report(findings, fmt=fmt, out_path=str(report_path))
    logging.info(f"Report written to {final_path}")
    return Path(final_path)


def cli():
    parser = argparse.ArgumentParser(description="LogScan – анализ логов + VT")
    parser.add_argument("-log-file", required=True, type=Path,
                        help="Путь к лог‑файлу")
    parser.add_argument("-api-key", default="", help="API‑key VirusTotal")
    parser.add_argument("-output", default="output", type=Path,
                        help="Директория для сохранения отчёта (default: output)")
    parser.add_argument("-format", choices=["csv", "json"], default="csv",
                        help="Формат отчёта")
    parser.add_argument("-mock", action="store_true",
                        help="Использовать мок‑ответы вместо реального API")
    args = parser.parse_args()

    if not args.log_file.is_file():
        print(f"Error: Log file does not exist: {args.log_file}", file=sys.stderr)
        sys.exit(1)

    # --- Вызов run_analysis ---
    run_analysis(
        log_file=args.log_file,
        api_key=args.api_key,
        output_dir=args.output,
        fmt=args.format,
        mock=args.mock,
    )


if __name__ == "__main__":
    cli()