"""Convert a Tenable Nessus HTML scan report to CSV.

Usage:
    python tenable_html_to_csv.py [--min-severity LEVEL] <input.html|input_dir> [output.csv|output_dir]

If the input is a file, a single CSV is written. If the input is a directory,
every *.html file inside it (non-recursive) is converted. When no output path
is given, each CSV is written next to its input with the same stem; when the
output is a directory in batch mode, all CSVs are written into it.

--min-severity LEVEL drops findings below LEVEL. Valid levels (high to low):
critical, high, medium, low, info, none. Default: keep everything.

Output columns:
    Host, Severity, CVSS v3.0, VPR Score, EPSS Score, Plugin ID, Plugin Name, Plugin URL
"""

from __future__ import annotations

import csv
import re
import sys
from collections import Counter
from html.parser import HTMLParser
from pathlib import Path
from typing import NamedTuple


SEVERITY_VALUES = {"critical", "high", "medium", "low", "info", "none"}
SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Info", "None"]
SEVERITY_RANK = {name.lower(): rank for rank, name in enumerate(SEVERITY_ORDER)}
HOST_FONT_SIZE_RE = re.compile(r"font-size:\s*22px", re.IGNORECASE)
PLUGIN_ID_RE = re.compile(r"/plugins/nessus/(\d+)")
TEMPLATE_TITLE = "Complete List of Vulnerabilities by Host"
TEMPLATE_HEADING = "Vulnerabilities by Host"
TEMPLATE_MARKER_CLASS = "plugin-row-header"


class UnsupportedTemplateError(ValueError):
    """Raised when the input HTML is not the supported report template."""


class ConvertResult(NamedTuple):
    total: int
    by_severity: Counter[str]


class TenableReportParser(HTMLParser):
    """Walks the report stream-style, tracking the current host and plugin rows.

    Tenable's HTML report lays out each host as:
        <div style="font-size: 22px; ...">HOSTNAME</div>
        ... summary table ...
        <table>
          <tr class="plugin-row-header">...</tr>
          <tr class="plugin-row">
              <td/> <td>severity</td> <td/> <td>cvss</td> <td/> <td>vpr</td>
              <td/> <td>epss</td> <td/> <td><a ...>id</a></td> <td>name</td>
          </tr>
          ...
        </table>
    """

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.rows: list[dict[str, str]] = []

        self._current_host: str | None = None

        self._in_host_div = False
        self._host_div_depth = 0
        self._host_buffer: list[str] = []

        self._in_plugin_row = False
        self._in_td = False
        self._td_buffer: list[str] = []
        self._td_link_href: str | None = None
        self._row_cells: list[str] = []
        self._row_links: list[str | None] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k: (v or "") for k, v in attrs}

        if tag == "div" and not self._in_host_div:
            style = attr_map.get("style", "")
            if HOST_FONT_SIZE_RE.search(style):
                self._in_host_div = True
                self._host_div_depth = 1
                self._host_buffer = []
                return

        if self._in_host_div and tag == "div":
            self._host_div_depth += 1
            return

        if tag == "tr":
            classes = attr_map.get("class", "").split()
            if "plugin-row" in classes:
                self._in_plugin_row = True
                self._row_cells = []
                self._row_links = []
            return

        if self._in_plugin_row and tag == "td":
            self._in_td = True
            self._td_buffer = []
            self._td_link_href = None
            return

        if self._in_td and tag == "a":
            self._td_link_href = attr_map.get("href") or self._td_link_href

    def handle_endtag(self, tag: str) -> None:
        if self._in_host_div and tag == "div":
            self._host_div_depth -= 1
            if self._host_div_depth <= 0:
                host = "".join(self._host_buffer).strip()
                host = re.sub(r"\s+", " ", host)
                if host:
                    self._current_host = host
                self._in_host_div = False
                self._host_buffer = []
            return

        if tag == "td" and self._in_td:
            cell = "".join(self._td_buffer).strip()
            cell = re.sub(r"\s+", " ", cell)
            self._row_cells.append(cell)
            self._row_links.append(self._td_link_href)
            self._in_td = False
            self._td_buffer = []
            self._td_link_href = None
            return

        if tag == "tr" and self._in_plugin_row:
            self._finalize_row()
            self._in_plugin_row = False
            self._row_cells = []
            self._row_links = []

    def handle_data(self, data: str) -> None:
        if self._in_host_div:
            self._host_buffer.append(data)
        if self._in_td:
            self._td_buffer.append(data)

    def _finalize_row(self) -> None:
        cells = self._row_cells
        # The "* indicates the v3.0 score..." footer row has only 2 cells; skip it.
        if len(cells) < 11:
            return
        severity = cells[1]
        if severity.lower() not in SEVERITY_VALUES:
            # Header row or any other non-data row slipped through.
            return

        cvss = cells[3]
        vpr = cells[5]
        epss = cells[7]
        plugin_id = cells[9]
        plugin_name = cells[10]

        plugin_url = ""
        # The plugin id cell holds the <a href="..."> link.
        if len(self._row_links) > 9 and self._row_links[9]:
            plugin_url = self._row_links[9]
        if not plugin_id:
            m = PLUGIN_ID_RE.search(plugin_url)
            if m:
                plugin_id = m.group(1)

        self.rows.append(
            {
                "Host": self._current_host or "",
                "Severity": severity,
                "CVSS v3.0": cvss,
                "VPR Score": vpr,
                "EPSS Score": epss,
                "Plugin ID": plugin_id,
                "Plugin Name": plugin_name,
                "Plugin URL": plugin_url,
            }
        )


def validate_template(html_text: str) -> None:
    if TEMPLATE_HEADING not in html_text or TEMPLATE_MARKER_CLASS not in html_text:
        raise UnsupportedTemplateError(
            f"input does not look like a '{TEMPLATE_TITLE}' report; "
            f"this script only supports that template"
        )


def convert(
    html_path: Path,
    csv_path: Path,
    min_severity: str | None = None,
) -> ConvertResult:
    html_text = html_path.read_text(encoding="utf-8", errors="replace")
    validate_template(html_text)

    parser = TenableReportParser()
    parser.feed(html_text)
    parser.close()

    if not parser.rows:
        raise UnsupportedTemplateError(
            f"no plugin rows found in {html_path}; the file may be empty or malformed"
        )

    rows = parser.rows
    if min_severity is not None:
        key = min_severity.lower()
        if key not in SEVERITY_RANK:
            raise ValueError(
                f"invalid severity {min_severity!r}; expected one of {SEVERITY_ORDER}"
            )
        threshold = SEVERITY_RANK[key]
        rows = [r for r in rows if SEVERITY_RANK.get(r["Severity"].lower(), 99) <= threshold]

    fieldnames = [
        "Host",
        "Severity",
        "CVSS v3.0",
        "VPR Score",
        "EPSS Score",
        "Plugin ID",
        "Plugin Name",
        "Plugin URL",
    ]
    with csv_path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    by_severity: Counter[str] = Counter(row["Severity"] for row in rows)
    return ConvertResult(total=len(rows), by_severity=by_severity)


def format_stats(result: ConvertResult) -> str:
    parts = []
    seen = set()
    for label in SEVERITY_ORDER:
        count = result.by_severity.get(label, 0)
        if count:
            parts.append(f"{label}: {count}")
            seen.add(label)
    for label, count in sorted(result.by_severity.items()):
        if label not in seen and count:
            parts.append(f"{label}: {count}")
    return ", ".join(parts) if parts else "no findings"


def _resolve_batch_output(html_file: Path, output: Path | None) -> Path:
    if output is None:
        return html_file.with_suffix(".csv")
    return output / f"{html_file.stem}.csv"


def _print_result(html_path: Path, csv_path: Path, result: ConvertResult) -> None:
    print(f"Wrote {result.total} finding(s) to {csv_path}  [{format_stats(result)}]")


def run_batch(
    input_dir: Path,
    output_dir: Path | None,
    min_severity: str | None = None,
) -> int:
    if output_dir is not None and not output_dir.is_dir():
        print(
            f"error: output must be an existing directory in batch mode: {output_dir}",
            file=sys.stderr,
        )
        return 1

    html_files = sorted(p for p in input_dir.glob("*.html") if p.is_file())
    if not html_files:
        print(f"error: no .html files found in {input_dir}", file=sys.stderr)
        return 1

    grand_total = 0
    grand_severity: Counter[str] = Counter()
    failures = 0
    for html_file in html_files:
        csv_path = _resolve_batch_output(html_file, output_dir)
        try:
            result = convert(html_file, csv_path, min_severity=min_severity)
        except UnsupportedTemplateError as exc:
            print(f"skip {html_file.name}: {exc}", file=sys.stderr)
            failures += 1
            continue
        _print_result(html_file, csv_path, result)
        grand_total += result.total
        grand_severity.update(result.by_severity)

    summary = ConvertResult(total=grand_total, by_severity=grand_severity)
    processed = len(html_files) - failures
    print(
        f"Total: {grand_total} finding(s) across {processed} file(s)  "
        f"[{format_stats(summary)}]"
    )
    return 0 if failures == 0 else 2


def _parse_args(argv: list[str]) -> tuple[list[str], str | None]:
    """Pull out --min-severity LEVEL and return the rest as positional args."""
    positional: list[str] = []
    min_severity: str | None = None
    i = 0
    while i < len(argv):
        token = argv[i]
        if token == "--min-severity":
            if i + 1 >= len(argv):
                raise ValueError("--min-severity requires a value")
            min_severity = argv[i + 1]
            i += 2
            continue
        if token.startswith("--min-severity="):
            min_severity = token.split("=", 1)[1]
            i += 1
            continue
        positional.append(token)
        i += 1
    return positional, min_severity


def main(argv: list[str]) -> int:
    if len(argv) < 2 or argv[1] in {"-h", "--help"}:
        print(__doc__)
        return 0 if len(argv) >= 2 else 1

    try:
        positional, min_severity = _parse_args(argv[1:])
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if not positional:
        print(__doc__)
        return 1

    input_path = Path(positional[0])
    if not input_path.exists():
        print(f"error: input not found: {input_path}", file=sys.stderr)
        return 1

    output_path = Path(positional[1]) if len(positional) >= 2 else None

    if input_path.is_dir():
        return run_batch(input_path, output_path, min_severity=min_severity)

    csv_path = output_path if output_path is not None else input_path.with_suffix(".csv")
    if output_path is not None and output_path.is_dir():
        csv_path = output_path / f"{input_path.stem}.csv"

    try:
        result = convert(input_path, csv_path, min_severity=min_severity)
    except UnsupportedTemplateError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    _print_result(input_path, csv_path, result)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
