"""A tiny dependency-free PDF writer for security reports.

Generates a valid PDF 1.4 document using the built-in Helvetica font. This keeps
PDF export working offline without adding paid services or heavy dependencies.
"""
from __future__ import annotations

from datetime import datetime


def _escape(text: str) -> str:
    text = str(text)
    replacements = {
        "\\": "\\\\",
        "(": "\\(",
        ")": "\\)",
        "–": "-",
        "—": "-",
        "·": "-",
        "’": "'",
        "‘": "'",
        "“": '"',
        "”": '"',
    }
    for source, target in replacements.items():
        text = text.replace(source, target)
    return text.encode("latin-1", errors="replace").decode("latin-1")


def _truncate(value: str, limit: int) -> str:
    value = str(value)
    return value if len(value) <= limit else value[: limit - 1] + "…"


def _page_content(title: str, page_no: int, total_pages: int, lines) -> bytes:
    parts = []
    y = 805
    parts.append(
        f"BT /F1 15 Tf 40 {y} Td ({_escape(title)}) Tj ET\n"
    )
    y -= 14
    parts.append(
        f"BT /F1 8 Tf 40 {y} Td ({_escape('Sentinel SOC - generated from application data')}) Tj ET\n"
    )
    parts.append(
        f"BT /F1 8 Tf 500 {y} Td ({_escape(f'Page {page_no} of {total_pages}')}) Tj ET\n"
    )
    y -= 18
    for text, size in lines:
        if y < 45:
            break
        parts.append(f"BT /F1 {size} Tf 40 {y} Td ({_escape(text)}) Tj ET\n")
        y -= 13 if size <= 9 else 16
    return "".join(parts).encode("latin-1", errors="replace")


def build_report_pdf(report) -> bytes:
    lines = []
    lines.append((f"Period: {report['period_label']}", 9))
    lines.append(
        (f"Generated: {report['generated_at'].strftime('%Y-%m-%d %H:%M:%S')}", 9)
    )
    lines.append(("", 9))
    lines.append(("Summary", 11))
    for item in report["summary"]:
        lines.append((f"{item['label']}: {item['value']}", 9))
    lines.append(("", 9))
    lines.append(("Details", 11))
    if report["columns"]:
        lines.append((" | ".join(_truncate(col, 22) for col in report["columns"]), 8))
        lines.append(("-" * 100, 8))
    for row in report["rows"][:120]:
        lines.append((" | ".join(_truncate(cell, 22) for cell in row), 8))
    if report["row_count"] > 120:
        lines.append((f"... {report['row_count'] - 120} more row(s) available in CSV export.", 8))
    if report["notes"]:
        lines.append(("", 9))
        lines.append(("Notes", 11))
        for note in report["notes"]:
            lines.append((note, 8))

    per_page = 46
    chunks = [lines[i : i + per_page] for i in range(0, len(lines), per_page)] or [[]]
    total_pages = len(chunks)

    # Object layout: 1 catalog, 2 pages, 3 font, then page/content pairs.
    objects = {}
    kids = []
    for index in range(total_pages):
        page_obj = 4 + index * 2
        content_obj = page_obj + 1
        kids.append(f"{page_obj} 0 R")
        content = _page_content(report["title"], index + 1, total_pages, chunks[index])
        content_stream = (
            f"<< /Length {len(content)} >>\nstream\n".encode("latin-1")
            + content
            + b"endstream"
        )
        objects[page_obj] = (
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
            f"/Resources << /Font << /F1 3 0 R >> >> /Contents {content_obj} 0 R >>"
        ).encode("latin-1")
        objects[content_obj] = content_stream

    objects[1] = b"<< /Type /Catalog /Pages 2 0 R >>"
    objects[2] = (
        f"<< /Type /Pages /Kids [{' '.join(kids)}] /Count {total_pages} >>"
    ).encode("latin-1")
    objects[3] = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"

    max_obj = max(objects)
    output = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = {}
    for number in range(1, max_obj + 1):
        offsets[number] = len(output)
        output += f"{number} 0 obj\n".encode("latin-1")
        output += objects[number]
        output += b"\nendobj\n"

    xref_offset = len(output)
    output += f"xref\n0 {max_obj + 1}\n".encode("latin-1")
    output += b"0000000000 65535 f \n"
    for number in range(1, max_obj + 1):
        output += f"{offsets[number]:010d} 00000 n \n".encode("latin-1")
    output += (
        f"trailer\n<< /Size {max_obj + 1} /Root 1 0 R >>\n"
        f"startxref\n{xref_offset}\n%%EOF\n"
    ).encode("latin-1")
    return bytes(output)
