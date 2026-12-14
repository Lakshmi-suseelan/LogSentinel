import csv
import io
from datetime import datetime

from django.http import HttpResponse


def report_csv_response(report) -> HttpResponse:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["Sentinel SOC Report"])
    writer.writerow([report["title"]])
    writer.writerow(["Period", report["period_label"]])
    writer.writerow(["Generated", report["generated_at"].strftime("%Y-%m-%d %H:%M:%S")])
    writer.writerow([])
    writer.writerow(["Summary"])
    for item in report["summary"]:
        writer.writerow([item["label"], item["value"]])
    writer.writerow([])
    if report["columns"]:
        writer.writerow(report["columns"])
    for row in report["rows"]:
        writer.writerow(row)
    if report["notes"]:
        writer.writerow([])
        writer.writerow(["Notes"])
        for note in report["notes"]:
            writer.writerow([note])

    filename = f"{report['slug']}-report-{report['start']:%Y%m%d}-{report['end']:%Y%m%d}.csv"
    response = HttpResponse(
        "\ufeff" + buffer.getvalue(), content_type="text/csv; charset=utf-8"
    )
    response["Content-Disposition"] = f'attachment; filename="{filename}"'
    return response


def report_pdf_response(report) -> HttpResponse:
    from .pdf import build_report_pdf

    filename = f"{report['slug']}-report-{report['start']:%Y%m%d}-{report['end']:%Y%m%d}.pdf"
    response = HttpResponse(build_report_pdf(report), content_type="application/pdf")
    response["Content-Disposition"] = f'attachment; filename="{filename}"'
    return response
