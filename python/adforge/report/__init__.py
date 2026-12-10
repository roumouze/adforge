"""ADForge offline HTML and PDF report generation package."""

from adforge.report.anonymizer import anonymize_report_data
from adforge.report.builder import ReportBuilder

__all__ = ["ReportBuilder", "anonymize_report_data"]
