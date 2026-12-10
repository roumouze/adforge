"""Offline HTML and PDF report builder using Jinja2 + inline SVG + WeasyPrint/Playwright."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from jinja2 import Environment, FileSystemLoader, select_autoescape

from adforge.audit.models import AuditReportData
from adforge.config import ReportConfig
from adforge.report.anonymizer import anonymize_report_data
from adforge.report.charts import (
    render_account_age_chart_svg,
    render_privileged_groups_chart_svg,
    render_score_gauge_svg,
    render_severity_chart_svg,
)


class ReportBuilder:
    """Render 100% offline HTML and print-styled PDF security audit reports."""

    def __init__(self, config: ReportConfig | None = None) -> None:
        self.config = config or ReportConfig()
        base_dir = Path(__file__).resolve().parent
        self.templates_dir = base_dir / "templates"
        self.static_dir = base_dir / "static"
        self.env = Environment(
            loader=FileSystemLoader(str(self.templates_dir)),
            autoescape=select_autoescape(["html", "xml"]),
        )

    def render_html(
        self,
        report_data: AuditReportData,
        anonymize: bool = False,
    ) -> str:
        """Render complete self-contained offline HTML report string."""
        data = anonymize_report_data(report_data) if anonymize else report_data
        css_text = (self.static_dir / "report.css").read_text(encoding="utf-8")

        svg_score_gauge = render_score_gauge_svg(
            data.score_breakdown.score, data.score_breakdown.grade
        )
        svg_severity_chart = render_severity_chart_svg(
            data.score_breakdown.counts_by_severity
        )
        svg_priv_chart = render_privileged_groups_chart_svg(
            data.snapshot_stats.get("privileged_group_counts", {})
        )
        svg_age_chart = render_account_age_chart_svg(
            data.snapshot_stats.get("account_age_distribution", {})
        )

        template = self.env.get_template("report.html.j2")
        return template.render(
            title=self.config.title,
            classification=self.config.classification,
            report=data,
            top_risks=data.findings[:5],
            inline_css=css_text,
            svg_score_gauge=svg_score_gauge,
            svg_severity_chart=svg_severity_chart,
            svg_priv_chart=svg_priv_chart,
            svg_age_chart=svg_age_chart,
            max_objects_inline=self.config.max_objects_inline,
        )

    def write_html(
        self,
        report_data: AuditReportData,
        output_path: Path,
        anonymize: bool = False,
    ) -> Path:
        """Render and save offline HTML report to disk."""
        output_path.parent.mkdir(parents=True, exist_ok=True)
        html_content = self.render_html(report_data, anonymize=anonymize)
        output_path.write_text(html_content, encoding="utf-8")
        return output_path

    def write_pdf(
        self,
        html_path: Path,
        pdf_path: Path,
        engine: Literal["weasyprint", "playwright"] | None = None,
    ) -> Path:
        """Convert rendered offline HTML report into PDF via WeasyPrint or Playwright."""
        chosen = engine or self.config.pdf_engine
        pdf_path.parent.mkdir(parents=True, exist_ok=True)

        if chosen == "weasyprint":
            try:
                from weasyprint import HTML
            except ImportError as exc:
                raise RuntimeError(
                    "WeasyPrint is required for PDF export (`pip install adforge[pdf]`), "
                    "or use `--pdf-engine playwright`."
                ) from exc
            HTML(filename=str(html_path)).write_pdf(str(pdf_path))
            return pdf_path

        if chosen == "playwright":
            try:
                from playwright.sync_api import sync_playwright
            except ImportError as exc:
                raise RuntimeError(
                    "Playwright is required for `--pdf-engine playwright` (`pip install adforge[playwright]`)."
                ) from exc
            with sync_playwright() as pw:
                browser = pw.chromium.launch()
                try:
                    page = browser.new_page()
                    page.goto(html_path.resolve().as_uri(), wait_until="load")
                    page.pdf(path=str(pdf_path), format="A4", print_background=True)
                finally:
                    browser.close()
            return pdf_path

        raise ValueError(f"Unsupported PDF engine: {chosen!r}")
