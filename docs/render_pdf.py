"""Render docs/guide.html to a print-quality PDF using the system Chrome.

Usage:
    uv run --with playwright --with pypdf python docs/render_pdf.py

Playwright and pypdf are intentionally not project dependencies: they are only
needed to rebuild the guide, not to run Backsight.
"""

from __future__ import annotations

from pathlib import Path

from playwright.sync_api import sync_playwright
from pypdf import PdfWriter

DOCS = Path(__file__).resolve().parent
SOURCE = DOCS / "guide.html"
TARGET = DOCS / "backsight-guide.pdf"

SECTIONS = (
    "What Backsight is",
    "Architecture at a glance",
    "The data model",
    "Rule anatomy",
    "The compiler, step by step",
    "The runtime",
    "Operating it",
    "Extending the system",
    "Reference",
)

FOOTER = """
<div style="width:100%;font-family:'Avenir Next',Helvetica,Arial,sans-serif;
            font-size:8px;color:#8a98a1;padding:0 16mm;
            display:flex;justify-content:space-between;align-items:center;">
  <span>Backsight &middot; Code &amp; Runtime Guide</span>
  <span><span class="pageNumber"></span> / <span class="totalPages"></span></span>
</div>
"""


def render() -> None:
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel="chrome", headless=True)
        page = browser.new_page()
        page.goto(SOURCE.as_uri(), wait_until="load")
        page.pdf(
            path=str(TARGET),
            format="A4",
            print_background=True,
            display_header_footer=True,
            header_template="<div></div>",
            footer_template=FOOTER,
            margin={"top": "16mm", "bottom": "18mm", "left": "16mm", "right": "16mm"},
        )
        browser.close()


def add_navigation() -> None:
    """Attach bookmarks and document metadata after Chrome has paginated."""

    writer = PdfWriter(clone_from=str(TARGET))

    # Skip the cover and contents so we find the heading, not the TOC entry.
    page_text = [page.extract_text() or "" for page in writer.pages]
    for number, title in enumerate(SECTIONS, start=1):
        target = next(
            (index for index in range(2, len(page_text)) if title in page_text[index]),
            None,
        )
        if target is not None:
            writer.add_outline_item(
                title=f"{number}. {title}",
                page_number=target,
            )

    writer.add_metadata(
        {
            "/Title": "Backsight — Code & Runtime Guide",
            "/Subject": "Detection backtesting for ClickHouse: architecture and runtime",
            "/Author": "Backsight",
            "/Keywords": "Sigma, ClickHouse, detection engineering, backtesting, precision, recall",
        }
    )

    temporary = TARGET.with_suffix(".tmp.pdf")
    with temporary.open("wb") as handle:
        writer.write(handle)
    temporary.replace(TARGET)


def main() -> None:
    render()
    add_navigation()
    size = TARGET.stat().st_size
    print(f"wrote {TARGET} ({size / 1024:.1f} KiB)")


if __name__ == "__main__":
    main()
