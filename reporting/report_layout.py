"""The page mechanics every report in this platform shares.

WHY ONE MODULE
--------------
There were three report writers and three private `line()` helpers, which is
why the three reports read like three different products. Worse, each had its
own bugs: one printed "غير متوفر" for every blank spacer line, one put every
label on its own line so a single finding filled ten of them, and all three
could orphan a heading at the foot of a page.

Fixing that three times is how it drifts apart again. The mechanics live here
once; a report module decides WHAT to say and this decides how it lands on
paper.

THE RULES IT ENFORCES
---------------------
* A label and its value share one line. Arabic label on the right, data on the
  left, each shaped in its own direction - mixing an LTR URL into an RTL
  paragraph reorders it into nonsense.
* An empty string is vertical space, never a missing value. The "—" fallback
  belongs to a labelled field that has nothing in it.
* A heading is never printed without room for what follows it.
* Long values wrap by character. A truncated password or hash is worse than
  useless: it looks like data.
"""

from __future__ import annotations

import os

from fpdf import FPDF

SEVERITY_AR = {"critical": "حرجة", "high": "مرتفعة", "medium": "متوسطة",
               "low": "منخفضة", "none": "لا شيء", "unknown": "غير محددة"}
PRIORITY_AR = {"urgent": "عاجلة", "high": "مرتفعة", "normal": "عادية",
               "track": "متابعة", "needs_verification": "تحتاج تحققاً"}
APPLICABILITY_AR = {"confirmed": "مؤكد", "probable": "محتمل",
                    "mentioned": "ذكر اسم فقط", "none": "لا يخصّنا",
                    "unknown": "تعذّر التقييم"}


def font_path() -> str:
    """Where the Arabic font actually is.

    REPORT_FONT wins, then the container path, then the copy sitting next to
    this module. The last fallback is why this exists: every report module
    hard-coded /app/fonts/tahoma.ttf, so rendering worked inside the image and
    raised FileNotFoundError anywhere else. The test suite only passed because
    one test module happened to set the variable at import time and ran first
    alphabetically - a dependency between test files that nobody wrote on
    purpose and that a rename would have broken.
    """
    chosen = os.environ.get("REPORT_FONT")
    if chosen and os.path.exists(chosen):
        return chosen
    for candidate in ("/app/fonts/tahoma.ttf",
                      os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                   "fonts", "tahoma.ttf")):
        if os.path.exists(candidate):
            return candidate
    # Nothing found: return the configured path so the error names it.
    return chosen or "/app/fonts/tahoma.ttf"


class Report:
    """A page the report modules write onto."""

    LABEL_W = 44

    def __init__(self, title: str, banner: str = "", author: str = "OSINT Threat Platform"):
        self.banner = banner

        class _PDF(FPDF):
            def footer(inner):
                inner.set_y(-12)
                inner.set_font("Arabic", size=7)
                inner.set_text_shaping(True, direction="rtl")
                text = f"{banner}   |   صفحة {inner.page_no()}" if banner else str(inner.page_no())
                inner.cell(0, 5, text, align="C")

        self.pdf = _PDF()
        self.pdf.set_auto_page_break(True, margin=18)
        self.pdf.set_margins(14, 14, 14)
        self.pdf.add_font("Arabic", fname=font_path())
        self.pdf.set_title(title)
        self.pdf.set_author(author)

    # -- page -------------------------------------------------------------
    def page(self):
        self.pdf.add_page()

    def need(self, millimetres: float):
        """Break the page rather than orphan a heading at the foot of one."""
        if self.pdf.get_y() + millimetres > self.pdf.h - self.pdf.b_margin:
            self.pdf.add_page()

    def rule(self):
        self.pdf.ln(1)
        self.pdf.set_draw_color(175, 175, 175)
        self.pdf.line(self.pdf.l_margin, self.pdf.get_y(),
                      self.pdf.w - self.pdf.r_margin, self.pdf.get_y())
        self.pdf.ln(2.5)

    # -- text -------------------------------------------------------------
    def line(self, text, size=11, direction="rtl", height=6.2, link=None):
        """A paragraph. An empty string is a SPACER, not a missing value."""
        text = "" if text is None else str(text)
        if not text:
            self.pdf.ln(2)
            return
        self.pdf.set_font("Arabic", size=size)
        self.pdf.set_text_shaping(True, direction=direction)
        wrap = "CHAR" if any(len(word) > 60 for word in text.split()) else "WORD"
        self.pdf.multi_cell(0, height, text=text,
                            align="L" if direction == "ltr" else "R",
                            wrapmode=wrap, link=link, new_x="LMARGIN", new_y="NEXT")

    def row(self, label, value, size=10.5, emphasis=False, link=None):
        """Label and value on ONE line: Arabic label right, data left."""
        value = str(value) if value not in (None, "") else "—"
        pdf = self.pdf
        pdf.set_font("Arabic", size=size)
        y = pdf.get_y()
        if y > pdf.h - pdf.b_margin - 12:
            pdf.add_page()
            y = pdf.get_y()
        pdf.set_text_shaping(True, direction="rtl")
        pdf.set_xy(pdf.w - pdf.r_margin - self.LABEL_W, y)
        pdf.cell(self.LABEL_W, 6, label, align="R")
        pdf.set_text_shaping(True, direction="ltr")
        width = pdf.w - pdf.l_margin - pdf.r_margin - self.LABEL_W - 2
        wrap = "CHAR" if any(len(word) > 46 for word in value.split()) else "WORD"
        pdf.set_xy(pdf.l_margin, y)
        pdf.set_font("Arabic", size=size + (0.5 if emphasis else 0))
        pdf.multi_cell(width, 6, text=value, align="L", wrapmode=wrap, link=link,
                       new_x="LMARGIN", new_y="NEXT")

    def table(self, headers, widths, rows, ltr_first=True):
        """A compact table. The first column is data (LTR), the rest counts."""
        pdf = self.pdf
        self.need(10 + 7 * min(len(rows), 4))
        pdf.set_font("Arabic", size=9)
        pdf.set_text_shaping(True, direction="rtl")
        pdf.set_fill_color(235, 235, 235)
        for width, header in zip(widths, headers):
            pdf.cell(width, 7, str(header), border=1, align="C", fill=True)
        pdf.ln()
        for values in rows:
            if pdf.get_y() > pdf.h - pdf.b_margin - 10:
                pdf.add_page()
            for index, (width, value) in enumerate(zip(widths, values)):
                pdf.set_text_shaping(True, direction="ltr" if (index == 0 and ltr_first) else "rtl")
                pdf.cell(width, 7, str(value), border=1, align="C")
            pdf.ln()
        pdf.ln(2)

    def bullets(self, heading, items, size=9.5):
        """A heading and its list, kept on one page."""
        items = [i for i in items if i]
        if not items:
            return
        self.need(10 + 9 * len(items))
        self.line("")
        self.line(heading, 11)
        for item in items:
            self.line("• " + item, size)

    def exclusions(self, dropped: dict, labels: dict):
        """Say what this report does NOT contain, and why.

        A filtered report that does not declare its filters reads exactly like
        a complete one. Every number here was previously a silent `continue`.
        """
        shown = [(labels[key], count) for key, count in dropped.items()
                 if count and key in labels]
        if not shown:
            return
        self.line("")
        self.line("ما استُبعد من هذا التقرير", 12)
        self.line("هذه الأعداد ليست «لا يوجد» — هي ما لم يدخل، ولماذا.", 9)
        for label, count in sorted(shown, key=lambda item: -item[1]):
            self.line(f"• {label}: {count}", 9.5)

    def output(self) -> bytes:
        return bytes(self.pdf.output())
