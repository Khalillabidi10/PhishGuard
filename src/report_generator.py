"""
Module de génération des exports CSV et PDF (ReportLab).

Les URLs incluses dans les rapports sont déjà neutralisées (`hxxp://`, `[.]`)
afin d'empêcher toute ouverture accidentelle depuis Excel ou un lecteur PDF.
"""

from __future__ import annotations

import io
from datetime import datetime, timezone

import pandas as pd
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def generate_csv_bytes(analyses: list[dict]) -> bytes:
    """Exporte la liste des analyses en CSV encodé UTF-8 avec BOM (compatible Excel)."""
    df = pd.DataFrame(analyses)
    return df.to_csv(index=False, encoding="utf-8-sig").encode("utf-8-sig")


def generate_pdf_bytes(analyses: list[dict]) -> bytes:
    """Génère un rapport PDF synthétique et détaillé avec ReportLab."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=landscape(A4),
        leftMargin=1.5 * cm,
        rightMargin=1.5 * cm,
        topMargin=1.5 * cm,
        bottomMargin=1.5 * cm,
    )

    styles = getSampleStyleSheet()
    story = [
        Paragraph("PhishGuard — Rapport d'analyse des URLs", styles["Title"]),
        Paragraph(
            f"Généré le {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')} — "
            f"Total : {len(analyses)} analyse(s) (URLs neutralisées par sécurité).",
            styles["Normal"],
        ),
        Spacer(1, 0.5 * cm),
    ]

    table_data = [
        [
            "ID",
            "Date (UTC)",
            "URL (neutralisée)",
            "Classif. finale",
            "Règles",
            "ML",
            "Score final",
            "Indicateurs",
        ]
    ]

    cell_style = styles["BodyText"]
    cell_style.fontSize = 8
    cell_style.leading = 10

    for item in analyses:
        table_data.append([
            str(item.get("id", "")),
            str(item.get("date_analyse", "")),
            Paragraph(str(item.get("url", ""))[:120], cell_style),
            str(item.get("classification_finale", "")),
            str(item.get("classification_regles", "")),
            str(item.get("classification_ml", "")),
            f"{item.get('score_risque_final', 0)}/100",
            Paragraph(str(item.get("indicateurs", ""))[:160], cell_style),
        ])

    col_widths = [1.0 * cm, 3.2 * cm, 6.5 * cm, 2.6 * cm, 2.4 * cm, 2.4 * cm, 2.0 * cm, 6.5 * cm]
    table = Table(table_data, colWidths=col_widths, repeatRows=1)
    table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f4e79")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.whitesmoke, colors.white]),
        ])
    )
    story.append(table)

    doc.build(story)
    return buffer.getvalue()
