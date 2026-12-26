"""Page d'exportation des rapports CSV et PDF."""

from __future__ import annotations

import streamlit as st

st.set_page_config(page_title="Rapports — PhishGuard", page_icon="📄", layout="wide")


def main() -> None:
    st.title("📄 Exports et Rapports")

    try:
        from src.database import get_all_analyses, init_db
        from src.report_generator import generate_csv_bytes, generate_pdf_bytes
    except ImportError:
        st.info("Les modules SQLite et ReportLab seront activés à la Phase 10.")
        return

    init_db()
    rows = get_all_analyses()
    if not rows:
        st.info("Aucune analyse disponible pour l'export. Analysez d'abord une URL.")
        return

    st.write(f"**Nombre d'analyses prêtes à l'export :** {len(rows)}")

    col1, col2 = st.columns(2)
    with col1:
        csv_bytes = generate_csv_bytes(rows)
        st.download_button(
            label="📥 Télécharger l'export CSV",
            data=csv_bytes,
            file_name="phishguard_analyses.csv",
            mime="text/csv",
            type="primary",
        )
    with col2:
        pdf_bytes = generate_pdf_bytes(rows)
        st.download_button(
            label="📥 Télécharger le rapport PDF",
            data=pdf_bytes,
            file_name="phishguard_rapport.pdf",
            mime="application/pdf",
            type="primary",
        )


if __name__ == "__main__":
    main()
