"""Tests unitaires pour SQLite (src/database.py) et les exports (src/report_generator.py)."""

from pathlib import Path

from src.database import (
    clear_analyses,
    delete_analysis,
    get_all_analyses,
    get_analysis_by_id,
    get_statistics,
    init_db,
    save_analysis,
)
from src.report_generator import generate_csv_bytes, generate_pdf_bytes
from src.risk_scoring import analyze_url


def test_database_crud_and_stats(tmp_path: Path):
    db_file = tmp_path / "test_phishguard.db"
    init_db(db_file)

    res1 = analyze_url("https://www.wikipedia.org/wiki/Python")
    res2 = analyze_url("http://192.168.1.1:8080/login/verify/@test")

    id1 = save_analysis(res1, db_path=db_file)
    id2 = save_analysis(res2, db_path=db_file)
    assert id1 == 1
    assert id2 == 2

    all_rows = get_all_analyses(db_path=db_file)
    assert len(all_rows) == 2

    fetched = get_analysis_by_id(id1, db_path=db_file)
    assert fetched is not None
    assert fetched["url"].startswith("hxxps://")

    stats = get_statistics(db_path=db_file)
    assert stats["total"] == 2
    assert stats["legitime"] + stats["suspecte"] + stats["malveillante"] == 2

    assert delete_analysis(id1, db_path=db_file) is True
    assert get_analysis_by_id(id1, db_path=db_file) is None

    deleted_count = clear_analyses(db_path=db_file)
    assert deleted_count == 1
    assert get_all_analyses(db_path=db_file) == []


def test_csv_and_pdf_exports(tmp_path: Path):
    db_file = tmp_path / "test_exports.db"
    res = analyze_url("http://bit.ly/3xYzAbC")
    save_analysis(res, db_path=db_file)
    rows = get_all_analyses(db_path=db_file)

    csv_bytes = generate_csv_bytes(rows)
    assert b"classification_finale" in csv_bytes

    pdf_bytes = generate_pdf_bytes(rows)
    assert pdf_bytes.startswith(b"%PDF-")
