"""Lỗi 7: README / tài liệu nộp kèm phải khớp với code thật."""
from __future__ import annotations

import csv
from pathlib import Path

from ogk_shared.domain_catalog import DOMAIN_CLASSIFICATION_TABLE, SYSTEM_SERVICE_DOMAINS

ROOT = Path(__file__).resolve().parents[2]
CSV_PATH = ROOT / "docs" / "bang-phan-loai-ten-mien.csv"


def test_exported_classification_table_matches_source_code() -> None:
    # Đề F2: bảng phân loại >= 200 mục nộp kèm, phải khớp với cái DNS proxy đang dùng.
    # Nếu test này đỏ: chạy lại `python scripts/export_domain_catalog.py`.
    with CSV_PATH.open(encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.reader(fh))[1:]
    assert len(DOMAIN_CLASSIFICATION_TABLE) >= 200
    assert len(rows) == len(DOMAIN_CLASSIFICATION_TABLE) + len(SYSTEM_SERVICE_DOMAINS)
    exported = {r[1] for r in rows}
    assert {e["domain"] for e in DOMAIN_CLASSIFICATION_TABLE} <= exported


def test_readme_numbers_match_code() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert f"{len(DOMAIN_CLASSIFICATION_TABLE)} mục" in readme
    assert "230 mục" not in readme
    assert "PBKDF2" not in readme  # code dùng Argon2id
    assert "(`30m`)" not in readme  # token thiết bị là 15 phút
    assert "tray_app.py" in readme  # thành phần Tray UI phải được mô tả


def test_readme_run_instructions_use_existing_scripts() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for script in ("scripts/start-parent.sh", "scripts/start-child-agent.ps1", "scripts/khoi-phuc-mang.ps1"):
        assert script.split("/")[-1] in readme
        assert (ROOT / script).exists(), script


def test_app_cdn_domains_follow_their_app_category() -> None:
    """Phát hiện khi kiểm thử thật: cho phép Mạng xã hội mà Zalo không tải được ảnh,
    vì máy chủ ảnh zdn.vn / zadn.vn bị xếp "Chưa phân loại"."""
    from ogk_shared.domain_catalog import classify_domain

    pairs = {
        "photo-stal-9.zdn.vn": "social",  # ảnh Zalo
        "res-zalo.zadn.vn": "social",  # sticker/tài nguyên Zalo
        "scontent.xx.fbcdn.net": "social",  # ảnh Facebook
        "rr3---sn-abc.googlevideo.com": "entertainment",  # video YouTube
        "i.ytimg.com": "entertainment",  # ảnh xem trước YouTube
    }
    for domain, expected in pairs.items():
        assert classify_domain(domain, age_tier="9-11")["categoryId"] == expected, domain
    # Bố mẹ cho phép Mạng xã hội -> cả tên miền phụ của Zalo cũng được phép
    allowed = classify_domain(
        "photo-stal-9.zdn.vn", age_tier="9-11", category_policies={"social": "allow"}
    )
    assert allowed["blocked"] is False
