"""Xuất bảng phân loại tên miền ra CSV (mở được bằng Excel) để nộp kèm báo cáo.

Đề bài F2: "Bảng phân loại ≥ 200 mục nộp kèm". File được sinh TỪ CHÍNH MÃ NGUỒN
(ogk_shared/domain_catalog.py), nên luôn khớp với những gì DNS proxy đang áp dụng.

Chạy (trong thư mục backend):  python scripts/export_domain_catalog.py
Kết quả: docs/bang-phan-loai-ten-mien.csv (UTF-8 có BOM để Excel hiển thị đúng tiếng Việt)
"""
from __future__ import annotations

import csv
import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND))

from ogk_shared.domain_catalog import (  # noqa: E402
    AGE_TIER_WEB_DEFAULTS,
    DOMAIN_CLASSIFICATION_TABLE,
    SYSTEM_SERVICE_DOMAINS,
)

POLICY_VI = {"allow": "Cho phép", "limit": "Hạn chế", "block": "Chặn"}
TIERS = ("6-8", "9-11", "12-14")
OUTPUT = BACKEND.parent / "docs" / "bang-phan-loai-ten-mien.csv"


def build_rows() -> list[list[str]]:
    rows: list[list[str]] = []
    for idx, entry in enumerate(DOMAIN_CLASSIFICATION_TABLE, start=1):
        cat = entry["categoryId"]
        rows.append(
            [
                str(idx),
                entry["domain"],
                entry["categoryName"],
                *(POLICY_VI[AGE_TIER_WEB_DEFAULTS[t][cat]] for t in TIERS),
                entry.get("note", ""),
            ]
        )
    start = len(rows) + 1
    for offset, domain in enumerate(sorted(SYSTEM_SERVICE_DOMAINS)):
        rows.append(
            [
                str(start + offset),
                domain,
                "Dịch vụ hệ thống",
                "Cho phép",
                "Cho phép",
                "Cho phép",
                "Hạ tầng Windows/trình duyệt (cập nhật, đăng nhập, kiểm tra chứng chỉ) — không tính vào 6 nhóm",
            ]
        )
    return rows


def main() -> int:
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    rows = build_rows()
    with OUTPUT.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(
            ["STT", "Tên miền", "Nhóm", "Mặc định 6–8 tuổi", "Mặc định 9–11 tuổi", "Mặc định 12–14 tuổi", "Ghi chú"]
        )
        writer.writerows(rows)
    print(f"Đã xuất {len(DOMAIN_CLASSIFICATION_TABLE)} mục phân loại + {len(SYSTEM_SERVICE_DOMAINS)} dịch vụ hệ thống -> {OUTPUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
