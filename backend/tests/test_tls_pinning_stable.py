"""Ghim chứng chỉ TLS dùng được trong thực tế (đề F5: agent ghim chứng chỉ, từ chối khi không khớp).

Trước đây script demo tắt kiểm tra TLS và không ghim, vì mỗi lần máy phụ huynh đổi IP thì
chứng chỉ tự ký được tạo lại với KHÓA MỚI -> mã ghim đổi -> máy trẻ phải ghim lại.
Nay khóa riêng được giữ nguyên, chỉ chứng chỉ đổi theo IP, nên mã ghim SPKI ổn định.
"""
from __future__ import annotations

from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from ogk_server.dev_cert import ensure_dev_tls_cert_with_status, spki_pin_for_cert
from ogk_shared.crypto_utils import compute_der_cert_sha256, verify_cert_pin

ROOT = Path(__file__).resolve().parents[2]


def _der(cert_path: Path) -> bytes:
    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    return cert.public_bytes(serialization.Encoding.DER)


def test_spki_pin_survives_certificate_regeneration(tmp_path: Path) -> None:
    first = ensure_dev_tls_cert_with_status(tmp_path, force=True)
    pin_before = spki_pin_for_cert(first.cert_path)
    der_before = _der(first.cert_path)

    # Giả lập máy phụ huynh đổi mạng: chứng chỉ được cấp lại
    second = ensure_dev_tls_cert_with_status(tmp_path, extra_ips=["10.99.0.7"], force=True)
    der_after = _der(second.cert_path)

    assert compute_der_cert_sha256(der_before) != compute_der_cert_sha256(der_after)
    assert spki_pin_for_cert(second.cert_path) == pin_before
    # Agent (verify_cert_pin) chấp nhận chứng chỉ mới nhờ mã ghim SPKI cũ
    assert verify_cert_pin(der_after, {pin_before}) is True


def test_wrong_pin_is_rejected(tmp_path: Path) -> None:
    res = ensure_dev_tls_cert_with_status(tmp_path, force=True)
    assert verify_cert_pin(_der(res.cert_path), {"0" * 64}) is False


def test_child_script_supports_and_remembers_server_pin() -> None:
    ps1 = (ROOT / "scripts/start-child-agent.ps1").read_text(encoding="utf-8")
    assert "[string]$ServerPin" in ps1
    assert "$env:OGK_SERVER_CERT_SHA256 = $ServerPin" in ps1
    assert ".ogk_server_pin" in ps1
    parent = (ROOT / "scripts/start-parent.sh").read_text(encoding="utf-8")
    assert "--print-pin" in parent
