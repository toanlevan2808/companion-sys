from __future__ import annotations

import argparse
import ipaddress
import os
import socket
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

import psutil
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtensionOID, NameOID


def detect_lan_ip() -> str | None:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            if ip and not ip.startswith("127."):
                return ip
    except Exception:
        pass
    return None


def detect_all_local_ips() -> list[str]:
    """Collects all active local IPv4/IPv6 addresses so dynamic DHCP changes are detected."""
    ips: list[str] = ["127.0.0.1", "::1"]
    seen = set(ips)

    primary = detect_lan_ip()
    if primary and primary not in seen:
        ips.append(primary)
        seen.add(primary)

    try:
        for addrs in psutil.net_if_addrs().values():
            for addr in addrs:
                if addr.family == socket.AF_INET:
                    raw = addr.address.split("%")[0].strip()
                    if raw and not raw.startswith("169.254.") and raw not in seen:
                        ips.append(raw)
                        seen.add(raw)
                elif addr.family == socket.AF_INET6:
                    raw = addr.address.split("%")[0].strip()
                    if raw and not raw.startswith("fe80:") and raw not in seen:
                        ips.append(raw)
                        seen.add(raw)
    except Exception:
        pass

    return ips


def _collect_expected_sans(extra_hosts: list[str] | None = None) -> tuple[set[str], set[str]]:
    """Returns (expected_ips, expected_dns_names) for the current machine state."""
    expected_ips: set[str] = set()
    expected_dns: set[str] = {"localhost"}

    hostname = socket.gethostname().strip()
    if hostname:
        expected_dns.add(hostname)
        if "." not in hostname:
            expected_dns.add(f"{hostname}.local")

    for ip in detect_all_local_ips():
        try:
            expected_ips.add(str(ipaddress.ip_address(ip)))
        except ValueError:
            pass

    env_extra = [
        item.strip()
        for item in os.environ.get("OGK_TLS_EXTRA_HOSTS", "").split(",")
        if item.strip()
    ]
    for raw in [*(extra_hosts or []), *env_extra]:
        cleaned = raw.strip()
        if not cleaned:
            continue
        try:
            expected_ips.add(str(ipaddress.ip_address(cleaned)))
        except ValueError:
            expected_dns.add(cleaned)

    return expected_ips, expected_dns


def _existing_cert_covers(
    cert_path: Path,
    key_path: Path,
    expected_ips: set[str],
    expected_dns: set[str],
) -> tuple[bool, str]:
    if not cert_path.exists() or not key_path.exists():
        return False, "missing"

    try:
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    except Exception:
        return False, "corrupt"

    now = datetime.now(timezone.utc)
    not_after = cert.not_valid_after_utc
    if not_after <= now + timedelta(days=7):
        return False, "expiring"

    try:
        san_ext = cert.extensions.get_extension_for_oid(
            ExtensionOID.SUBJECT_ALTERNATIVE_NAME
        ).value
    except x509.ExtensionNotFound:
        return False, "no_san"

    cert_ips = {str(ip) for ip in san_ext.get_values_for_type(x509.IPAddress)}
    cert_dns = set(san_ext.get_values_for_type(x509.DNSName))

    missing_ips = expected_ips - cert_ips
    missing_dns = expected_dns - cert_dns
    if missing_ips or missing_dns:
        return False, f"ip_or_host_changed(missing_ips={sorted(missing_ips)}, missing_dns={sorted(missing_dns)})"

    return True, "valid"


@dataclass(frozen=True)
class DevCertResult:
    cert_path: Path
    key_path: Path
    regenerated: bool
    reason: str
    ips: list[str]
    dns_names: list[str]


def ensure_dev_tls_cert_with_status(
    cert_dir: Path,
    extra_ips: list[str] | None = None,
    *,
    force: bool = False,
) -> DevCertResult:
    cert_dir.mkdir(parents=True, exist_ok=True)
    cert_path = cert_dir / "cert.pem"
    key_path = cert_dir / "key.pem"

    expected_ips, expected_dns = _collect_expected_sans(extra_ips)

    if not force:
        ok, reason = _existing_cert_covers(
            cert_path, key_path, expected_ips, expected_dns
        )
        if ok:
            return DevCertResult(
                cert_path=cert_path,
                key_path=key_path,
                regenerated=False,
                reason="up_to_date",
                ips=sorted(expected_ips),
                dns_names=sorted(expected_dns),
            )
    else:
        reason = "forced"

    # Giữ nguyên KHÓA RIÊNG cũ nếu đã có: khi IP máy phụ huynh đổi, chỉ cấp lại chứng chỉ
    # với IP mới, còn khóa công khai (SPKI) không đổi -> máy trẻ đã "ghim" SPKI vẫn
    # kết nối được, không phải ghim lại mỗi lần đổi mạng.
    private_key = None
    if key_path.exists():
        try:
            loaded = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
            if isinstance(loaded, rsa.RSAPrivateKey) and loaded.key_size >= 2048:
                private_key = loaded
        except Exception:
            private_key = None
    if private_key is None:
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    san_entries: list[x509.GeneralName] = [
        *[x509.DNSName(name) for name in sorted(expected_dns)],
        *[
            x509.IPAddress(ipaddress.ip_address(ip_str))
            for ip_str in sorted(expected_ips)
        ],
    ]

    lan_ip = detect_lan_ip()
    now = datetime.now(timezone.utc)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "OGK Dev"),
            x509.NameAttribute(NameOID.COMMON_NAME, lan_ip or "127.0.0.1"),
        ]
    )

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .sign(private_key, hashes.SHA256())
    )

    key_path.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))

    return DevCertResult(
        cert_path=cert_path,
        key_path=key_path,
        regenerated=True,
        reason=reason,
        ips=sorted(expected_ips),
        dns_names=sorted(expected_dns),
    )


def spki_pin_for_cert(cert_path: Path) -> str:
    """Mã ghim SPKI SHA-256 (64 hex) của chứng chỉ server — đưa cho máy trẻ (-ServerPin)."""
    import hashlib

    cert = x509.load_pem_x509_certificate(Path(cert_path).read_bytes())
    spki_der = cert.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(spki_der).hexdigest().lower()


def ensure_dev_tls_cert(
    cert_dir: Path,
    extra_ips: list[str] | None = None,
    *,
    force: bool = False,
) -> tuple[Path, Path]:
    result = ensure_dev_tls_cert_with_status(cert_dir, extra_ips, force=force)
    return result.cert_path, result.key_path


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Generate/refresh dev HTTPS certificate for current dynamic IPs"
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Force regeneration of cert.pem and key.pem",
    )
    parser.add_argument(
        "--extra",
        action="append",
        default=[],
        help="Additional IP or DNS hostname to include in SAN",
    )
    parser.add_argument(
        "--print-pin",
        action="store_true",
        help="Chỉ in mã ghim SPKI SHA-256 của certs/cert.pem (cho máy trẻ)",
    )
    args = parser.parse_args()

    if args.print_pin:
        print(spki_pin_for_cert(Path(__file__).resolve().parent.parent / "certs" / "cert.pem"))
        raise SystemExit(0)

    res = ensure_dev_tls_cert_with_status(
        Path(__file__).resolve().parent.parent / "certs",
        extra_ips=args.extra,
        force=args.force,
    )
    action = f"REGENERATED ({res.reason})" if res.regenerated else "REUSED (SAN up-to-date)"
    print(
        f"TLS cert {action}: {res.cert_path} | IPs={res.ips} | DNS={res.dns_names}"
    )
