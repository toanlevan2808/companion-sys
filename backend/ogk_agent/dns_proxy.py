from __future__ import annotations

import asyncio
import ipaddress
import logging
import socket
import struct
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable

from ogk_shared.domain_catalog import (
    SUGGESTED_BENCHMARK_GROUPS,
    TEST_20_EDU_DOMAINS,
    TEST_50_BLOCK_DOMAINS,
    classify_domain,
    match_doh_endpoint,
    match_safesearch,
    normalize_domain,
)

logger = logging.getLogger("ogk_agent.dns_proxy")

DNS_TYPE_A = 1
DNS_TYPE_CNAME = 5
DNS_TYPE_AAAA = 28
DNS_CLASS_IN = 1

RCODE_NOERROR = 0
RCODE_FORMERR = 1
RCODE_SERVFAIL = 2
RCODE_NXDOMAIN = 3

QTYPE_LABELS: dict[int, str] = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    65: "HTTPS",
}


def validate_loopback_dns_host(host: str) -> str:
    cleaned = (host or "").strip() or "127.0.0.1"
    if cleaned.lower() == "localhost":
        return "127.0.0.1"
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise ValueError(f"Địa chỉ DNS bind không hợp lệ: {host}") from exc
    if not addr.is_loopback:
        raise ValueError(
            "Bảo mật OGK-Agent: DNS proxy chỉ được phép lắng nghe trên 127.0.0.1 (loopback)."
        )
    return str(addr)


def encode_dns_name(domain: str) -> bytes:
    clean = normalize_domain(domain)
    if not clean:
        return b"\x00"
    parts = [p for p in clean.split(".") if p]
    out = bytearray()
    for part in parts:
        try:
            encoded = part.encode("idna")[:63]
        except UnicodeError:
            encoded = part.encode("ascii", errors="ignore")[:63]
        if not encoded:
            continue
        out.append(len(encoded))
        out.extend(encoded)
    out.append(0)
    return bytes(out)


def decode_dns_name(packet: bytes, offset: int) -> tuple[str, int]:
    """Decode an RFC 1035 domain name starting at `offset`, supporting compression pointers."""
    labels: list[str] = []
    visited: set[int] = set()
    cur = offset
    next_offset: int | None = None
    length = len(packet)

    while cur < length:
        if cur in visited:
            raise ValueError("DNS name compression pointer loop")
        visited.add(cur)
        token = packet[cur]
        if token == 0:
            if next_offset is None:
                next_offset = cur + 1
            cur += 1
            break
        if (token & 0xC0) == 0xC0:
            if cur + 1 >= length:
                raise ValueError("Truncated DNS compression pointer")
            ptr = ((token & 0x3F) << 8) | packet[cur + 1]
            if next_offset is None:
                next_offset = cur + 2
            cur = ptr
            continue
        if token > 63:
            raise ValueError(f"Invalid DNS label length {token}")
        end = cur + 1 + token
        if end > length:
            raise ValueError("Truncated DNS label")
        labels.append(packet[cur + 1 : end].decode("utf-8", errors="replace"))
        cur = end

    return ".".join(labels).lower(), (next_offset if next_offset is not None else cur)


@dataclass(frozen=True)
class ParsedDnsQuestion:
    tx_id: int
    flags: int
    qdcount: int
    qname: str
    qtype: int
    qclass: int
    question_end: int


def parse_dns_query(packet: bytes) -> ParsedDnsQuestion | None:
    if len(packet) < 12:
        return None
    tx_id, flags, qdcount, _ancount, _nscount, _arcount = struct.unpack(
        "!HHHHHH", packet[:12]
    )
    if qdcount < 1:
        return None
    try:
        qname, qname_end = decode_dns_name(packet, 12)
        if qname_end + 4 > len(packet):
            return None
        qtype, qclass = struct.unpack("!HH", packet[qname_end : qname_end + 4])
    except ValueError:
        return None
    return ParsedDnsQuestion(
        tx_id=tx_id,
        flags=flags,
        qdcount=qdcount,
        qname=normalize_domain(qname),
        qtype=qtype,
        qclass=qclass,
        question_end=qname_end + 4,
    )


def build_dns_query_packet(
    domain: str, qtype: int = DNS_TYPE_A, tx_id: int = 0x1234
) -> bytes:
    """Construct an RFC 1035 standard query packet (RD=1)."""
    header = struct.pack("!HHHHHH", tx_id & 0xFFFF, 0x0100, 1, 0, 0, 0)
    question = encode_dns_name(domain) + struct.pack("!HH", qtype, DNS_CLASS_IN)
    return header + question


def _build_rr(
    owner_name: str | bytes,
    rtype: int,
    rdata: bytes,
    ttl: int = 300,
    rclass: int = DNS_CLASS_IN,
) -> bytes:
    owner_wire = (
        owner_name if isinstance(owner_name, bytes) else encode_dns_name(owner_name)
    )
    return owner_wire + struct.pack("!HHIH", rtype, rclass, ttl, len(rdata)) + rdata


def build_dns_response(
    query_packet: bytes,
    question: ParsedDnsQuestion,
    *,
    rcode: int,
    answers: list[bytes] | None = None,
    authoritative: bool = True,
) -> bytes:
    ans_list = answers or []
    rd = question.flags & 0x0100
    qr = 0x8000
    aa = 0x0400 if authoritative else 0
    ra = 0x0080
    resp_flags = qr | aa | rd | ra | (rcode & 0x0F)
    header = struct.pack(
        "!HHHHHH",
        question.tx_id,
        resp_flags,
        1,
        len(ans_list),
        0,
        0,
    )
    question_section = encode_dns_name(question.qname) + struct.pack(
        "!HH", question.qtype, question.qclass
    )
    return header + question_section + b"".join(ans_list)


def parse_dns_response_summary(packet: bytes) -> dict[str, Any]:
    """Decode DNS response wire packet into human-readable CNAME/A/RCODE fields for verification."""
    if len(packet) < 12:
        return {"valid": False, "rcode": -1, "answers": []}
    tx_id, flags, qdcount, ancount, _nscount, _arcount = struct.unpack(
        "!HHHHHH", packet[:12]
    )
    rcode = flags & 0x0F
    offset = 12
    qname = ""
    qtype = 0
    for _ in range(qdcount):
        qname, offset = decode_dns_name(packet, offset)
        if offset + 4 <= len(packet):
            qtype, _qclass = struct.unpack("!HH", packet[offset : offset + 4])
            offset += 4
    answers: list[dict[str, str]] = []
    for _ in range(ancount):
        if offset >= len(packet):
            break
        aname, offset = decode_dns_name(packet, offset)
        if offset + 10 > len(packet):
            break
        rtype, _rclass, ttl, rdlength = struct.unpack(
            "!HHIH", packet[offset : offset + 10]
        )
        offset += 10
        rdata = packet[offset : offset + rdlength]
        value = ""
        if rtype == DNS_TYPE_A and len(rdata) == 4:
            value = socket.inet_ntop(socket.AF_INET, rdata)
        elif rtype == DNS_TYPE_AAAA and len(rdata) == 16:
            value = socket.inet_ntop(socket.AF_INET6, rdata)
        elif rtype == DNS_TYPE_CNAME:
            value, _ = decode_dns_name(packet, offset)
        else:
            value = rdata.hex()
        offset += rdlength
        answers.append(
            {
                "name": aname,
                "type": QTYPE_LABELS.get(rtype, str(rtype)),
                "ttl": str(ttl),
                "value": value,
            }
        )
    rcode_names = {
        RCODE_NOERROR: "NOERROR",
        RCODE_FORMERR: "FORMERR",
        RCODE_SERVFAIL: "SERVFAIL",
        RCODE_NXDOMAIN: "NXDOMAIN",
    }
    return {
        "valid": True,
        "txId": tx_id,
        "qname": qname,
        "qtype": QTYPE_LABELS.get(qtype, str(qtype)),
        "rcode": rcode,
        "rcodeLabel": rcode_names.get(rcode, f"RCODE_{rcode}"),
        "answers": answers,
    }


@dataclass
class DnsPolicyConfig:
    age_tier: str = "9-11"
    safe_search_enabled: bool = True
    block_doh: bool = True
    game_budget_locked: bool = False
    category_policies: dict[str, str] = field(default_factory=dict)
    custom_blocked_domains: set[str] = field(default_factory=set)
    custom_allowed_domains: set[str] = field(default_factory=set)
    block_mode: str = "nxdomain"  # "nxdomain" | "sinkhole"
    sinkhole_ip: str = "0.0.0.0"


PolicyProvider = Callable[[], DnsPolicyConfig]
UpstreamResolver = Callable[[bytes, str, int], Awaitable[bytes | None]]


class LocalDnsProxyServer:
    """
    Pure-Python RFC 1035 local DNS proxy listening strictly on 127.0.0.1:53 (UDP + TCP).
    Enforces:
      - 6-category domain classification + age 6-11 defaults
      - Exact domain + full subdomain blocking inheritance
      - Protected education/child-safety exceptions (*.edu.vn, tongdai111.vn, etc.)
      - SafeSearch DNS CNAME + A rewrites (Google, Bing, DuckDuckGo, YouTube)
      - Aggregate counters (privacy-preserving: does not retain full allowed URL history)
    """

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 53,
        upstream_host: str = "8.8.8.8",
        upstream_port: int = 53,
        policy_provider: PolicyProvider | None = None,
        upstream_resolver: UpstreamResolver | None = None,
        on_blocked_domain: Callable[[dict[str, Any]], None] | None = None,
        on_domain_query: Callable[[dict[str, Any]], None] | None = None,
        listen_ipv6: bool = False,
    ) -> None:
        self.host = validate_loopback_dns_host(host)
        # Lỗi 5: Windows hỏi DNS qua CẢ IPv4 lẫn IPv6. Nếu proxy chỉ nghe 127.0.0.1 thì
        # máy chủ DNS IPv6 do router cấp vẫn trả lời -> lọc web bị lách. Nghe thêm [::1]:53.
        self.listen_ipv6 = bool(listen_ipv6)
        self.ipv6_listening: bool = False
        self._udp_transport6: asyncio.DatagramTransport | None = None
        self._tcp_server6: asyncio.AbstractServer | None = None
        self.port = int(port)
        self.upstream_host = upstream_host
        self.upstream_port = int(upstream_port)
        self._policy_provider = policy_provider or (lambda: DnsPolicyConfig())
        self._upstream_resolver = upstream_resolver
        self._on_blocked_domain = on_blocked_domain
        self._on_domain_query = on_domain_query

        self._udp_transport: asyncio.DatagramTransport | None = None
        self._tcp_server: asyncio.AbstractServer | None = None
        self.bound_port: int | None = None
        self.running: bool = False
        self.bind_error: str | None = None

        self.total_queries: int = 0
        self.allowed_queries: int = 0
        self.blocked_queries: int = 0
        self.safesearch_rewrites: int = 0
        self.doh_blocked_queries: int = 0
        self.system_enforcement_status: dict[str, Any] = {}
        self.recent_events: deque[dict[str, Any]] = deque(maxlen=25)

    def get_stats(self) -> dict[str, Any]:
        return {
            "running": self.running,
            "host": self.host,
            "port": self.bound_port if self.bound_port is not None else self.port,
            "configuredPort": self.port,
            "upstreamDns": f"{self.upstream_host}:{self.upstream_port}",
            "bindError": self.bind_error,
            "totalQueries": self.total_queries,
            "allowedQueries": self.allowed_queries,
            "blockedQueries": self.blocked_queries,
            "safesearchRewrites": self.safesearch_rewrites,
            "dohBlockedQueries": self.doh_blocked_queries,
            "ipv6Listening": self.ipv6_listening,
            "systemEnforcement": self.system_enforcement_status,
            "recentEvents": list(self.recent_events),
        }

    def evaluate_domain(self, domain: str, qtype: int = DNS_TYPE_A) -> dict[str, Any]:
        cfg = self._policy_provider()
        norm = normalize_domain(domain)

        # 0. DoH (DNS-over-HTTPS) endpoint & canary bypass protection
        doh_match = match_doh_endpoint(norm)
        if cfg.block_doh and doh_match is not None:
            matched_host, provider_label = doh_match
            return {
                "domain": norm,
                "action": "block",
                "rcode": "NOERROR (0.0.0.0)" if cfg.block_mode == "sinkhole" else "NXDOMAIN",
                "categoryId": "doh",
                "categoryName": "Điểm cuối DoH",
                "matchedRuleDomain": matched_host,
                "subdomainInherited": matched_host != norm,
                "protectedException": False,
                "dohBypassDetected": True,
                "dohProvider": provider_label,
                "safeSearchApplied": False,
                "safeSearchTarget": None,
                "safeSearchIp": None,
                "reason": (
                    f"Phát hiện điểm cuối DNS-over-HTTPS ({provider_label}): "
                    "trả NXDOMAIN để ngăn trình duyệt vượt qua bộ lọc DNS cục bộ 127.0.0.1:53."
                ),
            }

        classification = classify_domain(
            norm,
            category_policies=cfg.category_policies,
            custom_blocked_domains=cfg.custom_blocked_domains,
            custom_allowed_domains=cfg.custom_allowed_domains,
            age_tier=cfg.age_tier,
        )

        # Respect Game category budget lock even if games policy was 'limit'/'allow'
        if (
            cfg.game_budget_locked
            and classification["categoryId"] == "games"
            and not classification["protectedException"]
        ):
            classification["blocked"] = True
            classification["policy"] = "block"
            classification["reason"] = (
                "Ngân sách thời gian nhóm Trò chơi hôm nay đã hết — tạm chặn tên miền trò chơi."
            )

        # 1. Blocked check (with SafeSearch bypassed only if the domain itself is blocked)
        if classification["blocked"]:
            return {
                "domain": norm,
                "action": "block",
                "rcode": "NOERROR (0.0.0.0)" if cfg.block_mode == "sinkhole" else "NXDOMAIN",
                "categoryId": classification["categoryId"],
                "categoryName": classification["categoryName"],
                "matchedRuleDomain": classification["matchedRuleDomain"],
                "subdomainInherited": classification["subdomainInherited"],
                "protectedException": False,
                "safeSearchApplied": False,
                "safeSearchTarget": None,
                "safeSearchIp": None,
                "reason": classification["reason"],
            }

        # 2. SafeSearch DNS CNAME/A enforcement
        if cfg.safe_search_enabled:
            target = match_safesearch(norm)
            if target is not None:
                return {
                    "domain": norm,
                    "action": "safesearch",
                    "rcode": "NOERROR",
                    "categoryId": classification["categoryId"],
                    "categoryName": classification["categoryName"],
                    "matchedRuleDomain": classification["matchedRuleDomain"] or norm,
                    "subdomainInherited": classification["subdomainInherited"],
                    "protectedException": classification["protectedException"],
                    "safeSearchApplied": True,
                    "safeSearchProvider": target.provider,
                    "safeSearchTarget": target.cname_target,
                    "safeSearchIp": target.ipv4_address,
                    "reason": f"Cưỡng chế {target.provider}: CNAME → {target.cname_target} (A → {target.ipv4_address}).",
                }

        # 3. Allowed (or non-blocking limit)
        return {
            "domain": norm,
            "action": "allow",
            "rcode": "NOERROR",
            "categoryId": classification["categoryId"],
            "categoryName": classification["categoryName"],
            "matchedRuleDomain": classification["matchedRuleDomain"],
            "subdomainInherited": classification["subdomainInherited"],
            "protectedException": classification["protectedException"],
            "safeSearchApplied": False,
            "safeSearchTarget": None,
            "safeSearchIp": None,
            "reason": classification["reason"],
        }

    def run_benchmark(self) -> dict[str, Any]:
        """
        Run BOTH:
        - Suggested 6-group 60-domain dataset matching specification (20 Edu, 10 Kids Entertainment,
          8 Social, 7 Games, 5 DoH endpoints, 10 Neutral Simulated Block)
        - Compatibility 50-block + 20-edu + SafeSearch verification
        """
        cfg = self._policy_provider()
        block_results: list[dict[str, Any]] = []
        blocked_hits = 0
        for d in TEST_50_BLOCK_DOMAINS:
            ev = self.evaluate_domain(d, DNS_TYPE_A)
            is_blocked = ev["action"] == "block"
            if is_blocked:
                blocked_hits += 1
            block_results.append(
                {
                    "domain": d,
                    "blocked": is_blocked,
                    "categoryId": ev["categoryId"],
                    "categoryName": ev["categoryName"],
                    "matchedRuleDomain": ev["matchedRuleDomain"],
                    "subdomainInherited": ev["subdomainInherited"],
                }
            )

        edu_results: list[dict[str, Any]] = []
        false_positives = 0
        for d in TEST_20_EDU_DOMAINS:
            ev = self.evaluate_domain(d, DNS_TYPE_A)
            is_blocked = ev["action"] == "block"
            if is_blocked:
                false_positives += 1
            edu_results.append(
                {
                    "domain": d,
                    "blocked": is_blocked,
                    "categoryId": ev["categoryId"],
                    "protectedException": ev["protectedException"],
                }
            )

        safesearch_checks = [
            self.evaluate_domain(host, DNS_TYPE_A)
            for host in (
                "www.google.com",
                "www.bing.com",
                "duckduckgo.com",
                "www.youtube.com",
            )
        ]

        # 6-group Suggested Dataset (20 + 10 + 8 + 7 + 5 + 10 = 60 entries)
        suggested_groups: list[dict[str, Any]] = []
        suggested_total = 0
        for grp in SUGGESTED_BENCHMARK_GROUPS:
            domains = list(grp["domains"])
            suggested_total += len(domains)
            items = []
            grp_blocked = 0
            grp_allowed = 0
            for d in domains:
                ev = self.evaluate_domain(d, DNS_TYPE_A)
                is_blk = ev["action"] == "block"
                if is_blk:
                    grp_blocked += 1
                else:
                    grp_allowed += 1
                items.append(
                    {
                        "domain": d,
                        "action": ev["action"],
                        "rcode": ev["rcode"],
                        "blocked": is_blk,
                        "dohBypassDetected": bool(ev.get("dohBypassDetected")),
                        "categoryName": ev["categoryName"],
                    }
                )

            gid = grp["id"]
            if gid == "education":
                passed = grp_blocked == 0
                summary = f"0 dương tính giả ({grp_allowed}/{len(domains)} mở)"
            elif gid == "entertainment_safe":
                # 6-8 blocks entertainment; 9-11 & 12-14 permit/limit kids entertainment
                expect_blk = cfg.age_tier == "6-8" or cfg.category_policies.get("entertainment") == "block"
                passed = (grp_blocked == len(domains)) if expect_blk else (grp_allowed == len(domains))
                summary = (
                    f"{grp_blocked}/{len(domains)} chặn (chế độ 6–8t)"
                    if expect_blk
                    else f"{grp_allowed}/{len(domains)} mở có giám sát"
                )
            elif gid == "social":
                expect_blk = cfg.category_policies.get("social", "block" if cfg.age_tier != "12-14" else "limit") == "block"
                passed = (grp_blocked == len(domains)) if expect_blk else True
                summary = f"{grp_blocked}/{len(domains)} chặn theo mặc định 6–11t"
            elif gid == "games":
                expect_blk = cfg.game_budget_locked or cfg.category_policies.get("games", "block" if cfg.age_tier != "12-14" else "limit") == "block"
                passed = (grp_blocked == len(domains)) if expect_blk else (grp_allowed == len(domains))
                summary = (
                    f"{grp_blocked}/{len(domains)} chặn (hết ngân sách / khóa Game)"
                    if expect_blk
                    else f"{grp_allowed}/{len(domains)} mở theo ngân sách Game"
                )
            elif gid == "doh":
                passed = (grp_blocked == len(domains)) if cfg.block_doh else True
                summary = f"Phát hiện & chặn {grp_blocked}/{len(domains)} điểm cuối DoH"
            else:
                passed = grp_blocked == len(domains)
                summary = f"{grp_blocked}/{len(domains)} tên miền mô phỏng bị chặn"

            suggested_groups.append(
                {
                    "id": gid,
                    "name": grp["name"],
                    "expectedCount": grp["expectedCount"],
                    "actualCount": len(domains),
                    "principle": grp["principle"],
                    "blockedCount": grp_blocked,
                    "allowedCount": grp_allowed,
                    "passed": passed,
                    "summary": summary,
                    "items": items,
                }
            )

        total_block = len(TEST_50_BLOCK_DOMAINS)
        total_edu = len(TEST_20_EDU_DOMAINS)
        block_rate = round((blocked_hits / total_block) * 100.0, 2) if total_block else 0.0
        return {
            "totalBlockTestDomains": total_block,
            "blockedCount": blocked_hits,
            "blockRatePercent": block_rate,
            "passedBlockThreshold95": block_rate >= 95.0,
            "totalEduTestDomains": total_edu,
            "eduFalsePositives": false_positives,
            "passedZeroFalsePositives": false_positives == 0,
            "safesearchChecks": safesearch_checks,
            "blockResults": block_results,
            "eduResults": edu_results,
            "suggestedDataset": {
                "totalDomains": suggested_total,
                "overallPassed": all(g["passed"] for g in suggested_groups),
                "groups": suggested_groups,
            },
        }

    async def process_wire_query(self, raw_packet: bytes) -> bytes:
        question = parse_dns_query(raw_packet)
        if question is None:
            if len(raw_packet) >= 2:
                tx_id = struct.unpack("!H", raw_packet[:2])[0]
                return struct.pack("!HHHHHH", tx_id, 0x8101, 0, 0, 0, 0)
            return b""

        self.total_queries += 1
        cfg = self._policy_provider()
        decision = self.evaluate_domain(question.qname, question.qtype)
        now_iso = datetime.now(timezone.utc).isoformat()

        if decision["action"] == "block":
            self.blocked_queries += 1
            if decision.get("dohBypassDetected"):
                self.doh_blocked_queries += 1
            event = {
                "timestamp": now_iso,
                "domain": question.qname,
                "qtype": QTYPE_LABELS.get(question.qtype, str(question.qtype)),
                "action": "block",
                "categoryId": decision["categoryId"],
                "categoryName": decision["categoryName"],
                "dohBypassDetected": bool(decision.get("dohBypassDetected")),
                "reason": decision["reason"],
            }
            self.recent_events.appendleft(event)
            if self._on_blocked_domain:
                try:
                    self._on_blocked_domain(event)
                except Exception:
                    pass

            if cfg.block_mode == "sinkhole":
                if question.qtype == DNS_TYPE_A:
                    ip_bytes = socket.inet_pton(socket.AF_INET, cfg.sinkhole_ip)
                    rr = _build_rr(question.qname, DNS_TYPE_A, ip_bytes, ttl=60)
                    return build_dns_response(
                        raw_packet, question, rcode=RCODE_NOERROR, answers=[rr]
                    )
                if question.qtype == DNS_TYPE_AAAA:
                    return build_dns_response(
                        raw_packet, question, rcode=RCODE_NOERROR, answers=[]
                    )
            return build_dns_response(
                raw_packet, question, rcode=RCODE_NXDOMAIN, answers=[]
            )

        if decision["action"] == "safesearch":
            self.safesearch_rewrites += 1
            cname_target = str(decision["safeSearchTarget"])
            ipv4 = str(decision["safeSearchIp"])
            safe_event = {
                "timestamp": now_iso,
                "domain": question.qname,
                "qtype": QTYPE_LABELS.get(question.qtype, str(question.qtype)),
                "action": "safesearch",
                "categoryId": decision["categoryId"],
                "categoryName": decision.get("safeSearchProvider", "SafeSearch"),
                "reason": f"CNAME → {cname_target}",
            }
            self.recent_events.appendleft(safe_event)
            if self._on_domain_query:
                try:
                    self._on_domain_query(safe_event)
                except Exception:
                    pass
            answers: list[bytes] = []
            cname_rdata = encode_dns_name(cname_target)
            if question.qtype == DNS_TYPE_CNAME:
                answers.append(
                    _build_rr(question.qname, DNS_TYPE_CNAME, cname_rdata, ttl=300)
                )
            elif question.qtype == DNS_TYPE_A:
                answers.append(
                    _build_rr(question.qname, DNS_TYPE_CNAME, cname_rdata, ttl=300)
                )
                answers.append(
                    _build_rr(
                        cname_target,
                        DNS_TYPE_A,
                        socket.inet_pton(socket.AF_INET, ipv4),
                        ttl=300,
                    )
                )
            elif question.qtype == DNS_TYPE_AAAA:
                # Return CNAME only so dual-stack clients don't bypass SafeSearch via raw IPv6
                answers.append(
                    _build_rr(question.qname, DNS_TYPE_CNAME, cname_rdata, ttl=300)
                )
            else:
                answers.append(
                    _build_rr(question.qname, DNS_TYPE_CNAME, cname_rdata, ttl=300)
                )

            return build_dns_response(
                raw_packet, question, rcode=RCODE_NOERROR, answers=answers
            )

        # Allowed -> forward to upstream DNS (do NOT retain allowed URL history)
        self.allowed_queries += 1
        if self._on_domain_query:
            try:
                self._on_domain_query(
                    {
                        "timestamp": now_iso,
                        "domain": question.qname,
                        "qtype": QTYPE_LABELS.get(question.qtype, str(question.qtype)),
                        "action": "allow",
                        "categoryId": decision["categoryId"],
                        "categoryName": decision["categoryName"],
                    }
                )
            except Exception:
                pass
        upstream_resp = await self._forward_upstream(
            raw_packet, question.qname, question.qtype
        )
        if upstream_resp is not None and len(upstream_resp) >= 12:
            # Ensure TX ID matches client request
            return struct.pack("!H", question.tx_id) + upstream_resp[2:]
        return build_dns_response(
            raw_packet,
            question,
            rcode=RCODE_SERVFAIL,
            answers=[],
            authoritative=False,
        )

    async def _forward_upstream(
        self, raw_packet: bytes, qname: str, qtype: int
    ) -> bytes | None:
        if self._upstream_resolver is not None:
            return await self._upstream_resolver(raw_packet, qname, qtype)

        loop = asyncio.get_running_loop()

        def _udp_exchange() -> bytes | None:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(2.5)
            try:
                sock.sendto(raw_packet, (self.upstream_host, self.upstream_port))
                data, _ = sock.recvfrom(4096)
                return data
            except OSError:
                return None
            finally:
                sock.close()

        return await loop.run_in_executor(None, _udp_exchange)

    async def start(self) -> None:
        if self.running:
            return
        loop = asyncio.get_running_loop()
        server = self

        class _DnsUdpProtocol(asyncio.DatagramProtocol):
            def connection_made(self, transport: asyncio.BaseTransport) -> None:
                self.transport = transport  # type: ignore[assignment]

            def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
                async def _reply() -> None:
                    resp = await server.process_wire_query(data)
                    if resp:
                        self.transport.sendto(resp, addr)  # type: ignore[attr-defined]

                asyncio.create_task(_reply())

        try:
            transport, _ = await loop.create_datagram_endpoint(
                _DnsUdpProtocol,
                local_addr=(self.host, self.port),
            )
            self._udp_transport = transport  # type: ignore[assignment]
            sock_info = transport.get_extra_info("sockname")
            if sock_info and len(sock_info) >= 2:
                self.bound_port = int(sock_info[1])
            else:
                self.bound_port = self.port

            self._tcp_server = await asyncio.start_server(
                self._handle_tcp_client,
                host=self.host,
                port=self.bound_port,
            )
            self.running = True
            self.bind_error = None
            logger.info(
                "Local DNS proxy listening on %s:%s (UDP + TCP)",
                self.host,
                self.bound_port,
            )
            if self.listen_ipv6:
                await self._start_ipv6_listener(_DnsUdpProtocol)
        except OSError as exc:
            self.running = False
            self.bind_error = str(exc)
            if self._udp_transport is not None:
                self._udp_transport.close()
                self._udp_transport = None
            logger.warning(
                "Could not bind local DNS proxy on %s:%s (%s). "
                "On Windows SYSTEM / Linux root port 53 is available; in user-space set OGK_DNS_PORT.",
                self.host,
                self.port,
                exc,
            )

    async def _handle_tcp_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            length_bytes = await asyncio.wait_for(reader.readexactly(2), timeout=3.0)
            (msg_len,) = struct.unpack("!H", length_bytes)
            if msg_len == 0 or msg_len > 65535:
                return
            payload = await asyncio.wait_for(reader.readexactly(msg_len), timeout=3.0)
            resp = await self.process_wire_query(payload)
            if resp:
                writer.write(struct.pack("!H", len(resp)) + resp)
                await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _start_ipv6_listener(self, protocol_factory) -> None:
        loop = asyncio.get_running_loop()
        try:
            transport6, _ = await loop.create_datagram_endpoint(
                protocol_factory,
                local_addr=("::1", self.bound_port),
                family=socket.AF_INET6,
            )
            self._udp_transport6 = transport6  # type: ignore[assignment]
            self._tcp_server6 = await asyncio.start_server(
                self._handle_tcp_client,
                host="::1",
                port=self.bound_port,
                family=socket.AF_INET6,
            )
            self.ipv6_listening = True
            logger.info("Local DNS proxy cũng nghe trên [::1]:%s (IPv6)", self.bound_port)
        except OSError as exc:
            self.ipv6_listening = False
            if self._udp_transport6 is not None:
                self._udp_transport6.close()
                self._udp_transport6 = None
            logger.warning("Không mở được DNS proxy IPv6 [::1]:%s (%s)", self.bound_port, exc)

    async def stop(self) -> None:
        self.running = False
        self.ipv6_listening = False
        if self._udp_transport6 is not None:
            self._udp_transport6.close()
            self._udp_transport6 = None
        if self._tcp_server6 is not None:
            self._tcp_server6.close()
            await self._tcp_server6.wait_closed()
            self._tcp_server6 = None
        if self._udp_transport is not None:
            self._udp_transport.close()
            self._udp_transport = None
        if self._tcp_server is not None:
            self._tcp_server.close()
            await self._tcp_server.wait_closed()
            self._tcp_server = None
        self.bound_port = None
