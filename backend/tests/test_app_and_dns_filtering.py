from __future__ import annotations

import asyncio
import hashlib
import shutil
import socket
import struct
import sys
import tempfile
import types
import unittest
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

# Allow running pure-stdlib tests even in minimal containers without third-party psutil
if "psutil" not in sys.modules:
    _stub_psutil = types.ModuleType("psutil")
    _stub_psutil.process_iter = lambda *_args, **_kwargs: []  # type: ignore[attr-defined]
    sys.modules["psutil"] = _stub_psutil

from ogk_agent.dns_proxy import (  # noqa: E402
    DNS_TYPE_A,
    DNS_TYPE_AAAA,
    DNS_TYPE_CNAME,
    DnsPolicyConfig,
    LocalDnsProxyServer,
    RCODE_NOERROR,
    RCODE_NXDOMAIN,
    build_dns_query_packet,
    build_dns_response,
    parse_dns_query,
    parse_dns_response_summary,
    validate_loopback_dns_host,
)
from ogk_agent.system_enforcer import SystemDnsAndDohEnforcer  # noqa: E402
from ogk_shared.binary_hash import (  # noqa: E402
    compute_file_sha256,
    is_protected_process,
    match_executable_against_rules,
    normalize_sha256_list,
)
from ogk_shared.domain_catalog import (  # noqa: E402
    AGE_TIER_WEB_DEFAULTS,
    DOMAIN_CLASSIFICATION_TABLE,
    SUGGESTED_BENCHMARK_GROUPS,
    SUGGESTED_DOH_5_DOMAINS,
    SUGGESTED_EDU_20_DOMAINS,
    SUGGESTED_ENTERTAINMENT_10_DOMAINS,
    SUGGESTED_GAMES_7_DOMAINS,
    SUGGESTED_SIMULATED_BLOCK_10_DOMAINS,
    SUGGESTED_SOCIAL_8_DOMAINS,
    TEST_20_EDU_DOMAINS,
    TEST_50_BLOCK_DOMAINS,
    WEB_CATEGORIES_6,
    classify_domain,
    match_doh_endpoint,
    match_safesearch,
)


class _FakeProcess:
    def __init__(self, pid: int, name: str, exe: str | None) -> None:
        self.info = {"pid": pid, "name": name, "exe": exe}
        self.terminated = False
        self.killed = False

    def terminate(self) -> None:
        self.terminated = True

    def wait(self, timeout: float = 0.0) -> None:
        return None

    def is_running(self) -> bool:
        return False

    def kill(self) -> None:
        self.killed = True


class TestSha256AppControlAndDialog(unittest.TestCase):
    def test_renamed_executable_detected_via_sha256_and_never_silent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            notepad_path = Path(tmp) / "notepad.exe"
            renamed_path = Path(tmp) / "game.exe"
            binary_bytes = b"MZ-OGK-DEMO-NOTEPAD-BINARY-CONTENT-2026" * 64
            notepad_path.write_bytes(binary_bytes)
            shutil.copyfile(notepad_path, renamed_path)

            expected_sha = hashlib.sha256(binary_bytes).hexdigest().lower()
            self.assertEqual(compute_file_sha256(notepad_path), expected_sha)
            self.assertEqual(compute_file_sha256(renamed_path), expected_sha)

            rules = [
                {
                    "id": "app-notepad",
                    "name": "Notepad / Ghi chú",
                    "category": "Học tập",
                    "enabled": False,
                    "executableNames": ["notepad.exe"],
                    "sha256Hashes": [expected_sha],
                    "blockReason": "Bố mẹ tạm khóa Notepad trong khung giờ kiểm tra bài tập.",
                    "blockDurationLabel": "Đến 21:00 tối nay",
                }
            ]

            # Process has been renamed from notepad.exe -> game.exe, yet binary SHA-256 matches!
            match = match_executable_against_rules(
                process_name="game.exe",
                executable_path=str(renamed_path),
                sha256_hex=compute_file_sha256(renamed_path),
                app_rules=rules,
            )
            self.assertIsNotNone(match)
            assert match is not None
            self.assertEqual(match.rule_id, "app-notepad")
            self.assertEqual(match.rule_name, "Notepad / Ghi chú")
            self.assertEqual(match.matched_by, "sha256")
            self.assertEqual(match.matched_sha256, expected_sha)
            self.assertEqual(match.process_name, "game.exe")
            self.assertIn("tạm khóa Notepad", match.reason)
            self.assertEqual(match.duration_label, "Đến 21:00 tối nay")

    def test_protected_system_processes_never_blocked(self) -> None:
        self.assertTrue(is_protected_process("explorer.exe"))
        self.assertTrue(is_protected_process("EmergencyDialer.exe"))
        match = match_executable_against_rules(
            process_name="explorer.exe",
            executable_path="C:\\Windows\\explorer.exe",
            sha256_hex="a" * 64,
            app_rules=[
                {
                    "id": "evil-rule",
                    "name": "Explorer",
                    "category": "Giải trí",
                    "enabled": False,
                    "executableNames": ["explorer.exe"],
                    "sha256Hashes": ["a" * 64],
                }
            ],
        )
        self.assertIsNone(match)

    def test_normalize_sha256_list_filters_invalid_entries(self) -> None:
        valid = "A" * 64
        cleaned = normalize_sha256_list([valid, "not-a-hash", f"  {valid.lower()}  ", "1234"])
        self.assertEqual(cleaned, ["a" * 64])

    def test_cross_platform_bare_process_name_matches_exe_rule(self) -> None:
        match = match_executable_against_rules(
            process_name="discord",
            executable_path="/usr/bin/discord",
            sha256_hex=None,
            app_rules=[
                {
                    "id": "app-discord",
                    "name": "Discord",
                    "category": "Mạng xã hội",
                    "enabled": False,
                    "executableNames": ["discord.exe"],
                    "sha256Hashes": [],
                    "blockReason": "Tạm khóa Discord trong giờ học.",
                    "blockDurationLabel": "Đến 21:00",
                }
            ],
        )
        self.assertIsNotNone(match)
        assert match is not None
        self.assertEqual(match.rule_id, "app-discord")
        self.assertEqual(match.matched_by, "process_name")
        self.assertEqual(match.process_name, "discord")

    def test_system_dns_enforcer_reports_status_safely(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            enforcer = SystemDnsAndDohEnforcer(Path(tmp))
            status = enforcer.get_status()
            self.assertIn("isElevated", status)
            self.assertIn("systemDnsEnforced", status)
            self.assertFalse(status["systemDnsEnforced"])
            # Calling apply with non-53 port or non-root returns structured diagnostic without crashing
            applied = enforcer.apply(dns_port=5353, dns_proxy_running=True)
            self.assertFalse(applied["systemDnsEnforced"])
            self.assertTrue(bool(applied.get("lastError")))

    def test_process_monitor_terminates_and_emits_explanation_if_schemas_available(self) -> None:
        try:
            from ogk_agent.process_monitor import scan_and_enforce_processes
            from ogk_shared.schemas import AppRuleSchema, PolicyBundleSchema
        except ImportError:
            self.skipTest("pydantic not installed in pure-stdlib container")

        with tempfile.TemporaryDirectory() as tmp:
            renamed_path = Path(tmp) / "game.exe"
            payload = b"MZ-NOTEPAD-EXECUTABLE-SAMPLE-V2" * 32
            renamed_path.write_bytes(payload)
            sha = compute_file_sha256(renamed_path)
            assert sha is not None

            fake_proc = _FakeProcess(pid=4242, name="game.exe", exe=str(renamed_path))
            # Lược đồ hiện tại bắt buộc thêm các trường hồ sơ/thiết bị và
            # AppRuleSchema bắt buộc verification + iconType.
            from ogk_shared.schemas import AgeTierId, utc_iso

            policy = PolicyBundleSchema(
                deviceId="dev-test",
                childName="Minh Anh",
                childAge=10,
                deviceName="PC-Test",
                consentDate="03/12/2026",
                ageTier=AgeTierId.AGE_9_11,
                policyVersion=1,
                dailyLimitMinutes=90,
                bonusMinutes=0,
                entertainmentRemaining=60,
                limitPausedToday=False,
                safeSearchEnabled=True,
                updatedAt=utc_iso(),
                apps=[
                    AppRuleSchema(
                        id="app-notepad",
                        name="Notepad",
                        verification="Xác minh bằng SHA-256",
                        category="Học tập",
                        scheduleText="Cả ngày",
                        enabled=False,
                        iconType="math",
                        executableNames=["notepad.exe"],
                        sha256Hashes=[sha],
                        blockReason="Tạm khóa Notepad để kiểm thử SHA-256.",
                        blockDurationLabel="30 phút",
                    )
                ],
                webCategories=[],
            )
            report = scan_and_enforce_processes(
                policy,
                enforce_strict=True,
                allow_kill=True,
                process_iter_fn=lambda _attrs: [fake_proc],
            )
            self.assertTrue(fake_proc.terminated)
            self.assertEqual(report.terminated_pids, [4242])
            self.assertEqual(len(report.matched_events), 1)
            evt = report.matched_events[0]
            self.assertEqual(evt["appName"], "Notepad")
            self.assertEqual(evt["processName"], "game.exe")
            self.assertEqual(evt["matchedBy"], "sha256")
            self.assertEqual(evt["matchedSha256"], sha)
            self.assertIn("SHA-256", evt["reason"])


class TestDomainCatalogAndSafety(unittest.TestCase):
    def test_catalog_has_6_categories_and_at_least_200_safe_entries(self) -> None:
        self.assertEqual(len(WEB_CATEGORIES_6), 6)
        category_ids = {c.id for c in WEB_CATEGORIES_6}
        self.assertEqual(
            category_ids,
            {"education", "entertainment", "social", "games", "inappropriate", "uncategorized"},
        )
        self.assertGreaterEqual(len(DOMAIN_CLASSIFICATION_TABLE), 200)
        self.assertEqual(len(TEST_50_BLOCK_DOMAINS), 50)
        self.assertEqual(len(TEST_20_EDU_DOMAINS), 20)

        # Ensure every single category has entries and default policies for 6-11
        counts = {cid: 0 for cid in category_ids}
        for row in DOMAIN_CLASSIFICATION_TABLE:
            counts[row["categoryId"]] += 1
        for cid, cnt in counts.items():
            self.assertGreaterEqual(cnt, 25, f"Category {cid} too small")

        for tier in ("6-8", "9-11"):
            self.assertEqual(AGE_TIER_WEB_DEFAULTS[tier]["education"], "allow")
            self.assertEqual(AGE_TIER_WEB_DEFAULTS[tier]["social"], "block")
            self.assertEqual(AGE_TIER_WEB_DEFAULTS[tier]["games"], "block")
            self.assertEqual(AGE_TIER_WEB_DEFAULTS[tier]["inappropriate"], "block")
            self.assertEqual(AGE_TIER_WEB_DEFAULTS[tier]["uncategorized"], "block")

    def test_strict_data_safety_no_adult_domains_in_catalog_or_tests(self) -> None:
        forbidden_tokens = ("porn", "xxx", "xvideos", "xnxx", "pornhub", "sex", "hentai", "nsfw")
        all_domains = (
            [row["domain"] for row in DOMAIN_CLASSIFICATION_TABLE]
            + list(TEST_50_BLOCK_DOMAINS)
            + list(TEST_20_EDU_DOMAINS)
            + list(SUGGESTED_EDU_20_DOMAINS)
            + list(SUGGESTED_ENTERTAINMENT_10_DOMAINS)
            + list(SUGGESTED_SOCIAL_8_DOMAINS)
            + list(SUGGESTED_GAMES_7_DOMAINS)
            + list(SUGGESTED_DOH_5_DOMAINS)
            + list(SUGGESTED_SIMULATED_BLOCK_10_DOMAINS)
        )
        for domain in all_domains:
            lower = domain.lower()
            for tok in forbidden_tokens:
                self.assertNotIn(tok, lower, f"Disallowed adult token '{tok}' found in {domain}")

    def test_benchmark_50_block_and_20_edu_zero_false_positives(self) -> None:
        for tier in ("6-8", "9-11"):
            proxy = LocalDnsProxyServer(
                policy_provider=lambda t=tier: DnsPolicyConfig(age_tier=t, safe_search_enabled=True)
            )
            bench = proxy.run_benchmark()
            self.assertGreaterEqual(bench["blockRatePercent"], 95.0)
            self.assertTrue(bench["passedBlockThreshold95"])
            self.assertEqual(bench["eduFalsePositives"], 0)
            self.assertTrue(bench["passedZeroFalsePositives"])
            for ss in bench["safesearchChecks"]:
                if ss["domain"] == "www.youtube.com" and tier == "6-8":
                    self.assertEqual(ss["action"], "block")
                else:
                    self.assertEqual(ss["action"], "safesearch")
                    self.assertTrue(ss["safeSearchApplied"])

    def test_suggested_60_domain_dataset_and_game_budget_lock(self) -> None:
        self.assertEqual(len(SUGGESTED_BENCHMARK_GROUPS), 6)
        self.assertEqual(len(SUGGESTED_EDU_20_DOMAINS), 20)
        self.assertEqual(len(SUGGESTED_ENTERTAINMENT_10_DOMAINS), 10)
        self.assertEqual(len(SUGGESTED_SOCIAL_8_DOMAINS), 8)
        self.assertEqual(len(SUGGESTED_GAMES_7_DOMAINS), 7)
        self.assertEqual(len(SUGGESTED_DOH_5_DOMAINS), 5)
        self.assertEqual(len(SUGGESTED_SIMULATED_BLOCK_10_DOMAINS), 10)

        # Default 9-11 policy: edu allowed (0/20 blocked), kids entertainment open, social/games/doh/sim blocked
        proxy_9_11 = LocalDnsProxyServer(
            policy_provider=lambda: DnsPolicyConfig(age_tier="9-11", safe_search_enabled=True, block_doh=True)
        )
        bench_9_11 = proxy_9_11.run_benchmark()
        suggested = bench_9_11["suggestedDataset"]
        self.assertEqual(suggested["totalDomains"], 60)
        self.assertTrue(suggested["overallPassed"])

        groups_by_id = {g["id"]: g for g in suggested["groups"]}
        self.assertEqual(groups_by_id["education"]["allowedCount"], 20)
        self.assertEqual(groups_by_id["education"]["blockedCount"], 0)
        self.assertEqual(groups_by_id["entertainment_safe"]["allowedCount"], 10)
        self.assertEqual(groups_by_id["social"]["blockedCount"], 8)
        self.assertEqual(groups_by_id["games"]["blockedCount"], 7)
        self.assertEqual(groups_by_id["doh"]["blockedCount"], 5)
        self.assertEqual(groups_by_id["simulated_block"]["blockedCount"], 10)

        # 12-14 tier with games='limit': games allowed while budget remains, then all 7 blocked once game_budget_locked=True
        proxy_12_open = LocalDnsProxyServer(
            policy_provider=lambda: DnsPolicyConfig(
                age_tier="12-14", safe_search_enabled=True, block_doh=True, game_budget_locked=False
            )
        )
        g_open = {g["id"]: g for g in proxy_12_open.run_benchmark()["suggestedDataset"]["groups"]}["games"]
        self.assertEqual(g_open["allowedCount"], 7)
        self.assertEqual(g_open["blockedCount"], 0)

        proxy_12_locked = LocalDnsProxyServer(
            policy_provider=lambda: DnsPolicyConfig(
                age_tier="12-14", safe_search_enabled=True, block_doh=True, game_budget_locked=True
            )
        )
        g_locked = {g["id"]: g for g in proxy_12_locked.run_benchmark()["suggestedDataset"]["groups"]}["games"]
        self.assertEqual(g_locked["blockedCount"], 7)
        self.assertTrue(g_locked["passed"])

        # Direct DoH helper check
        self.assertIsNotNone(match_doh_endpoint("cloudflare-dns.com"))
        self.assertIsNotNone(match_doh_endpoint("use-application-dns.net"))

    def test_subdomain_inheritance_and_protected_edu_override(self) -> None:
        ev_sub = classify_domain("play.roblox.com", age_tier="9-11")
        self.assertTrue(ev_sub["blocked"])
        self.assertTrue(ev_sub["subdomainInherited"])
        self.assertEqual(ev_sub["matchedRuleDomain"], "roblox.com")

        ev_custom_sub = classify_domain(
            "vip.casino-promo.example.com",
            custom_blocked_domains={"casino-promo.example.com"},
            age_tier="12-14",
        )
        self.assertTrue(ev_custom_sub["blocked"])
        self.assertTrue(ev_custom_sub["subdomainInherited"])
        self.assertEqual(ev_custom_sub["matchedRuleDomain"], "casino-promo.example.com")

        ev_edu = classify_domain(
            "portal.hust.edu.vn",
            custom_blocked_domains={"hust.edu.vn"},
            age_tier="6-8",
        )
        self.assertFalse(ev_edu["blocked"])
        self.assertTrue(ev_edu["protectedException"])


class TestLocalDnsProxyWireProtocol(unittest.IsolatedAsyncioTestCase):
    async def test_loopback_validation_rejects_public_interfaces(self) -> None:
        self.assertEqual(validate_loopback_dns_host("127.0.0.1"), "127.0.0.1")
        self.assertEqual(validate_loopback_dns_host("localhost"), "127.0.0.1")
        with self.assertRaises(ValueError):
            validate_loopback_dns_host("0.0.0.0")
        with self.assertRaises(ValueError):
            validate_loopback_dns_host("192.168.1.10")

    async def test_udp_and_tcp_dns_proxy_blocking_edu_and_safesearch(self) -> None:
        async def _fake_upstream(raw_packet: bytes, qname: str, qtype: int) -> bytes:
            question = parse_dns_query(raw_packet)
            assert question is not None
            ip_bytes = socket.inet_pton(socket.AF_INET, "93.184.216.34")
            from ogk_agent.dns_proxy import _build_rr

            rr = _build_rr(qname, DNS_TYPE_A, ip_bytes, ttl=120)
            return build_dns_response(raw_packet, question, rcode=RCODE_NOERROR, answers=[rr])

        proxy = LocalDnsProxyServer(
            host="127.0.0.1",
            port=0,  # OS assigns free loopback port for test without requiring root/port 53
            policy_provider=lambda: DnsPolicyConfig(age_tier="9-11", safe_search_enabled=True),
            upstream_resolver=_fake_upstream,
        )
        await proxy.start()
        self.assertTrue(proxy.running)
        self.assertIsNotNone(proxy.bound_port)
        port = int(proxy.bound_port or 0)

        try:
            # Helper to send raw UDP DNS query
            async def _udp_query(domain: str, qtype: int = DNS_TYPE_A) -> dict:
                pkt = build_dns_query_packet(domain, qtype=qtype, tx_id=0x4242)
                loop = asyncio.get_running_loop()

                def _exchange() -> bytes:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    sock.settimeout(2.0)
                    try:
                        sock.sendto(pkt, ("127.0.0.1", port))
                        data, _ = sock.recvfrom(4096)
                        return data
                    finally:
                        sock.close()

                raw_resp = await loop.run_in_executor(None, _exchange)
                return parse_dns_response_summary(raw_resp)

            # Helper to send raw TCP DNS query (2-byte big-endian prefix per RFC 1035)
            async def _tcp_query(domain: str, qtype: int = DNS_TYPE_A) -> dict:
                pkt = build_dns_query_packet(domain, qtype=qtype, tx_id=0x5151)
                reader, writer = await asyncio.open_connection("127.0.0.1", port)
                try:
                    writer.write(struct.pack("!H", len(pkt)) + pkt)
                    await writer.drain()
                    len_bytes = await reader.readexactly(2)
                    (msg_len,) = struct.unpack("!H", len_bytes)
                    resp = await reader.readexactly(msg_len)
                    return parse_dns_response_summary(resp)
                finally:
                    writer.close()
                    await writer.wait_closed()

            # 1. Blocked root + subdomain via UDP & TCP -> NXDOMAIN
            res_root = await _udp_query("roblox.com")
            self.assertEqual(res_root["rcode"], RCODE_NXDOMAIN)
            res_sub = await _tcp_query("play.roblox.com")
            self.assertEqual(res_sub["rcode"], RCODE_NXDOMAIN)

            res_unlisted = await _udp_query("sub.new-site-01.example.com")
            self.assertEqual(res_unlisted["rcode"], RCODE_NXDOMAIN)

            # 2. Educational domain -> NOERROR with upstream A record
            res_edu = await _udp_query("hust.edu.vn")
            self.assertEqual(res_edu["rcode"], RCODE_NOERROR)
            self.assertEqual(res_edu["answers"][0]["value"], "93.184.216.34")

            # 3. SafeSearch enforcement -> CNAME + A records matching official SafeSearch VIPs
            for host, expected_cname, expected_ip in (
                ("www.google.com", "forcesafesearch.google.com", "216.239.38.120"),
                ("www.bing.com", "strict.bing.com", "204.79.197.220"),
                ("duckduckgo.com", "safe.duckduckgo.com", "52.149.246.39"),
                ("www.youtube.com", "restrictmoderate.youtube.com", "216.239.38.120"),
            ):
                ss_resp = await _udp_query(host, DNS_TYPE_A)
                self.assertEqual(ss_resp["rcode"], RCODE_NOERROR)
                types_seen = [ans["type"] for ans in ss_resp["answers"]]
                values_seen = [ans["value"] for ans in ss_resp["answers"]]
                self.assertIn("CNAME", types_seen)
                self.assertIn("A", types_seen)
                self.assertIn(expected_cname, values_seen)
                self.assertIn(expected_ip, values_seen)

                # CNAME query check (nslookup -type=CNAME)
                ss_cname = await _tcp_query(host, DNS_TYPE_CNAME)
                self.assertEqual(ss_cname["rcode"], RCODE_NOERROR)
                self.assertEqual(ss_cname["answers"][0]["type"], "CNAME")
                self.assertEqual(ss_cname["answers"][0]["value"], expected_cname)

                # AAAA query check -> returns CNAME only (prevents IPv6 SafeSearch bypass)
                ss_aaaa = await _udp_query(host, DNS_TYPE_AAAA)
                self.assertEqual(ss_aaaa["rcode"], RCODE_NOERROR)
                self.assertEqual(ss_aaaa["answers"][0]["type"], "CNAME")
                self.assertEqual(ss_aaaa["answers"][0]["value"], expected_cname)

            # 4. DoH endpoint & canary bypass blocking via UDP & TCP -> NXDOMAIN
            for doh_host in ("cloudflare-dns.com", "dns.google", "use-application-dns.net"):
                res_doh_udp = await _udp_query(doh_host)
                self.assertEqual(res_doh_udp["rcode"], RCODE_NXDOMAIN)
                res_doh_tcp = await _tcp_query(doh_host)
                self.assertEqual(res_doh_tcp["rcode"], RCODE_NXDOMAIN)

            stats = proxy.get_stats()
            self.assertGreater(stats["blockedQueries"], 0)
            self.assertGreater(stats["safesearchRewrites"], 0)
            self.assertGreater(stats["allowedQueries"], 0)
            self.assertGreaterEqual(stats["dohBlockedQueries"], 6)
        finally:
            await proxy.stop()
            self.assertFalse(proxy.running)


if __name__ == "__main__":
    unittest.main()
