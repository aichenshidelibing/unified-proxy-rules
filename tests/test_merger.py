"""Comprehensive tests for parser, optimizer, conflict resolver, exporters, and protobuf .dat."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from rule_merger.cli import main as cli_main
from rule_merger.exporters import export_all_formats, write_build_reports
from rule_merger.fetcher import load_private_sources
from rule_merger.models import CategoryStats, RuleSet
from rule_merger.optimizer import (
    collapse_cidrs,
    collapse_domain_suffixes,
    collapse_full_domains,
    optimize_ruleset,
    resolve_conflicts,
)
from rule_merger.parser import normalize_domain, parse_content
from rule_merger.protobuf_dat import (
    DOMAIN_TYPE_DOMAIN,
    DOMAIN_TYPE_FULL,
    DOMAIN_TYPE_PLAIN,
    DOMAIN_TYPE_REGEX,
    build_geoip_dat,
    build_geosite_dat,
    decode_geoip_dat,
    decode_geosite_dat,
)


class TestParser(unittest.TestCase):
    def test_normalize_domain(self) -> None:
        self.assertEqual(normalize_domain("Example.COM."), "example.com")
        self.assertEqual(normalize_domain("+.sub.example.com"), "sub.example.com")
        self.assertEqual(normalize_domain("中国.cn"), "xn--fiqs8s.cn")
        self.assertIsNone(normalize_domain("192.168.1.1"))
        self.assertIsNone(normalize_domain("bad domain/path"))
        self.assertIsNone(normalize_domain(""))

    def test_parse_v2ray_txt(self) -> None:
        sample = """
        # comment
        example.com
        full:exact.example.com
        keyword:tracker
        regexp:^ad[0-9]+\\.test\\.com$
        google.cn @cn
        invalid//domain
        """
        rs = parse_content(sample, "test", format_hint="v2ray_txt")
        self.assertEqual(rs.domain_suffix, {"example.com", "google.cn"})
        self.assertEqual(rs.domain_full, {"exact.example.com"})
        self.assertEqual(rs.domain_keyword, {"tracker"})
        self.assertEqual(rs.domain_regex, {r"^ad[0-9]+\.test\.com$"})
        self.assertEqual(rs.invalid_count, 1)

    def test_parse_clash_yaml(self) -> None:
        sample = """
        payload:
          - '+.google.com'
          - 'exact.only.com'
          - '1.0.1.0/24'
          - PROCESS-NAME,frpc
        """
        rs = parse_content(sample, "test", format_hint="clash_yaml")
        self.assertEqual(rs.domain_suffix, {"google.com"})
        self.assertEqual(rs.domain_full, {"exact.only.com"})
        self.assertEqual(rs.ip_cidr, {"1.0.1.0/24"})
        self.assertEqual(rs.process_name, {"frpc"})

    def test_parse_singbox_json(self) -> None:
        sample = json.dumps(
            {
                "version": 2,
                "rules": [
                    {
                        "domain": ["exact.ai"],
                        "domain_suffix": ["openai.com", ".anthropic.com"],
                        "domain_keyword": ["ChatGPT"],
                        "ip_cidr": ["10.0.0.1/24", "2001:db8::1/32"],
                        "process_name": ["claude.exe"],
                    }
                ],
            }
        )
        rs = parse_content(sample, "ai", format_hint="singbox_json")
        self.assertEqual(rs.domain_full, {"exact.ai"})
        self.assertEqual(rs.domain_suffix, {"openai.com", "anthropic.com"})
        self.assertEqual(rs.domain_keyword, {"chatgpt"})
        self.assertEqual(rs.ip_cidr, {"10.0.0.0/24"})
        self.assertEqual(rs.ip_cidr6, {"2001:db8::/32"})
        self.assertEqual(rs.process_name, {"claude.exe"})

    def test_parse_classical_adguard_and_hosts(self) -> None:
        sample = """
        DOMAIN-SUFFIX,github.com,PROXY
        DOMAIN,api.github.com
        DOMAIN-WILDCARD,time.*.com
        SRC-PORT,41641
        IP-CIDR,8.8.8.8/32,no-resolve
        IP-CIDR6,2400:3200::/32,no-resolve
        ||ads.example.net^
        0.0.0.0 track.example.org
        ntp.*.org
        """
        rs = parse_content(sample, "mixed", format_hint="auto")
        self.assertEqual(rs.domain_suffix, {"github.com", "ads.example.net"})
        self.assertEqual(rs.domain_full, {"api.github.com", "track.example.org"})
        self.assertEqual(rs.domain_wildcard, {"time.*.com", "ntp.*.org"})
        self.assertEqual(rs.src_port, {"41641"})
        self.assertEqual(rs.ip_cidr, {"8.8.8.8/32"})
        self.assertEqual(rs.ip_cidr6, {"2400:3200::/32"})

    def test_force_override_subdomain_and_stable_mrs_targets(self) -> None:
        proxy = RuleSet(name="proxy", domain_suffix={"example.com", "sub.example.com", "keep.org"})
        direct = RuleSet(name="direct", domain_suffix={"china.cn"}, ip_cidr={"1.0.0.0/24"})
        force_direct = RuleSet(name="force-direct", domain_suffix={"example.com"})
        rulesets = {"proxy": proxy, "direct": direct}
        stats = {k: CategoryStats(name=k) for k in rulesets}
        for k, rs in rulesets.items():
            optimize_ruleset(rs, stats[k])

        resolve_conflicts(
            rulesets=rulesets,
            stats_map=stats,
            priority_chain=["proxy", "direct"],
            conflict_mode="subdomain",
            force_overrides={"direct": force_direct},
        )
        # Force-direct suffix overrides both example.com and sub.example.com in proxy
        self.assertEqual(proxy.domain_suffix, {"keep.org"})
        self.assertIn("example.com", direct.domain_suffix)

        with tempfile.TemporaryDirectory() as tmp:
            targets, _ = export_all_formats(rulesets, Path(tmp))
            mrs_names = {t.mrs_name: t.behavior for t in targets}
            # Mixed category `direct` MUST still produce stable `direct.mrs` (domain) + `direct_ip.mrs` (ipcidr)
            self.assertEqual(mrs_names["direct"], "domain")
            self.assertEqual(mrs_names["direct_ip"], "ipcidr")
            self.assertEqual(mrs_names["proxy"], "domain")


class TestOptimizerAndConflicts(unittest.TestCase):
    def test_subdomain_and_full_collapsing(self) -> None:
        suffixes = {
            "google.com",
            "mail.google.com",
            "a.b.google.com",
            "notgoogle.com",
            "cn",
            "baidu.cn",
        }
        kept, removed = collapse_domain_suffixes(suffixes)
        self.assertEqual(kept, {"google.com", "notgoogle.com", "cn"})
        self.assertEqual(removed, 3)

        fulls = {"google.com", "www.google.com", "keep.org"}
        kept_f, removed_f = collapse_full_domains(fulls, kept)
        self.assertEqual(kept_f, {"keep.org"})
        self.assertEqual(removed_f, 2)

    def test_cidr_collapsing(self) -> None:
        v4 = {"1.0.0.0/24", "1.0.1.0/24", "1.0.0.5/32", "8.8.8.8/32"}
        kept, removed = collapse_cidrs(v4, 4)
        self.assertEqual(kept, {"1.0.0.0/23", "8.8.8.8/32"})
        self.assertEqual(removed, 2)

    def test_anti_leak_conflict_resolution_and_force_overrides(self) -> None:
        reject = RuleSet(name="reject", domain_suffix={"ads.com", "bad.google.com"})
        proxy = RuleSet(name="proxy", domain_suffix={"ads.com", "sub.ads.com", "google.com"})
        direct = RuleSet(
            name="direct",
            domain_suffix={"google.com", "maps.google.com", "baidu.com", "ads.com"},
            domain_full={"dl.google.com"},
        )
        force_direct = RuleSet(name="force-direct", domain_full={"dl.google.com"})

        rulesets = {"reject": reject, "proxy": proxy, "direct": direct}
        stats = {k: CategoryStats(name=k) for k in rulesets}
        for k, rs in rulesets.items():
            optimize_ruleset(rs, stats[k])

        resolve_conflicts(
            rulesets=rulesets,
            stats_map=stats,
            priority_chain=["reject", "proxy", "direct"],
            conflict_mode="subdomain",
            force_overrides={"direct": force_direct},
        )

        # Reject wins over proxy & direct
        self.assertEqual(reject.domain_suffix, {"ads.com", "bad.google.com"})
        # Proxy loses ads.com and sub.ads.com, keeps google.com
        self.assertEqual(proxy.domain_suffix, {"google.com"})
        # Direct loses google.com, maps.google.com, ads.com; keeps baidu.com AND force-direct dl.google.com
        self.assertEqual(direct.domain_suffix, {"baidu.com"})
        self.assertEqual(direct.domain_full, {"dl.google.com"})

    def test_sub_priority_rules_keep_cn_consistent_with_direct(self) -> None:
        reject = RuleSet(name="reject", domain_suffix={"ads.cn"})
        proxy = RuleSet(name="proxy", domain_suffix={"google.com"})
        direct = RuleSet(name="direct", domain_suffix={"ads.cn", "google.com", "baidu.com", "extra-cn.com"})
        cn = RuleSet(name="cn", domain_suffix={"ads.cn", "google.com", "baidu.com"})

        rulesets = {"reject": reject, "proxy": proxy, "direct": direct, "cn": cn}
        stats = {k: CategoryStats(name=k) for k in rulesets}
        for k, rs in rulesets.items():
            optimize_ruleset(rs, stats[k])

        resolve_conflicts(
            rulesets=rulesets,
            stats_map=stats,
            priority_chain=["reject", "proxy", "direct"],
            conflict_mode="subdomain",
            sub_priority_rules={"cn": ["reject", "proxy"]},
        )

        self.assertEqual(cn.domain_suffix, {"baidu.com"})
        self.assertLessEqual(len(cn.domain_suffix), len(direct.domain_suffix))
        self.assertEqual(stats["cn"].conflict_removed, 2)


class TestProtobufAndExports(unittest.TestCase):
    def test_package_name_parity_with_classical_list(self) -> None:
        rs = RuleSet(
            name="applications",
            process_name={"aria2c", "io.tailscale.ipn.macos.network-extension"},
            package_name={
                "io.tailscale.ipn.macos.network-extension",
                "com.example.unique.app",
            },
        )
        st = CategoryStats(name="applications")
        optimize_ruleset(rs, st)
        rs.snapshot_stats(st)

        # Duplicate between process_name & package_name must NOT be double-counted
        self.assertEqual(rs.total_rules, 3)
        self.assertEqual(st.final_total, 3)

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            export_all_formats({"applications": rs}, out_dir)
            write_build_reports(
                stats_map={"applications": st},
                out_dir=out_dir,
                conflict_priority=["reject", "proxy", "direct"],
                conflict_mode="subdomain",
                compile_summary={},
                rulesets={"applications": rs},
            )
            list_lines = (out_dir / "surge" / "applications.list").read_text(encoding="utf-8").splitlines()
            self.assertIn("# RULES: 3", list_lines)
            self.assertIn("PROCESS-NAME,com.example.unique.app", list_lines)
            # sing-box JSON still keeps both package_name entries
            sb = json.loads((out_dir / "sing-box" / "json" / "applications.json").read_text(encoding="utf-8"))
            self.assertEqual(len(sb["rules"][0]["package_name"]), 2)
            # verify passes strictly
            self.assertEqual(cli_main(["verify", "--output", str(out_dir)]), 0)
            # verify rejects unexpected archive files
            (out_dir / "leak.tar.gz").write_bytes(b"fake")
            self.assertEqual(cli_main(["verify", "--output", str(out_dir)]), 1)

    def test_geosite_and_geoip_dat_roundtrip(self) -> None:
        rs_proxy = RuleSet(
            name="proxy",
            domain_suffix={"google.com"},
            domain_full={"exact.test"},
            domain_keyword={"openai"},
            domain_regex={r"^foo.*\.bar$"},
        )
        rs_cnip = RuleSet(
            name="cnip",
            ip_cidr={"1.0.1.0/24"},
            ip_cidr6={"2400:3200::/32"},
        )
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            gs_path = tdir / "geosite.dat"
            gi_path = tdir / "geoip.dat"

            self.assertEqual(build_geosite_dat({"proxy": rs_proxy, "cnip": rs_cnip}, gs_path), 1)
            self.assertEqual(build_geoip_dat({"proxy": rs_proxy, "cnip": rs_cnip}, gi_path), 2)

            decoded_gs = decode_geosite_dat(gs_path)
            self.assertIn("PROXY", decoded_gs)
            self.assertIn((DOMAIN_TYPE_DOMAIN, "google.com"), decoded_gs["PROXY"])
            self.assertIn((DOMAIN_TYPE_FULL, "exact.test"), decoded_gs["PROXY"])
            self.assertIn((DOMAIN_TYPE_PLAIN, "openai"), decoded_gs["PROXY"])
            self.assertIn((DOMAIN_TYPE_REGEX, r"^foo.*\.bar$"), decoded_gs["PROXY"])

            decoded_gi = decode_geoip_dat(gi_path)
            self.assertIn("CNIP", decoded_gi)
            self.assertIn("CN", decoded_gi)
            self.assertEqual(decoded_gi["CN"], ["1.0.1.0/24", "2400:3200::/32"])

    def test_secret_url_redaction(self) -> None:
        secret_url = "https://secret.internal.example/my-private-token-12345.list"
        old_val = os.environ.get("PRIVATE_PROXY_URLS")
        try:
            os.environ["PRIVATE_PROXY_URLS"] = secret_url
            with tempfile.TemporaryDirectory() as tmp:
                normal, _ = load_private_sources(Path(tmp))
                self.assertEqual(len(normal), 1)
                self.assertTrue(normal[0].is_secret)
                self.assertNotIn("my-private-token-12345", normal[0].safe_label)
                self.assertIn("PRIVATE_PROXY_URLS", normal[0].safe_label)
        finally:
            if old_val is None:
                os.environ.pop("PRIVATE_PROXY_URLS", None)
            else:
                os.environ["PRIVATE_PROXY_URLS"] = old_val

    def test_end_to_end_local_build_and_verify(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "config").mkdir()
            (root / "custom").mkdir()
            (root / "config" / "sources.json").write_text(
                json.dumps(
                    {
                        "conflict_resolution": {"priority": ["reject", "proxy", "direct"], "mode": "subdomain"},
                        "categories": {},
                    }
                ),
                encoding="utf-8",
            )
            (root / "custom" / "extra-reject.list").write_text("DOMAIN-SUFFIX,ads.test\n", encoding="utf-8")
            (root / "custom" / "extra-proxy.list").write_text(
                "DOMAIN-SUFFIX,ads.test\nDOMAIN-SUFFIX,example.org\nDOMAIN-SUFFIX,sub.example.org\n",
                encoding="utf-8",
            )
            (root / "custom" / "extra-direct.list").write_text(
                "DOMAIN-SUFFIX,example.org\nDOMAIN-SUFFIX,china.cn\nIP-CIDR,1.0.0.0/24\nIP-CIDR,1.0.1.0/24\n",
                encoding="utf-8",
            )
            out_dir = root / "dist"
            rc_build = cli_main(
                [
                    "build",
                    "--repo-root",
                    str(root),
                    "--output",
                    str(out_dir),
                    "--local-only",
                ]
            )
            self.assertEqual(rc_build, 0)
            rc_verify = cli_main(["verify", "--output", str(out_dir)])
            self.assertEqual(rc_verify, 0)

            self.assertTrue((out_dir / "mihomo" / "yaml" / "proxy.yaml").exists())
            self.assertTrue((out_dir / "sing-box" / "json" / "proxy.json").exists())
            self.assertTrue((out_dir / "surge" / "proxy.list").exists())
            self.assertTrue((out_dir / "v2ray" / "geosite.dat").exists())
            self.assertTrue((out_dir / "v2ray" / "geoip.dat").exists())
            self.assertTrue((out_dir / "REPORT.md").exists())

            sb_direct = json.loads((out_dir / "sing-box" / "json" / "direct.json").read_text(encoding="utf-8"))
            self.assertEqual(sb_direct["rules"][0]["domain_suffix"], ["china.cn"])
            self.assertEqual(sb_direct["rules"][0]["ip_cidr"], ["1.0.0.0/23"])

    def test_composite_include_categories(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "config").mkdir()
            (root / "custom" / "categories").mkdir(parents=True)
            (root / "custom" / "categories" / "binance.list").write_text(
                "DOMAIN-SUFFIX,binance.com\nDOMAIN-SUFFIX,sub.binance.com\n",
                encoding="utf-8",
            )
            (root / "custom" / "categories" / "okx.list").write_text(
                "DOMAIN-SUFFIX,okx.com\n",
                encoding="utf-8",
            )
            (root / "config" / "sources.json").write_text(
                json.dumps(
                    {
                        "conflict_resolution": {"priority": ["reject", "proxy", "direct"], "mode": "subdomain"},
                        "categories": {
                            "binance": {"description": "Binance", "sources": []},
                            "okx": {"description": "OKX", "sources": []},
                            "crypto": {
                                "description": "Composite Crypto",
                                "sources": [],
                                "include_categories": ["binance", "okx"],
                            },
                        },
                    }
                ),
                encoding="utf-8",
            )
            out_dir = root / "dist"
            rc_build = cli_main(
                [
                    "build",
                    "--repo-root",
                    str(root),
                    "--output",
                    str(out_dir),
                    "--local-only",
                    "--skip-compile",
                ]
            )
            self.assertEqual(rc_build, 0)
            rc_verify = cli_main(["verify", "--output", str(out_dir)])
            self.assertEqual(rc_verify, 0)

            crypto_list = (out_dir / "surge" / "crypto.list").read_text(encoding="utf-8")
            self.assertIn("DOMAIN-SUFFIX,binance.com", crypto_list)
            self.assertIn("DOMAIN-SUFFIX,okx.com", crypto_list)
            self.assertNotIn("DOMAIN-SUFFIX,sub.binance.com", crypto_list)

    def test_list_only_mode_emits_zero_mrs_or_srs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "config").mkdir()
            (root / "custom" / "categories").mkdir(parents=True)
            (root / "custom" / "categories" / "github.list").write_text(
                "DOMAIN-SUFFIX,github.com\n",
                encoding="utf-8",
            )
            (root / "config" / "sources.json").write_text(
                json.dumps(
                    {
                        "conflict_resolution": {"priority": ["reject", "proxy", "direct"], "mode": "subdomain"},
                        "categories": {"github": {"description": "GitHub", "sources": []}},
                    }
                ),
                encoding="utf-8",
            )
            out_dir = root / "dist"
            rc_build = cli_main(
                [
                    "build",
                    "--repo-root",
                    str(root),
                    "--output",
                    str(out_dir),
                    "--local-only",
                    "--list-only",
                ]
            )
            self.assertEqual(rc_build, 0)
            rc_verify = cli_main(["verify", "--output", str(out_dir), "--list-only"])
            self.assertEqual(rc_verify, 0)
            self.assertTrue((out_dir / "surge" / "github.list").exists())
            self.assertTrue((out_dir / "mihomo" / "text" / "github.list").exists())
            self.assertFalse((out_dir / "sing-box").exists())
            self.assertFalse((out_dir / "v2ray").exists())
            self.assertFalse((out_dir / "mihomo" / "yaml").exists())

    def test_v2ray_regex_attr_stripped_and_exclude_categories(self) -> None:
        rs = parse_content(
            "regexp:^.+\\.awsdns-cn-[0-9]+\\.cn$:@cn\nUSER-AGENT,BadAgent*\n",
            "direct",
            format_hint="v2ray_txt",
        )
        self.assertEqual(rs.domain_regex, {r"^.+\.awsdns-cn-[0-9]+\.cn$"})
        self.assertEqual(rs.other_classical, set())

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "config").mkdir()
            (root / "custom" / "categories").mkdir(parents=True)
            (root / "custom" / "categories" / "ai.list").write_text(
                "DOMAIN-SUFFIX,openai.com\nDOMAIN-SUFFIX,gemini.google.com\nDOMAIN-SUFFIX,aistudio.google.com\n",
                encoding="utf-8",
            )
            (root / "custom" / "categories" / "google.list").write_text(
                "DOMAIN-SUFFIX,google.com\n",
                encoding="utf-8",
            )
            (root / "config" / "sources.json").write_text(
                json.dumps(
                    {
                        "conflict_resolution": {"priority": ["reject", "proxy", "direct"], "mode": "subdomain"},
                        "categories": {
                            "google": {"description": "Google", "sources": []},
                            "ai": {
                                "description": "AI without Google",
                                "sources": [],
                                "exclude_categories": ["google"],
                            },
                        },
                    }
                ),
                encoding="utf-8",
            )
            out_dir = root / "dist"
            rc = cli_main(["build", "--repo-root", str(root), "--output", str(out_dir), "--local-only", "--list-only"])
            self.assertEqual(rc, 0)
            ai_text = (out_dir / "surge" / "ai.list").read_text(encoding="utf-8")
            self.assertIn("DOMAIN-SUFFIX,openai.com", ai_text)
            self.assertNotIn("gemini.google.com", ai_text)
            self.assertNotIn("aistudio.google.com", ai_text)

            # Verify run_verify rejects leaked V2Ray tags in DOMAIN-REGEX
            (out_dir / "surge" / "ai.list").write_text(
                "# NAME: ai\n# FORMAT: surge-classical-list\n# RULES: 1\nDOMAIN-REGEX,^bad\\.cn$:@cn\n",
                encoding="utf-8",
            )
            self.assertEqual(cli_main(["verify", "--output", str(out_dir), "--list-only"]), 1)

    def test_exclude_categories_handles_ip_subnets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "config").mkdir()
            (root / "custom" / "categories").mkdir(parents=True)
            (root / "custom" / "categories" / "tg.list").write_text("IP-CIDR,91.108.4.0/22\n", encoding="utf-8")
            (root / "custom" / "categories" / "social.list").write_text(
                "DOMAIN-SUFFIX,x.com\nIP-CIDR,91.108.4.0/24\n",
                encoding="utf-8",
            )
            (root / "config" / "sources.json").write_text(
                json.dumps(
                    {
                        "conflict_resolution": {"priority": ["reject", "proxy", "direct"], "mode": "subdomain"},
                        "categories": {
                            "tg": {"description": "TG", "sources": []},
                            "social": {"description": "Social", "sources": [], "exclude_categories": ["tg"]},
                        },
                    }
                ),
                encoding="utf-8",
            )
            out_dir = root / "dist"
            self.assertEqual(
                cli_main(["build", "--repo-root", str(root), "--output", str(out_dir), "--local-only", "--list-only"]),
                0,
            )
            social_text = (out_dir / "surge" / "social.list").read_text(encoding="utf-8")
            self.assertIn("DOMAIN-SUFFIX,x.com", social_text)
            self.assertNotIn("91.108.4.0/24", social_text)


if __name__ == "__main__":
    unittest.main()
