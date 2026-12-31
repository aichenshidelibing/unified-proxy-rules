"""Multi-format exporters for Mihomo/Clash Meta, sing-box, V2Ray/Xray, and Surge/Loon/QX."""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .models import CategoryStats, RuleSet
from .parser import wildcard_to_regex


@dataclass
class MihomoCompileTarget:
    """Tracks a generated Mihomo YAML file eligible for `.mrs` binary compilation."""

    behavior: str       # "domain" or "ipcidr"
    yaml_path: Path
    mrs_name: str       # filename without extension, e.g. "proxy" or "direct_ip"


def _sorted_cidrs(cidrs: set[str], version: int) -> list[str]:
    if not cidrs:
        return []
    cls = ipaddress.IPv4Network if version == 4 else ipaddress.IPv6Network
    nets = sorted(
        (cls(c, strict=False) for c in cidrs),
        key=lambda n: (int(n.network_address), n.prefixlen),
    )
    return [str(n) for n in nets]


def _header_lines(name: str, fmt_label: str, count: int, timestamp: str = "", prefix: str = "#") -> list[str]:
    """Build deterministic file headers (omitting volatile timestamps to keep git diffs minimal)."""
    lines = [
        f"{prefix} NAME: {name}",
        f"{prefix} FORMAT: {fmt_label}",
        f"{prefix} RULES: {count}",
    ]
    if timestamp:
        lines.append(f"{prefix} UPDATED: {timestamp}")
    return lines


def _write_yaml_payload(path: Path, header: list[str], items: list[str], quote: bool = True) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = list(header)
    lines.append("payload:")
    for item in items:
        if quote:
            escaped = item.replace("'", "''")
            lines.append(f"  - '{escaped}'")
        else:
            lines.append(f"  - {item}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _write_text_lines(path: Path, header: list[str], items: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = list(header) + items
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _build_classical_lines(rs: RuleSet) -> list[str]:
    lines: list[str] = []
    for dom in sorted(rs.domain_suffix):
        lines.append(f"DOMAIN-SUFFIX,{dom}")
    for dom in sorted(rs.domain_full):
        lines.append(f"DOMAIN,{dom}")
    for wc in sorted(rs.domain_wildcard):
        lines.append(f"DOMAIN-WILDCARD,{wc}")
    for kw in sorted(rs.domain_keyword):
        lines.append(f"DOMAIN-KEYWORD,{kw}")
    for rx in sorted(rs.domain_regex):
        lines.append(f"DOMAIN-REGEX,{rx}")
    for cidr in _sorted_cidrs(rs.ip_cidr, 4):
        lines.append(f"IP-CIDR,{cidr},no-resolve")
    for cidr in _sorted_cidrs(rs.ip_cidr6, 6):
        lines.append(f"IP-CIDR6,{cidr},no-resolve")
    for asn in sorted(rs.ip_asn):
        lines.append(f"IP-ASN,{asn},no-resolve")
    for proc in sorted(rs.process_name | rs.package_name):
        lines.append(f"PROCESS-NAME,{proc}")
    for port in sorted(rs.dst_port):
        lines.append(f"DST-PORT,{port}")
    for port in sorted(rs.src_port):
        lines.append(f"SRC-PORT,{port}")
    for other in sorted(rs.other_classical):
        lines.append(other)
    return lines


def _build_mihomo_domain_items(rs: RuleSet) -> list[str]:
    items = [f"+.{dom}" for dom in sorted(rs.domain_suffix)]
    items.extend(sorted(rs.domain_full))
    items.extend(sorted(rs.domain_wildcard))
    return items


def _build_mihomo_ip_items(rs: RuleSet) -> list[str]:
    return _sorted_cidrs(rs.ip_cidr, 4) + _sorted_cidrs(rs.ip_cidr6, 6)


def export_mihomo(
    rs: RuleSet,
    out_dir: Path,
    timestamp: str,
) -> list[MihomoCompileTarget]:
    """Export Mihomo YAML & text rulesets and return `.mrs` compile targets.

    Stable `.mrs` filename guarantee:
      - Pure IP categories -> `<name>.mrs` (ipcidr)
      - Domain or mixed categories -> `<name>.mrs` ALWAYS holds the domain ruleset!
        If the category also contains IPs, `<name>_ip.mrs` holds the IP-CIDR ruleset.
    """
    yaml_dir = out_dir / "mihomo" / "yaml"
    text_dir = out_dir / "mihomo" / "text"
    targets: list[MihomoCompileTarget] = []

    behavior = rs.primary_behavior()
    domain_items = _build_mihomo_domain_items(rs)
    ip_items = _build_mihomo_ip_items(rs)

    if behavior == "domain" and domain_items:
        ypath = yaml_dir / f"{rs.name}.yaml"
        _write_yaml_payload(
            ypath,
            _header_lines(rs.name, "mihomo-domain-yaml", len(domain_items), timestamp),
            domain_items,
            quote=True,
        )
        _write_text_lines(
            text_dir / f"{rs.name}.list",
            _header_lines(rs.name, "mihomo-domain-text", len(domain_items), timestamp),
            domain_items,
        )
        targets.append(MihomoCompileTarget(behavior="domain", yaml_path=ypath, mrs_name=rs.name))

    elif behavior == "ipcidr" and ip_items:
        ypath = yaml_dir / f"{rs.name}.yaml"
        _write_yaml_payload(
            ypath,
            _header_lines(rs.name, "mihomo-ipcidr-yaml", len(ip_items), timestamp),
            ip_items,
            quote=True,
        )
        _write_text_lines(
            text_dir / f"{rs.name}.list",
            _header_lines(rs.name, "mihomo-ipcidr-text", len(ip_items), timestamp),
            ip_items,
        )
        targets.append(MihomoCompileTarget(behavior="ipcidr", yaml_path=ypath, mrs_name=rs.name))

    else:
        classical_items = _build_classical_lines(rs)
        if classical_items:
            _write_yaml_payload(
                yaml_dir / f"{rs.name}.yaml",
                _header_lines(rs.name, "mihomo-classical-yaml", len(classical_items), timestamp),
                classical_items,
                quote=False,
            )
        if domain_items:
            dpath = yaml_dir / f"{rs.name}_domain.yaml"
            _write_yaml_payload(
                dpath,
                _header_lines(f"{rs.name}_domain", "mihomo-domain-yaml", len(domain_items), timestamp),
                domain_items,
                quote=True,
            )
            _write_text_lines(
                text_dir / f"{rs.name}.list",
                _header_lines(rs.name, "mihomo-domain-text", len(domain_items), timestamp),
                domain_items,
            )
            # Always keep `<name>.mrs` and `<name>.list` stable for domain rules!
            targets.append(MihomoCompileTarget(behavior="domain", yaml_path=dpath, mrs_name=rs.name))
        if ip_items:
            ipath = yaml_dir / f"{rs.name}_ip.yaml"
            _write_yaml_payload(
                ipath,
                _header_lines(f"{rs.name}_ip", "mihomo-ipcidr-yaml", len(ip_items), timestamp),
                ip_items,
                quote=True,
            )
            ip_text_name = f"{rs.name}_ip.list" if domain_items else f"{rs.name}.list"
            _write_text_lines(
                text_dir / ip_text_name,
                _header_lines(f"{rs.name}_ip", "mihomo-ipcidr-text", len(ip_items), timestamp),
                ip_items,
            )
            targets.append(
                MihomoCompileTarget(
                    behavior="ipcidr",
                    yaml_path=ipath,
                    mrs_name=f"{rs.name}_ip" if domain_items else rs.name,
                )
            )

    return targets


def _split_ports(port_set: set[str]) -> tuple[list[int], list[str]]:
    ports: list[int] = []
    port_ranges: list[str] = []
    for p in sorted(port_set):
        if p.isdigit():
            ports.append(int(p))
        elif "-" in p:
            parts = p.split("-", 1)
            if parts[0].isdigit() and parts[1].isdigit():
                port_ranges.append(f"{parts[0]}:{parts[1]}")
    return ports, port_ranges


def export_singbox(rs: RuleSet, out_dir: Path) -> Path | None:
    """Export sing-box source rule-set JSON (version 2)."""
    rule_obj: dict[str, list] = {}
    if rs.domain_full:
        rule_obj["domain"] = sorted(rs.domain_full)
    if rs.domain_suffix:
        rule_obj["domain_suffix"] = sorted(rs.domain_suffix)
    if rs.domain_keyword:
        rule_obj["domain_keyword"] = sorted(rs.domain_keyword)

    regex_set = set(rs.domain_regex)
    for wc in rs.domain_wildcard:
        regex_set.add(wildcard_to_regex(wc))
    if regex_set:
        rule_obj["domain_regex"] = sorted(regex_set)

    all_ips = _sorted_cidrs(rs.ip_cidr, 4) + _sorted_cidrs(rs.ip_cidr6, 6)
    if all_ips:
        rule_obj["ip_cidr"] = all_ips

    if rs.process_name:
        rule_obj["process_name"] = sorted(rs.process_name)
    if rs.package_name:
        rule_obj["package_name"] = sorted(rs.package_name)

    ports, port_ranges = _split_ports(rs.dst_port)
    if ports:
        rule_obj["port"] = ports
    if port_ranges:
        rule_obj["port_range"] = port_ranges

    src_ports, src_port_ranges = _split_ports(rs.src_port)
    if src_ports:
        rule_obj["source_port"] = src_ports
    if src_port_ranges:
        rule_obj["source_port_range"] = src_port_ranges

    if not rule_obj:
        return None

    payload = {"version": 2, "rules": [rule_obj]}
    out_path = out_dir / "sing-box" / "json" / f"{rs.name}.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return out_path


def export_v2ray_txt(rs: RuleSet, out_dir: Path, timestamp: str) -> None:
    """Export V2Ray / Xray plain text domain & IP lists."""
    domain_lines: list[str] = []
    for dom in sorted(rs.domain_suffix):
        domain_lines.append(dom)
    for dom in sorted(rs.domain_full):
        domain_lines.append(f"full:{dom}")
    for kw in sorted(rs.domain_keyword):
        domain_lines.append(f"keyword:{kw}")
    regex_set = set(rs.domain_regex)
    for wc in rs.domain_wildcard:
        regex_set.add(wildcard_to_regex(wc))
    for rx in sorted(regex_set):
        domain_lines.append(f"regexp:{rx}")

    if domain_lines:
        _write_text_lines(
            out_dir / "v2ray" / "txt" / f"{rs.name}.txt",
            _header_lines(rs.name, "v2ray-geosite-txt", len(domain_lines), timestamp),
            domain_lines,
        )

    ip_lines = _sorted_cidrs(rs.ip_cidr, 4) + _sorted_cidrs(rs.ip_cidr6, 6)
    if ip_lines:
        _write_text_lines(
            out_dir / "v2ray" / "ip" / f"{rs.name}.txt",
            _header_lines(rs.name, "v2ray-geoip-txt", len(ip_lines), timestamp),
            ip_lines,
        )


def export_surge_list(rs: RuleSet, out_dir: Path, timestamp: str) -> Path | None:
    """Export standard Surge / Loon / Quantumult X / Shadowrocket classical `.list`."""
    lines = _build_classical_lines(rs)
    if not lines:
        return None
    out_path = out_dir / "surge" / f"{rs.name}.list"
    _write_text_lines(
        out_path,
        _header_lines(rs.name, "surge-classical-list", len(lines), timestamp),
        lines,
    )
    return out_path


def export_mihomo_text_only(rs: RuleSet, out_dir: Path, timestamp: str) -> None:
    """Export only Mihomo plain text `.list` files (`+.domain` / CIDR) without YAML/MRS."""
    text_dir = out_dir / "mihomo" / "text"
    behavior = rs.primary_behavior()
    domain_items = _build_mihomo_domain_items(rs)
    ip_items = _build_mihomo_ip_items(rs)

    if behavior == "domain" and domain_items:
        _write_text_lines(
            text_dir / f"{rs.name}.list",
            _header_lines(rs.name, "mihomo-domain-text", len(domain_items), timestamp),
            domain_items,
        )
    elif behavior == "ipcidr" and ip_items:
        _write_text_lines(
            text_dir / f"{rs.name}.list",
            _header_lines(rs.name, "mihomo-ipcidr-text", len(ip_items), timestamp),
            ip_items,
        )
    else:
        if domain_items:
            _write_text_lines(
                text_dir / f"{rs.name}.list",
                _header_lines(rs.name, "mihomo-domain-text", len(domain_items), timestamp),
                domain_items,
            )
        if ip_items:
            ip_text_name = f"{rs.name}_ip.list" if domain_items else f"{rs.name}.list"
            _write_text_lines(
                text_dir / ip_text_name,
                _header_lines(f"{rs.name}_ip", "mihomo-ipcidr-text", len(ip_items), timestamp),
                ip_items,
            )


def export_all_formats(
    rulesets: dict[str, RuleSet],
    out_dir: Path,
    list_only: bool = False,
) -> tuple[list[MihomoCompileTarget], list[Path]]:
    """Export all categories. When `list_only=True`, emit only `.list` files."""
    # Keep rule file headers deterministic (timestamp is recorded in REPORT.md and stats.json)
    timestamp = ""
    mihomo_targets: list[MihomoCompileTarget] = []
    singbox_json_paths: list[Path] = []

    for name in sorted(rulesets.keys()):
        rs = rulesets[name]
        if rs.total_rules == 0:
            continue
        if list_only:
            export_surge_list(rs, out_dir, timestamp)
            export_mihomo_text_only(rs, out_dir, timestamp)
            continue
        mihomo_targets.extend(export_mihomo(rs, out_dir, timestamp))
        sb_path = export_singbox(rs, out_dir)
        if sb_path:
            singbox_json_paths.append(sb_path)
        export_v2ray_txt(rs, out_dir, timestamp)
        export_surge_list(rs, out_dir, timestamp)

    return mihomo_targets, singbox_json_paths


def _compute_unique_totals(rulesets: dict[str, RuleSet] | None) -> dict[str, int] | None:
    """Compute true cross-category deduplicated rule counts across the whole repository."""
    if not rulesets:
        return None
    all_suffix: set[str] = set()
    all_full: set[str] = set()
    all_wildcard: set[str] = set()
    all_keyword: set[str] = set()
    all_regex: set[str] = set()
    all_v4: set[str] = set()
    all_v6: set[str] = set()
    all_proc: set[str] = set()
    all_other: set[str] = set()

    for rs in rulesets.values():
        all_suffix.update(rs.domain_suffix)
        all_full.update(rs.domain_full)
        all_wildcard.update(rs.domain_wildcard)
        all_keyword.update(rs.domain_keyword)
        all_regex.update(rs.domain_regex)
        all_v4.update(rs.ip_cidr)
        all_v6.update(rs.ip_cidr6)
        all_proc.update(rs.process_name | rs.package_name)
        all_other.update(rs.dst_port)
        all_other.update(rs.src_port)
        all_other.update(rs.ip_asn)
        all_other.update(rs.other_classical)

    domains = len(all_suffix) + len(all_full) + len(all_wildcard) + len(all_keyword) + len(all_regex)
    ips = len(all_v4) + len(all_v6)
    others = len(all_proc) + len(all_other)
    return {
        "total_unique": domains + ips + others,
        "domains": domains,
        "ips": ips,
        "process_and_other": others,
    }


def _collect_exported_file_counts(out_dir: Path) -> dict[str, int]:
    """Count exported files per format directory for full transparency."""
    def _count(rel: str, pattern: str) -> int:
        d = out_dir / rel
        return sum(1 for _ in d.glob(pattern)) if d.exists() else 0

    return {
        "clash_list": _count("surge", "*.list"),
        "clash_domain_list": _count("mihomo/text", "*.list"),
        "clash_yaml": _count("mihomo/yaml", "*.yaml"),
        "mihomo_mrs": _count("mihomo/mrs", "*.mrs"),
        "singbox_json": _count("sing-box/json", "*.json"),
        "singbox_srs": _count("sing-box/srs", "*.srs"),
        "v2ray_txt": _count("v2ray/txt", "*.txt"),
        "v2ray_ip": _count("v2ray/ip", "*.txt"),
    }


def write_build_reports(
    stats_map: dict[str, CategoryStats],
    out_dir: Path,
    conflict_priority: list[str],
    conflict_mode: str,
    compile_summary: dict[str, str],
    rulesets: dict[str, RuleSet] | None = None,
) -> None:
    """Write `dist/stats.json` and human-readable `dist/REPORT.md` (with zero leaked secrets)."""
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    ordered = [stats_map[k] for k in sorted(stats_map.keys())]
    active_categories = sum(1 for s in ordered if s.final_total > 0)
    failed_sources = sum(s.sources_failed for s in ordered)
    total_raw = sum(s.raw_entries for s in ordered)
    total_final = sum(s.final_total for s in ordered)
    total_exact_dedup = sum(max(0, s.raw_entries - s.invalid_entries - s.after_exact_dedup) for s in ordered)
    total_sub_collapsed = sum(s.subdomain_collapsed for s in ordered)
    total_cidr_collapsed = sum(s.cidr_collapsed for s in ordered)
    total_conflicts = sum(s.conflict_removed for s in ordered)
    reduction_pct = (100.0 * (total_raw - total_final) / total_raw) if total_raw else 0.0
    unique_totals = _compute_unique_totals(rulesets)
    exported_files = _collect_exported_file_counts(out_dir)

    stats_payload = {
        "updated_at": timestamp,
        "conflict_priority": conflict_priority,
        "conflict_mode": conflict_mode,
        "compilers": compile_summary,
        "exported_files": exported_files,
        "totals": {
            "categories": len(ordered),
            "active_categories": active_categories,
            "sources_failed": failed_sources,
            "raw_entries": total_raw,
            "exact_duplicates_removed": total_exact_dedup,
            "subdomain_collapsed": total_sub_collapsed,
            "cidr_collapsed": total_cidr_collapsed,
            "conflict_removed": total_conflicts,
            "final_entries": total_final,
            "reduction_percent": round(reduction_pct, 2),
        },
        "categories": [s.to_dict() for s in ordered],
    }
    if unique_totals is not None:
        stats_payload["unique_totals"] = unique_totals

    (out_dir / "stats.json").write_text(
        json.dumps(stats_payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    md_lines = [
        "# Unified Proxy Rules 构建报告",
        "",
        f"- **更新时间**: `{timestamp}`",
        f"- **冲突策略**: `{' > '.join(conflict_priority)}`（模式: `{conflict_mode}`）",
        f"- **分类总数**: `{len(ordered)}`（有效分类 `{active_categories}` / 失败源 `{failed_sources}`）",
    ]
    if unique_totals is not None:
        md_lines.append(
            f"- **全库跨分类唯一规则总数**: `{unique_totals['total_unique']:,}` 条"
            f"（域名类 `{unique_totals['domains']:,}` | IP 段 `{unique_totals['ips']:,}` | 进程与其他 `{unique_totals['process_and_other']:,}`）"
        )
    md_lines.extend(
        [
            f"- **各分类累计条数**（含父子分类重叠，如 `direct` 包含 `cn`、`ai` 包含 `openai`）: `{total_raw:,}` → `{total_final:,}`（精简 **`{reduction_pct:.1f}%`**）",
            f"- **去重明细**: 精确重复 `{total_exact_dedup:,}` | 子域名折叠 `{total_sub_collapsed:,}` | IP 段合并 `{total_cidr_collapsed:,}` | 跨分类冲突剔除 `{total_conflicts:,}`",
            "",
            "## 导出文件数核对（零压缩包）",
            "",
            f"- **通用古典 `.list` (`rules/clash/`)**: `{exported_files['clash_list']}` 个文件（与有效分类数严格 1:1 一致）",
            f"- **Mihomo 精简 `.list` (`rules/clash-domain/`)**: `{exported_files['clash_domain_list']}` 个文件（混合分类自动拆出 `*_ip.list`，不含纯进程 `applications`）",
        ]
    )
    if exported_files["clash_yaml"] or exported_files["singbox_json"] or exported_files["v2ray_txt"]:
        md_lines.extend(
            [
                f"- **Clash YAML (`rules/clash-yaml/`)**: `{exported_files['clash_yaml']}` 个文件（混合分类含主文件 + `_domain.yaml` + `_ip.yaml`）",
                f"- **sing-box JSON (`rules/sing-box/`)**: `{exported_files['singbox_json']}` 个文件",
                f"- **V2Ray 纯文本**: `txt/` `{exported_files['v2ray_txt']}` 个 + `ip/` `{exported_files['v2ray_ip']}` 个",
            ]
        )
    md_lines.extend(
        [
            "",
            "## 构建模式与状态",
            "",
        ]
    )
    for tool_name, status in compile_summary.items():
        md_lines.append(f"- **{tool_name}**: {status}")

    md_lines.extend(
        [
            "",
            "## 各分类统计明细",
            "",
            "| 分类 | 原始条数 | 精确去重后 | 子域折叠 | IP合并 | 冲突剔除 | 最终条数 | 域名后缀 | 精确域名 | IPv4/v6 | 通配/正则/进程 |",
            "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for s in ordered:
        ips = s.final_ip_cidr + s.final_ip_cidr6
        others = (
            s.final_domain_wildcard
            + s.final_domain_keyword
            + s.final_domain_regex
            + s.final_process_name
            + s.final_other_classical
        )
        md_lines.append(
            f"| `{s.name}` | {s.raw_entries:,} | {s.after_exact_dedup:,} | "
            f"{s.subdomain_collapsed:,} | {s.cidr_collapsed:,} | {s.conflict_removed:,} | "
            f"**{s.final_total:,}** | {s.final_domain_suffix:,} | {s.final_domain_full:,} | "
            f"{ips:,} | {others:,} |"
        )

    (out_dir / "REPORT.md").write_text("\n".join(md_lines) + "\n", encoding="utf-8")

    # Generate rich, user-facing RELEASE_NOTES.md with pinned composite bundles & direct raw.githubusercontent.com URLs
    pinned_bundles = [
        ("00-china-all.list", "china-all", "国内全量直连整合包", "直连 (DIRECT)", "整合中国大陆域名(`cn`)、国内 IP(`cnip`)、局域网(`private`/`privateip`)、**国内流媒体(`china-media`)**、国内大厂、Apple/Google/Microsoft CN、国内游戏与下载 CDN、PT/BT Tracker、国内测速及**杀毒软件更新（卡巴斯基/火绒/360/金山/ESET/Bitdefender/Avast 等）**"),
        ("01-tech.list", "tech", "科技与开发整合包", "代理 (PROXY)", "以 **GitHub** 为核心，直接整合**模型市场**（HuggingFace/Civitai/Kaggle/Ollama/Replicate/OpenRouter 等）、**Skill/MCP 市场**（SkillsMP/ClawHub/Smithery/MCP.so/Glama/Dify/n8n 等）、GitLab、Docker、Cloudflare、AWS/Azure/GCP、Vercel、Supabase、npm/PyPI/Go/Rust、JetBrains、Linux、Notion 等"),
        ("02-ai.list", "ai", "AI 服务整合包（不含 Google/Gemini）", "代理 (PROXY)", "已自动剔除全部 Google & Gemini 域名，聚合 OpenAI/ChatGPT、Claude、Copilot、Perplexity、xAI/Grok、Cursor、Windsurf、Poe、DeepSeek、Groq、ElevenLabs、Suno、Manus、Midjourney、Civitai、OpenRouter、Mistral、Runway、Dify 等"),
        ("03-google-all.list", "google-all", "Google 全家桶混合整合包", "代理 (PROXY)", "整合 **Google 主服务(`google`) + YouTube(`youtube`/`youtubemusic`) + Gemini(`gemini`) + FCM(`googlefcm`) + Google IP(`googleip`)**；同时提供 `google.list`、`youtube.list`、`gemini.list` 三个独立文件"),
        ("04-telegram.list", "telegram", "Telegram 独立整合包", "代理 (PROXY)", "已从 `social` 独立拆出，同时包含 **Telegram 全部域名与全部服务器 IP 网段**（开箱即用，无需额外配 IP 规则）"),
        ("05-social.list", "social", "海外社交媒体整合包（不含 TG）", "代理 (PROXY)", "已剔除 Telegram，聚合 X/Twitter、Discord、Reddit、Facebook、Instagram、Threads、WhatsApp、LINE、Slack、Zoom、Snapchat、Pinterest、LinkedIn、Bluesky、Mastodon、Signal、Medium、Substack、Patreon 等"),
        ("06-crypto.list", "crypto", "加密货币整合包", "代理 (PROXY)", "聚合 Binance、OKX、Bybit、Coinbase、Kraken、Bitget、Gate.io、KuCoin、HTX、MEXC、Upbit、Bitfinex、Hyperliquid、MetaMask、TrustWallet、Phantom、Uniswap、Polymarket、DexScreener、CoinGecko、TradingView 等"),
        ("07-media.list", "media", "海外影音流媒整合包", "代理 (PROXY)", "聚合 YouTube/Music、Netflix、Disney+、Apple TV+/Music、Prime Video、HBO Max、Hulu、Twitch、Spotify、TikTok、Emby、Plex、Crunchyroll、Paramount+、Peacock、SoundCloud、Tidal、DAZN、Abema、BBC、TVB、Viu、巴哈姆特等"),
        ("08-cdn-captcha.list", "cdn-captcha", "CF + CDN + 人机验证整合包", "洁净节点 / 代理", "三合一整合 **Cloudflare (`cloudflare`) + 各大海外 CDN (`cdn`) + 各类人机验证 Captcha (`captcha`)**，适合统一指定洁净/住宅节点以减少无限人机验证"),
        ("09-games.list", "games", "海外游戏平台整合包", "代理 (PROXY)", "聚合 Steam、Epic、EA、Ubisoft、Blizzard、Riot、PlayStation、Xbox、Nintendo、HoYoverse 等海外游戏平台与联机域名"),
        ("10-nsfw.list", "nsfw", "18+ / NSFW 全量整合包", "代理 / 按需分流", "聚合 E-Hentai/ExHentai (`ehentai`)、PlayHorny (`playhorny.com` + `nexusgamelab.net` 等全系)、MetaCubeX `category-porn` 全量、18Comic、PicACG、Hanime、nHentai、Kemono/Coomer、MissAV/Jable/JavDB/JavBus、OnlyFans 等"),
    ]
    base_dl = "https://github.com/aichenshidelibing/unified-proxy-rules/releases/download/latest"
    base_raw = "https://raw.githubusercontent.com/aichenshidelibing/unified-proxy-rules/main/rules/clash"
    base_raw_bundles = "https://raw.githubusercontent.com/aichenshidelibing/unified-proxy-rules/main/rules/bundles"

    rel_lines = [
        "# Unified Proxy Rules — 纯 `.list` 分流规则发布页",
        "",
        f"> **更新时间**: `{timestamp}` ｜ **分类总数**: `{len(ordered)}` 个纯 `.list` 规则集 ｜ **失败源**: `{failed_sources}`",
        ">",
        "> 本仓库已全面切换为**纯 `.list` 展开单文件发布**（不生成 `.mrs` / `.srs` / `.dat` 及任何压缩包），全部整合包均已同步至 `main` 分支的 `rules/bundles/` 目录，可直接通过 **`raw.githubusercontent.com`** 调用。",
        "",
        "---",
        "",
        "## ⭐ 核心大类整合包（已置顶，支持 `raw.githubusercontent.com` 直接调用）",
        "",
        "| 置顶文件名 | 分类名称 | 规则条数 | 建议策略 | 整合内容说明 | 直链 |",
        "| :--- | :--- | ---: | :--- | :--- | :--- |",
    ]
    for pinned_file, cat_key, title, policy, desc in pinned_bundles:
        st = stats_map.get(cat_key)
        cnt = f"**{st.final_total:,}**" if st else "—"
        rel_lines.append(
            f"| `{pinned_file}` | {title} | {cnt} | `{policy}` | {desc} | [Raw 置顶]({base_raw_bundles}/{pinned_file}) · [Raw 标准]({base_raw}/{cat_key}.list) · [Release]({base_dl}/{pinned_file}) |"
        )

    rel_lines.extend(
        [
            "",
            "### 📋 一键复制 `raw.githubusercontent.com` 订阅直链（全部置顶整合包）",
            "",
            "```text",
        ]
    )
    for pinned_file, cat_key, title, _, _ in pinned_bundles:
        rel_lines.append(f"# {title}")
        rel_lines.append(f"{base_raw_bundles}/{pinned_file}")
    rel_lines.extend(
        [
            "",
            "# 常用独立拆分规则（Google 主服务 / YouTube / Gemini / 国内流媒体 / 杀毒软件）",
            f"{base_raw}/google.list",
            f"{base_raw}/youtube.list",
            f"{base_raw}/gemini.list",
            f"{base_raw}/china-media.list",
            f"{base_raw}/antivirus.list",
            "```",
            "",
            "---",
            "",
            "## 📖 使用说明与订阅方式",
            "",
            "1. **推荐直接使用 `raw.githubusercontent.com` 直链**：上方代码块里的所有链接均可直接填入 Clash / Mihomo / Subconverter / Surge / Loon / Quantumult X / Shadowrocket，无需从 Release 页面手工下载。",
            "2. **Google / AI / TG 清晰隔离**：`02-ai.list` 已彻底剔除 Google 与 Gemini；`03-google-all.list` 汇总 Google 全家桶，同时也提供独立的 `google.list`（主服务）、`youtube.list`、`gemini.list`；`04-telegram.list` 已从 `05-social.list` 独立拆出并自带全部 TG IP 段。",
            "3. **防泄漏冲突裁决**：基础直连规则（`direct` / `cn`）已按 `reject > proxy > direct` 自动剔除与海外代理/广告拦截冲突的域名；`00-china-all.list` 在继承清洗后直连库的同时，完整保留了**国内流媒体（`china-media.list`）与杀毒软件更新（`antivirus.list`，含卡巴斯基/火绒/ESET 等）**。",
            "4. **国内加速订阅链接（jsDelivr CDN）**：",
            "   `https://fastly.jsdelivr.net/gh/aichenshidelibing/unified-proxy-rules@main/rules/bundles/<置顶文件名>`",
            "",
            "---",
            "",
            "## 📊 本次构建摘要",
            "",
        ]
    )
    if unique_totals is not None:
        rel_lines.append(
            f"- **全库跨分类唯一规则总数**: `{unique_totals['total_unique']:,}` 条"
            f"（域名 `{unique_totals['domains']:,}` ｜ IP 段 `{unique_totals['ips']:,}` ｜ 进程与其他 `{unique_totals['process_and_other']:,}`）"
        )
    rel_lines.extend(
        [
            f"- **去重与优化**: 原始累计 `{total_raw:,}` → 最终 `{total_final:,}`（精简 **`{reduction_pct:.1f}%`**；精确去重 `{total_exact_dedup:,}` ｜ 子域折叠 `{total_sub_collapsed:,}` ｜ IP 合并 `{total_cidr_collapsed:,}` ｜ 冲突剔除 `{total_conflicts:,}`）",
            f"- **完整明细与校验**: 详见附件 [`REPORT.md`]({base_dl}/REPORT.md) 与 [`SHA256SUMS.txt`]({base_dl}/SHA256SUMS.txt)",
        ]
    )
    (out_dir / "RELEASE_NOTES.md").write_text("\n".join(rel_lines) + "\n", encoding="utf-8")
