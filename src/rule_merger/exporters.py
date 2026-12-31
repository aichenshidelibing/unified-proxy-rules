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
            f"- **Clash YAML (`rules/clash-yaml/`)**: `{exported_files['clash_yaml']}` 个文件（混合分类含主文件 + `_domain.yaml` + `_ip.yaml`）",
            f"- **sing-box JSON (`rules/sing-box/`)**: `{exported_files['singbox_json']}` 个文件",
            f"- **V2Ray 纯文本**: `txt/` `{exported_files['v2ray_txt']}` 个 + `ip/` `{exported_files['v2ray_ip']}` 个",
            "",
            "## 二进制编译状态",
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
