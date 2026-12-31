"""Command-line entry point for Unified Proxy Rules."""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from pathlib import Path

from .compiler import (
    compile_mihomo_mrs,
    compile_singbox_srs,
    compile_v2ray_dat,
    write_sha256sums,
)
from .exporters import export_all_formats, write_build_reports
from .fetcher import SourceSpec, fetch_all, load_private_sources
from .models import CategoryStats, RuleSet
from .optimizer import _subtract_higher_priority, optimize_ruleset, resolve_conflicts
from .parser import parse_content
from .protobuf_dat import decode_geoip_dat, decode_geosite_dat


def _load_config(config_path: Path) -> dict:
    return json.loads(config_path.read_text(encoding="utf-8"))


def _collect_local_custom_sources(repo_root: Path) -> tuple[list[SourceSpec], dict[str, list[SourceSpec]]]:
    """Discover local custom rule files under `custom/`."""
    normal: list[SourceSpec] = []
    force: dict[str, list[SourceSpec]] = {"direct": [], "proxy": [], "reject": []}

    custom_dir = repo_root / "custom"
    if not custom_dir.exists():
        return normal, force

    for cat in ("direct", "proxy", "reject"):
        extra_file = custom_dir / f"extra-{cat}.list"
        if extra_file.exists():
            normal.append(
                SourceSpec(
                    category=cat,
                    local_path=str(extra_file),
                    format_hint="auto",
                    label=f"custom/extra-{cat}.list",
                    optional=True,
                )
            )
        force_file = custom_dir / f"force-{cat}.list"
        if force_file.exists():
            force[cat].append(
                SourceSpec(
                    category=f"force-{cat}",
                    local_path=str(force_file),
                    format_hint="auto",
                    label=f"custom/force-{cat}.list",
                    optional=True,
                )
            )

    # Any extra per-category local override file in `custom/categories/<name>.list`
    cat_dir = custom_dir / "categories"
    if cat_dir.exists():
        for f in sorted(cat_dir.glob("*.list")):
            normal.append(
                SourceSpec(
                    category=f.stem,
                    local_path=str(f),
                    format_hint="auto",
                    label=f"custom/categories/{f.name}",
                    optional=True,
                )
            )

    return normal, force


def _expand_selected_categories(
    categories_cfg: dict,
    selected_cats: set[str] | None,
) -> set[str] | None:
    """Transitively expand `--categories` to include all `include_categories` and `exclude_categories` dependencies."""
    if selected_cats is None:
        return None
    expanded = set(selected_cats)
    queue = list(selected_cats)
    while queue:
        cur = queue.pop()
        cat_def = categories_cfg.get(cur, {})
        for child in list(cat_def.get("include_categories", [])) + list(cat_def.get("exclude_categories", [])):
            if child not in expanded:
                expanded.add(child)
                queue.append(child)
    return expanded


def _apply_exclude_categories(
    categories_cfg: dict,
    rulesets: dict[str, RuleSet],
    stats_map: dict[str, CategoryStats],
    selected_cats: set[str] | None,
    only_composite: bool | None = None,
) -> None:
    """Remove any rules matching `exclude_categories` (exact, subdomain, or IP subnet) from target categories."""
    for cat_name, cat_def in categories_cfg.items():
        if selected_cats is not None and cat_name not in selected_cats:
            continue
        is_composite = bool(cat_def.get("include_categories"))
        if only_composite is True and not is_composite:
            continue
        if only_composite is False and is_composite:
            continue
        excludes = list(cat_def.get("exclude_categories", []))
        if not excludes or cat_name not in rulesets:
            continue
        rs = rulesets[cat_name]
        excl_suffix: set[str] = set()
        excl_full: set[str] = set()
        excl_kw: set[str] = set()
        excl_rx: set[str] = set()
        excl_v4: list[ipaddress.IPv4Network] = []
        excl_v6: list[ipaddress.IPv6Network] = []
        for ex_name in excludes:
            ex_rs = rulesets.get(ex_name)
            if not ex_rs:
                continue
            excl_suffix.update(ex_rs.domain_suffix)
            excl_full.update(ex_rs.domain_full)
            excl_kw.update(ex_rs.domain_keyword)
            excl_rx.update(ex_rs.domain_regex)
            excl_v4.extend(ipaddress.IPv4Network(c, strict=False) for c in ex_rs.ip_cidr)
            excl_v6.extend(ipaddress.IPv6Network(c, strict=False) for c in ex_rs.ip_cidr6)

        removed = _subtract_higher_priority(
            rs,
            excl_suffix,
            excl_full,
            excl_v4,
            excl_v6,
            mode="subdomain",
        )
        if excl_kw:
            before = len(rs.domain_keyword)
            rs.domain_keyword -= excl_kw
            removed += before - len(rs.domain_keyword)
        if excl_rx:
            before = len(rs.domain_regex)
            rs.domain_regex -= excl_rx
            removed += before - len(rs.domain_regex)

        if removed > 0 and cat_name in stats_map:
            stats_map[cat_name].conflict_removed += removed


def _merge_composite_categories(
    categories_cfg: dict,
    rulesets: dict[str, RuleSet],
    stats_map: dict[str, CategoryStats],
    selected_cats: set[str] | None,
) -> None:
    """Resolve `include_categories` in topological order so composite groups aggregate members."""
    resolved: set[str] = set()
    visiting: set[str] = set()

    def _resolve(cat_name: str) -> None:
        if cat_name in resolved:
            return
        if cat_name in visiting:
            raise ValueError(f"Circular include_categories dependency detected at `{cat_name}`")
        cat_def = categories_cfg.get(cat_name)
        if not cat_def:
            resolved.add(cat_name)
            return
        includes = list(cat_def.get("include_categories", []))
        if not includes:
            resolved.add(cat_name)
            return

        visiting.add(cat_name)
        if cat_name not in rulesets:
            rulesets[cat_name] = RuleSet(name=cat_name)
            stats_map[cat_name] = CategoryStats(name=cat_name)

        for child in includes:
            _resolve(child)
            child_rs = rulesets.get(child)
            if child_rs is not None and child_rs.total_rules > 0:
                rulesets[cat_name].merge_from(child_rs)
                stats_map[cat_name].sources_loaded += 1

        visiting.remove(cat_name)
        resolved.add(cat_name)

    for cat_name, cat_def in categories_cfg.items():
        if selected_cats is not None and cat_name not in selected_cats:
            continue
        if cat_def.get("include_categories"):
            _resolve(cat_name)


def run_build(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    config_path = Path(args.config)
    if not config_path.is_absolute():
        config_path = repo_root / config_path
    out_dir = Path(args.output)
    if not out_dir.is_absolute():
        out_dir = repo_root / out_dir

    cfg = _load_config(config_path)
    categories_cfg: dict = cfg.get("categories", {})
    raw_selected = (
        {c.strip() for c in args.categories.split(",") if c.strip()}
        if args.categories
        else None
    )
    selected_cats = _expand_selected_categories(categories_cfg, raw_selected)

    specs: list[SourceSpec] = []
    seen_local_keys: set[tuple[str, str]] = set()

    if not args.local_only:
        for cat_name, cat_def in categories_cfg.items():
            if selected_cats is not None and cat_name not in selected_cats:
                continue
            for src in cat_def.get("sources", []):
                local_path = src.get("path")
                if local_path:
                    norm_local = str((repo_root / local_path).resolve()) if not Path(local_path).is_absolute() else str(Path(local_path).resolve())
                    seen_local_keys.add((cat_name, norm_local))
                specs.append(
                    SourceSpec(
                        category=cat_name,
                        url=src.get("url"),
                        local_path=local_path,
                        format_hint=src.get("format", "auto"),
                        label=src.get("name", ""),
                        optional=bool(src.get("optional", False)),
                        rule_filter=str(src.get("filter", "all")),
                    )
                )

    # Local custom files + Private URLs from GitHub Secrets / local-secrets.json
    local_normal, local_force = _collect_local_custom_sources(repo_root)
    secret_normal, secret_force = (
        ([], {"direct": [], "proxy": [], "reject": []})
        if args.local_only
        else load_private_sources(repo_root)
    )

    for s in local_normal + secret_normal:
        if selected_cats is not None and s.category not in selected_cats:
            continue
        if s.local_path:
            norm_local = str(Path(s.local_path).resolve())
            if (s.category, norm_local) in seen_local_keys:
                continue
            seen_local_keys.add((s.category, norm_local))
        specs.append(s)

    force_specs_flat: list[SourceSpec] = []
    for cat in ("direct", "proxy", "reject"):
        for s in local_force[cat] + secret_force[cat]:
            force_specs_flat.append(s)

    cache_dir = (repo_root / ".cache" / "http") if args.cache_ttl > 0 else None
    print(f"[build] Fetching {len(specs)} category sources + {len(force_specs_flat)} force-override sources...")
    all_results = fetch_all(
        specs + force_specs_flat,
        repo_root=repo_root,
        workers=args.workers,
        cache_dir=cache_dir,
        cache_ttl=args.cache_ttl,
        timeout=args.timeout,
        retries=args.retries,
    )

    normal_results = all_results[: len(specs)]
    force_results = all_results[len(specs) :]

    rulesets: dict[str, RuleSet] = {}
    stats_map: dict[str, CategoryStats] = {}
    failed_required: list[str] = []

    for res in normal_results:
        cat = res.spec.category
        if cat not in rulesets:
            rulesets[cat] = RuleSet(name=cat)
            stats_map[cat] = CategoryStats(name=cat)
        if res.error is not None or res.content is None:
            stats_map[cat].sources_failed += 1
            print(f"[warn] Source failed: {res.error}", file=sys.stderr)
            if not res.spec.optional:
                failed_required.append(res.spec.safe_label)
            continue
        parsed = parse_content(res.content, category_name=cat, format_hint=res.spec.format_hint)
        if res.spec.rule_filter == "domain_only":
            parsed.ip_cidr.clear()
            parsed.ip_cidr6.clear()
            parsed.ip_asn.clear()
            parsed.dst_port.clear()
            parsed.src_port.clear()
            parsed.process_name.clear()
            parsed.package_name.clear()
            parsed.other_classical.clear()
        elif res.spec.rule_filter == "ip_only":
            parsed.domain_suffix.clear()
            parsed.domain_full.clear()
            parsed.domain_wildcard.clear()
            parsed.domain_keyword.clear()
            parsed.domain_regex.clear()
            parsed.dst_port.clear()
            parsed.src_port.clear()
            parsed.process_name.clear()
            parsed.package_name.clear()
            parsed.other_classical.clear()
        rulesets[cat].merge_from(parsed)
        stats_map[cat].sources_loaded += 1

    # Parse force overrides
    force_overrides: dict[str, RuleSet] = {
        "direct": RuleSet(name="force-direct"),
        "proxy": RuleSet(name="force-proxy"),
        "reject": RuleSet(name="force-reject"),
    }
    for res in force_results:
        target = res.spec.category.removeprefix("force-")
        if res.error is not None or res.content is None:
            print(f"[warn] Force override failed: {res.error}", file=sys.stderr)
            continue
        parsed = parse_content(res.content, category_name=res.spec.category, format_hint=res.spec.format_hint)
        force_overrides[target].merge_from(parsed)

    # Optimize each non-composite category independently (dedup + subdomain tree collapse + CIDR merge)
    print(f"[build] Optimizing {len(rulesets)} base categories...")
    for cat, rs in rulesets.items():
        optimize_ruleset(rs, stats_map[cat])

    # Also optimize force override sets before conflict resolution
    for target, ov_rs in force_overrides.items():
        if ov_rs.total_rules > 0:
            dummy_stats = CategoryStats(name=f"force-{target}")
            optimize_ruleset(ov_rs, dummy_stats)

    # Cross-category conflict resolution (Anti-leak default: reject > proxy > direct)
    conflict_cfg = cfg.get("conflict_resolution", {})
    priority_chain = list(conflict_cfg.get("priority", ["reject", "proxy", "direct"]))
    sub_priority_rules = dict(conflict_cfg.get("sub_priority_rules", {}))
    conflict_mode = args.conflict_mode or str(conflict_cfg.get("mode", "subdomain"))
    print(f"[build] Resolving conflicts ({' > '.join(priority_chain)}, mode={conflict_mode})...")
    resolve_conflicts(
        rulesets=rulesets,
        stats_map=stats_map,
        priority_chain=priority_chain,
        conflict_mode=conflict_mode,
        force_overrides=force_overrides,
        sub_priority_rules=sub_priority_rules,
    )

    # Re-collapse any base category modified by force overrides
    for cat, rs in rulesets.items():
        if force_overrides.get(cat) and force_overrides[cat].total_rules > 0:
            from .optimizer import collapse_cidrs, collapse_domain_suffixes, collapse_full_domains

            rs.domain_suffix, _ = collapse_domain_suffixes(rs.domain_suffix)
            rs.domain_full, _ = collapse_full_domains(rs.domain_full, rs.domain_suffix)
            rs.ip_cidr, _ = collapse_cidrs(rs.ip_cidr, 4)
            rs.ip_cidr6, _ = collapse_cidrs(rs.ip_cidr6, 6)

    # Apply base-category exclusions BEFORE composite merging so composites inherit clean members
    _apply_exclude_categories(categories_cfg, rulesets, stats_map, selected_cats, only_composite=False)

    # Resolve composite categories (`include_categories`) AFTER conflict resolution
    # so composites inherit already-cleaned `direct`/`cn` while preserving explicit members (e.g. `antivirus`)
    composite_cats = [
        c for c, cdef in categories_cfg.items()
        if cdef.get("include_categories") and (selected_cats is None or c in selected_cats)
    ]
    _merge_composite_categories(categories_cfg, rulesets, stats_map, selected_cats)
    for cat in composite_cats:
        if cat in rulesets:
            optimize_ruleset(rulesets[cat], stats_map[cat])

    # Apply composite-category exclusions (e.g. removing Google/Gemini from `ai`, TG from `social`)
    _apply_exclude_categories(categories_cfg, rulesets, stats_map, selected_cats, only_composite=True)

    # Snapshot final counts for all categories
    for cat, rs in rulesets.items():
        rs.snapshot_stats(stats_map[cat])

    # Export force-override standalone rulesets if non-empty (handy to put at top of client config!)
    for target, ov_rs in force_overrides.items():
        if ov_rs.total_rules > 0:
            fname = f"force-{target}"
            rulesets[fname] = ov_rs
            st = CategoryStats(name=fname, raw_entries=ov_rs.raw_count, after_exact_dedup=ov_rs.total_rules)
            ov_rs.snapshot_stats(st)
            stats_map[fname] = st

    # Export text / YAML / JSON formats (or pure `.list` when `--list-only` is set)
    list_only = bool(getattr(args, "list_only", False))
    print(f"[build] Exporting rulesets to {out_dir} (list_only={list_only})...")
    out_dir.mkdir(parents=True, exist_ok=True)
    mihomo_targets, singbox_json_paths = export_all_formats(rulesets, out_dir, list_only=list_only)

    # Compile binary formats (disabled in `--list-only` or `--skip-compile` mode)
    compile_summary: dict[str, str] = {}
    if list_only:
        compile_summary["Mode"] = "pure `.list` only (no .mrs / .srs / .dat)"
        write_sha256sums(out_dir)
    elif args.skip_compile:
        compile_summary["V2Ray (.dat)"] = "skipped (--skip-compile)"
        compile_summary["Mihomo (.mrs)"] = "skipped (--skip-compile)"
        compile_summary["sing-box (.srs)"] = "skipped (--skip-compile)"
    else:
        _, v2_msg = compile_v2ray_dat(rulesets, out_dir)
        compile_summary["V2Ray (.dat)"] = v2_msg
        _, mrs_msg = compile_mihomo_mrs(mihomo_targets, out_dir, mihomo_bin=args.mihomo_bin)
        compile_summary["Mihomo (.mrs)"] = mrs_msg
        _, srs_msg = compile_singbox_srs(singbox_json_paths, out_dir, singbox_bin=args.singbox_bin)
        compile_summary["sing-box (.srs)"] = srs_msg
        write_sha256sums(out_dir)

    write_build_reports(
        stats_map=stats_map,
        out_dir=out_dir,
        conflict_priority=priority_chain,
        conflict_mode=conflict_mode,
        compile_summary=compile_summary,
        rulesets=rulesets,
    )

    total_final = sum(s.final_total for s in stats_map.values())
    print(f"[build] Done! {len(stats_map)} categories, {total_final:,} total optimized rules.")
    for k, v in compile_summary.items():
        print(f"  - {k}: {v}")

    if failed_required and args.strict:
        print(f"[error] {len(failed_required)} required sources failed in --strict mode.", file=sys.stderr)
        return 1
    return 0


def run_verify(args: argparse.Namespace) -> int:
    out_dir = Path(args.output).resolve()
    errors: list[str] = []

    stats_path = out_dir / "stats.json"
    if not stats_path.exists():
        errors.append(f"Missing {stats_path}")
    else:
        stats = json.loads(stats_path.read_text(encoding="utf-8"))
        if stats["totals"]["final_entries"] <= 0:
            errors.append("stats.json reports 0 final entries")

        # Ensure zero archive files exist in output
        archive_exts = (".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar")
        for f in out_dir.rglob("*"):
            if f.is_file() and f.name.lower().endswith(archive_exts):
                errors.append(f"Unexpected archive file found in output: {f.relative_to(out_dir)}")
            if getattr(args, "list_only", False) and f.is_file() and f.suffix.lower() in (".mrs", ".srs", ".dat", ".yaml", ".json", ".txt"):
                if f.name not in ("stats.json", "SHA256SUMS.txt"):
                    errors.append(f"Non-.list rule file found in --list-only output: {f.relative_to(out_dir)}")

        surge_dir = out_dir / "surge"
        for cat_entry in stats.get("categories", []):
            cname = cat_entry["name"]
            failed = int(cat_entry.get("sources_failed", 0))
            final_total = int(cat_entry.get("final_total", 0))
            if failed > 0 and not getattr(args, "allow_partial", False):
                errors.append(f"Category `{cname}` has {failed} failed source(s)")
            if final_total <= 0:
                errors.append(f"Category `{cname}` produced 0 rules (empty category)")
                continue

            list_path = surge_dir / f"{cname}.list"
            if not list_path.exists():
                errors.append(f"Missing classical list for `{cname}`: {list_path}")
                continue
            lines = list_path.read_text(encoding="utf-8").splitlines()
            rule_lines = [l for l in lines if l.strip() and not l.startswith("#")]
            header_count: int | None = None
            for l in lines[:10]:
                if l.startswith("# RULES:"):
                    try:
                        header_count = int(l.split(":", 1)[1].strip())
                    except ValueError:
                        pass
            if header_count != final_total or len(rule_lines) != final_total:
                errors.append(
                    f"Count mismatch for `{cname}`: stats={final_total}, "
                    f"header={header_count}, actual_lines={len(rule_lines)}"
                )
            for rline in rule_lines:
                if "," not in rline:
                    errors.append(f"Malformed rule in `{cname}.list`: {rline}")
                    break
                rtype, rest = rline.split(",", 1)
                rval = rest if rtype == "DOMAIN-REGEX" else rest.split(",", 1)[0]
                if not rval.strip():
                    errors.append(f"Malformed rule in `{cname}.list`: {rline}")
                    break
                if rtype in ("USER-AGENT", "URL-REGEX"):
                    errors.append(f"Unsupported Clash directive in `{cname}.list`: {rline}")
                    break
                if rtype == "DOMAIN-REGEX":
                    if ":@" in rval or " @" in rval:
                        errors.append(f"V2Ray tag leaked into regex in `{cname}.list`: {rline}")
                        break
                    try:
                        re.compile(rval)
                    except re.error as exc:
                        errors.append(f"Invalid DOMAIN-REGEX in `{cname}.list`: {rval} ({exc})")
                        break

    # Verify all sing-box JSON files are valid JSON
    sb_dir = out_dir / "sing-box" / "json"
    if sb_dir.exists():
        for jf in sb_dir.glob("*.json"):
            try:
                data = json.loads(jf.read_text(encoding="utf-8"))
                if data.get("version") != 2 or not data.get("rules"):
                    errors.append(f"Invalid sing-box schema: {jf.name}")
            except json.JSONDecodeError as exc:
                errors.append(f"Corrupt JSON {jf.name}: {exc}")

    # Verify V2Ray protobuf .dat files decode cleanly
    geosite = out_dir / "v2ray" / "geosite.dat"
    if geosite.exists():
        try:
            decoded_site = decode_geosite_dat(geosite)
            print(f"[verify] geosite.dat valid: {len(decoded_site)} categories")
        except Exception as exc:
            errors.append(f"Invalid geosite.dat: {exc}")

    geoip = out_dir / "v2ray" / "geoip.dat"
    if geoip.exists():
        try:
            decoded_ip = decode_geoip_dat(geoip)
            print(f"[verify] geoip.dat valid: {len(decoded_ip)} categories")
        except Exception as exc:
            errors.append(f"Invalid geoip.dat: {exc}")

    if errors:
        for e in errors:
            print(f"[verify ERROR] {e}", file=sys.stderr)
        return 1
    print("[verify] All generated outputs passed verification!")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="rule-merger",
        description="Unified multi-source proxy ruleset merger, deduplicator, and compiler.",
    )
    sub = p.add_subparsers(dest="command", required=True)

    pb = sub.add_parser("build", help="Fetch, merge, deduplicate, and export rulesets.")
    pb.add_argument("--repo-root", default=".", help="Repository root directory.")
    pb.add_argument("--config", default="config/sources.json", help="Path to sources config JSON.")
    pb.add_argument("--output", default="dist", help="Output directory.")
    pb.add_argument("--categories", default="", help="Comma-separated subset of categories to build.")
    pb.add_argument(
        "--conflict-mode",
        choices=["subdomain", "exact", "none"],
        default=None,
        help="Override conflict resolution mode.",
    )
    pb.add_argument("--workers", type=int, default=8, help="Concurrent download workers.")
    pb.add_argument("--timeout", type=int, default=25, help="HTTP timeout in seconds.")
    pb.add_argument("--retries", type=int, default=3, help="HTTP retry attempts.")
    pb.add_argument("--cache-ttl", type=int, default=0, help="Local HTTP cache TTL in seconds (0=off).")
    pb.add_argument("--skip-compile", action="store_true", help="Skip binary compilation (.mrs/.srs/.dat).")
    pb.add_argument("--list-only", action="store_true", help="Export only .list files (no .mrs/.srs/.dat/.yaml/.json/.txt).")
    pb.add_argument("--local-only", action="store_true", help="Only process local custom/ files (offline test).")
    pb.add_argument("--strict", action="store_true", help="Exit non-zero if any required source fails.")
    pb.add_argument("--mihomo-bin", default=None, help="Explicit path to mihomo binary.")
    pb.add_argument("--singbox-bin", default=None, help="Explicit path to sing-box binary.")
    pb.set_defaults(func=run_build)

    pv = sub.add_parser("verify", help="Verify generated output files and protobuf binaries.")
    pv.add_argument("--output", default="dist", help="Output directory to verify.")
    pv.add_argument(
        "--allow-partial",
        action="store_true",
        help="Do not fail verification if a category had failed optional sources.",
    )
    pv.add_argument(
        "--list-only",
        action="store_true",
        help="Enforce pure .list output (disallow .mrs/.srs/.dat/.yaml/.json/.txt rule files).",
    )
    pv.set_defaults(func=run_verify)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
