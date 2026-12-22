"""Rule deduplication, subdomain tree collapsing, IP CIDR merging, and conflict resolution."""

from __future__ import annotations

import ipaddress

from .models import CategoryStats, RuleSet


def _domain_covered_by_suffixes(domain: str, suffix_set: set[str]) -> bool:
    """Return True if `domain` equals or is a subdomain of any suffix in `suffix_set`."""
    if domain in suffix_set:
        return True
    idx = domain.find(".")
    while idx != -1:
        parent = domain[idx + 1 :]
        if parent in suffix_set:
            return True
        idx = domain.find(".", idx + 1)
    return False


def collapse_domain_suffixes(suffixes: set[str]) -> tuple[set[str], int]:
    """Remove redundant subdomains already covered by a parent suffix.

    Example: {'google.com', 'mail.google.com', 'a.b.google.com'} -> {'google.com'}.
    Uses reversed-label sorting for O(N log N) performance on large datasets.
    """
    if len(suffixes) <= 1:
        return set(suffixes), 0

    # Sort by reversed DNS labels: ('com', 'google') comes strictly before ('com', 'google', 'mail')
    sorted_items = sorted(suffixes, key=lambda d: d.split(".")[::-1])

    kept: set[str] = set()
    kept_rev_prefixes: list[tuple[str, ...]] = []
    removed = 0

    for dom in sorted_items:
        rev = tuple(dom.split(".")[::-1])
        # Check only against the last kept prefix (since lexicographical order guarantees
        # any ancestor prefix is the immediate previous kept ancestor!)
        if kept_rev_prefixes:
            prev = kept_rev_prefixes[-1]
            if len(rev) >= len(prev) and rev[: len(prev)] == prev:
                removed += 1
                continue
        kept.add(dom)
        kept_rev_prefixes.append(rev)

    return kept, removed


def collapse_full_domains(full_domains: set[str], suffixes: set[str]) -> tuple[set[str], int]:
    """Remove exact DOMAIN rules already covered by DOMAIN-SUFFIX rules."""
    if not full_domains or not suffixes:
        return set(full_domains), 0

    kept: set[str] = set()
    removed = 0
    for dom in full_domains:
        if _domain_covered_by_suffixes(dom, suffixes):
            removed += 1
        else:
            kept.add(dom)
    return kept, removed


def collapse_cidrs(cidrs: set[str], ip_version: int) -> tuple[set[str], int]:
    """Deduplicate, merge adjacent, and collapse overlapping IPv4/IPv6 CIDR blocks."""
    if len(cidrs) <= 1:
        return set(cidrs), 0

    if ip_version == 4:
        nets = [ipaddress.IPv4Network(c, strict=False) for c in cidrs]
    else:
        nets = [ipaddress.IPv6Network(c, strict=False) for c in cidrs]

    collapsed = {str(n) for n in ipaddress.collapse_addresses(nets)}
    removed = len(cidrs) - len(collapsed)
    return collapsed, removed


def optimize_ruleset(rs: RuleSet, stats: CategoryStats) -> None:
    """In-place optimization of a single RuleSet: dedup, subdomain collapse, CIDR merge."""
    stats.raw_entries = rs.raw_count
    stats.invalid_entries = rs.invalid_count
    stats.after_exact_dedup = rs.total_rules

    # 1. Collapse redundant DOMAIN-SUFFIX entries (e.g. a.example.com under example.com)
    rs.domain_suffix, suffix_removed = collapse_domain_suffixes(rs.domain_suffix)

    # 2. Collapse exact DOMAIN entries already covered by DOMAIN-SUFFIX
    rs.domain_full, full_removed = collapse_full_domains(rs.domain_full, rs.domain_suffix)
    stats.subdomain_collapsed = suffix_removed + full_removed

    # 3. Collapse IPv4 & IPv6 CIDRs (merges overlapping and adjacent blocks)
    rs.ip_cidr, v4_removed = collapse_cidrs(rs.ip_cidr, 4)
    rs.ip_cidr6, v6_removed = collapse_cidrs(rs.ip_cidr6, 6)
    stats.cidr_collapsed = v4_removed + v6_removed


def _subtract_higher_priority(
    target: RuleSet,
    higher_suffixes: set[str],
    higher_fulls: set[str],
    higher_v4: list[ipaddress.IPv4Network],
    higher_v6: list[ipaddress.IPv6Network],
    mode: str = "subdomain",
) -> int:
    """Remove rules from `target` that conflict with higher-priority rules.

    mode == "subdomain":
      - Remove any target suffix equal to or a subdomain of any higher suffix.
      - Remove any target full domain equal to any higher full or covered by any higher suffix.
    mode == "exact":
      - Only remove exact matches.
    """
    removed = 0

    # Domain suffixes
    if target.domain_suffix and higher_suffixes:
        new_suffixes: set[str] = set()
        for dom in target.domain_suffix:
            conflict = (
                _domain_covered_by_suffixes(dom, higher_suffixes)
                if mode == "subdomain"
                else (dom in higher_suffixes)
            )
            if conflict:
                removed += 1
            else:
                new_suffixes.add(dom)
        target.domain_suffix = new_suffixes

    # Full domains
    if target.domain_full and (higher_suffixes or higher_fulls):
        new_fulls: set[str] = set()
        for dom in target.domain_full:
            conflict = dom in higher_fulls or (
                _domain_covered_by_suffixes(dom, higher_suffixes)
                if mode == "subdomain"
                else (dom in higher_suffixes)
            )
            if conflict:
                removed += 1
            else:
                new_fulls.add(dom)
        target.domain_full = new_fulls

    # Exact / subnet IPv4 conflicts
    if target.ip_cidr and higher_v4:
        new_v4: set[str] = set()
        for c in target.ip_cidr:
            net = ipaddress.IPv4Network(c, strict=False)
            if any(net.subnet_of(h) for h in higher_v4):
                removed += 1
            else:
                new_v4.add(c)
        target.ip_cidr = new_v4

    # Exact / subnet IPv6 conflicts
    if target.ip_cidr6 and higher_v6:
        new_v6: set[str] = set()
        for c in target.ip_cidr6:
            net = ipaddress.IPv6Network(c, strict=False)
            if any(net.subnet_of(h) for h in higher_v6):
                removed += 1
            else:
                new_v6.add(c)
        target.ip_cidr6 = new_v6

    return removed


def resolve_conflicts(
    rulesets: dict[str, RuleSet],
    stats_map: dict[str, CategoryStats],
    priority_chain: list[str],
    conflict_mode: str = "subdomain",
    force_overrides: dict[str, RuleSet] | None = None,
    sub_priority_rules: dict[str, list[str]] | None = None,
) -> None:
    """Resolve cross-category conflicts according to priority_chain (highest first).

    Example anti-leak priority_chain: ["reject", "proxy", "direct"]
      - reject keeps everything
      - proxy loses anything already in reject
      - direct loses anything already in reject or proxy

    If `force_overrides` is provided (e.g. {"direct": force_direct_rs, "proxy": force_proxy_rs,
    "reject": force_reject_rs}), those rules are forcefully removed from all OTHER categories
    in `priority_chain` and injected into their target category at highest priority!

    If `sub_priority_rules` is provided (e.g. {"cn": ["reject", "proxy"], "cn-lite": ["reject", "proxy"]}),
    each listed subcategory also has higher-priority categories subtracted so subsets like `cn`
    never exceed `direct` or leak proxy/ad domains.
    """
    if conflict_mode == "none":
        return

    # Step 1: Apply user force overrides first (highest priority over all upstream repos)
    if force_overrides:
        for target_cat, override_rs in force_overrides.items():
            if override_rs.total_rules == 0:
                continue
            ov_v4 = [ipaddress.IPv4Network(c, strict=False) for c in override_rs.ip_cidr]
            ov_v6 = [ipaddress.IPv6Network(c, strict=False) for c in override_rs.ip_cidr6]
            for other_cat in priority_chain:
                if other_cat == target_cat or other_cat not in rulesets:
                    continue
                removed = _subtract_higher_priority(
                    rulesets[other_cat],
                    override_rs.domain_suffix,
                    override_rs.domain_full,
                    ov_v4,
                    ov_v6,
                    mode=conflict_mode,
                )
                stats_map[other_cat].conflict_removed += removed

    # Step 2: Walk priority_chain from highest to lowest
    seen_suffixes: set[str] = set()
    seen_fulls: set[str] = set()
    seen_v4: list[ipaddress.IPv4Network] = []
    seen_v6: list[ipaddress.IPv6Network] = []

    for cat in priority_chain:
        if cat not in rulesets:
            continue
        rs = rulesets[cat]
        if seen_suffixes or seen_fulls or seen_v4 or seen_v6:
            removed = _subtract_higher_priority(
                rs,
                seen_suffixes,
                seen_fulls,
                seen_v4,
                seen_v6,
                mode=conflict_mode,
            )
            stats_map[cat].conflict_removed += removed

        # Re-add user's explicit force overrides for this category if a higher category pruned them
        if force_overrides and cat in force_overrides and force_overrides[cat].total_rules > 0:
            rs.merge_from(force_overrides[cat])

        seen_suffixes.update(rs.domain_suffix)
        seen_fulls.update(rs.domain_full)
        seen_v4.extend(ipaddress.IPv4Network(c, strict=False) for c in rs.ip_cidr)
        seen_v6.extend(ipaddress.IPv6Network(c, strict=False) for c in rs.ip_cidr6)

    # Step 3: Apply secondary conflict resolution to configured subcategories (e.g. cn, cn-lite)
    if sub_priority_rules:
        cached_v4: dict[str, list[ipaddress.IPv4Network]] = {}
        cached_v6: dict[str, list[ipaddress.IPv6Network]] = {}

        for sub_cat, higher_cats in sub_priority_rules.items():
            if sub_cat not in rulesets:
                continue
            higher_suffixes: set[str] = set()
            higher_fulls: set[str] = set()
            higher_v4: list[ipaddress.IPv4Network] = []
            higher_v6: list[ipaddress.IPv6Network] = []

            for hcat in higher_cats:
                if hcat not in rulesets:
                    continue
                hrs = rulesets[hcat]
                higher_suffixes.update(hrs.domain_suffix)
                higher_fulls.update(hrs.domain_full)
                if hcat not in cached_v4:
                    cached_v4[hcat] = [ipaddress.IPv4Network(c, strict=False) for c in hrs.ip_cidr]
                    cached_v6[hcat] = [ipaddress.IPv6Network(c, strict=False) for c in hrs.ip_cidr6]
                higher_v4.extend(cached_v4[hcat])
                higher_v6.extend(cached_v6[hcat])

            if higher_suffixes or higher_fulls or higher_v4 or higher_v6:
                removed = _subtract_higher_priority(
                    rulesets[sub_cat],
                    higher_suffixes,
                    higher_fulls,
                    higher_v4,
                    higher_v6,
                    mode=conflict_mode,
                )
                stats_map[sub_cat].conflict_removed += removed
