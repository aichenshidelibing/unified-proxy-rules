"""Typed intermediate representation (IR) for proxy routing rules."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class CategoryStats:
    """Tracks rule counts through every stage of the pipeline."""

    name: str
    sources_loaded: int = 0
    sources_failed: int = 0
    raw_entries: int = 0
    invalid_entries: int = 0
    after_exact_dedup: int = 0
    subdomain_collapsed: int = 0
    cidr_collapsed: int = 0
    conflict_removed: int = 0
    final_domain_suffix: int = 0
    final_domain_full: int = 0
    final_domain_wildcard: int = 0
    final_domain_keyword: int = 0
    final_domain_regex: int = 0
    final_ip_cidr: int = 0
    final_ip_cidr6: int = 0
    final_process_name: int = 0
    final_other_classical: int = 0

    @property
    def final_total(self) -> int:
        return (
            self.final_domain_suffix
            + self.final_domain_full
            + self.final_domain_wildcard
            + self.final_domain_keyword
            + self.final_domain_regex
            + self.final_ip_cidr
            + self.final_ip_cidr6
            + self.final_process_name
            + self.final_other_classical
        )

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "sources_loaded": self.sources_loaded,
            "sources_failed": self.sources_failed,
            "raw_entries": self.raw_entries,
            "invalid_entries": self.invalid_entries,
            "after_exact_dedup": self.after_exact_dedup,
            "subdomain_collapsed": self.subdomain_collapsed,
            "cidr_collapsed": self.cidr_collapsed,
            "conflict_removed": self.conflict_removed,
            "final_total": self.final_total,
            "breakdown": {
                "domain_suffix": self.final_domain_suffix,
                "domain_full": self.final_domain_full,
                "domain_wildcard": self.final_domain_wildcard,
                "domain_keyword": self.final_domain_keyword,
                "domain_regex": self.final_domain_regex,
                "ip_cidr": self.final_ip_cidr,
                "ip_cidr6": self.final_ip_cidr6,
                "process_name": self.final_process_name,
                "other_classical": self.final_other_classical,
            },
        }


@dataclass
class RuleSet:
    """Canonical in-memory representation of a merged ruleset category."""

    name: str
    domain_suffix: set[str] = field(default_factory=set)
    domain_full: set[str] = field(default_factory=set)
    domain_wildcard: set[str] = field(default_factory=set)
    domain_keyword: set[str] = field(default_factory=set)
    domain_regex: set[str] = field(default_factory=set)
    ip_cidr: set[str] = field(default_factory=set)       # IPv4 canonical CIDRs
    ip_cidr6: set[str] = field(default_factory=set)      # IPv6 canonical CIDRs
    process_name: set[str] = field(default_factory=set)
    package_name: set[str] = field(default_factory=set)
    dst_port: set[str] = field(default_factory=set)
    src_port: set[str] = field(default_factory=set)
    ip_asn: set[str] = field(default_factory=set)
    other_classical: set[str] = field(default_factory=set)

    # Counters populated during ingestion
    raw_count: int = 0
    invalid_count: int = 0

    def merge_from(self, other: "RuleSet") -> None:
        self.domain_suffix.update(other.domain_suffix)
        self.domain_full.update(other.domain_full)
        self.domain_wildcard.update(other.domain_wildcard)
        self.domain_keyword.update(other.domain_keyword)
        self.domain_regex.update(other.domain_regex)
        self.ip_cidr.update(other.ip_cidr)
        self.ip_cidr6.update(other.ip_cidr6)
        self.process_name.update(other.process_name)
        self.package_name.update(other.package_name)
        self.dst_port.update(other.dst_port)
        self.src_port.update(other.src_port)
        self.ip_asn.update(other.ip_asn)
        self.other_classical.update(other.other_classical)
        self.raw_count += other.raw_count
        self.invalid_count += other.invalid_count

    @property
    def extra_package_names(self) -> set[str]:
        """Package names not already represented in `process_name` (avoids double counting)."""
        return self.package_name - self.process_name

    @property
    def total_rules(self) -> int:
        return (
            len(self.domain_suffix)
            + len(self.domain_full)
            + len(self.domain_wildcard)
            + len(self.domain_keyword)
            + len(self.domain_regex)
            + len(self.ip_cidr)
            + len(self.ip_cidr6)
            + len(self.process_name)
            + len(self.extra_package_names)
            + len(self.dst_port)
            + len(self.src_port)
            + len(self.ip_asn)
            + len(self.other_classical)
        )

    @property
    def has_domains(self) -> bool:
        return bool(
            self.domain_suffix
            or self.domain_full
            or self.domain_wildcard
            or self.domain_keyword
            or self.domain_regex
        )

    @property
    def has_pure_domains(self) -> bool:
        return bool(self.domain_suffix or self.domain_full or self.domain_wildcard)

    @property
    def has_ips(self) -> bool:
        return bool(self.ip_cidr or self.ip_cidr6)

    @property
    def has_classical_only(self) -> bool:
        return bool(
            self.domain_keyword
            or self.domain_regex
            or self.process_name
            or self.package_name
            or self.dst_port
            or self.src_port
            or self.ip_asn
            or self.other_classical
        )

    def primary_behavior(self) -> str:
        """Return primary Clash/Mihomo behavior: 'domain', 'ipcidr', or 'classical'."""
        if self.has_classical_only:
            return "classical"
        if self.has_pure_domains and self.has_ips:
            return "classical"
        if self.has_ips and not self.has_domains:
            return "ipcidr"
        return "domain"

    def snapshot_stats(self, stats: CategoryStats) -> None:
        stats.final_domain_suffix = len(self.domain_suffix)
        stats.final_domain_full = len(self.domain_full)
        stats.final_domain_wildcard = len(self.domain_wildcard)
        stats.final_domain_keyword = len(self.domain_keyword)
        stats.final_domain_regex = len(self.domain_regex)
        stats.final_ip_cidr = len(self.ip_cidr)
        stats.final_ip_cidr6 = len(self.ip_cidr6)
        stats.final_process_name = len(self.process_name | self.package_name)
        stats.final_other_classical = (
            len(self.dst_port)
            + len(self.src_port)
            + len(self.ip_asn)
            + len(self.other_classical)
        )
