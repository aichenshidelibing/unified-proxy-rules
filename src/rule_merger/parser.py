"""Universal multi-format proxy ruleset parser.

Supported input formats (auto-detected or explicitly hinted):
  - sing-box JSON rule-set (v1/v2/v3)
  - Clash / Mihomo YAML (`payload:` with domain, ipcidr, or classical entries)
  - Surge / Loon / Quantumult X / OpenClash `.list` (classical directives)
  - Mihomo plain text (`+.example.com`, `.example.com`, `time.*.com`, `example.com`, CIDR)
  - V2Ray / domain-list-community `.txt` (`domain:`, `full:`, `keyword:`, `regexp:`, bare suffix, `@attr`)
  - AdGuard / ABP domain filter (`||example.com^`)
  - Hosts file (`0.0.0.0 example.com`, `127.0.0.1 example.com`)
"""

from __future__ import annotations

import ipaddress
import json
import re
from typing import Iterable

from .models import RuleSet

# Valid DNS label (after IDNA punycode conversion), allowing underscores in rare service records
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")
_WILDCARD_LABEL_RE = re.compile(r"^[a-z0-9_*+-]+$")
_ADGUARD_RE = re.compile(r"^\|\|([^\^/$*]+)\^?(?:\$.*)?$")
_HOSTS_RE = re.compile(r"^(?:0\.0\.0\.0|127\.0\.0\.1|::1|::)\s+(\S+)$")
_YAML_ITEM_RE = re.compile(r"^\s*-\s+(.+?)\s*$")
_V2RAY_ATTR_RE = re.compile(r"(?::|\s+)@[a-zA-Z0-9_!-]+(?:\s+@[a-zA-Z0-9_!-]+)*$")
_CLASSICAL_TYPES = {
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "DOMAIN-REGEX",
    "DOMAIN-WILDCARD",
    "HOST",
    "HOST-SUFFIX",
    "HOST-KEYWORD",
    "HOST-WILDCARD",
    "IP-CIDR",
    "IP-CIDR6",
    "IP6-CIDR",
    "IP-ASN",
    "PROCESS-NAME",
    "PROCESS-NAME-REGEX",
    "PROCESS-PATH",
    "DST-PORT",
    "SRC-PORT",
    "SRC-IP-CIDR",
    "IN-PORT",
    "NETWORK",
    "PROTOCOL",
}


def normalize_domain(raw: str) -> str | None:
    """Normalize and validate a standard domain name (lowercase, IDNA punycode, no trailing dot)."""
    s = raw.strip().strip("'\"`")
    if not s:
        return None
    while s.endswith("."):
        s = s[:-1]
    s = s.lstrip("+.")
    if not s or len(s) > 253:
        return None
    if any(ch in s for ch in ("/", ":", " ", "\t", "?", "#", "@", "*", "!", "=")):
        return None
    try:
        ipaddress.ip_address(s)
        return None
    except ValueError:
        pass

    s = s.lower()
    if not s.isascii():
        try:
            s = s.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return None

    labels = s.split(".")
    if any(not label or len(label) > 63 for label in labels):
        return None
    if not all(_DOMAIN_LABEL_RE.match(label) for label in labels):
        return None
    return s


def normalize_wildcard_domain(raw: str) -> str | None:
    """Validate and normalize a Mihomo/Surge wildcard domain such as `time.*.com`."""
    s = raw.strip().strip("'\"`").lower()
    while s.endswith("."):
        s = s[:-1]
    if not s or len(s) > 253 or "*" not in s:
        return None
    if any(ch in s for ch in ("/", ":", " ", "\t", "?", "#", "@", "!", "=")):
        return None
    labels = s.split(".")
    if len(labels) < 2 or any(not label or len(label) > 63 for label in labels):
        return None
    if not all(_WILDCARD_LABEL_RE.match(label) for label in labels):
        return None
    return s


def wildcard_to_regex(pattern: str) -> str:
    """Convert a wildcard domain like `time.*.com` into an anchored regex `^time\\.[^.]+\\.com$`."""
    parts: list[str] = []
    for label in pattern.split("."):
        if label == "*":
            parts.append(r"[^.]+")
        elif label == "+":
            parts.append(r".+")
        else:
            escaped = re.escape(label).replace(r"\*", r"[^.]*")
            parts.append(escaped)
    return "^" + r"\.".join(parts) + "$"


def normalize_cidr(raw: str) -> tuple[str, int] | None:
    """Parse an IP or CIDR string into (canonical_cidr, ip_version 4|6)."""
    s = raw.strip().strip("'\"`")
    if not s:
        return None
    try:
        net = ipaddress.ip_network(s, strict=False)
        return str(net), net.version
    except ValueError:
        return None


def _strip_inline_comment(line: str) -> str:
    """Remove trailing `#` or `//` comments outside of regex patterns."""
    stripped = line.strip()
    if stripped.startswith(("regexp:", "DOMAIN-REGEX,", "URL-REGEX,")):
        return stripped
    for marker in (" #", "\t#", " //", "\t//"):
        idx = stripped.find(marker)
        if idx != -1:
            stripped = stripped[:idx].strip()
    return stripped


def _parse_singbox_json(text: str, rs: RuleSet) -> bool:
    """Parse a sing-box JSON rule-set. Returns True if parsed as JSON."""
    stripped = text.lstrip()
    if not stripped.startswith("{"):
        return False
    try:
        data = json.loads(stripped)
    except json.JSONDecodeError:
        return False
    if not isinstance(data, dict) or "rules" not in data:
        return False

    def _as_list(val: object) -> list[str]:
        if isinstance(val, str):
            return [val]
        if isinstance(val, list):
            return [str(x) for x in val if isinstance(x, (str, int))]
        return []

    def _ingest_rule_obj(obj: dict) -> None:
        if "rules" in obj and isinstance(obj["rules"], list):
            for sub in obj["rules"]:
                if isinstance(sub, dict):
                    _ingest_rule_obj(sub)

        for item in _as_list(obj.get("domain")):
            rs.raw_count += 1
            dom = normalize_domain(item)
            if dom:
                rs.domain_full.add(dom)
            else:
                wc = normalize_wildcard_domain(item)
                if wc:
                    rs.domain_wildcard.add(wc)
                else:
                    rs.invalid_count += 1

        for item in _as_list(obj.get("domain_suffix")):
            rs.raw_count += 1
            dom = normalize_domain(item)
            if dom:
                rs.domain_suffix.add(dom)
            else:
                wc = normalize_wildcard_domain(item)
                if wc:
                    rs.domain_wildcard.add(wc)
                else:
                    rs.invalid_count += 1

        for item in _as_list(obj.get("domain_keyword")):
            rs.raw_count += 1
            kw = item.strip().lower()
            if kw:
                rs.domain_keyword.add(kw)
            else:
                rs.invalid_count += 1

        for item in _as_list(obj.get("domain_regex")):
            rs.raw_count += 1
            rx = item.strip()
            if rx:
                try:
                    re.compile(rx)
                    rs.domain_regex.add(rx)
                except re.error:
                    rs.invalid_count += 1
            else:
                rs.invalid_count += 1

        for item in _as_list(obj.get("ip_cidr")):
            rs.raw_count += 1
            parsed = normalize_cidr(item)
            if parsed:
                cidr, ver = parsed
                if ver == 4:
                    rs.ip_cidr.add(cidr)
                else:
                    rs.ip_cidr6.add(cidr)
            else:
                rs.invalid_count += 1

        for item in _as_list(obj.get("process_name")):
            rs.raw_count += 1
            proc = item.strip()
            if proc:
                rs.process_name.add(proc)
            else:
                rs.invalid_count += 1

        for item in _as_list(obj.get("package_name")):
            rs.raw_count += 1
            pkg = item.strip()
            if pkg:
                rs.package_name.add(pkg)
            else:
                rs.invalid_count += 1

        for item in _as_list(obj.get("port")):
            rs.raw_count += 1
            rs.dst_port.add(str(item).strip())

        for item in _as_list(obj.get("port_range")):
            rs.raw_count += 1
            rs.dst_port.add(str(item).strip().replace(":", "-"))

        for item in _as_list(obj.get("source_port")):
            rs.raw_count += 1
            rs.src_port.add(str(item).strip())

        for item in _as_list(obj.get("source_port_range")):
            rs.raw_count += 1
            rs.src_port.add(str(item).strip().replace(":", "-"))

    for rule_obj in data.get("rules", []):
        if isinstance(rule_obj, dict):
            _ingest_rule_obj(rule_obj)
    return True


def _parse_classical_directive(line: str, rs: RuleSet) -> bool:
    """Parse a Surge/Clash/QX classical line like `DOMAIN-SUFFIX,example.com,DIRECT`."""
    parts = [p.strip() for p in line.split(",")]
    if len(parts) < 2:
        return False
    rule_type = parts[0].upper()
    if rule_type not in _CLASSICAL_TYPES:
        return False

    value = parts[1].strip().strip("'\"")
    if not value:
        rs.invalid_count += 1
        return True

    if rule_type in ("DOMAIN-SUFFIX", "HOST-SUFFIX"):
        dom = normalize_domain(value)
        if dom:
            rs.domain_suffix.add(dom)
        else:
            rs.invalid_count += 1
    elif rule_type in ("DOMAIN", "HOST"):
        dom = normalize_domain(value)
        if dom:
            rs.domain_full.add(dom)
        else:
            rs.invalid_count += 1
    elif rule_type in ("DOMAIN-WILDCARD", "HOST-WILDCARD"):
        if value.startswith("*.") and "*" not in value[2:]:
            dom = normalize_domain(value[2:])
            if dom:
                rs.domain_suffix.add(dom)
            else:
                rs.invalid_count += 1
        else:
            wc = normalize_wildcard_domain(value)
            if wc:
                rs.domain_wildcard.add(wc)
            else:
                rs.invalid_count += 1
    elif rule_type in ("DOMAIN-KEYWORD", "HOST-KEYWORD"):
        rs.domain_keyword.add(value.lower())
    elif rule_type == "DOMAIN-REGEX":
        # Preserve commas inside regex quantifiers like `{0,2}`
        raw_rx = line.split(",", 1)[1].strip().strip("'\"")
        raw_rx = re.sub(r",\s*(?:DIRECT|PROXY|REJECT|no-resolve)\s*$", "", raw_rx, flags=re.IGNORECASE)
        rx = _V2RAY_ATTR_RE.sub("", raw_rx).strip()
        try:
            if rx:
                re.compile(rx)
                rs.domain_regex.add(rx)
            else:
                rs.invalid_count += 1
        except re.error:
            rs.invalid_count += 1
    elif rule_type in ("IP-CIDR", "IP-CIDR6", "IP6-CIDR"):
        parsed = normalize_cidr(value)
        if parsed:
            cidr, ver = parsed
            if ver == 4:
                rs.ip_cidr.add(cidr)
            else:
                rs.ip_cidr6.add(cidr)
        else:
            rs.invalid_count += 1
    elif rule_type == "PROCESS-NAME":
        rs.process_name.add(value)
    elif rule_type == "DST-PORT":
        rs.dst_port.add(value)
    elif rule_type == "SRC-PORT":
        rs.src_port.add(value)
    elif rule_type == "IP-ASN":
        rs.ip_asn.add(value)
    else:
        extra_flags = [p for p in parts[2:] if p.lower() == "no-resolve"]
        canonical = f"{rule_type},{value}" + ("," + ",".join(extra_flags) if extra_flags else "")
        rs.other_classical.add(canonical)
    return True


def parse_content(
    content: str,
    category_name: str,
    format_hint: str = "auto",
) -> RuleSet:
    """Parse raw rule content of any supported format into a typed RuleSet."""
    rs = RuleSet(name=category_name)
    if not content:
        return rs

    if content.startswith("\ufeff"):
        content = content[1:]

    if format_hint in ("auto", "singbox_json"):
        if _parse_singbox_json(content, rs):
            return rs

    lines = content.splitlines()

    is_clash_yaml = format_hint == "clash_yaml"
    if format_hint == "auto":
        for sample in lines[:20]:
            s = sample.strip()
            if s == "payload:" or s.startswith("payload:"):
                is_clash_yaml = True
                break

    bare_domain_is_suffix = format_hint == "v2ray_txt"

    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith(("#", "//", ";", "!", "payload:", "rules:", "---")):
            continue

        line = _strip_inline_comment(line)
        if not line:
            continue

        if is_clash_yaml or line.startswith("- "):
            m = _YAML_ITEM_RE.match(raw_line)
            if m:
                line = m.group(1).strip()
                line = _strip_inline_comment(line)
                if (len(line) >= 2) and (
                    (line[0] == "'" and line[-1] == "'")
                    or (line[0] == '"' and line[-1] == '"')
                ):
                    line = line[1:-1].strip()
                if not line:
                    continue

        rs.raw_count += 1

        # 1. Classical Surge/Clash/QX directives
        if "," in line and _parse_classical_directive(line, rs):
            continue

        # 2. V2Ray / domain-list-community prefixes
        if line.startswith(("full:", "domain:", "keyword:", "regexp:")):
            prefix, rest = line.split(":", 1)
            rest = _V2RAY_ATTR_RE.sub("", rest.strip()).strip()
            if prefix != "regexp":
                rest = rest.split()[0].strip() if rest else ""
            if prefix == "full":
                dom = normalize_domain(rest)
                if dom:
                    rs.domain_full.add(dom)
                else:
                    rs.invalid_count += 1
            elif prefix == "domain":
                dom = normalize_domain(rest)
                if dom:
                    rs.domain_suffix.add(dom)
                else:
                    rs.invalid_count += 1
            elif prefix == "keyword":
                if rest:
                    rs.domain_keyword.add(rest.lower())
                else:
                    rs.invalid_count += 1
            elif prefix == "regexp":
                try:
                    if rest:
                        re.compile(rest)
                        rs.domain_regex.add(rest)
                    else:
                        rs.invalid_count += 1
                except re.error:
                    rs.invalid_count += 1
            continue

        # 3. AdGuard / ABP syntax: `||example.com^`
        if line.startswith("||"):
            m_adg = _ADGUARD_RE.match(line)
            if m_adg:
                dom = normalize_domain(m_adg.group(1))
                if dom:
                    rs.domain_suffix.add(dom)
                    continue
            rs.invalid_count += 1
            continue

        # 4. Hosts file syntax: `0.0.0.0 example.com`
        m_hosts = _HOSTS_RE.match(line)
        if m_hosts:
            dom = normalize_domain(m_hosts.group(1))
            if dom and dom not in ("localhost", "localhost.localdomain", "local"):
                rs.domain_full.add(dom)
            else:
                rs.invalid_count += 1
            continue

        # 5. Strip optional trailing @attr for v2ray bare lines
        token = line.split()[0] if " @" in line else line

        # 6. IP / CIDR check
        parsed_ip = normalize_cidr(token)
        if parsed_ip:
            cidr, ver = parsed_ip
            if ver == 4:
                rs.ip_cidr.add(cidr)
            else:
                rs.ip_cidr6.add(cidr)
            continue

        # 7. Wildcard / suffix domain prefixes (`+.example.com`, `.example.com`, `*.example.com`, `time.*.com`)
        if token.startswith(("+.", "*.", ".")):
            rest = token.lstrip("+*.")
            if "*" not in rest:
                dom = normalize_domain(rest)
                if dom:
                    rs.domain_suffix.add(dom)
                    continue
            wc = normalize_wildcard_domain(token)
            if wc:
                rs.domain_wildcard.add(wc)
                continue
            rs.invalid_count += 1
            continue

        if "*" in token:
            wc = normalize_wildcard_domain(token)
            if wc:
                rs.domain_wildcard.add(wc)
                continue
            rs.invalid_count += 1
            continue

        # 8. Bare domain
        dom = normalize_domain(token)
        if dom:
            if bare_domain_is_suffix:
                rs.domain_suffix.add(dom)
            elif is_clash_yaml or format_hint == "mihomo_text":
                rs.domain_full.add(dom)
            else:
                rs.domain_suffix.add(dom)
            continue

        rs.invalid_count += 1

    return rs


def parse_lines(lines: Iterable[str], category_name: str, format_hint: str = "auto") -> RuleSet:
    return parse_content("\n".join(lines), category_name=category_name, format_hint=format_hint)
