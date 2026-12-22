"""Pure-Python V2Ray / Xray `geosite.dat` and `geoip.dat` Protobuf compiler.

Encodes standard `v2ray.core.app.router.routercommon` messages:
  - GeoSiteList { repeated GeoSite entry = 1; }
  - GeoSite { string country_code = 1; repeated Domain domain = 2; }
  - Domain { enum Type { Plain=0; Regex=1; Domain=2; Full=3; } Type type = 1; string value = 2; }
  - GeoIPList { repeated GeoIP entry = 1; }
  - GeoIP { string country_code = 1; repeated CIDR cidr = 2; }
  - CIDR { bytes ip = 1; uint32 prefix = 2; }

Zero external dependencies: works on Windows, macOS, and Linux out of the box.
"""

from __future__ import annotations

import ipaddress
from pathlib import Path

from .models import RuleSet
from .parser import wildcard_to_regex

# Domain.Type enum values from V2Ray routercommon/common.proto
DOMAIN_TYPE_PLAIN = 0   # keyword / substring
DOMAIN_TYPE_REGEX = 1   # regex
DOMAIN_TYPE_DOMAIN = 2  # root domain / suffix
DOMAIN_TYPE_FULL = 3    # exact match


def _encode_varint(value: int) -> bytes:
    if value < 0:
        raise ValueError("Varint must be non-negative")
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            break
    return bytes(out)


def _encode_tag(field_number: int, wire_type: int) -> bytes:
    return _encode_varint((field_number << 3) | wire_type)


def _encode_bytes_field(field_number: int, payload: bytes) -> bytes:
    return _encode_tag(field_number, 2) + _encode_varint(len(payload)) + payload


def _encode_string_field(field_number: int, text: str) -> bytes:
    return _encode_bytes_field(field_number, text.encode("utf-8"))


def _encode_varint_field(field_number: int, value: int) -> bytes:
    # In proto3, default 0 values may be omitted; writing explicit enum when non-zero
    if value == 0:
        return b""
    return _encode_tag(field_number, 0) + _encode_varint(value)


def _encode_domain_msg(domain_type: int, value: str) -> bytes:
    return _encode_varint_field(1, domain_type) + _encode_string_field(2, value)


def _encode_geosite_entry(code: str, rs: RuleSet) -> bytes:
    chunks: list[bytes] = [_encode_string_field(1, code.upper())]
    for kw in sorted(rs.domain_keyword):
        chunks.append(_encode_bytes_field(2, _encode_domain_msg(DOMAIN_TYPE_PLAIN, kw)))
    regex_set = set(rs.domain_regex)
    for wc in rs.domain_wildcard:
        regex_set.add(wildcard_to_regex(wc))
    for rx in sorted(regex_set):
        chunks.append(_encode_bytes_field(2, _encode_domain_msg(DOMAIN_TYPE_REGEX, rx)))
    for dom in sorted(rs.domain_suffix):
        chunks.append(_encode_bytes_field(2, _encode_domain_msg(DOMAIN_TYPE_DOMAIN, dom)))
    for dom in sorted(rs.domain_full):
        chunks.append(_encode_bytes_field(2, _encode_domain_msg(DOMAIN_TYPE_FULL, dom)))
    return b"".join(chunks)


def _encode_cidr_msg(cidr_str: str) -> bytes:
    net = ipaddress.ip_network(cidr_str, strict=False)
    ip_bytes = net.network_address.packed
    prefix = net.prefixlen
    return _encode_bytes_field(1, ip_bytes) + _encode_varint_field(2, prefix)


def _encode_geoip_entry(code: str, rs: RuleSet) -> bytes:
    chunks: list[bytes] = [_encode_string_field(1, code.upper())]
    # Sort IPv4 then IPv6 deterministically
    v4_nets = sorted(
        (ipaddress.IPv4Network(c, strict=False) for c in rs.ip_cidr),
        key=lambda n: (int(n.network_address), n.prefixlen),
    )
    v6_nets = sorted(
        (ipaddress.IPv6Network(c, strict=False) for c in rs.ip_cidr6),
        key=lambda n: (int(n.network_address), n.prefixlen),
    )
    for net in v4_nets:
        chunks.append(_encode_bytes_field(2, _encode_cidr_msg(str(net))))
    for net in v6_nets:
        chunks.append(_encode_bytes_field(2, _encode_cidr_msg(str(net))))
    return b"".join(chunks)


def build_geosite_dat(rulesets: dict[str, RuleSet], output_path: Path) -> int:
    """Compile all domain-containing rulesets into a V2Ray `geosite.dat` file.

    Returns the number of category entries written.
    """
    entries: list[bytes] = []
    for name in sorted(rulesets.keys()):
        rs = rulesets[name]
        if not rs.has_domains:
            continue
        entries.append(_encode_bytes_field(1, _encode_geosite_entry(name, rs)))
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(b"".join(entries))
    return len(entries)


def build_geoip_dat(rulesets: dict[str, RuleSet], output_path: Path) -> int:
    """Compile all IP-containing rulesets into a V2Ray `geoip.dat` file.

    Also adds standard aliases (`CN` for `cnip`, `PRIVATE` for `privateip`,
    `TELEGRAM` for `telegramip`, `NETFLIX` for `netflixip`) when not already present.
    Returns the number of category entries written.
    """
    alias_map = {
        "cnip": "CN",
        "privateip": "PRIVATE",
        "telegramip": "TELEGRAM",
        "netflixip": "NETFLIX",
        "googleip": "GOOGLE",
        "cloudflareip": "CLOUDFLARE",
        "twitterip": "TWITTER",
        "facebookip": "FACEBOOK",
    }
    compiled_codes: dict[str, RuleSet] = {}
    for name in sorted(rulesets.keys()):
        rs = rulesets[name]
        if not rs.has_ips:
            continue
        code = name.upper()
        compiled_codes[code] = rs
        alias = alias_map.get(name.lower())
        if alias and alias not in compiled_codes:
            compiled_codes[alias] = rs

    entries: list[bytes] = []
    for code in sorted(compiled_codes.keys()):
        entries.append(_encode_bytes_field(1, _encode_geoip_entry(code, compiled_codes[code])))
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(b"".join(entries))
    return len(entries)


# --- Lightweight Protobuf decoder for self-verification & unit tests ---

def _read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    shift = 0
    result = 0
    while True:
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7


def _iter_fields(buf: bytes):
    pos = 0
    n = len(buf)
    while pos < n:
        tag, pos = _read_varint(buf, pos)
        field_num = tag >> 3
        wire_type = tag & 0x07
        if wire_type == 0:
            val, pos = _read_varint(buf, pos)
            yield field_num, wire_type, val
        elif wire_type == 2:
            length, pos = _read_varint(buf, pos)
            val = buf[pos : pos + length]
            pos += length
            yield field_num, wire_type, val
        else:
            raise ValueError(f"Unsupported wire type: {wire_type}")


def decode_geosite_dat(path: Path) -> dict[str, list[tuple[int, str]]]:
    """Decode `geosite.dat` back into `{code: [(type, value), ...]}` for verification."""
    raw = path.read_bytes()
    result: dict[str, list[tuple[int, str]]] = {}
    for fnum, _, payload in _iter_fields(raw):
        if fnum != 1:
            continue
        code = ""
        domains: list[tuple[int, str]] = []
        for efnum, _, epayload in _iter_fields(payload):
            if efnum == 1:
                code = epayload.decode("utf-8")
            elif efnum == 2:
                dtype = 0
                dval = ""
                for dfnum, _, dpayload in _iter_fields(epayload):
                    if dfnum == 1:
                        dtype = int(dpayload)
                    elif dfnum == 2:
                        dval = dpayload.decode("utf-8")
                domains.append((dtype, dval))
        result[code] = domains
    return result


def decode_geoip_dat(path: Path) -> dict[str, list[str]]:
    """Decode `geoip.dat` back into `{code: [cidr_str, ...]}` for verification."""
    raw = path.read_bytes()
    result: dict[str, list[str]] = {}
    for fnum, _, payload in _iter_fields(raw):
        if fnum != 1:
            continue
        code = ""
        cidrs: list[str] = []
        for efnum, _, epayload in _iter_fields(payload):
            if efnum == 1:
                code = epayload.decode("utf-8")
            elif efnum == 2:
                ip_bytes = b""
                prefix = 0
                for cfnum, _, cpayload in _iter_fields(epayload):
                    if cfnum == 1:
                        ip_bytes = cpayload
                    elif cfnum == 2:
                        prefix = int(cpayload)
                ip_obj = ipaddress.ip_address(ip_bytes)
                cidrs.append(f"{ip_obj}/{prefix}")
        result[code] = cidrs
    return result
