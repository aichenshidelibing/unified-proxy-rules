"""Binary compilers for Mihomo (.mrs), sing-box (.srs), and V2Ray/Xray (.dat)."""

from __future__ import annotations

import hashlib
import shutil
import subprocess
from pathlib import Path

from .exporters import MihomoCompileTarget
from .models import RuleSet
from .protobuf_dat import build_geoip_dat, build_geosite_dat


def compile_mihomo_mrs(
    targets: list[MihomoCompileTarget],
    out_dir: Path,
    mihomo_bin: str | None = None,
) -> tuple[int, str]:
    """Compile Mihomo YAML rulesets into binary `.mrs` files using `mihomo convert-ruleset`."""
    binary = mihomo_bin or shutil.which("mihomo")
    if not binary:
        return 0, "skipped (`mihomo` binary not found in PATH)"

    mrs_dir = out_dir / "mihomo" / "mrs"
    mrs_dir.mkdir(parents=True, exist_ok=True)
    compiled = 0
    errors: list[str] = []

    for t in targets:
        out_path = mrs_dir / f"{t.mrs_name}.mrs"
        cmd = [binary, "convert-ruleset", t.behavior, "yaml", str(t.yaml_path), str(out_path)]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode == 0 and out_path.exists():
            compiled += 1
        else:
            errors.append(f"{t.mrs_name}: {(proc.stderr or proc.stdout).strip()}")

    if errors:
        return compiled, f"compiled {compiled}/{len(targets)} ({len(errors)} errors: {errors[0]})"
    return compiled, f"compiled {compiled} `.mrs` files"


def compile_singbox_srs(
    json_paths: list[Path],
    out_dir: Path,
    singbox_bin: str | None = None,
) -> tuple[int, str]:
    """Compile sing-box JSON rulesets into binary `.srs` files using `sing-box rule-set compile`."""
    binary = singbox_bin or shutil.which("sing-box")
    if not binary:
        return 0, "skipped (`sing-box` binary not found in PATH)"

    srs_dir = out_dir / "sing-box" / "srs"
    srs_dir.mkdir(parents=True, exist_ok=True)
    compiled = 0
    errors: list[str] = []

    for jpath in json_paths:
        out_path = srs_dir / f"{jpath.stem}.srs"
        cmd = [binary, "rule-set", "compile", "--output", str(out_path), str(jpath)]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode == 0 and out_path.exists():
            compiled += 1
        else:
            errors.append(f"{jpath.stem}: {(proc.stderr or proc.stdout).strip()}")

    if errors:
        return compiled, f"compiled {compiled}/{len(json_paths)} ({len(errors)} errors: {errors[0]})"
    return compiled, f"compiled {compiled} `.srs` files"


def compile_v2ray_dat(rulesets: dict[str, RuleSet], out_dir: Path) -> tuple[int, str]:
    """Compile `geosite.dat` and `geoip.dat` using the built-in pure-Python Protobuf compiler."""
    v2_dir = out_dir / "v2ray"
    geosite_path = v2_dir / "geosite.dat"
    geoip_path = v2_dir / "geoip.dat"

    site_count = build_geosite_dat(rulesets, geosite_path)
    ip_count = build_geoip_dat(rulesets, geoip_path)
    return site_count + ip_count, (
        f"built `geosite.dat` ({site_count} categories) & `geoip.dat` ({ip_count} categories)"
    )


def write_sha256sums(out_dir: Path) -> Path:
    """Generate `SHA256SUMS.txt` for compiled binaries, or `.list` files in `--list-only` mode."""
    targets: list[Path] = []
    for ext in ("*.dat", "*.mrs", "*.srs"):
        targets.extend(out_dir.rglob(ext))
    if not targets:
        targets.extend(out_dir.rglob("*.list"))
    targets = sorted(set(targets))

    lines: list[str] = []
    for path in targets:
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        rel = path.relative_to(out_dir).as_posix()
        lines.append(f"{digest}  {rel}")

    checksum_path = out_dir / "SHA256SUMS.txt"
    checksum_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return checksum_path
