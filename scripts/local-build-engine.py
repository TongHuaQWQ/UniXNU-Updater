#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""UniXNU Updater — On-Device Local Build Engine (macOS / Xcode).

Provides four subcommands consumed by UniXNU Updater.app:
  - probe   : Inspect Xcode (any install source), Homebrew tools, cached repos,
              Apple refs, IPSW members, Xiaomi firmware, and disk usage (JSON).
  - prepare : Install missing Homebrew tools and incrementally download/sync
              repos, Apple references, IPSW members, and Xiaomi firmware.
  - build   : Incrementally sync and compile the native 16 KiB macOS 27.3
              kernel.macho using the same branch & defconfig as cloud CI.
  - clean   : Remove build intermediates (preserving downloads) or full cache.

Emits structured progress lines on stdout:
  @@STAGE <idx>/<total> <title>
  @@PCT <float 0..100 or -1>
  @@DETAIL <message>
  @@LOG <log_file_path>
  @@ARTIFACT <kernel_macho_path> <sha256> <commit_short>
  @@ERROR <message>
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime

try:
    import tomllib  # Python 3.11+
except ImportError:
    tomllib = None  # type: ignore[assignment]

def real_user_home() -> Path:
    try:
        pw_dir = pwd.getpwuid(os.getuid()).pw_dir
        if pw_dir:
            env_home = os.environ.get("HOME", "")
            if not env_home or (os.getuid() != 0 and env_home.startswith("/var/root")) or not os.access(env_home, os.R_OK | os.X_OK):
                os.environ["HOME"] = pw_dir
            return Path(os.environ["HOME"])
    except Exception:
        pass
    return Path.home()


DEFAULT_WORKDIR = real_user_home() / "Library/Application Support/UniXNUUpdater/LocalBuild"
DEFAULT_DEVICE_SLUG = "TongHuaQWQ/UniXNU-uke-macOS"
DEFAULT_DEVICE_BRANCH = "main"
DEFAULT_CORE_SLUG = "TongHuaQWQ/UniXNU"
DEFAULT_CORE_BRANCH = "macos"
DEFAULT_DEFCONFIG = "uke-macos_defconfig"

# (brew_formula, probe_binary_or_relpath, est_download_mb)
BREW_PACKAGES = [
    ("python@3.12", "bin/python3.12", 18),
    ("cmake", "bin/cmake", 22),
    ("ninja", "bin/ninja", 2),
    ("unifdef", "bin/unifdef", 1),
    ("llvm", "bin/clang", 380),
    ("mtools", "bin/mcopy", 2),
    ("dtc", "bin/dtc", 1),
    ("zstd", "bin/zstd", 3),
    ("e2fsprogs", "sbin/debugfs", 5),
    ("erofs-utils", "bin/fsck.erofs", 2),
]

APPLE_REF_COMPONENTS = [
    "xnu",
    "libplatform",
    "libdispatch",
    "AvailabilityVersions",
    "libpthread",
    "corecrypto-2023",
    "IOStorageFamily",
]


def github_git_url(slug: str) -> str:
    return "https" + "://github.com/" + slug.strip("/") + ".git"


def emit(tag: str, *parts: object) -> None:
    line = f"@@{tag}" + (" " + " ".join(str(p) for p in parts) if parts else "")
    sys.stdout.write(line + "\n")
    sys.stdout.flush()


def find_brew() -> str | None:
    for cand in ("/opt/homebrew/bin/brew", "/usr/local/bin/brew"):
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return shutil.which("brew")


def brew_prefix_root(brew_bin: str | None) -> Path | None:
    if not brew_bin:
        return None
    p = Path(brew_bin).resolve()
    if p.parent.name == "bin":
        return p.parent.parent
    return None


def brew_formula_installed(brew_bin: str | None, formula: str, rel_bin: str) -> bool:
    root = brew_prefix_root(brew_bin)
    if root:
        opt_bin = root / "opt" / formula / rel_bin
        if opt_bin.is_file() and os.access(opt_bin, os.X_OK):
            return True
        top_bin = root / rel_bin
        if formula != "llvm" and top_bin.is_file() and os.access(top_bin, os.X_OK):
            return True
    name = Path(rel_bin).name
    if formula != "llvm" and shutil.which(name):
        return True
    return False


def ensure_python_pipe_shim(workdir: Path) -> Path:
    """Install a sitecustomize.py shim that fixes os.pipe() -> (0, 0) in Homebrew
    Python 3.12+ on macOS 27.3 by delegating to libc.pipe() via ctypes."""
    shim_dir = workdir / ".pyshim"
    shim_dir.mkdir(parents=True, exist_ok=True)
    shim_file = shim_dir / "sitecustomize.py"
    shim_code = (
        "import ctypes, fcntl, os\n"
        "try:\n"
        "    _r, _w = os.pipe()\n"
        "    if _r == 0 and _w == 0:\n"
        "        _libc = ctypes.CDLL(None)\n"
        "        def _fixed_pipe():\n"
        "            arr = (ctypes.c_int * 2)()\n"
        "            if _libc.pipe(arr) != 0:\n"
        "                raise OSError('libc.pipe failed')\n"
        "            for fd in (arr[0], arr[1]):\n"
        "                try:\n"
        "                    fl = fcntl.fcntl(fd, fcntl.F_GETFD)\n"
        "                    fcntl.fcntl(fd, fcntl.F_SETFD, fl | fcntl.FD_CLOEXEC)\n"
        "                except OSError:\n"
        "                    pass\n"
        "            return int(arr[0]), int(arr[1])\n"
        "        os.pipe = _fixed_pipe\n"
        "    else:\n"
        "        os.close(_r)\n"
        "        os.close(_w)\n"
        "except Exception:\n"
        "    pass\n"
    )
    if not shim_file.is_file() or shim_file.read_text(encoding="utf-8") != shim_code:
        shim_file.write_text(shim_code, encoding="utf-8")
    return shim_dir


def build_tool_env(xcode_dev_dir: str | None, brew_bin: str | None, workdir: Path | None = None) -> dict[str, str]:
    env = os.environ.copy()
    env["HOMEBREW_NO_AUTO_UPDATE"] = "1"
    env["HOMEBREW_NO_INSTALL_CLEANUP"] = "1"
    env["LC_ALL"] = "C"
    env.pop("UNIXNU_OUT", None)
    env.pop("UNIXNU_DEVICE", None)
    if workdir is not None:
        shim_dir = ensure_python_pipe_shim(workdir)
        prev_pp = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = str(shim_dir) + (os.pathsep + prev_pp if prev_pp else "")
    path_parts: list[str] = []
    root = brew_prefix_root(brew_bin)
    if root:
        for sub in (
            root / "opt/python@3.12/libexec/bin",
            root / "opt/python@3.12/bin",
            root / "opt/llvm/bin",
            root / "opt/unifdef/bin",
            root / "opt/e2fsprogs/sbin",
            root / "opt/e2fsprogs/bin",
            root / "bin",
            root / "sbin",
        ):
            if sub.is_dir():
                path_parts.append(str(sub))
    if xcode_dev_dir:
        env["DEVELOPER_DIR"] = xcode_dev_dir
        xc_bin = Path(xcode_dev_dir) / "usr/bin"
        if xc_bin.is_dir():
            path_parts.append(str(xc_bin))
    path_parts.append(env.get("PATH", "/usr/bin:/bin:/usr/sbin:/sbin"))
    env["PATH"] = os.pathsep.join(path_parts)
    return env


def validate_xcode_path(candidate: str | Path) -> dict | None:
    p = Path(candidate).expanduser()
    if not p.exists():
        return None
    if p.name.endswith(".app"):
        dev = p / "Contents/Developer"
    elif p.name == "Developer" and (p / "usr/bin/xcodebuild").is_file():
        dev = p
    else:
        return None
    xb = dev / "usr/bin/xcodebuild"
    if not xb.is_file():
        return None
    ios_sdks = sorted(glob.glob(str(dev / "Platforms/iPhoneOS.platform/Developer/SDKs/iPhoneOS*.sdk")))
    mac_sdks = sorted(glob.glob(str(dev / "Platforms/MacOSX.platform/Developer/SDKs/MacOSX*.sdk")))
    version = ""
    try:
        out = subprocess.check_output(
            [str(xb), "-version"],
            env={**os.environ, "DEVELOPER_DIR": str(dev)},
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=10,
        )
        lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
        version = " ".join(lines[:2])
    except Exception:
        version = "Xcode"
    app_path = str(dev.parent.parent) if dev.parent.name == "Contents" else str(dev)
    return {
        "found": True,
        "app_path": app_path,
        "developer_dir": str(dev),
        "version": version,
        "has_iphoneos_sdk": len(ios_sdks) > 0,
        "has_macosx_sdk": len(mac_sdks) > 0,
    }


def detect_xcode(custom_path: str | None = None) -> dict:
    candidates: list[str] = []
    if custom_path:
        candidates.append(custom_path)
    env_custom = os.environ.get("UNIXNU_XCODE_PATH", "").strip()
    if env_custom:
        candidates.append(env_custom)
    try:
        active = subprocess.check_output(["xcode-select", "-p"], stderr=subprocess.DEVNULL, text=True, timeout=5).strip()
        if active and "CommandLineTools" not in active:
            candidates.append(active)
    except Exception:
        pass
    for pattern in ("/Applications/Xcode*.app", str(Path.home() / "Applications/Xcode*.app")):
        candidates.extend(sorted(glob.glob(pattern)))

    seen: set[str] = set()
    first_incomplete: dict | None = None
    for cand in candidates:
        norm = str(Path(cand).expanduser())
        if norm in seen:
            continue
        seen.add(norm)
        info = validate_xcode_path(norm)
        if info:
            if info["has_iphoneos_sdk"]:
                return info
            if first_incomplete is None:
                first_incomplete = info
    if first_incomplete:
        return first_incomplete
    return {
        "found": False,
        "app_path": "",
        "developer_dir": "",
        "version": "",
        "has_iphoneos_sdk": False,
        "has_macosx_sdk": False,
    }


def git_head_short(repo_dir: Path) -> str:
    if not (repo_dir / ".git").exists():
        return ""
    try:
        return subprocess.check_output(
            ["git", "-C", str(repo_dir), "rev-parse", "--short=7", "HEAD"],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
        ).strip()
    except Exception:
        return ""


def dir_size_mb(path: Path) -> int:
    if not path.exists():
        return 0
    total = 0
    try:
        for root, _, files in os.walk(path):
            for f in files:
                fp = os.path.join(root, f)
                try:
                    if not os.path.islink(fp):
                        total += os.path.getsize(fp)
                except OSError:
                    pass
    except OSError:
        pass
    return int(total / (1024 * 1024))


def disk_free_gb(path: Path) -> float:
    target = path
    while not target.exists() and target != target.parent:
        target = target.parent
    st = os.statvfs(str(target))
    return round((st.f_bavail * st.f_frsize) / (1024 ** 3), 1)


def detected_default_jobs() -> int:
    try:
        mem_bytes = int(subprocess.check_output(["sysctl", "-n", "hw.memsize"], text=True, timeout=3).strip())
        ncpu = int(subprocess.check_output(["sysctl", "-n", "hw.ncpu"], text=True, timeout=3).strip())
    except Exception:
        return 4
    mem_gb = mem_bytes / (1024 ** 3)
    if mem_gb >= 11.0:
        return max(4, min(6, ncpu - 2))
    return max(2, min(4, ncpu // 2))


def find_bootstrap_kernel(core_dir: Path) -> Path | None:
    if not core_dir.is_dir():
        return None
    matches = sorted(core_dir.glob("out/uke/*/bootstrap_defconfig/kernel/kernel.macho"))
    for m in matches:
        if m.is_file() and m.with_name("kernel.json").is_file() and m.stat().st_size > 1_000_000:
            return m
    return None


def probe_workspace(workdir: Path, custom_xcode: str | None) -> dict:
    xcode = detect_xcode(custom_xcode)
    brew_bin = find_brew()

    missing_brew: list[str] = []
    brew_dl_mb = 0
    for formula, rel_bin, est_mb in BREW_PACKAGES:
        if not brew_formula_installed(brew_bin, formula, rel_bin):
            missing_brew.append(formula)
            brew_dl_mb += est_mb

    device_dir = workdir / "UniXNU-uke"
    core_dir = workdir / "UniXNU"
    soc_dir = workdir / "UniXNU-sm7675-common"

    device_sha = git_head_short(device_dir)
    core_sha = git_head_short(core_dir)
    soc_sha = git_head_short(soc_dir)
    repos_ready = bool(device_sha and core_sha and soc_sha)

    refs_ready = (core_dir / "refer/xnu").is_dir() and (core_dir / "refer/corecrypto-2023").is_dir()
    drv_ready = (
        (device_dir / "drivers/Ath12kWifi").is_dir()
        and any((device_dir / "drivers/Ath12kWifi").glob("**/ath12k*"))
    )
    ipsw_dir = core_dir / "out/ipsw"
    ipsw_ready = ipsw_dir.is_dir() and any(ipsw_dir.rglob("*"))
    fw_root = device_dir / ".cache/firmware"
    fw_ready = (
        (fw_root / "uke-gpu/gen71100_gmu.bin").is_file()
        and (fw_root / "wcn6750/amss.bin").is_file()
    )
    bootstrap_kernel = find_bootstrap_kernel(core_dir)

    items = [
        {
            "id": "brew_tools",
            "title": "Homebrew 构建工具" + (f"（缺 {len(missing_brew)} 项：{', '.join(missing_brew[:4])}{'…' if len(missing_brew) > 4 else ''}）" if missing_brew else "（9 项已齐全）"),
            "ready": len(missing_brew) == 0,
            "est_mb": brew_dl_mb,
        },
        {
            "id": "repos",
            "title": f"UniXNU 源码仓（与云端同分支：{DEFAULT_DEVICE_BRANCH} / {DEFAULT_CORE_BRANCH}）",
            "ready": repos_ready,
            "est_mb": 0 if repos_ready else 220,
        },
        {
            "id": "apple_refs",
            "title": "Apple 开源参考源码 + 无线/视频驱动源码",
            "ready": refs_ready and drv_ready,
            "est_mb": 0 if (refs_ready and drv_ready) else 580,
        },
        {
            "id": "ipsw",
            "title": "macOS 27.3 IPSW 目标成员（按需流式拉取）",
            "ready": ipsw_ready,
            "est_mb": 0 if ipsw_ready else 1450,
        },
        {
            "id": "firmware",
            "title": "小米官方硬件固件（CDN 分区流式提取，永久缓存）",
            "ready": fw_ready,
            "est_mb": 0 if fw_ready else 1150,
        },
    ]
    total_dl_mb = sum(it["est_mb"] for it in items)

    state_file = workdir / "state.json"
    last_build = {}
    if state_file.is_file():
        try:
            last_build = json.loads(state_file.read_text(encoding="utf-8"))
        except Exception:
            last_build = {}

    return {
        "workdir": str(workdir),
        "xcode": xcode,
        "brew_found": brew_bin is not None,
        "brew_path": brew_bin or "",
        "missing_brew": missing_brew,
        "device_sha": device_sha,
        "core_sha": core_sha,
        "soc_sha": soc_sha,
        "repos_ready": repos_ready,
        "refs_ready": refs_ready,
        "ipsw_ready": ipsw_ready,
        "firmware_ready": fw_ready,
        "bootstrap_ready": bootstrap_kernel is not None,
        "items": items,
        "total_download_mb": total_dl_mb,
        "needs_download": total_dl_mb > 0,
        "workspace_used_mb": dir_size_mb(workdir),
        "disk_free_gb": disk_free_gb(workdir),
        "recommended_jobs": detected_default_jobs(),
        "last_build": last_build,
    }


def run_logged(cmd: list[str], cwd: Path | None, env: dict[str, str], log_fh, detail_prefix: str = "") -> int:
    log_fh.write(f"\n$ {' '.join(cmd)}\n")
    log_fh.flush()
    proc = subprocess.Popen(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
        bufsize=1,
    )
    assert proc.stdout is not None
    last_emit = 0.0
    for raw in proc.stdout:
        log_fh.write(raw)
        log_fh.flush()
        line = raw.strip()
        if not line:
            continue
        now = time.monotonic()
        if now - last_emit >= 0.45:
            short = line[-88:] if len(line) > 88 else line
            msg = f"{detail_prefix}{short}" if detail_prefix else short
            emit("DETAIL", msg)
            last_emit = now
    return proc.wait()


def patch_archive_clang_warnings(workdir: Path, log_fh) -> None:
    targets = [
        workdir / "UniXNU/scripts/build-arm-driver.py",
        workdir / "UniXNU-uke/scripts/build-native-legacy-display.py",
        workdir / "UniXNU-uke/scripts/build-macos27-legacy-display.py",
        workdir / "UniXNU-uke/scripts/build-native-adreno-kits.py",
        workdir / "UniXNU-uke/scripts/build-adreno740-accelerator.py",
    ]
    for p in targets:
        if not p.is_file():
            continue
        s = p.read_text(encoding="utf-8")
        changed = False
        if p.name == "build-arm-driver.py" and "kits/uke" not in s:
            anchor = "'-I', str(ROOT / 'kits/sheng')"
            if anchor in s:
                s = s.replace(anchor, "'-I', str(ROOT / 'kits/uke'), '-I', str(ROOT / 'kits/sheng')", 1)
                changed = True
        if "-Wno-unknown-warning-option" not in s:
            anchor = "'-Wno-unused-parameter'"
            if anchor in s:
                s = s.replace(anchor, anchor + ", '-Wno-unknown-warning-option'", 1)
                changed = True
        if changed:
            p.write_text(s, encoding="utf-8")
            log_fh.write(f"[local-build] patched clang warning compat: {p}\n")
            log_fh.flush()


def sync_git_repo(url: str, branch: str, dest: Path, env: dict[str, str], log_fh, label: str) -> None:
    if (dest / ".git").exists():
        emit("DETAIL", f"增量更新 {label} ({branch})…")
        rc = run_logged(["git", "-C", str(dest), "fetch", "--depth", "1", "origin", branch], None, env, log_fh, f"{label}: ")
        if rc != 0:
            raise RuntimeError(f"git fetch {label} 失败 (rc={rc})")
        rc = run_logged(["git", "-C", str(dest), "checkout", "-B", branch, "FETCH_HEAD"], None, env, log_fh, f"{label}: ")
        if rc != 0:
            raise RuntimeError(f"git checkout {label} 失败 (rc={rc})")
    else:
        emit("DETAIL", f"首次克隆 {label} ({branch})…")
        rc = run_logged(["git", "clone", "--depth", "1", "--branch", branch, url, str(dest)], None, env, log_fh, f"{label}: ")
        if rc != 0:
            raise RuntimeError(f"git clone {label} 失败 (rc={rc})")


def parse_sm7675_feed(feeds_text: str) -> tuple[str, str]:
    if tomllib is not None:
        data = tomllib.loads(feeds_text)
        src = next(x for x in data["source"] if x["name"] == "sm7675")
        return src["git"], src["commit"]
    blocks = feeds_text.split("[[source]]")
    for blk in blocks[1:]:
        if re.search(r'^\s*name\s*=\s*["\']sm7675["\']', blk, re.M):
            m_git = re.search(r'^\s*git\s*=\s*["\']([^"\']+)["\']', blk, re.M)
            m_sha = re.search(r'^\s*commit\s*=\s*["\']([^"\']+)["\']', blk, re.M)
            if m_git and m_sha:
                return m_git.group(1), m_sha.group(1)
    raise RuntimeError("feeds.toml 中未找到 sm7675 源定义")


def sync_sm7675_from_feeds(device_dir: Path, soc_dir: Path, env: dict[str, str], log_fh) -> None:
    feeds_path = device_dir / "feeds.toml"
    url, sha = parse_sm7675_feed(feeds_path.read_text(encoding="utf-8"))
    if (soc_dir / ".git").exists():
        cur = git_head_short(soc_dir)
        if cur and sha.startswith(cur):
            log_fh.write(f"[local-build] UniXNU-sm7675-common already at {cur}\n")
            return
    else:
        soc_dir.mkdir(parents=True, exist_ok=True)
        run_logged(["git", "init", "-q", str(soc_dir)], None, env, log_fh)
        run_logged(["git", "-C", str(soc_dir), "remote", "add", "origin", url], None, env, log_fh)
    rc = run_logged(["git", "-C", str(soc_dir), "fetch", "--depth", "1", "origin", sha], None, env, log_fh, "sm7675: ")
    if rc != 0:
        rc = run_logged(["git", "-C", str(soc_dir), "fetch", "origin"], None, env, log_fh, "sm7675: ")
    if rc != 0:
        raise RuntimeError(f"拉取 UniXNU-sm7675-common 失败 (rc={rc})")
    rc = run_logged(["git", "-C", str(soc_dir), "checkout", "-q", sha], None, env, log_fh, "sm7675: ")
    if rc != 0:
        raise RuntimeError(f"切出 UniXNU-sm7675-common@{sha[:8]} 失败 (rc={rc})")


def do_prepare(workdir: Path, custom_xcode: str | None, total_stages: int, log_fh) -> tuple[dict, dict[str, str]]:
    workdir.mkdir(parents=True, exist_ok=True)
    xcode = detect_xcode(custom_xcode)
    if not xcode["found"] or not xcode["has_iphoneos_sdk"]:
        raise RuntimeError("未检测到包含 iPhoneOS SDK 的完整 Xcode（支持任意路径或官网 .xip 安装）")

    brew_bin = find_brew()
    if not brew_bin:
        raise RuntimeError("未检测到 Homebrew，请先安装 Homebrew（brew.sh）")

    env = build_tool_env(xcode["developer_dir"], brew_bin, workdir)

    # Stage 1: Homebrew tools
    emit("STAGE", f"1/{total_stages}", "检查并安装 Homebrew 构建工具")
    missing = [pkg for pkg, rel, _ in BREW_PACKAGES if not brew_formula_installed(brew_bin, pkg, rel)]
    if missing:
        for idx, pkg in enumerate(missing, 1):
            pct = 2.0 + (idx - 1) * (13.0 / max(1, len(missing)))
            emit("PCT", f"{pct:.1f}")
            emit("DETAIL", f"正在安装 Homebrew 依赖 ({idx}/{len(missing)}): {pkg}…")
            rc = run_logged([brew_bin, "install", pkg], workdir, env, log_fh, f"brew {pkg}: ")
            if rc != 0:
                raise RuntimeError(f"brew install {pkg} 失败 (rc={rc})")
        env = build_tool_env(xcode["developer_dir"], brew_bin, workdir)
    else:
        emit("DETAIL", "9 项 Homebrew 构建工具均已就绪，跳过下载")
    emit("PCT", "15.0")

    # Stage 2: Git repos (same branches as cloud CI)
    emit("STAGE", f"2/{total_stages}", "同步 UniXNU 源码仓库（增量）")
    device_dir = workdir / "UniXNU-uke"
    core_dir = workdir / "UniXNU"
    soc_dir = workdir / "UniXNU-sm7675-common"
    sync_git_repo(github_git_url(DEFAULT_DEVICE_SLUG), DEFAULT_DEVICE_BRANCH, device_dir, env, log_fh, "UniXNU-uke-macOS")
    emit("PCT", "20.0")
    sync_git_repo(github_git_url(DEFAULT_CORE_SLUG), DEFAULT_CORE_BRANCH, core_dir, env, log_fh, "UniXNU")
    emit("PCT", "25.0")
    sync_sm7675_from_feeds(device_dir, soc_dir, env, log_fh)
    patch_archive_clang_warnings(workdir, log_fh)
    emit("PCT", "28.0")

    # Stage 3: Apple references & Linux driver sources
    emit("STAGE", f"3/{total_stages}", "拉取 Apple 开源参考与驱动源码")
    rc = run_logged(
        ["./unixnu", "fetch", *APPLE_REF_COMPONENTS, "-D", "../UniXNU-uke"],
        core_dir,
        env,
        log_fh,
        "fetch: ",
    )
    if rc != 0:
        raise RuntimeError(f"./unixnu fetch 失败 (rc={rc})")
    for drv_script in ("drivers/Ath12kWifi/tools/fetch-sources.py", "drivers/QcomIris/tools/fetch-sources.py"):
        sp = device_dir / drv_script
        if sp.is_file():
            rc = run_logged(["python3", str(sp)], device_dir, env, log_fh, f"{sp.parent.parent.name}: ")
            if rc != 0:
                raise RuntimeError(f"{drv_script} 失败 (rc={rc})")
    emit("PCT", "40.0")

    # Stage 4: IPSW members
    emit("STAGE", f"4/{total_stages}", "流式拉取 macOS 27.3 IPSW 目标成员")
    rc = run_logged(["./unixnu", "ipsw", "fetch", "-D", "../UniXNU-uke"], core_dir, env, log_fh, "ipsw: ")
    if rc != 0:
        raise RuntimeError(f"./unixnu ipsw fetch 失败 (rc={rc})")
    emit("PCT", "52.0")

    # Stage 5: Xiaomi firmware
    emit("STAGE", f"5/{total_stages}", "提取小米官方硬件固件缓存")
    fw_root = device_dir / ".cache/firmware"
    if (fw_root / "uke-gpu/gen71100_gmu.bin").is_file() and (fw_root / "wcn6750/amss.bin").is_file():
        emit("DETAIL", "本地小米硬件固件缓存已存在，跳过下载")
    else:
        rc = run_logged(
            [
                "python3",
                "scripts/fetch-xiaomi-firmware.py",
                "--rom",
                "cn",
                "--partitions",
                "bluetooth,modem,vendor,odm",
                "--out",
                ".cache/firmware",
            ],
            device_dir,
            env,
            log_fh,
            "firmware: ",
        )
        if rc != 0:
            raise RuntimeError(f"提取小米官方硬件固件失败 (rc={rc})")
    src_gpu = fw_root / "uke-gpu"
    dst_gpu = core_dir / ".cache/firmware/uke-gpu"
    if src_gpu.is_dir():
        dst_gpu.parent.mkdir(parents=True, exist_ok=True)
        if dst_gpu.exists():
            shutil.rmtree(dst_gpu)
        shutil.copytree(src_gpu, dst_gpu)
    emit("PCT", "60.0" if total_stages > 5 else "100.0")
    return xcode, env


def unixnu_output_dir(core_dir: Path, env: dict[str, str]) -> Path:
    out = subprocess.check_output(
        ["./unixnu", "status", "--json", "-D", "../UniXNU-uke"],
        cwd=str(core_dir),
        env=env,
        text=True,
    )
    return Path(json.loads(out)["output"])


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            buf = fh.read(1024 * 1024)
            if not buf:
                break
            h.update(buf)
    return h.hexdigest()


def do_build(workdir: Path, custom_xcode: str | None, jobs: int, clean_build: bool, log_fh) -> None:
    _, env = do_prepare(workdir, custom_xcode, total_stages=6, log_fh=log_fh)
    core_dir = workdir / "UniXNU"
    device_dir = workdir / "UniXNU-uke"
    env["JOBS"] = str(max(1, jobs))
    env["UNIXNU_JOBS"] = str(max(1, jobs))

    emit("STAGE", "6/6", f"本机 Xcode 增量编译 16K 内核 (-j{jobs})")

    bs_kernel = None if clean_build else find_bootstrap_kernel(core_dir)
    if bs_kernel is None:
        emit("PCT", "62.0")
        emit("DETAIL", "Pass 1: 编译 bootstrap 参考内核（首次需要，后续增量自动跳过）…")
        if run_logged(["./unixnu", "defconfig", "bootstrap_defconfig", "-D", "../UniXNU-uke"], core_dir, env, log_fh, "pass1: ") != 0:
            raise RuntimeError("Pass 1 defconfig 失败")
        if run_logged(["./unixnu", "build", "kernel", "--skip-prelink", "-D", "../UniXNU-uke"], core_dir, env, log_fh, "pass1: ") != 0:
            raise RuntimeError("Pass 1 bootstrap 内核编译失败")
        bs_out = unixnu_output_dir(core_dir, env)
        bs_kernel = bs_out / "kernel/kernel.macho"
        if not bs_kernel.is_file():
            raise RuntimeError("Pass 1 未产出 bootstrap kernel.macho")
    else:
        emit("DETAIL", "复用已缓存的 Pass 1 bootstrap 参考核，跳过全量重编…")
    emit("PCT", "74.0")

    emit("DETAIL", f"配置目标 {DEFAULT_DEFCONFIG} 并生成增量构建树…")
    if run_logged(["./unixnu", "defconfig", DEFAULT_DEFCONFIG, "-D", "../UniXNU-uke"], core_dir, env, log_fh, "defconfig: ") != 0:
        raise RuntimeError(f"defconfig {DEFAULT_DEFCONFIG} 失败")
    if run_logged(["./unixnu", "tree", "-D", "../UniXNU-uke"], core_dir, env, log_fh, "tree: ") != 0:
        raise RuntimeError("生成内核构建树失败")

    out_dir = unixnu_output_dir(core_dir, env)
    bs_json = bs_kernel.with_name("kernel.json")
    for sub in ("tree/build/xnu-prelink", "tree/build/native-prelink"):
        d = out_dir / sub
        d.mkdir(parents=True, exist_ok=True)
        for name in ("native-owner-mobile-graphics-candidate", "native-owner-ufs-cpu-desktop-v9-hid-init-candidate"):
            shutil.copy2(bs_kernel, d / f"{name}.macho")
            if bs_json.is_file():
                shutil.copy2(bs_json, d / f"{name}.json")
    ckpt = out_dir / "tree/build/xnu/checkpoints/native-4k-user-abi"
    ckpt.mkdir(parents=True, exist_ok=True)
    shutil.copy2(bs_kernel, ckpt / "kernel.macho")
    emit("PCT", "78.0")

    emit("DETAIL", f"Pass 2: 正在编译并预链接 16K macOS 27.3 内核 (-j{jobs})…")
    rc = run_logged(["./unixnu", "build", "kernel", "-D", "../UniXNU-uke"], core_dir, env, log_fh, "kernel: ")
    if rc != 0:
        raise RuntimeError(f"内核编译/预链接失败 (rc={rc})，请查看日志定位详情")

    final_kernel = out_dir / "kernel/kernel.macho"
    if not final_kernel.is_file():
        raise RuntimeError(f"未找到编译产物: {final_kernel}")

    emit("PCT", "98.0")
    emit("DETAIL", "正在计算本机编译产物 SHA-256…")
    ksha = sha256_file(final_kernel)
    dev_sha = git_head_short(device_dir) or "local"
    core_sha = git_head_short(core_dir) or "local"

    state = {
        "kernel_path": str(final_kernel),
        "kernel_sha256": ksha,
        "device_sha": dev_sha,
        "core_sha": core_sha,
        "built_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }
    (workdir / "state.json").write_text(json.dumps(state, indent=2), encoding="utf-8")
    emit("PCT", "100.0")
    emit("ARTIFACT", str(final_kernel), ksha, dev_sha)


def do_clean(workdir: Path, mode: str) -> None:
    if mode == "all":
        if workdir.exists():
            shutil.rmtree(workdir)
        print(json.dumps({"ok": True, "mode": "all"}))
        return
    core_out = workdir / "UniXNU/out/uke"
    if core_out.exists():
        shutil.rmtree(core_out)
    state_file = workdir / "state.json"
    if state_file.exists():
        state_file.unlink()
    print(json.dumps({"ok": True, "mode": "intermediates"}))


def main() -> int:
    ap = argparse.ArgumentParser(description="UniXNU Updater local build engine")
    ap.add_argument("--workdir", default=str(DEFAULT_WORKDIR))
    ap.add_argument("--xcode-path", default="")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("probe")
    sub.add_parser("prepare")
    bp = sub.add_parser("build")
    bp.add_argument("--jobs", type=int, default=0)
    bp.add_argument("--clean-build", action="store_true")
    cp = sub.add_parser("clean")
    cp.add_argument("--mode", choices=("intermediates", "all"), default="intermediates")
    args = ap.parse_args()

    workdir = Path(args.workdir).expanduser()
    custom_xcode = args.xcode_path.strip() or None

    if args.cmd == "probe":
        print(json.dumps(probe_workspace(workdir, custom_xcode), ensure_ascii=False))
        return 0
    if args.cmd == "clean":
        do_clean(workdir, args.mode)
        return 0

    logs_dir = workdir / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    log_path = logs_dir / f"local-build-{ts}.log"
    emit("LOG", str(log_path))

    try:
        with log_path.open("w", encoding="utf-8") as log_fh:
            if args.cmd == "prepare":
                do_prepare(workdir, custom_xcode, total_stages=5, log_fh=log_fh)
                emit("DONE", json.dumps(probe_workspace(workdir, custom_xcode), ensure_ascii=False))
            elif args.cmd == "build":
                jobs = args.jobs if args.jobs > 0 else detected_default_jobs()
                do_build(workdir, custom_xcode, jobs=jobs, clean_build=args.clean_build, log_fh=log_fh)
        return 0
    except Exception as exc:
        emit("ERROR", str(exc))
        return 1


if __name__ == "__main__":
    sys.exit(main())
