#!/usr/bin/env python3
"""Package a local NativeAdrenoMetalV2.bundle and serve a local UniXNU Updater manifest over HTTP."""
import argparse
import hashlib
import http.server
import json
import shutil
import socket
import socketserver
import tempfile
import zipfile
from pathlib import Path


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            buf = f.read(262144)
            if not buf:
                break
            h.update(buf)
    return h.hexdigest()


def detect_host_ip(peer_ip: str) -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((peer_ip, 22))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def read_gpu_meta(bundle_dir: Path) -> tuple[str, str]:
    meta = bundle_dir / "Contents/Resources/gpu-build.json"
    if not meta.is_file():
        return "", ""
    try:
        d = json.loads(meta.read_text(encoding="utf-8"))
    except Exception:
        return "", ""
    commit = str(d.get("commit") or d.get("git_commit") or "")[:7]
    ver = str(d.get("version") or d.get("profile") or "")
    label = f"{ver} ({commit})" if (ver and commit) else (ver or commit)
    notes = str(d.get("notes") or "")
    return label, notes


def build_bundle_zip(bundle_dir: Path, sha_hex: str, zip_path: Path) -> None:
    bundle_name = bundle_dir.name
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "NativeAdrenoMetalV2.sha256",
            f"{sha_hex}  {bundle_name}/Contents/MacOS/NativeAdrenoMetalV2\n",
        )
        for p in sorted(bundle_dir.rglob("*")):
            if p.is_dir():
                continue
            rel = p.relative_to(bundle_dir.parent)
            zf.write(p, arcname=str(rel))


def main() -> None:
    ap = argparse.ArgumentParser(
        description="Serve a local NativeAdrenoMetalV2.bundle update for UniXNU Updater"
    )
    ap.add_argument(
        "--bundle",
        required=True,
        help="Path to NativeAdrenoMetalV2.bundle directory",
    )
    ap.add_argument("--version", default="", help="Display version label")
    ap.add_argument("--notes", default="", help="Markdown release notes")
    ap.add_argument("--host", default="", help="Advertised host IP (auto-detected if omitted)")
    ap.add_argument("--peer", default="192.168.148.105", help="Tablet IP used to auto-detect LAN IP")
    ap.add_argument("--port", type=int, default=18766, help="HTTP listen port (default: 18766)")
    ap.add_argument("--out-dir", default="", help="Optional directory to keep generated zip & manifest.json")
    ap.add_argument("--no-serve", action="store_true", help="Only generate files without starting HTTP server")
    args = ap.parse_args()

    bundle_dir = Path(args.bundle).resolve()
    if not bundle_dir.is_dir() or bundle_dir.name != "NativeAdrenoMetalV2.bundle":
        raise SystemExit(f"Expected NativeAdrenoMetalV2.bundle directory, got: {bundle_dir}")

    exec_path = bundle_dir / "Contents/MacOS/NativeAdrenoMetalV2"
    if not exec_path.is_file():
        raise SystemExit(f"Missing executable: {exec_path}")

    sha_hex = sha256_file(exec_path)
    meta_ver, meta_notes = read_gpu_meta(bundle_dir)
    version = args.version or meta_ver or f"local-{sha_hex[:7]}"
    notes = (
        args.notes
        or meta_notes
        or (
            "本地推送的 NativeAdrenoMetalV2.bundle 驱动包。"
            "下载后强制校验 SHA-256 与代码签名并暂存至用户私有目录，"
            "供 gpuaddon + trustcache 配套打包使用。"
        )
    )

    tmp_obj = None
    if args.out_dir:
        out_dir = Path(args.out_dir).resolve()
        out_dir.mkdir(parents=True, exist_ok=True)
    else:
        tmp_obj = tempfile.TemporaryDirectory(prefix="unixnu-gpu-ota-")
        out_dir = Path(tmp_obj.name)

    zip_name = "NativeAdrenoMetalV2-bundle.zip"
    zip_path = out_dir / zip_name
    build_bundle_zip(bundle_dir, sha_hex, zip_path)

    host_ip = args.host or detect_host_ip(args.peer)
    base_url = f"http://{host_ip}:{args.port}"
    manifest = {
        "version": version,
        "notes": f"### 本地 GPU 驱动更新测试\n- 组件：`NativeAdrenoMetalV2.bundle`\n- SHA-256：`{sha_hex}`",
        "userland_updates": [
            {
                "id": "nativemetal-v2",
                "name": "NativeAdrenoMetalV2 驱动包",
                "version": version,
                "kind": "bundle_stage",
                "requires_auth": False,
                "url": f"{base_url}/{zip_name}",
                "size_bytes": zip_path.stat().st_size,
                "sha256": sha_hex,
                "bundle_name": "NativeAdrenoMetalV2.bundle",
                "executable_relpath": "Contents/MacOS/NativeAdrenoMetalV2",
                "notes": notes,
            }
        ],
    }
    manifest_path = out_dir / "manifest.json"
    manifest_bytes = json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8")
    manifest_path.write_bytes(manifest_bytes)

    print(f"[GPU-OTA] Bundle:   {bundle_dir}")
    print(f"[GPU-OTA] SHA-256:  {sha_hex}")
    print(f"[GPU-OTA] Zip size: {zip_path.stat().st_size:,} bytes ({zip_path})")
    print(f"[GPU-OTA] Manifest: {base_url}/manifest.json")

    if args.no_serve:
        return

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/manifest.json":
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(manifest_bytes)))
                self.end_headers()
                self.wfile.write(manifest_bytes)
            elif self.path == f"/{zip_name}":
                self.send_response(200)
                self.send_header("Content-Type", "application/zip")
                self.send_header("Content-Length", str(zip_path.stat().st_size))
                self.end_headers()
                with zip_path.open("rb") as f:
                    shutil.copyfileobj(f, self.wfile, length=262144)
            else:
                self.send_error(404)

        def log_message(self, fmt, *a):
            print(f"[GPU-OTA-HTTP] {self.address_string()} {fmt % a}", flush=True)

    socketserver.TCPServer.allow_reuse_address = True
    with socketserver.TCPServer(("0.0.0.0", args.port), Handler) as httpd:
        print("[GPU-OTA] Ready! In UniXNU Updater, switch to local channel and point manifest to:")
        print(f"          {base_url}/manifest.json")
        print("[GPU-OTA] Press Ctrl-C to stop.")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\n[GPU-OTA] Stopped.")
    if tmp_obj is not None:
        tmp_obj.cleanup()


if __name__ == "__main__":
    main()
