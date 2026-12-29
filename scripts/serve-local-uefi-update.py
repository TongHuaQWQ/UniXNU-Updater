#!/usr/bin/env python3
"""Serve a local UEFI boot.img OTA update over HTTP for UniXNU Updater (paired A/B slot safe)."""
import argparse
import hashlib
import http.server
import json
import shutil
import socket
import socketserver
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


def main() -> None:
    ap = argparse.ArgumentParser(description="Serve a local UEFI boot.img OTA update for UniXNU Updater")
    ap.add_argument("--image", required=True, help="Path to ANDROID! UEFI boot.img")
    ap.add_argument("--version", default="uefi-unified-16k-8g12g", help="Display version label")
    ap.add_argument(
        "--notes",
        default=(
            "### 统一四系统 16K UEFI（8 GB / 12 GB 单镜像自适应）\n"
            "- Silicium 4.1 零闭源 DXE + `DarwinBoot-16k` + 纯开源 `UkeUfsEspDxe`\n"
            "- 单镜像自动探测 8 GB / 12 GB 内存（无需区分 SKU 刷写不同 UEFI）\n"
            "- 刷写前自动将当前健康活动槽 `vendor_boot` 成对同步至备用槽，双分区回读核验后再切槽"
        ),
        help="Markdown release notes",
    )
    ap.add_argument("--host", default="", help="Advertised host IP (auto-detected if omitted)")
    ap.add_argument("--peer", default="192.168.1.105", help="Tablet IP used to auto-detect LAN IP")
    ap.add_argument("--port", type=int, default=18767, help="HTTP listen port (default: 18767)")
    args = ap.parse_args()

    img = Path(args.image).resolve()
    if not img.is_file():
        raise SystemExit(f"Missing UEFI image: {img}")
    head = img.read_bytes()[:8]
    if head != b"ANDROID!":
        raise SystemExit(f"Invalid UEFI boot image magic (expected ANDROID!, got {head!r})")

    sha_hex = sha256_file(img)
    host_ip = args.host or detect_host_ip(args.peer)
    base_url = f"http://{host_ip}:{args.port}"
    manifest = {
        "version": args.version,
        "filename": img.name,
        "partition": "boot",
        "size_bytes": img.stat().st_size,
        "sha256": sha_hex,
        "url": f"{base_url}/{img.name}",
        "notes": args.notes,
    }
    manifest_bytes = json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8")

    print(f"[UEFI-OTA] Image:    {img} ({img.stat().st_size:,} B)")
    print(f"[UEFI-OTA] SHA-256:  {sha_hex}")
    print(f"[UEFI-OTA] Manifest: {base_url}/manifest.json", flush=True)

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/manifest.json":
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(manifest_bytes)))
                self.end_headers()
                self.wfile.write(manifest_bytes)
            elif self.path == f"/{img.name}":
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(img.stat().st_size))
                self.end_headers()
                with img.open("rb") as f:
                    shutil.copyfileobj(f, self.wfile, length=262144)
            else:
                self.send_error(404)

        def log_message(self, fmt, *a):
            print(f"[UEFI-OTA-HTTP] {self.address_string()} {fmt % a}", flush=True)

    socketserver.TCPServer.allow_reuse_address = True
    with socketserver.TCPServer(("0.0.0.0", args.port), Handler) as httpd:
        print(f"[UEFI-OTA] Serving on {base_url}/manifest.json — Ctrl-C to stop.", flush=True)
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\n[UEFI-OTA] Stopped.")


if __name__ == "__main__":
    main()
