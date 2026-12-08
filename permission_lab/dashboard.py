"""Local-only, read-only investigation dashboard. No remote administration."""
from __future__ import annotations

import html
import json
import socket
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from .evidence import list_artifacts, list_custody, verify


class DashboardServer(ThreadingHTTPServer):
    allow_reuse_address = False

    def server_bind(self):
        # Windows otherwise permits two listeners to share a port silently.
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

CSS = """
:root{color-scheme:dark;font-family:system-ui,-apple-system,Segoe UI,sans-serif;background:#0b1220;color:#e7edf6}
*{box-sizing:border-box}body{margin:0}header{background:#101b2d;border-bottom:1px solid #293b52;padding:22px max(25px,calc((100vw - 1120px)/2))}
main{max-width:1120px;margin:30px auto;padding:0 22px 48px}h1{font-size:22px;margin:0 0 5px;letter-spacing:-.02em}h2{font-size:16px;margin:32px 0 14px}
p{line-height:1.6}.muted{color:#99adc7;font-size:13px}.kicker{font-size:12px;color:#68c3e2;font-weight:700;text-transform:uppercase;letter-spacing:.12em}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:14px}.card{border:1px solid #30425a;background:#152238;border-radius:12px;padding:18px}
.metric{font-weight:800;font-size:27px;margin:9px 0}.label{font-size:12px;color:#a8bdd5}.good{color:#61d9a1}.bad{color:#ff8d87}
.panel{overflow-x:auto;background:#101a2b;border:1px solid #293c54;border-radius:12px}table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:13px 16px;border-bottom:1px solid #25354b;vertical-align:top}th{color:#9ab1ca;font-size:12px;font-weight:600}tr:last-child td{border-bottom:0}
code{font-size:11px;color:#b7dff2;word-break:break-all}.pill{display:inline-block;padding:3px 8px;background:#243956;border-radius:7px;font-size:11px}
.small{font-size:12px}form{display:flex;gap:8px;margin:0 0 14px}input{width:min(100%,380px);background:#17263d;color:#fff;border:1px solid #3b506f;border-radius:8px;padding:11px}
button{border:none;background:#2879bf;color:white;border-radius:8px;padding:11px 18px;cursor:pointer}a{color:#8dcaff}footer{margin-top:30px;color:#91a7c1;font-size:12px}
"""


def _esc(value) -> str:
    return html.escape(str(value), quote=True)


def render_dashboard(vault: Path, query: str = "") -> str:
    records = list_artifacts(vault)
    history = list_custody(vault)
    status = verify(vault)
    q = query[:100].casefold()
    visible = [r for r in records if q in (r["source"] + " " + r["title"]).casefold()]
    bodyrows = []
    for r in visible[:250]:
        bodyrows.append("<tr>" + "".join([
            f"<td><span class='pill'>{_esc(r['classification'])}</span></td>",
            f"<td>{_esc(r['title'])}<div class='muted small'>{_esc(r['source'])}</div></td>",
            f"<td><code>{_esc(r['sha256'])}</code></td>",
            f"<td>{_esc(r['collected_at'])}</td>",
            f"<td>{_esc(r['collector'])}</td>",
        ]) + "</tr>")
    timeline = []
    for event in history[:100]:
        timeline.append("<tr>" + "".join([
            f"<td>{_esc(event['sequence'])}</td>",
            f"<td><span class='pill'>{_esc(event['action'])}</span></td>",
            f"<td>{_esc(event['actor'])}</td>",
            f"<td>{_esc(event['recorded_at'])}</td>",
            f"<td><code>{_esc(event['event_hash'])}</code></td>",
        ]) + "</tr>")
    ok = status["verified"] == status["total"] and status["custody"]["valid"]
    color = "good" if ok else "bad"
    label = "PASS" if ok else "FAIL"
    return f"""<!doctype html><html lang='vi'><head><meta charset='utf-8'>
<meta name='viewport' content='width=device-width,initial-scale=1'>
<title>Permission Lab | Evidence Dashboard</title><style>{CSS}</style></head>
<body><header><div class='kicker'>Permission Lab / Investigation Workspace</div>
<h1>Evidence Dashboard</h1><div class='muted'>Chỉ đọc · Chạy trên máy nội bộ · Dữ liệu thực nghiệm / nguồn công khai</div></header>
<main><div class='cards'>
<div class='card'><div class='label'>Tổng chứng cứ</div><div class='metric'>{status['total']}</div><div class='muted'>Mỗi phiên bản SHA-256 được lưu riêng</div></div>
<div class='card'><div class='label'>Chứng cứ nguyên vẹn</div><div class='metric'>{status['verified']}</div><div class='muted'>Đối chiếu với bản gốc</div></div>
<div class='card'><div class='label'>Sự kiện bàn giao</div><div class='metric'>{status['custody']['events']}</div><div class='muted'>Nhật ký liên kết SHA-256</div></div>
<div class='card'><div class='label'>Trạng thái xác minh</div><div class='metric {color}'>{label}</div><div class='muted'>Hash nội dung và chuỗi sự kiện</div></div>
</div><h2>Kho chứng cứ</h2><form method='get' action=''><input name='q' maxlength='100' aria-label='Tìm theo tên hoặc nguồn' placeholder='Tìm tài liệu hoặc URL...' value='{_esc(query[:100])}'><button type='submit'>Tìm kiếm</button></form>
<div class='panel'><table><thead><tr><th>Phân loại</th><th>Tài liệu / Nguồn</th><th>SHA-256</th><th>Thời điểm (UTC)</th><th>Bộ thu thập</th></tr></thead>
<tbody>{''.join(bodyrows) if bodyrows else '<tr><td colspan="5" class="muted">Không có tài liệu phù hợp.</td></tr>'}</tbody></table></div>
<h2>Chuỗi quản lý chứng cứ</h2><div class='panel'><table><thead><tr><th>#</th><th>Hành động</th><th>Người thực hiện</th><th>Thời điểm (UTC)</th><th>Mã sự kiện</th></tr></thead>
<tbody>{''.join(timeline) if timeline else '<tr><td colspan="5" class="muted">Chưa có sự kiện.</td></tr>'}</tbody></table></div>
<footer>Lab only. Kiểm tra toàn vẹn không tương đương xác nhận tính hợp pháp hay tính xác thực của nội dung tài liệu. API: /api/status · /api/artifacts · /api/custody</footer></main></body></html>"""


def make_handler(vault: Path):
    vault = Path(vault)

    class DashboardHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            path = urlsplit(self.path)
            if path.path == "/":
                q = parse_qs(path.query).get("q", [""])[0][:100]
                payload = render_dashboard(vault, q).encode("utf-8")
                mime = "text/html; charset=utf-8"
            elif path.path in ("/api/status", "/api/artifacts", "/api/custody"):
                data = {"/api/status": verify, "/api/artifacts": list_artifacts, "/api/custody": list_custody}[path.path](vault)
                payload = json.dumps(data, ensure_ascii=False).encode("utf-8")
                mime = "application/json; charset=utf-8"
            else:
                self.send_error(404, "Not found")
                return
            self.send_response(200)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'")
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, fmt, *args):
            return  # local PoC; not a network-facing service

    return DashboardHandler


def serve(vault: Path, host: str = "127.0.0.1", port: int = 8765,
          open_browser: bool = False) -> None:
    if host != "127.0.0.1":
        raise ValueError("Dashboard may only bind to 127.0.0.1")
    server = DashboardServer((host, port), make_handler(vault))
    address = f"http://{host}:{server.server_port}"
    print(f"Permission Lab dashboard: {address}", flush=True)
    print("Keep this terminal open while using the dashboard. Press Ctrl+C to stop.", flush=True)
    try:
        if open_browser:
            webbrowser.open(address)
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
