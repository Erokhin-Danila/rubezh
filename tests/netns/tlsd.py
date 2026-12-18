"""HTTPS-сервер для стенда: python3 tlsd.py АДРЕС ПОРТ СЕРТИФИКАТ КЛЮЧ — отвечает «ok» на любое имя (SNI)."""
import socketserver
import ssl
import sys
from http.server import BaseHTTPRequestHandler


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"ok\n"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class S(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def get_request(self):
        sock, addr = super().get_request()
        sock.settimeout(10)
        # рукопожатие — в потоке обработчика: задержанный фильтром ClientHello не блокирует приём
        return ctx.wrap_socket(sock, server_side=True, do_handshake_on_connect=False), addr

    def handle_error(self, request, client_address):
        pass                    # сброшенные фильтром рукопожатия — не ошибка сервера


ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(sys.argv[3], sys.argv[4])
S((sys.argv[1], int(sys.argv[2])), H).serve_forever()
