"""Минимальный HTTP-сервер для стенда: python3 httpd.py АДРЕС ПОРТ.

http.server из стандартной библиотеки при запуске делает обратный DNS-запрос (getfqdn) —
в пространстве имён без DNS он зависает и не открывает порт. Здесь этого нет."""
import socketserver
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


S((sys.argv[1], int(sys.argv[2])), H).serve_forever()
