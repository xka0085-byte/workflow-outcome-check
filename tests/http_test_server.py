"""Loopback-only HTTP server fixture used by endpoint CLI subprocess tests."""
import argparse
import hashlib
import hmac
import http.server
import time


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get('Content-Length', '0'))
        request_body = self.rfile.read(length)
        if self.path == '/timeout':
            time.sleep(1)
            return
        if self.path == '/disconnect':
            self.close_connection = True
            return
        if self.path == '/redirect':
            self.send_response(307)
            self.send_header('Location', '/redirect-target')
            self.end_headers()
            return
        if self.path == '/redirect-target':
            self.server.redirect_hits = getattr(self.server, 'redirect_hits', 0) + 1
        if self.path in ('/incomplete', '/500-incomplete', '/short-length'):
            self.send_response(500 if self.path == '/500-incomplete' else 200)
            if self.path == '/short-length':
                self.send_header('Content-Length', '100')
                self.end_headers()
                self.wfile.write(b'short')
            else:
                self.send_header('Transfer-Encoding', 'chunked')
                self.end_headers()
                self.wfile.write(b'20\r\nshort')
            self.close_connection = True
            return
        if self.path == '/500-timeout':
            self.send_response(500)
            self.send_header('Content-Length', '100')
            self.end_headers()
            self.wfile.flush()
            time.sleep(1)
            return
        if self.path == '/empty':
            self.send_response(204)
            self.end_headers()
            return
        status = 500 if self.path == '/500' else 200
        body = b'error' if status == 500 else b'{"ok":true}'
        if self.path == '/hmac':
            expected = 'sha256=' + hmac.new(b'local-test-key', request_body, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(self.headers.get('X-Hub-Signature-256', ''), expected):
                status = 403
        if self.path == '/oversized':
            body = b'x' * (1024 * 1024 + 1)
        if self.path == '/changing':
            self.server.sequence = getattr(self.server, 'sequence', 0) + 1
            body = str(self.server.sequence).encode()
        if self.path == '/redirect-count':
            body = str(getattr(self.server, 'redirect_hits', 0)).encode()
        self.send_response(status)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--port', type=int, default=0)
    args = parser.parse_args()
    server = http.server.ThreadingHTTPServer(('127.0.0.1', args.port), Handler)
    print(server.server_address[1], flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == '__main__':
    main()
