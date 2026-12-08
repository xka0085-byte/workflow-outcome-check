"""Optional local static preview. Serves only product assets on loopback."""
import argparse
import mimetypes
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
ASSETS = {
    '/web/': 'web/index.html', '/web/index.html': 'web/index.html',
    '/web/app.js': 'web/app.js', '/web/analyzer.js': 'web/analyzer.js',
    '/web/styles.css': 'web/styles.css', '/rules.json': 'rules.json',
}


class PreviewHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = urlsplit(self.path).path
        if path in ('/', '/web'):
            self.send_response(302)
            self.send_header('Location', '/web/')
            self.end_headers()
            return
        if path not in ASSETS:
            self.send_error(404)
            return
        file = ROOT / ASSETS[path]
        try:
            data = file.read_bytes()
        except OSError:
            self.send_error(404)
            return
        mime = mimetypes.guess_type(file.name)[0] or 'application/octet-stream'
        if file.suffix == '.js':
            mime = 'text/javascript'
        self.send_response(200)
        self.send_header('Content-Type', mime + '; charset=utf-8')
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_args):
        pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, default=0)
    parser.add_argument('--no-browser', action='store_true')
    args = parser.parse_args()
    server = ThreadingHTTPServer(('127.0.0.1', args.port), PreviewHandler)
    address = f'http://127.0.0.1:{server.server_port}/web/'
    print(f'Workflow Check: {address}', flush=True)
    print('Files stay on this device. Close this window or press Ctrl+C to stop.', flush=True)
    if not args.no_browser:
        webbrowser.open(address)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == '__main__':
    main()
