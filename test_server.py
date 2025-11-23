"""
Simple test server with intentional XSS vulnerabilities for testing the scanner.

WARNING: This server is intentionally vulnerable. DO NOT expose to the internet!
"""

from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs, unquote
import html
import json


class VulnerableHandler(BaseHTTPRequestHandler):
    """HTTP handler with intentional XSS vulnerabilities for testing."""

    def do_GET(self):
        """Handle GET requests."""
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)

        if parsed.path == '/':
            self.send_response(200)
            self.send_header('Content-type', 'text/html')
            self.end_headers()
            self.wfile.write(self.index_page().encode())

        elif parsed.path == '/text':
            # Vulnerable: Input reflected in text node
            query = params.get('q', [''])[0]
            self.send_response(200)
            self.send_header('Content-type', 'text/html')
            self.end_headers()
            # No encoding - vulnerable!
            content = f'''<!DOCTYPE html>
<html>
<head><title>Search</title></head>
<body>
    <h1>Search Results</h1>
    <p>You searched for: {query}</p>
</body>
</html>'''
            self.wfile.write(content.encode())

        elif parsed.path == '/attribute-value':
            # Vulnerable: Input reflected in attribute value
            value = params.get('v', [''])[0]
            self.send_response(200)
            self.send_header('Content-type', 'text/html')
            self.end_headers()
            content = f'''<!DOCTYPE html>
<html>
<body>
    <input type="text" value="{value}" name="test">
</body>
</html>'''
            self.wfile.write(content.encode())

        elif parsed.path == '/attribute-name':
            # Vulnerable: Input reflected as attribute name
            attr = params.get('attr', [''])[0]
            self.send_response(200)
            self.send_header('Content-type', 'text/html')
            self.end_headers()
            content = f'''<!DOCTYPE html>
<html>
<body>
    <div {attr}="value">Content here</div>
</body>
</html>'''
            self.wfile.write(content.encode())

        elif parsed.path == '/js-string':
            # Vulnerable: Input reflected in JavaScript string
            name = params.get('name', [''])[0]
            self.send_response(200)
            self.send_header('Content-type', 'text/html')
            self.end_headers()
            content = f'''<!DOCTYPE html>
<html>
<body>
    <script>
        var username = "{name}";
        document.write("Hello, " + username);
    </script>
</body>
</html>'''
            self.wfile.write(content.encode())

        elif parsed.path == '/comment':
            # Vulnerable: Input reflected in HTML comment
            debug = params.get('debug', [''])[0]
            self.send_response(200)
            self.send_header('Content-type', 'text/html')
            self.end_headers()
            content = f'''<!DOCTYPE html>
<html>
<body>
    <!-- Debug info: {debug} -->
    <h1>Page Content</h1>
</body>
</html>'''
            self.wfile.write(content.encode())

        elif parsed.path == '/safe':
            # Safe: Input is properly encoded
            query = params.get('q', [''])[0]
            self.send_response(200)
            self.send_header('Content-type', 'text/html')
            self.end_headers()
            content = f'''<!DOCTYPE html>
<html>
<body>
    <p>You searched for: {html.escape(query)}</p>
</body>
</html>'''
            self.wfile.write(content.encode())

        elif parsed.path == '/url-param':
            # Vulnerable: Input reflected in URL parameter
            redirect = params.get('url', [''])[0]
            self.send_response(200)
            self.send_header('Content-type', 'text/html')
            self.end_headers()
            content = f'''<!DOCTYPE html>
<html>
<body>
    <a href="{redirect}">Click here</a>
</body>
</html>'''
            self.wfile.write(content.encode())

        else:
            self.send_response(404)
            self.send_header('Content-type', 'text/html')
            self.end_headers()
            self.wfile.write(b'<h1>404 Not Found</h1>')

    def do_POST(self):
        """Handle POST requests."""
        parsed = urlparse(self.path)

        # Read POST body
        content_length = int(self.headers.get('Content-Length', 0))
        body = self.rfile.read(content_length).decode('utf-8')

        # Parse body (form-urlencoded or JSON)
        params = {}
        content_type = self.headers.get('Content-Type', '')

        if 'application/json' in content_type:
            try:
                params = json.loads(body)
            except json.JSONDecodeError:
                pass
        else:
            for pair in body.split('&'):
                if '=' in pair:
                    key, value = pair.split('=', 1)
                    params[unquote(key)] = unquote(value)

        if parsed.path == '/login':
            # Vulnerable: Both username and password reflected
            username = params.get('username', '')
            self.send_response(200)
            self.send_header('Content-type', 'text/html')
            self.end_headers()
            content = f'''<!DOCTYPE html>
<html>
<body>
    <h1>Login Failed</h1>
    <p>Invalid credentials for user: {username}</p>
</body>
</html>'''
            self.wfile.write(content.encode())

        elif parsed.path == '/api/data':
            # Vulnerable: JSON data reflected
            data = params.get('data', '')
            self.send_response(200)
            self.send_header('Content-type', 'text/html')
            self.end_headers()
            content = f'''<!DOCTYPE html>
<html>
<body>
    <div id="result">{data}</div>
</body>
</html>'''
            self.wfile.write(content.encode())

        else:
            self.send_response(404)
            self.end_headers()

    def index_page(self):
        """Return the index page HTML."""
        return '''<!DOCTYPE html>
<html>
<head>
    <title>XSS Test Server</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; }
        h1 { color: #333; }
        .endpoint { background: #f5f5f5; padding: 10px; margin: 10px 0; border-radius: 5px; }
        .vulnerable { border-left: 4px solid #e74c3c; }
        .safe { border-left: 4px solid #27ae60; }
        code { background: #eee; padding: 2px 6px; border-radius: 3px; }
    </style>
</head>
<body>
    <h1>XSS Test Server</h1>
    <p>This server has intentional XSS vulnerabilities for testing purposes.</p>

    <h2>Vulnerable Endpoints (GET)</h2>

    <div class="endpoint vulnerable">
        <strong>/text?q=VALUE</strong> - Text node injection<br>
        <code>curl "http://localhost:8080/text?q=test"</code>
    </div>

    <div class="endpoint vulnerable">
        <strong>/attribute-value?v=VALUE</strong> - Attribute value injection<br>
        <code>curl "http://localhost:8080/attribute-value?v=test"</code>
    </div>

    <div class="endpoint vulnerable">
        <strong>/attribute-name?attr=VALUE</strong> - Attribute name injection<br>
        <code>curl "http://localhost:8080/attribute-name?attr=test"</code>
    </div>

    <div class="endpoint vulnerable">
        <strong>/js-string?name=VALUE</strong> - JavaScript string injection<br>
        <code>curl "http://localhost:8080/js-string?name=test"</code>
    </div>

    <div class="endpoint vulnerable">
        <strong>/comment?debug=VALUE</strong> - HTML comment injection<br>
        <code>curl "http://localhost:8080/comment?debug=test"</code>
    </div>

    <div class="endpoint vulnerable">
        <strong>/url-param?url=VALUE</strong> - URL parameter injection<br>
        <code>curl "http://localhost:8080/url-param?url=test"</code>
    </div>

    <h2>Safe Endpoints</h2>

    <div class="endpoint safe">
        <strong>/safe?q=VALUE</strong> - Properly encoded output<br>
        <code>curl "http://localhost:8080/safe?q=test"</code>
    </div>

    <h2>Vulnerable Endpoints (POST)</h2>

    <div class="endpoint vulnerable">
        <strong>POST /login</strong> - Form submission<br>
        <code>curl -X POST -d "username=test&password=test" http://localhost:8080/login</code>
    </div>

    <div class="endpoint vulnerable">
        <strong>POST /api/data</strong> - JSON data<br>
        <code>curl -X POST -H "Content-Type: application/json" -d '{"data":"test"}' http://localhost:8080/api/data</code>
    </div>

    <h2>Testing with the Scanner</h2>
    <pre>
# Scan text node vulnerability
python -m xss_scanner -u "http://localhost:8080/text" -p q

# Scan attribute name vulnerability
python -m xss_scanner -u "http://localhost:8080/attribute-name" -p attr -c attribute_name

# Scan multiple endpoints
python -m xss_scanner -u "http://localhost:8080/attribute-value" -p v -o report.html -f html

# Scan POST endpoint
python -m xss_scanner -u "http://localhost:8080/login" -p username -m POST
    </pre>
</body>
</html>'''

    def log_message(self, format, *args):
        """Log HTTP requests."""
        print(f"[{self.log_date_time_string()}] {args[0]}")


def run_server(port=8080):
    """Start the test server."""
    server_address = ('', port)
    httpd = HTTPServer(server_address, VulnerableHandler)
    print(f"Starting vulnerable test server on http://localhost:{port}")
    print("WARNING: This server is intentionally vulnerable. DO NOT expose to the internet!")
    print("\nPress Ctrl+C to stop.\n")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nServer stopped.")
        httpd.server_close()


if __name__ == '__main__':
    import sys
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8090
    run_server(port)
