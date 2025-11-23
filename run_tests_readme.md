Step 1: Start the Test Server
  ``` venv\Scripts\activate 
  ``` pip install requirements.txt

  Open a first terminal and run:
  ```` python test_server.py

  This starts a vulnerable server at http://localhost:8090

  Step 2: Run the Scanner (in a second terminal)

  Open a second terminal, activate venv, and run these tests:

  Test 1: Text Node XSS

  python -m xss_scanner -u "http://localhost:8090/text" -p q

  Test 2: Attribute Value XSS

  python -m xss_scanner -u "http://localhost:8090/attribute-value" -p v

  Test 3: JavaScript String XSS

  python -m xss_scanner -u "http://localhost:8090/js-string" -p name

  Test 4: HTML Comment XSS

  python -m xss_scanner -u "http://localhost:8090/comment" -p debug

  Test 5: POST Request (Login form)

  python -m xss_scanner -u "http://localhost:8090/login" -p username -m POST

  Test 6: Safe Endpoint (should find nothing)

  python -m xss_scanner -u "http://localhost:8090/safe" -p q

  Test 7: Generate HTML Report

  python -m xss_scanner -u "http://localhost:8090/text" -p q -o report.html -f html

  Available Test Endpoints

  | Endpoint         | Parameter | Vulnerability                       |
  |------------------|-----------|-------------------------------------|
  | /text            | q         | Text node injection                 |
  | /attribute-value | v         | Attribute value injection           |
  | /attribute-name  | attr      | Attribute name injection            |
  | /js-string       | name      | JavaScript string injection         |
  | /comment         | debug     | HTML comment injection              |
  | /url-param       | url       | URL parameter injection             |
  | /safe            | q         | No vulnerability (properly escaped) |
  | /login (POST)    | username  | Form injection                      |

  Run Unit Tests

  pytest tests/ -v


 python -m xss_scanner -u "https://YOUR-LAB-ID.web-security-academy.net/" -p search --insecure

## Payloads Summary (What the Scanner Sends)

| Context | Example Payload | Strategy |
|---------|-----------------|----------|
| TEXT_NODE | `<script>alert("XSS")</script>` | Inject HTML tags with event handlers |
| TEXT_NODE | `<img src=x onerror="alert('XSS')">` | Image error triggers JS |
| TEXT_NODE | `<svg/onload=alert("XSS")>` | No-space bypass |
| ATTRIBUTE | `" onmouseover="alert('XSS')" x="` | Break quote, inject handler |
| ATTRIBUTE | `"><script>alert("XSS")</script>` | Break out, inject script |
| ATTR_NAME | `onclick=alert("XSS")` | Direct event handler |
| COMMENT | `--><script>alert("XSS")</script><!--` | Break out of comment |
| JS_STRING | `";alert("XSS");//` | Break string, inject code |
| JS_STRING | `</script><script>alert("XSS")</script>` | Close tag, new script |
| URL | `javascript:alert("XSS")` | JS protocol in href |

**Bypass Techniques:** Mixed case (`<ScRiPt>`), No quotes, No spaces, Tab chars, Slash separators

**Total:** ~50 payloads across 9 contexts. Each has unique marker (e.g., `XSS_PROBE_1_abc123`) to track reflections.


//if we want to test on real websites follows this (free and legal)

 Option 1: PortSwigger Labs (Free & Legal)

  1. Go to: https://portswigger.net/web-security/cross-site-scripting
  2. Create free account
  3. Click on any XSS lab → "ACCESS THE LAB"
  4. You'll get a unique URL like:
  https://0a1b2c3d.web-security-academy.net/
  5. Scan it:
  python -m xss_scanner -u "https://YOUR-LAB-ID.web-security-academy.net/?search=test" -p search --insecure