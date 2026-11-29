# Cybersecurity Portfolio - Week 5, Day 33

## Topic: Directory / Path Traversal & Beginner Python IDOR Pattern Tester

**Objective:**
Exploit **Path Traversal** vulnerabilities in PortSwigger Web Security Academy labs using both direct traversal sequences (`../../../etc/passwd`) and double URL-encoded bypasses (`%252e...`), and build a concise 15-line Python script using `requests` to observe HTTP status codes and response lengths across sequential IDs (`1`–`10`).

### :hammer_and_wrench: Tools & Environment

* **Proxy & Testing Suite:** Burp Suite Community Edition (Repeater) + Built-in Chromium Browser

* **Scripting & CLI:** Python 3, `requests` library, Windows PowerShell 5.1

* **Target Lab Environment:** PortSwigger Web Security Academy (Path Traversal Labs) & `https://httpbin.org/get`

* **OWASP Mapping:** OWASP Top 10 (`A01:2021` Broken Access Control / Path Traversal & IDOR / BOLA)

---

### :mag: Part 1: PortSwigger Path Traversal Labs

#### 1. Direct Path Traversal (`simplePathTraversal.png`)
* **Target Parameter:** `GET /image?filename=...`
* **Payload Used:** `../../../etc/passwd`
* **Result:** Returned `HTTP/2 200 OK` (`2,410` bytes) exposing the contents of `/etc/passwd` (`root:x:0:0:...`, system accounts, and user entries such as `peter`, `carlos`, and `elmer`).

![Direct Path Traversal in Burp Repeater](simplePathTraversal.png)
*(Screenshot: Exploiting `GET /image?filename=../../../etc/passwd` in Burp Repeater to read `/etc/passwd`)*

#### 2. Double URL-Encoded Traversal Bypass (`doubleEncodedPathTraversal.png`)
* **Target Parameter:** `GET /image?filename=...`
* **Payload Used:** Double URL-encoded traversal path (`%252e%252e%252f` sequences targeting `/etc/passwd`), where `%25` decodes first to `%`, turning `%252e` into `%2e` (`.`) and `%252f` into `%2f` (`/`) before path resolution.
* **Result:** Bypassed naive traversal filtering / single-decode checks and returned `HTTP/2 200 OK` (`2,410` bytes) with `/etc/passwd`.

![Double URL-Encoded Traversal Bypass in Burp Repeater](doubleEncodedPathTraversal.png)
*(Screenshot: Bypassing traversal filtering with a double URL-encoded payload in Burp Repeater to retrieve `/etc/passwd`)*

#### Core Path Traversal Remediation
* **Canonicalize & Verify Base Path:** Resolve the full normalized filesystem path (e.g., `realpath` / `Path.resolve()`) *after* decoding and verify that it starts with the intended base directory before opening any file.
* **Avoid Raw Filenames:** Map requests to an explicit allowlist or safe resource IDs on the server rather than passing user-supplied path strings directly into file APIs.

---

### :snake: Part 2: 15-Line Python IDOR Pattern Tester (`Day33CodeOutput.png`)

Created [`Day-33-IDOR-Enumerator.py`](Day-33-IDOR-Enumerator.py) using `requests` to loop through `user_id` values `1` through `10` and print each HTTP status code and byte length:

```
PS D:\Learning\Cybersecurity> python Day-33-IDOR-Enumerator.py
ID= 1 | Status=200 | Length=280
ID= 2 | Status=200 | Length=280
ID= 3 | Status=200 | Length=280
ID= 4 | Status=200 | Length=280
ID= 5 | Status=200 | Length=280
ID= 6 | Status=200 | Length=280
ID= 7 | Status=200 | Length=280
ID= 8 | Status=200 | Length=280
ID= 9 | Status=200 | Length=280
ID=10 | Status=200 | Length=282
```

![Day 33 Code Output](Day33CodeOutput.png)
*(Screenshot: Running `Day-33-IDOR-Enumerator.py` in PowerShell across IDs `1`–`10`, showing `200` status codes and a 2-byte length increase at `ID=10` due to two-digit formatting)*

**What This Shows for IDOR Triage:** Comparing response status codes and byte lengths across sequential IDs makes it easy to spot anomalies—such as unexpected `200` responses on restricted records or sudden length jumps when a target record contains extra fields or sensitive data.

---

### :bulb: Conclusion

Practiced both direct and double-encoded **Path Traversal** in Burp Repeater and automated sequential ID status/length monitoring with a 15-line `requests` script. Always validate resolved paths against a strict base directory and pair object lookups with server-side ownership checks.
