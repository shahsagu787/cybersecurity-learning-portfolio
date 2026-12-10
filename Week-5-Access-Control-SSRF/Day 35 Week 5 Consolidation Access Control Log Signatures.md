# Cybersecurity Portfolio - Week 5, Day 35

## Topic: Week 5 Consolidation — Unguided Access Control Labs & Web Access Log Signatures

**Objective:**
Consolidate Week 5 web and API access control skills by solving two PortSwigger Web Security Academy labs without guided walkthroughs (**User ID controlled by request parameter** and **Insecure direct object references**), hunting for automated IDOR/BOLA enumeration and encoded Path Traversal patterns in Apache/Nginx access logs using `grep`, and marking **Week 5 Completed** in the portfolio repository.

### :hammer_and_wrench: Tools & Environment

* **Intercepting Proxy & Replay Suite:** Burp Suite Community Edition (Repeater) + Built-in Chromium Browser

* **Log Analysis Environment:** WSL Ubuntu (`grep -iE` / regex pattern matching on Apache/Nginx combined access logs)

* **Target Lab Environment:** PortSwigger Web Security Academy (Access Control Labs)

* **OWASP & MITRE Mapping:** OWASP Top 10 (`A01:2021` Broken Access Control / IDOR), MITRE ATT&CK `T1190` (Exploit Public-Facing Application) & `T1083` (File and Directory Discovery)

---

### :mag: Part 1: Unguided PortSwigger Access Control & IDOR Labs

#### 1. User ID Controlled by Request Parameter (`changeIdToCarlos.jpg`)

* **Vulnerable Endpoint:** `GET /my-account?id=carlos HTTP/2`

* **Exploitation Steps:**
  1. Authenticated as a standard user and observed the account endpoint passing the user identifier directly in the `id` query parameter.
  2. Sent `GET /my-account` to **Burp Repeater** and changed `id=wiener` to `id=carlos`.
  3. Because the backend failed to verify whether the active `session` cookie matched `id=carlos`, the server returned `HTTP/2 200 OK` exposing Carlos's account page and API key (`qvUUJfMIF0eDVnx8xblobV3XiqQuKT7d`).

![Burp Repeater IDOR User ID Parameter Tampering](changeIdToCarlos.jpg)

#### 2. Insecure Direct Object References — Chat Transcripts (`changeTranscriptTo1.png`)

* **Vulnerable Endpoint:** `GET /download-transcript/1.txt HTTP/2`

* **Exploitation Steps:**
  1. Initiated a live chat session and downloaded the chat transcript, noticing sequential integer filenames (`/download-transcript/2.txt`, `3.txt`, etc.).
  2. Sent the transcript download request to **Burp Repeater** and decremented the filename to `/download-transcript/1.txt`.
  3. The server returned `HTTP/2 200 OK` (`Content-Disposition: attachment; filename="1.txt"`, `520` bytes) without checking transcript ownership, exposing an earlier user's transcript containing their plaintext password (`5awbibwmvqlbrhx2ocyw`).

![Burp Repeater Sequential Filename IDOR](changeTranscriptTo1.png)

---

### :eyes: Part 2: Spotting IDOR & Path Traversal Signatures in Access Logs (`sampleLogSS.png`)

Using `grep` in **WSL Ubuntu**, analyzed sample Apache/Nginx access logs to separate automated **Path Traversal** probing from sequential **IDOR/BOLA** enumeration:

```bash
# Detect literal, single URL-encoded (%2e%2e%2f), and double URL-encoded (%252e%252e%252f) traversal attempts
grep -iE '(\.\./|%2e%2e|%252e%252e|/etc/passwd)' ~/week5_sample_access.log

# Detect sequential numeric object ID enumeration across API endpoints
grep -E '/api/orders/[0-9]+' ~/week5_sample_access.log
```

![WSL Ubuntu Access Log Signature Hunting](sampleLogSS.png)

#### Key Blue-Team Detection Indicators

| Attack Pattern | Access Log Signature | Status / Byte-Length Clues |
| :--- | :--- | :--- |
| **Path Traversal Probing** | Literal `../` or encoded `%2e%2e%2f` / `%252e%252e%252f` strings targeting `/etc/passwd` in query parameters (`?file=`), often paired with CLI user-agents (`curl/8.5.0`). | `200` with unexpected file size (`2316` bytes) signals successful leakage; `400` / `403` bursts indicate filter evasion attempts. |
| **IDOR / BOLA Enumeration** | Rapid requests from one IP (`192.168.1.50`) iterating sequentially through `/api/orders/1001`, `1002`, `1003`, `1004` within seconds. | Multiple `200` responses with varying payload sizes (`512`, `1840`, `620` bytes) mixed with `403` / `404` responses. |

---

### :white_check_mark: Part 3: Master `README.md` Progress Update Snippet

Paste or check off Week 5 in your root **`README.md`**:

```markdown
- [x] **Week 5 Completed:** Web & API Access Control, IDOR/BOLA, JSON Mass Assignment, SSRF, Path Traversal & Python IDOR Enumeration (`Week-5-Access-Control-SSRF/`)
```

---

### :bulb: Week 5 Summary & Remediation Takeaway

Across **Days 29–35**, built hands-on proficiency in **Burp Suite** (Proxy, Repeater, Intruder), **IDOR/BOLA** exploitation, **JSON mass assignment**, **SSRF**, **Path Traversal**, **OWASP crAPI**, **Python `requests` enumeration**, and **access-log signature detection**.

**Core Defensive Rule:** Never trust client-supplied identifiers, filenames, URLs, or headers (`Referer`, `roleid`, `id`)—enforce server-side session ownership checks, strict allowlists, and canonicalized path validation on every request.