# 🛡️ Cybersecurity Hands-On Learning Portfolio (2026–2027)

Welcome to my cybersecurity lab portfolio! I am documenting my 336-hour hands-on journey covering Network Forensics, Linux/Windows Internals, Web & API Vulnerabilities (OWASP Top 10:2025), SIEM Threat Hunting (KQL & Wazuh), and Python Security Automation.

## 📂 Phase 1: Foundations & Packet/Log Forensics (Weeks 1–4)

- [x] **Week 1:** Network Protocols, Wireshark Packet Analysis & Intro to KQL (`/Week-1-Networking`)
  - **Day 1:** [OSI Model, TCP/IP & 3-Way Handshake](Week-1-Networking/Day-01-TCP-Handshake.md)
  - **Day 2:** [DNS, ARP, DHCP & Traffic Filtering](Week-1-Networking/Day-02-DNS-and-ARP.md)
  - **Day 3:** [HTTP/HTTPS Internals, Headers, Cookies & JWTs](Week-1-Networking/Day-03-HTTP-and-Cookies.md)
  - **Day 4:** [Subnetting, CIDR, NAT & RFC 1918 Private IPs](Week-1-Networking/Day-04-Subnets-and-IPs.md)
  - **Day 5:** [Identifying Hosts in PCAPs](Week-1-Networking/Day-05-Host-ID-Notes.md) & [Python Port Checker Script](Week-1-Networking/Day-05-Port-Checker.py)
  - **Day 6:** [Malicious PCAP Forensics & VirusTotal OSINT Report](Week-1-Networking/Day-06-Malicious-PCAP-Report.md)
  - **Day 7:** [Intro to KQL & KC7 SOC Breach Investigation](Week-1-Networking/Day-07-KC7-KQL-Investigation-Notes.md)

- [x] **Week 2:** Linux Internals, Permissions & OverTheWire Bandit 0–33 (`/Week-2-Linux-Security`)
  - **Day 8:** [Linux CLI, Hidden Files & Bandit 0–5](Week-2-Linux-Security/Day-8-Linux-CLI-Bandit-05-Notes.md)
  - **Day 9:** [Linux Permissions (chmod), SUID Bugs & Bandit 6–10](Week-2-Linux-Security/Day-09-Bandit-06-to-10-Permissions.md)
  - **Day 10:** [Encoding, Compression, SSH Keys & Bandit 11–15](Week-2-Linux-Security/Day-10-Encoding-Compression-SSHKeys-Bandit-11-to-15.md)
  - **Day 11:** [Processes, Open Sockets, Nmap & Bandit 16–20](Week-2-Linux-Security/Day-11-Bandit-16-to-20-Processes.md)
  - **Day 12:** [Cron Exploitation, Shell Escapes & Bandit 21–26](Week-2-Linux-Security/Day-12-Cron-Exploitation-Shell-Escapes-Log-Parser-Bandit-21-to-26.md) & [Python SSH Brute-Force Log Parser](Week-2-Linux-Security/Day-12-Log-Counter.py)
  - **Day 13:** [Leaked Secrets in Git & Bandit 27–33 Finale](Week-2-Linux-Security/Day-13-Bandit-27-to-33-Git-Leaks.md)
  - **Day 14:** [KC7 CloutHaus SOC Breach Report & VirusTotal Pivoting](Week-2-Linux-Security/Day-14-KC7-CloutHaus-Report.md)

- [x] **Week 3:** Windows Internals, Active Directory, Event Logs & Sysmon (`/Week-3-Windows-Defense`)
  - **Day 15:** [Windows Processes, Parent-Child Trees & Registry Persistence](Week-3-Windows-Defense/Day-15-Windows-Processes-Registry.md)
  - **Day 16:** [Windows Auth (NTLM vs. Kerberos), Event IDs 4624/4625 & Logon Types](Week-3-Windows-Defense/Day-16-Windows-Logon-Types.md)
  - **Day 17:** [Auditing Account Creation & Critical Event IDs (4688, 4720, 4726, 4732, 7045)](Week-3-Windows-Defense/Day-17-Critical-Event-IDs.md)
  - **Day 18:** [Installing & Querying Microsoft Sysmon (Event IDs 1, 3 & 22)](Week-3-Windows-Defense/Day-18-Sysmon-Setup-Guide.md)
  - **Day 19:** [LOLBins, Obfuscated PowerShell & UTF-16LE Base64 Analysis](Week-3-Windows-Defense/Day-19-LOLBins-Notes.md) & [Python Base64 Decoder Script](Week-3-Windows-Defense/Day-19-Base64-Decoder.py)
  - **Day 20:** [KC7 Jojo's Hospital Two-Stage Ransomware Investigation Report](Week-3-Windows-Defense/Day-20-KC7-Ransomware-Report.md)
  - **Day 21:** [Email Header Forensics (SPF/DKIM/DMARC) & KC7 Valdoria Phishing Report](Week-3-Windows-Defense/Day-21-Email-Phishing-Forensics.md)

- [x] **Week 4:** Nmap Reconnaissance, CyberChef De-obfuscation, MITRE ATT&CK & Python Toolkit (`/Week-4-Recon-and-Frameworks`)
  - **Day 22:** [Nmap Scanning Basics & Port Discovery](Week-4-Recon-and-Frameworks/Day-22-Nmap-Scanning-Basics.md)
  - **Day 23:** [Nmap Service Version Detection & NSE Scripts](Week-4-Recon-and-Frameworks/Day-23-Nmap-Version-and-Scripts.md)
  - **Day 24:** [Applied Cryptography, File Hashing & TLS Inspection](Week-4-Recon-and-Frameworks/Day-24-Crypto-and-TLS.md)
  - **Day 25:** [Malware De-obfuscation Playbook with CyberChef](Week-4-Recon-and-Frameworks/Day-25-CyberChef-Playbook.md)
  - **Day 26:** [MITRE ATT&CK Enterprise Framework Mapping](Week-4-Recon-and-Frameworks/Day-26-MITRE-ATTACK-Map.md)
  - **Day 27:** [Cybersecurity Certifications & KC7 Investigation Milestone](Week-4-Recon-and-Frameworks/Day-27-Certificates-Earned.md)
  - **Day 28:** [Phase 1 Python Security Toolkit](Week-4-Recon-and-Frameworks/Day-28-Phase1-Toolkit.py) & [Toolkit Documentation & Test Report](Week-4-Recon-and-Frameworks/Day-28-Phase1-Toolkit-README.md)

## 🌐 Phase 2: Web & API Security (Weeks 5–8)

- [x] **Week 5:** Broken Access Control, IDOR/BOLA, SSRF & Path Traversal (`/Week-5-Access-Control-SSRF`)
  - **Day 29:** [Burp Suite Community Setup & HTTP Proxy Interception](Week-5-Access-Control-SSRF/Day-29-Burp-Suite-Setup.md)
  - **Day 30:** [Broken Access Control: Horizontal Privilege Escalation & IDOR](Week-5-Access-Control-SSRF/Day-30-IDOR-Access-Control.md)
  - **Day 31:** [API Authorization Flaws: BOLA, BFLA & Role Tampering](Week-5-Access-Control-SSRF/Day-31-API-BOLA-BFLA.md)
  - **Day 32:** [Server-Side Request Forgery (SSRF) & Cloud Metadata](Week-5-Access-Control-SSRF/Day-32-SSRF-Attacks.md)
  - **Day 33:** [Directory / Path Traversal](Week-5-Access-Control-SSRF/Day-33-Path-Traversal.md) & [Python IDOR Pattern Enumerator](Week-5-Access-Control-SSRF/Day-33-IDOR-Enumerator.py)
  - **Day 34:** [Local Vulnerable API Lab: OWASP crAPI BOLA & Referer Access Control](Week-5-Access-Control-SSRF/Day-34-OWASP-crAPI-BOLA-Lab.md)
  - **Day 35:** [Week 5 Consolidation: Access Control Labs & Web Access Log Signatures](Week-5-Access-Control-SSRF/Day-35-Consolidation-Access-Control-Log-Signatures.md)

## 🛠️ Tools Practiced
* **Network & Recon:** Wireshark, Nmap, Netcat (`nc`), OpenSSL, `curl`, `nslookup`, `Test-NetConnection`, Python (`socket`)
* **Web & API Security:** Burp Suite Community Edition (Proxy, Repeater, Intruder, Built-in Chromium), PortSwigger Web Security Academy, OWASP crAPI (Docker Compose), Python (`requests`)
* **Windows Defense & Endpoint Forensics:** Sysinternals Process Explorer, Sysinternals Autoruns, Microsoft Sysmon (SwiftOnSecurity XML), Windows Event Viewer (`eventvwr.msc`), `auditpol`, Digital Signature Triage
* **Linux & SIEM Threat Hunting:** Linux CLI (Bash, `cron`, `chmod`, `find`, `ss`, `git`, `grep`), KC7 Cyber (Azure Data Explorer / KQL), PowerShell (`Get-FileHash`, `-EncodedCommand`)
* **Threat Intel & Decoding:** VirusTotal, GCHQ CyberChef, LOLBAS Project, Email Header Analysis (SPF/DKIM/DMARC), MITRE ATT&CK Matrix, Python (`base64` / `UTF-16LE` Decoding & Log Parsing)