# Cybersecurity Portfolio - Week 6, Day 36

## Topic: SQL Injection (SQLi) Fundamentals & Authentication Bypass

**Objective:**
Understand how unescaped single quotes (`'`) break string-concatenated SQL queries, exploit SQL injection in a `WHERE` clause (`' OR 1=1--`) to retrieve hidden data and in a login query (`administrator'--`) to bypass authentication, and document how **Parameterized Queries (Prepared Statements)** prevent SQL injection.

### :hammer_and_wrench: Tools & Environment

* **Proxy & Replay Suite:** Burp Suite Community Edition (Repeater) + Built-in Chromium Browser

* **Target Lab Environment:** PortSwigger Web Security Academy (SQL Injection Labs)

* **OWASP & MITRE Mapping:** OWASP Top 10 (`A03:2021` Injection), MITRE ATT&CK `T1190` (Exploit Public-Facing Application)

### :mag: Part 1: Before & After SQL Queries

#### 1. `WHERE` Clause — Retrieving Hidden Data (`Lab1'OR1=1.png`)

* **Before Injection (Intended Query):**
  ```sql
  SELECT * FROM products WHERE category = 'Gifts' AND released = 1;
  ```

* **After Injection (`category=' OR 1=1--`):**
  ```sql
  SELECT * FROM products WHERE category = '' OR 1=1--' AND released = 1;
  ```

* **What Happened:** Closing the string literal early with `'`, adding `OR 1=1` (always true), and commenting out the trailing filter (`AND released = 1`) with `--` caused the database to return hidden/unreleased items alongside standard results (`HTTP/2 200 OK`, `14,487` bytes, lab marked solved).
  ![SQLiInBurp](Lab1OR1=1.png)
*(Screenshot: Exploiting `GET /filter?category=' OR 1=1--` in Burp Repeater to retrieve hidden data and solve the `WHERE` clause SQLi lab)*

#### 2. Authentication Bypass (`administrator'--`)

* **Before Injection (Intended Query):**
  ```sql
  SELECT * FROM users WHERE username = 'INPUT_USER' AND password = 'INPUT_PASS';
  ```

* **After Injection (`username=administrator'--`):**
  ```sql
  SELECT * FROM users WHERE username = 'administrator'--' AND password = 'ANY_PASSWORD';
  ```

* **What Happened:** The single quote `'` terminated the `username` string after `administrator`, and `--` commented out the `AND password = ...` condition completely—authenticating as `administrator` without needing the real password. *(Lab completed; no separate screenshot captured for Lab 2.)*

### :shield: Part 2: Defense — Parameterized Queries (Prepared Statements)

**Parameterized Queries (Prepared Statements)** separate SQL code structure from untrusted user input. The database compiles the SQL template with placeholders (`?` or named parameters) first, and then binds user input strictly as **data values**—never as executable SQL syntax or comment tokens:

```sql
-- Safe prepared statement structure:
SELECT * FROM users WHERE username = ? AND password = ?;
```

Even if an attacker submits `administrator'--`, the database treats the entire string literally as a username value rather than closing a quote or commenting out the password check.

### :bulb: Conclusion & Security Takeaway

Confirmed how unescaped single quotes (`'`) let user input escape data context into SQL commands (`OR 1=1--` and `administrator'--`). Enforcing **Parameterized Queries (Prepared Statements)**—paired with least-privilege database accounts—eliminates SQL injection at the root.
