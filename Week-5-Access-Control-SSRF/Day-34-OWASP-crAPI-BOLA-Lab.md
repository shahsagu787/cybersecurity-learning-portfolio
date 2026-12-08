# Cybersecurity Portfolio - Week 5, Day 34

## Topic: Local Vulnerable API Lab — OWASP crAPI BOLA Exploitation & Referer-Based Access Control

**Objective:**
Deploy **OWASP crAPI** locally using Docker on Windows, intercept API requests in **Burp Suite Community Edition**, exploit **Broken Object Level Authorization (`BOLA` / `API1`)** to retrieve another user's vehicle coordinates and profile details, and document **Referer-based access control** testing.

---

### :hammer_and_wrench: Tools & Environment

* **Local Vulnerable API Target:** OWASP crAPI (`localhost:8888`, `openresty/1.27.1.2` gateway / `/community/api/v2/...` & `/identity/api/v2/...`)
* **Secondary Lab Target:** PortSwigger Web Security Academy (*Referer-based access control*)
* **Proxy & Replay Suite:** Burp Suite Community Edition (`Proxy -> HTTP history` & `Repeater`) + Built-in Chromium Browser
* **OWASP API Security Mapping:** `API1:2023` (Broken Object Level Authorization / BOLA) & `A01:2021` (Broken Access Control)

---

### :mag: Part 1: OWASP crAPI — Discovering & Exploiting Vehicle Location BOLA

#### Step 1: Enumerating Another User's `vehicleid` via Community Posts

Inspecting community post traffic (`GET /community/api/v2/community/posts/Pi6TkcMfjQ7VjnEHpFMFdg`) in **Burp Proxy (`HTTP history`)** revealed a JSON response exposing another user's profile and vehicle identifier under `"author"`:

* **Exposed `vehicleid`:** `f89b5f21-7829-45cb-a650-299a61090378`
* **Exposed Author Details:** `"nickname": "Adam"`, `"email": "adam007@example.com"`

![Enumerating Another User's Vehicle ID in crAPI](FindAnotherVehicleID.png)

#### Step 2: Exploiting BOLA in Burp Repeater

Sent a vehicle location request to **Burp Repeater** and queried Adam's `vehicleid` using a `Bearer` authentication token:

* **Request:** `GET /identity/api/v2/vehicle/f89b5f21-7829-45cb-a650-299a61090378/location HTTP/1.1` (`Host: localhost:8888`)
* **Server Response:** `HTTP/1.1 200 OK` (`Content-Type: application/json`, `171` bytes) returning Adam's GPS coordinates and PII without verifying object ownership:

```json
{
  "carId": "f89b5f21-7829-45cb-a650-299a61090378",
  "vehicleLocation": {
    "id": 1,
    "latitude": "32.778089",
    "longitude": "-91.919243"
  },
  "fullName": "Adam",
  "email": "adam007@example.com"
}
```

![Exploiting BOLA to Access Another Vehicle's Location in Burp Repeater](GetAnotherCarLocation.png)

---

### :shield: Part 2: PortSwigger Referer-Based Access Control

In PortSwigger's *Referer-based access control* lab, administrative role actions (`GET /admin-roles?username=wiener&action=upgrade`) relied on an HTTP `Referer` header check rather than server-side authorization and anti-CSRF/origin validation:

1. Captured the `GET /admin-roles?username=wiener&action=upgrade` request in **Burp Proxy (`HTTP history`)**.

![Capturing Admin Role Upgrade Request in Burp Proxy HTTP History](GetAdminReferer.png)

2. Sent the request to **Burp Repeater** and replayed it with `Referer: https://.../admin`, receiving `HTTP/2 302 Found` (`Location: /admin`) and upgrading `wiener` to administrator.

![Replaying Request with Spoofed Admin Referer Header in Burp Repeater](ChangeRefererToAdmin.png)

---

### :bulb: Conclusion & Remediation Takeaway

Successfully exploited **BOLA (`API1`)** in a local **OWASP crAPI** deployment to pull another user's vehicle coordinates and contact details, and tested **Referer-based access control** in Burp Repeater.

**Key Remediation Controls:**
* Enforce strict server-side ownership checks (`current_user.id == resource.owner_id`) on every object endpoint before returning data.
* Avoid leaking internal UUIDs, `vehicleId` values, or user PII in public/community API responses.
* Never rely on client-controlled HTTP headers such as `Referer` for authorization decisions.
