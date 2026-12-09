# KrownHunter Report — bookaura.pythonanywhere.com

- **Target:** https://bookaura.pythonanywhere.com
- **Scan started:** 2026-12-09 02:34 UTC
- **Method:** passive, non-intrusive checks only (DNS, certificate transparency, TLS, security headers, cookie flags, well-known public files). No exploitation, fuzzing, or credential testing was performed.
- **Findings:** 7 (0 High, 0 Medium, 4 Low, 3 Info)

## Observations

- DNS: bookaura.pythonanywhere.com resolves to 198.18.147.89
- Certificate transparency: no subdomains of bookaura.pythonanywhere.com found in CT logs.
- TLS: negotiated protocol TLSv1.3 for bookaura.pythonanywhere.com
- TLS: certificate issued by countryName=US, organizationName=Let's Encrypt, commonName=YE2, expires Mar  8 14:25:43 2027 GMT (89 day(s) left).
- HTTP: GET https://bookaura.pythonanywhere.com/ returned status 200.
- Cookies: the home page set no cookies.
- robots.txt: not present (status=404).

## Detected technologies (from response headers)

- `server: PythonAnywhere`

## Findings

### 1. [Low] Missing Content-Security-Policy header

- **Check:** headers
- **Detail:** The response to GET / did not include a 'content-security-policy' header.
- **Evidence:**

```
Response headers seen: ['connection', 'content-length', 'content-type', 'date', 'server', 'vary', 'x-clacks-overhead']
```
- **Remediation:** Add a Content-Security-Policy header to restrict where resources can be loaded from and reduce XSS impact.

### 2. [Low] Missing Strict-Transport-Security (HSTS) header

- **Check:** headers
- **Detail:** The response to GET / did not include a 'strict-transport-security' header.
- **Evidence:**

```
Response headers seen: ['connection', 'content-length', 'content-type', 'date', 'server', 'vary', 'x-clacks-overhead']
```
- **Remediation:** Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' so browsers always use HTTPS for this host.

### 3. [Low] Missing X-Content-Type-Options header

- **Check:** headers
- **Detail:** The response to GET / did not include a 'x-content-type-options' header.
- **Evidence:**

```
Response headers seen: ['connection', 'content-length', 'content-type', 'date', 'server', 'vary', 'x-clacks-overhead']
```
- **Remediation:** Add 'X-Content-Type-Options: nosniff' to stop MIME-type sniffing.

### 4. [Low] Missing X-Frame-Options / frame-ancestors clickjacking protection

- **Check:** headers
- **Detail:** The response to GET / did not include a 'x-frame-options' header.
- **Evidence:**

```
Response headers seen: ['connection', 'content-length', 'content-type', 'date', 'server', 'vary', 'x-clacks-overhead']
```
- **Remediation:** Add 'X-Frame-Options: DENY' (or SAMEORIGIN), or a CSP frame-ancestors directive, to prevent clickjacking.

### 5. [Info] Missing Permissions-Policy header

- **Check:** headers
- **Detail:** The response to GET / did not include a 'permissions-policy' header.
- **Evidence:**

```
Response headers seen: ['connection', 'content-length', 'content-type', 'date', 'server', 'vary', 'x-clacks-overhead']
```
- **Remediation:** Add a Permissions-Policy header to disable browser features the site does not need (camera, microphone, geolocation, ...).

### 6. [Info] Missing Referrer-Policy header

- **Check:** headers
- **Detail:** The response to GET / did not include a 'referrer-policy' header.
- **Evidence:**

```
Response headers seen: ['connection', 'content-length', 'content-type', 'date', 'server', 'vary', 'x-clacks-overhead']
```
- **Remediation:** Add a Referrer-Policy (e.g. 'strict-origin-when-cross-origin') to control how much URL information leaks to other sites.

### 7. [Info] No security.txt published

- **Check:** well-known
- **Detail:** No /.well-known/security.txt (or /security.txt) was found, so security researchers have no published contact for responsible disclosure.
- **Evidence:**

```
GET /.well-known/security.txt and /security.txt did not return 200.
```
- **Remediation:** Publish a security.txt per RFC 9116 with a security contact address.

## Submission-ready drafts

One draft per finding — most programs want one issue per report. Review, adjust severity to the program's taxonomy, and submit only to programs where this asset is in scope.

#### Draft 1: Missing Content-Security-Policy header

**Summary**

The response to GET / did not include a 'content-security-policy' header.

**Steps to Reproduce**

1. (Passive observation only — no exploitation was attempted.)
2. Request the home page: `curl -sI https://bookaura.pythonanywhere.com/`

**Evidence**

```
Response headers seen: ['connection', 'content-length', 'content-type', 'date', 'server', 'vary', 'x-clacks-overhead']
```

**Impact**

Missing hardening headers rarely qualify for a bounty on their own, but they are standard, cheap to fix, and frequently accepted as informational/low findings.

**Suggested severity:** Low (rule-based first guess — adjust to the program's severity taxonomy before submitting.)

**Remediation**

Add a Content-Security-Policy header to restrict where resources can be loaded from and reduce XSS impact.

---

#### Draft 2: Missing Strict-Transport-Security (HSTS) header

**Summary**

The response to GET / did not include a 'strict-transport-security' header.

**Steps to Reproduce**

1. (Passive observation only — no exploitation was attempted.)
2. Request the home page: `curl -sI https://bookaura.pythonanywhere.com/`

**Evidence**

```
Response headers seen: ['connection', 'content-length', 'content-type', 'date', 'server', 'vary', 'x-clacks-overhead']
```

**Impact**

Missing hardening headers rarely qualify for a bounty on their own, but they are standard, cheap to fix, and frequently accepted as informational/low findings.

**Suggested severity:** Low (rule-based first guess — adjust to the program's severity taxonomy before submitting.)

**Remediation**

Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' so browsers always use HTTPS for this host.

---

#### Draft 3: Missing X-Content-Type-Options header

**Summary**

The response to GET / did not include a 'x-content-type-options' header.

**Steps to Reproduce**

1. (Passive observation only — no exploitation was attempted.)
2. Request the home page: `curl -sI https://bookaura.pythonanywhere.com/`

**Evidence**

```
Response headers seen: ['connection', 'content-length', 'content-type', 'date', 'server', 'vary', 'x-clacks-overhead']
```

**Impact**

Missing hardening headers rarely qualify for a bounty on their own, but they are standard, cheap to fix, and frequently accepted as informational/low findings.

**Suggested severity:** Low (rule-based first guess — adjust to the program's severity taxonomy before submitting.)

**Remediation**

Add 'X-Content-Type-Options: nosniff' to stop MIME-type sniffing.

---

#### Draft 4: Missing X-Frame-Options / frame-ancestors clickjacking protection

**Summary**

The response to GET / did not include a 'x-frame-options' header.

**Steps to Reproduce**

1. (Passive observation only — no exploitation was attempted.)
2. Request the home page: `curl -sI https://bookaura.pythonanywhere.com/`

**Evidence**

```
Response headers seen: ['connection', 'content-length', 'content-type', 'date', 'server', 'vary', 'x-clacks-overhead']
```

**Impact**

Missing hardening headers rarely qualify for a bounty on their own, but they are standard, cheap to fix, and frequently accepted as informational/low findings.

**Suggested severity:** Low (rule-based first guess — adjust to the program's severity taxonomy before submitting.)

**Remediation**

Add 'X-Frame-Options: DENY' (or SAMEORIGIN), or a CSP frame-ancestors directive, to prevent clickjacking.

---

#### Draft 5: Missing Permissions-Policy header

**Summary**

The response to GET / did not include a 'permissions-policy' header.

**Steps to Reproduce**

1. (Passive observation only — no exploitation was attempted.)
2. Request the home page: `curl -sI https://bookaura.pythonanywhere.com/`

**Evidence**

```
Response headers seen: ['connection', 'content-length', 'content-type', 'date', 'server', 'vary', 'x-clacks-overhead']
```

**Impact**

Missing hardening headers rarely qualify for a bounty on their own, but they are standard, cheap to fix, and frequently accepted as informational/low findings.

**Suggested severity:** Info (rule-based first guess — adjust to the program's severity taxonomy before submitting.)

**Remediation**

Add a Permissions-Policy header to disable browser features the site does not need (camera, microphone, geolocation, ...).

---

#### Draft 6: Missing Referrer-Policy header

**Summary**

The response to GET / did not include a 'referrer-policy' header.

**Steps to Reproduce**

1. (Passive observation only — no exploitation was attempted.)
2. Request the home page: `curl -sI https://bookaura.pythonanywhere.com/`

**Evidence**

```
Response headers seen: ['connection', 'content-length', 'content-type', 'date', 'server', 'vary', 'x-clacks-overhead']
```

**Impact**

Missing hardening headers rarely qualify for a bounty on their own, but they are standard, cheap to fix, and frequently accepted as informational/low findings.

**Suggested severity:** Info (rule-based first guess — adjust to the program's severity taxonomy before submitting.)

**Remediation**

Add a Referrer-Policy (e.g. 'strict-origin-when-cross-origin') to control how much URL information leaks to other sites.

---

#### Draft 7: No security.txt published

**Summary**

No /.well-known/security.txt (or /security.txt) was found, so security researchers have no published contact for responsible disclosure.

**Steps to Reproduce**

1. (Passive observation only — no exploitation was attempted.)
2. Request `https://bookaura.pythonanywhere.com/.well-known/security.txt` and `https://bookaura.pythonanywhere.com/security.txt`.

**Evidence**

```
GET /.well-known/security.txt and /security.txt did not return 200.
```

**Impact**

Disclosure-hygiene issues: they shape how easily real bugs get reported and found.

**Suggested severity:** Info (rule-based first guess — adjust to the program's severity taxonomy before submitting.)

**Remediation**

Publish a security.txt per RFC 9116 with a security contact address.

---


_Generated by KrownHunter. Verify every finding by hand before submitting anywhere — automated first guesses are a starting point, not a conclusion._
