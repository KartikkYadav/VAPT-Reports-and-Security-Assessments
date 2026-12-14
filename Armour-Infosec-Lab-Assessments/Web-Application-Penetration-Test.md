# Web Application Penetration Test

> **Assessment context:** Armour Infosec training-lab / examination exercise  
> **Assessment type:** Authorized web application lab assessment  
> **Author:** Kartik Yadav  
> **Environment:** Isolated training application  
> **Status:** Sanitized portfolio version

## Scope and methodology

The assessment covered common web application security weaknesses involving client-side input handling, access control, session management, server configuration, authentication, file uploads, and server-side request handling.

Testing included manual request manipulation, browser-based validation, and Burp Suite request interception and replay.

### Sanitization notes

- The original lab IP address, personal contact details, user identifiers, session cookies, and environment-specific data have been removed.
- The target host is represented as `<LAB_HOST>`; user identifiers and session values are placeholders.
- External demonstration links are replaced with `https://example.test`.
- Reverse-shell callback details, credentials, database secrets, and extracted data are not reproduced.
- The technical findings and lab validation approach are retained.
- This is a training-lab report, not a production client engagement.

## Executive summary

The assessment identified issues in cross-site scripting, object-level authorization, stored HTML handling, session invalidation, directory listing, redirection, SQL injection, file upload handling, authentication controls, and server-side file retrieval.

| # | Finding | Reported severity |
|---|---|---|
| 1 | Reflected XSS in opportunity search | High |
| 2 | IDOR in user profile access | High |
| 3 | Stored HTML injection in program content | Medium / High |
| 4 | Insufficient session expiration / session reuse | Medium |
| 5 | Directory listing enabled | Medium |
| 6 | Open redirection through return URL | Not specified |
| 7 | Reflected XSS filter bypass in mailbox search | High |
| 8 | Time-based blind SQL injection | Critical |
| 9 | Unrestricted file upload leading to RCE | Critical |
| 10 | Weak credentials and missing login rate limiting | High |
| 11 | Reflected HTML injection | Medium |
| 12 | SSRF-style server-side file retrieval / local file disclosure | High / Critical |

> Severity labels reflect the original lab report. They have not been independently recalculated. The original report's SSRF classification is retained as written; the observed `file://` local-file read behavior should be distinguished from conventional HTTP-based SSRF during any future retest.

## Findings

### 1. Reflected Cross-Site Scripting (XSS)

- **Affected functionality:** Opportunity Discovery search
- **Parameter:** Search input
- **Reported severity:** High (CVSS 7.5 in the original report)

#### Description

User-controlled search input was reflected into the response without adequate context-aware output encoding. A crafted input caused JavaScript to execute in the browser context.

#### Lab validation

Representative proof-of-concept payload:

```html
"><img src=x onerror=alert(1)>
```

1. Authenticate to the lab application.
2. Navigate to the Opportunity Discovery search page.
3. Submit the test payload through the search field.
4. Verify whether the browser executes the injected event handler.

#### Impact

- Script execution in a victim's browser context.
- Potential session abuse or unauthorized actions, depending on cookie protections and application behavior.
- Phishing and content manipulation.

#### Remediation

- Apply context-aware output encoding.
- Use a vetted HTML sanitizer only where rich HTML is intentionally supported.
- Deploy a restrictive Content Security Policy.
- Set session cookies with `HttpOnly`, `Secure`, and appropriate `SameSite` attributes.

### 2. Insecure Direct Object Reference (IDOR)

- **Affected endpoint:** `GET /userprofile.php`
- **Parameter:** `username`
- **Reported severity:** High

#### Description

The profile page used a user-controlled username parameter to select a profile without sufficiently verifying whether the authenticated user was authorized to access that record.

#### Lab validation

1. Authenticate as a standard lab user.
2. Open the current user's profile.
3. Change the username parameter to another known lab account.
4. Verify whether the application returns another user's private profile information.

Example structure:

```text
<LAB_HOST>/userprofile.php?username=<OTHER_LAB_USER>
```

#### Impact

- Unauthorized disclosure of profile information.
- User enumeration and data harvesting.
- Privacy impact.

#### Remediation

- Enforce object-level authorization on the server for every profile request.
- Derive the current identity from the authenticated session.
- Do not rely on untrusted URL parameters as proof of authorization.
- Use indirect object references where appropriate, alongside authorization checks.

### 3. Stored HTML Injection

- **Affected functionality:** Program creation dashboard
- **Input fields:** Scope and Overview
- **Reported severity:** Medium / High, depending on exploitability

#### Description

The application stored user-supplied HTML from program content fields and rendered it on a public-facing program page. A supplied anchor element was rendered as an active link.

#### Lab validation

Representative payload:

```html
<a href="https://example.test">Program information</a>
```

1. Open the program creation or editing page.
2. Submit the payload in the Scope or Overview field.
3. Save the program.
4. View the resulting public program page.
5. Verify whether the HTML is rendered as an active element.

#### Impact

- Content spoofing and defacement.
- Malicious links presented under a trusted application origin.
- Potential escalation to stored XSS if executable markup or event handlers are accepted.

#### Remediation

- Sanitize allowed rich HTML using a maintained allow-list sanitizer.
- Encode content when HTML rendering is not required.
- Restrict permitted tags, attributes, and URL schemes.
- Apply a suitable Content Security Policy.

### 4. Insufficient Session Expiration / Session Reuse

- **Affected endpoints:** `/logout.php`, authenticated application pages
- **Cookie:** `PHPSESSID`
- **Reported severity:** Medium

#### Description

The logout flow removed the session cookie from the browser, but the previously issued session identifier remained usable on the server. Replaying the old lab session identifier continued to provide access to an authenticated page.

#### Lab validation

1. Log in and capture the session cookie in Burp Suite.
2. Log out.
3. Capture the logout response and observe the cookie deletion instruction.
4. Replay an authenticated request using the old session identifier in the lab.
5. Verify whether the server still accepts the old session.

#### Impact

- Continued account access after logout if a session identifier has been exposed.
- Reduced effectiveness of logout as a security control.
- Increased impact when combined with session theft vulnerabilities.

#### Remediation

- Invalidate and destroy the server-side session during logout.
- Rotate session identifiers after authentication and privilege changes.
- Enforce idle and absolute session timeouts.
- Ensure previously issued session identifiers cannot be reused.

### 5. Directory Listing Enabled

- **Affected path:** `/customer/uploads/`
- **Reported severity:** Medium

#### Description

The web server generated a directory index for the uploads directory when no index file was present. This exposed filenames and potentially user-uploaded files.

#### Lab validation

1. Browse directly to the uploads directory.
2. Verify whether the server displays an index of files instead of denying directory access.
3. Review whether files are accessible without authorization.

#### Impact

- Disclosure of uploaded files and filenames.
- Easier discovery of exposed or sensitive content.
- Potential assistance to other file-upload weaknesses.

#### Remediation

- Disable directory indexing in the web server configuration.
- Store uploaded files outside the public web root where possible.
- Serve files through an authorization-aware download handler.
- Apply access controls to sensitive uploads.

### 6. Open Redirection

- **Affected functionality:** Profile page return navigation
- **Parameter:** `returnUrl`

#### Description

The application used a user-controlled return URL to determine the destination of a navigation action. The value was not restricted to trusted destinations, allowing redirection to an external site.

#### Lab validation

1. Open the profile page with a normal internal return destination.
2. Modify the return URL to an external test destination such as `https://example.test`.
3. Trigger the relevant Back/navigation action.
4. Verify whether the browser is redirected outside the application.

#### Impact

- Phishing using a trusted application's URL.
- Abuse of trusted links to send users to attacker-controlled destinations.

#### Remediation

- Prefer server-side route identifiers over arbitrary URLs.
- Allow only relative paths or explicitly approved destinations.
- Validate and normalize redirect targets before use.

### 7. Reflected XSS through mailbox search filter bypass

- **Affected endpoint:** `GET /mail/index.php`
- **Parameter:** `search`
- **Reported severity:** High

#### Description

A basic blacklist blocked a script tag but did not prevent alternative HTML elements and event handlers from executing. The lab test demonstrated that blacklist-based filtering was insufficient.

#### Lab validation

Representative payload:

```html
<svg onload=alert(1)>
```

1. Open the mailbox search page.
2. Submit the payload in the search field.
3. Verify whether the browser executes the event handler.

#### Impact

- Reflected script execution.
- Potential session abuse and phishing, depending on browser and cookie protections.
- Filter bypass through alternative HTML syntax.

#### Remediation

- Do not rely on blacklist filtering.
- Apply context-aware output encoding.
- Sanitize HTML with a strict allow-list if HTML input is required.
- Use CSP as defense in depth.

### 8. Time-Based Blind SQL Injection

- **Affected endpoint:** `GET /userprofile.php`
- **Parameter:** `username`
- **Reported severity:** Critical

#### Description

The username parameter was incorporated into a database query without adequate parameterization. Conditional time-delay behavior was observed during lab testing, indicating that injected SQL expressions were being evaluated.

#### Lab validation

A controlled time-delay test was used in the authorized lab:

```sql
' AND SLEEP(5)-- -
```

A conditional test was also used to compare true and false conditions:

```sql
' AND IF(1=1,SLEEP(5),0)-- -
```

1. Record the normal response time for a baseline request.
2. Submit a controlled time-delay test in the lab.
3. Compare response times across baseline and test requests.
4. Repeat with a false condition to validate the timing difference.

#### Impact

- Potential inference of database information.
- Possible access to sensitive records depending on database permissions and query context.
- Risk of database resource exhaustion through abusive queries.

#### Remediation

- Use parameterized queries or prepared statements.
- Avoid constructing SQL statements through string concatenation.
- Apply least privilege to database accounts.
- Add server-side input validation as a secondary control.

### 9. Unrestricted File Upload leading to Remote Code Execution

- **Affected functionality:** Profile picture upload
- **Affected path:** Customer uploads directory
- **Reported severity:** Critical (CVSS 10.0 in the original report)

#### Description

The upload control relied on insufficient file validation. The lab server treated an uploaded script file with an alternate PHP extension as executable. The report documented command execution and subsequent access to sensitive application files and database content.

#### Lab validation summary

1. Review the permitted file types and server-side upload validation.
2. Test extension and content-type validation using a harmless controlled file in the lab.
3. Verify whether uploaded content is stored in an executable web-accessible directory.
4. Confirm execution behavior only within the authorized lab environment.

The original exercise also documented post-exploitation impact. Operational callback details, credentials, database contents, and data-extraction commands are intentionally excluded from this public portfolio copy.

#### Impact

- Server-side code execution.
- Potential compromise of application configuration and database credentials.
- Potential access to application data and other server resources.

#### Remediation

- Validate file content using MIME type and file signatures, not extension alone.
- Generate server-side filenames and store uploads outside the web root.
- Disable script execution in upload directories.
- Apply strict file size and type allow-lists.
- Run the application with least privilege and restrict filesystem access.

### 10. Weak credentials and missing login rate limiting

- **Affected functionality:** Application login panel
- **Reported severity:** High

#### Description

The lab report documented weak/default administrative credentials alongside insufficient throttling of repeated login attempts. These weaknesses could be combined to make account compromise easier.

#### Lab validation

1. Review the login response behavior for repeated invalid attempts.
2. Test a controlled set of lab credentials.
3. Verify whether the application applies rate limits, progressive delays, or temporary lockouts.
4. Confirm the use of weak credentials only within the assigned lab.

#### Impact

- Increased risk of administrative account takeover.
- Credential stuffing and brute-force exposure.
- Potential abuse of authentication resources.

#### Remediation

- Enforce unique, strong administrative passwords.
- Apply rate limits and progressive delays.
- Monitor repeated failures and suspicious login patterns.
- Use MFA for privileged accounts.

### 11. Reflected HTML Injection

- **Affected endpoint:** `/mail/index.php`
- **Parameter:** `search`
- **Reported severity:** Medium

#### Description

The search parameter was reflected into the page as active HTML rather than being safely encoded as text. A simple heading element changed the rendered page content.

#### Lab validation

Representative payload:

```html
<h1>HTML Injection Test</h1>
```

1. Open the mailbox search page.
2. Submit the payload through the search field.
3. Verify whether the browser renders the injected element.

#### Impact

- Page content manipulation.
- Defacement and content spoofing.
- Potential phishing if more powerful HTML elements are accepted.

#### Remediation

- HTML-encode untrusted values before rendering.
- Use safe templating APIs and avoid unsafe HTML insertion.
- Sanitize only where rich HTML is an explicit requirement.

### 12. SSRF-style server-side file retrieval / local file disclosure

- **Affected functionality:** Leaderboard image loading
- **Reported classification:** SSRF
- **Reported severity:** High / Critical

#### Description

The image-loading functionality processed a user-controlled file path or URL on the server. The lab report documented that a local file URI could be used to retrieve the contents of a server-side file.

#### Lab validation

The original lab test used a local file reference:

```text
file:///etc/passwd
```

1. Inspect the image-loading request and identify the user-controlled source parameter.
2. In the authorized lab, replace the expected image source with a local file reference.
3. Inspect the server response to determine whether local file contents are returned.

#### Impact

- Disclosure of local server files.
- Potential exposure of configuration and environment information.
- Possible internal network access if the same functionality supports arbitrary network requests.

#### Remediation

- Allow-list trusted image hosts and permitted protocols.
- Block local file and other unnecessary URI schemes.
- Resolve and validate destinations server-side.
- Restrict outbound network access from the application.
- Separate local file access from remote URL fetching.

> **Classification note:** The observed `file://` behavior directly demonstrates local file disclosure through server-side file handling. Conventional SSRF generally involves causing the server to make requests to another network resource. Confirm the exact request behavior before describing this as network SSRF in a formal retest.

## Tools and techniques

- Burp Suite Proxy and Repeater for request interception and replay.
- Browser-based manual testing.
- HTTP parameter manipulation.
- Controlled XSS and HTML injection test payloads.
- Time-based SQL injection validation.
- Session cookie capture and replay in the lab.
- File upload validation and server-side behavior testing.

## Overall recommendations

1. Enforce server-side authorization for every object and privileged function.
2. Encode untrusted output and sanitize intentionally supported HTML.
3. Invalidate sessions on logout and enforce secure session lifecycles.
4. Disable directory indexing and isolate uploaded files from executable paths.
5. Parameterize database queries.
6. Validate uploaded files using content inspection and safe storage.
7. Harden authentication with strong credentials, MFA, and rate limiting.
8. Restrict server-side URL and file access to explicitly required resources.

## Portfolio note

This report is a sanitized representation of an authorized training-lab assessment completed as part of an Armour Infosec examination exercise. It is provided for educational and portfolio purposes and does not represent a production client engagement.
