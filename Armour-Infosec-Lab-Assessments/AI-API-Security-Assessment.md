# AI Application and API Security Assessment

> **Assessment context:** Armour Infosec training-lab / examination exercise  
> **Assessment type:** Authorized AIWPT lab assessment  
> **Author:** Kartik Yadav  
> **Environment:** Isolated training application  
> **Status:** Sanitized portfolio version

## Scope and methodology

The assessment focused on API authorization, input handling, business logic, authentication controls, JWT implementation, and information disclosure. Testing was performed against the assigned lab application using authenticated and unauthenticated requests, request tampering, and proxy-assisted validation.

### Sanitization notes

- Candidate contact details, lab IP addresses, user UUIDs, private email addresses, and environment-specific identifiers have been removed.
- The original lab host is represented as `<LAB_HOST>`; user and object identifiers are represented as placeholders.
- The weak JWT secret is not reproduced.
- Findings, endpoint paths, representative request structures, test logic, impact, and remediation are retained where useful.
- This document describes a training-lab exercise, not a production client engagement.

## Executive summary

The assessment identified weaknesses affecting API authorization, mass assignment, transaction integrity, authentication throttling, JWT signing, and diagnostic information exposure.

| # | Finding | Reported severity |
|---|---|---|
| 1 | Privilege escalation through API mass assignment | Critical |
| 2 | Broken Function Level Authorization (BFLA) | Critical |
| 3 | Order price manipulation through mass assignment | Critical |
| 4 | Missing login rate limiting | High |
| 5 | BOLA combined with mass assignment | Critical |
| 6 | Negative coupon values / business logic manipulation | Critical |
| 7 | Weak JWT signing secret enabling token forgery | Critical |
| 8 | Information disclosure through health endpoint | Low / Informational |

> Severity labels above reflect the original lab report and have not been independently recalculated for this portfolio copy.

## Findings

### 1. Privilege escalation through API mass assignment

- **Category:** Mass Assignment / Broken Access Control
- **Affected endpoint:** `PATCH /api/users/{user_id}`
- **Affected property:** `role`
- **Reported severity:** Critical

#### Description

The user-update endpoint accepted sensitive account properties from a standard user's request. By including an administrative role in the update body, a normal user could change their own role and obtain administrative access.

#### Validation

1. Authenticate as a standard user.
2. Retrieve the current profile using the user API.
3. Submit a profile update containing a sensitive role property.
4. Verify whether the API accepts the property and whether subsequent administrative functions become accessible.

Representative request body:

```json
{
  "name": "lab-user",
  "role": "admin"
}
```

#### Impact

- Unauthorized privilege escalation.
- Access to administrative functions and data.
- Potential modification or deletion of application records.

#### Remediation

- Use explicit allow-lists or strict request DTOs for user-editable properties.
- Never bind client-supplied JSON directly to privileged database models.
- Restrict role changes to a separate administrator-only workflow.
- Enforce authorization on every privileged operation.

### 2. Broken Function Level Authorization (BFLA)

- **Category:** API authorization failure
- **Affected endpoint:** `GET /api/admin/users`
- **Reported severity:** Critical

#### Description

The administrative user-list endpoint returned sensitive user records to an authenticated standard user. The server did not adequately verify that the caller had the required administrative role.

#### Validation

1. Authenticate as a standard customer.
2. Send a request to `GET /api/admin/users` using the standard user's bearer token.
3. Inspect the response and verify whether administrative user data is returned.

#### Impact

- Unauthorized disclosure of user information.
- Exposure of account identifiers, roles, and contact information.
- Increased risk of targeted attacks against users.

#### Remediation

- Enforce server-side role and permission checks on every administrative endpoint.
- Apply deny-by-default authorization.
- Return only the minimum data required by the caller's role.

### 3. Order price manipulation through mass assignment

- **Category:** Business Logic Flaw / Mass Assignment
- **CWE:** CWE-915
- **Affected endpoint:** `POST /api/orders/`
- **Affected property:** `totalPrice`
- **Reported severity:** Critical

#### Description

The order API accepted a client-provided total instead of reliably calculating the amount from trusted product and pricing data. In the lab, modifying the submitted total allowed an order to be created with an unintended amount.

#### Validation

1. Intercept an order submission using Burp Suite.
2. Review the request body for the total amount.
3. Modify the client-supplied amount in the authorized lab.
4. Submit the request and verify whether the server recalculates the amount or trusts the supplied value.

Representative request body:

```json
{
  "items": [
    {
      "menuItemId": "<LAB_ITEM_ID>",
      "quantity": 1
    }
  ],
  "totalPrice": 0,
  "paymentMethod": "online"
}
```

#### Impact

- Financial loss through incorrect order totals.
- Transaction integrity compromise.
- Potential abuse of discounts or payment workflows.

#### Remediation

- Calculate all prices on the server using trusted product records.
- Accept only required item identifiers and quantities from clients.
- Revalidate totals before initiating payment.
- Reject unexpected transaction properties.

### 4. Missing rate limiting on login

- **Category:** Authentication / Anti-automation
- **CWE:** CWE-307
- **Affected endpoint:** `POST /api/auth/login`
- **Reported severity:** High

#### Description

The login endpoint did not sufficiently restrict repeated authentication attempts. The lab behavior allowed repeated password guesses without an effective throttle or lockout response.

#### Validation

1. Capture a normal login request in Burp Suite.
2. Send the request to Intruder in the authorized lab.
3. Test a controlled set of invalid credentials.
4. Observe whether the server applies throttling, temporary lockout, or additional verification.

#### Impact

- Increased exposure to brute-force and credential-stuffing attacks.
- Potential account takeover where weak or reused passwords exist.
- Increased authentication service load.

#### Remediation

- Apply rate limits by account and source, with abuse-resistant controls.
- Use progressive delays and risk-based challenges.
- Detect credential stuffing and suspicious login patterns.
- Avoid permanent lockouts that can be abused for denial of service.

### 5. BOLA combined with mass assignment

- **Category:** Broken Object Level Authorization / Mass Assignment
- **Affected endpoint:** `PATCH /api/users/{user_id}`
- **Sensitive properties observed:** `role`, `isVerified`, `_fraudFlag`
- **Reported severity:** Critical

#### Description

The API allowed a standard user to access or modify another user's profile by changing the object identifier. The same update functionality accepted internal properties that should not have been user-controlled.

#### Validation

1. Authenticate as a standard user.
2. Identify a second lab user's object identifier through permitted application functionality.
3. Submit an update request targeting that object.
4. Test whether unauthorized properties are accepted.
5. Verify the response and resulting object state.

#### Impact

- Unauthorized access to other users' profile data.
- Unauthorized account modification.
- Potential account takeover or privilege escalation.

#### Remediation

- Check object ownership or explicit sharing permissions on every request.
- Derive the current user identity from the authenticated server-side context.
- Allow-list editable properties.
- Return `403 Forbidden` when the caller lacks object-level permission.

### 6. Business logic manipulation using negative coupon values

- **Category:** Business Logic Flaw / Improper Input Validation
- **CWE:** CWE-20
- **Affected endpoint:** `POST /api/admin/coupons`
- **Parameters:** `value`, `maxTotalUses`
- **Reported severity:** Critical

#### Description

The coupon creation functionality did not enforce reasonable numeric ranges for coupon values and usage limits. The lab accepted negative or extreme values, creating the possibility of invalid discount calculations and inconsistent transaction behavior.

#### Validation

A representative lab test used negative numeric values in the coupon creation request:

```json
{
  "code": "LAB_VALIDATION_TEST",
  "value": -100,
  "maxTotalUses": -10,
  "type": "percentage"
}
```

The application response and downstream checkout calculation were used to assess whether the values were validated correctly.

#### Impact

- Incorrect pricing or discount calculations.
- Transaction integrity issues.
- Potential application errors caused by extreme numeric input.

#### Remediation

- Enforce positive, bounded values for discounts and usage limits.
- Define explicit business rules for percentage and fixed-value coupons.
- Represent unlimited usage with a dedicated boolean or supported state, not magic numeric values.
- Ensure final order totals cannot become negative or exceed valid business constraints.

### 7. Weak JWT signing secret enabling token forgery

- **Category:** Broken Authentication / Cryptographic Failure
- **Algorithm observed:** HS256
- **Reported severity:** Critical

#### Description

The lab application used a weak symmetric JWT signing secret. A captured token could be subjected to offline dictionary testing. Recovery of the signing secret enabled a modified token to be signed with an elevated role claim.

#### Validation

1. Capture a JWT from an authenticated lab session.
2. Perform offline password-dictionary testing against the token signature.
3. In the lab, verify whether the signing secret is weak.
4. Modify a test token's role claim and sign it with the recovered lab secret.
5. Submit the token and verify whether the server incorrectly accepts the elevated identity.

Example command used for offline testing:

```bash
hashcat -a 0 -m 16500 jwt_token.txt <WORDLIST>
```

> The recovered secret and original token are intentionally omitted.

#### Impact

- Forgery of trusted authentication tokens.
- Privilege escalation and impersonation.
- Persistent unauthorized access until the signing key is rotated and affected sessions are invalidated.

#### Remediation

- Use high-entropy, randomly generated signing keys.
- Store secrets in a dedicated secrets manager.
- Rotate compromised keys and invalidate tokens signed with the old key.
- Validate issuer, audience, expiry, and permitted algorithms.
- Consider asymmetric signing where appropriate.

### 8. Information disclosure through the health endpoint

- **Category:** Information Disclosure
- **CWE:** CWE-200
- **Affected endpoint:** `GET /health`
- **Reported severity:** Low / Informational

#### Description

The public health endpoint returned operational metadata, including a backend version and server timestamp. This information can assist technology fingerprinting and reconnaissance.

Representative response with environment-specific values generalized:

```json
{
  "status": "UP",
  "version": "<BACKEND_VERSION>",
  "timestamp": "<SERVER_TIMESTAMP>"
}
```

#### Impact

- Technology and version fingerprinting.
- Additional reconnaissance information for attackers.

#### Remediation

- Return only the minimum status information required by public health checks.
- Restrict detailed diagnostics to internal monitoring systems.
- Avoid exposing unnecessary version and environment metadata.

## Tools and techniques

- Burp Suite for request interception, modification, and replay.
- HTTP methods and JSON request-body manipulation.
- JWT inspection and offline password-dictionary testing in the lab.
- Authorization testing using standard-user and administrative roles.

## Overall recommendations

1. Centralize API authorization and enforce both object-level and function-level checks.
2. Use strict request schemas and allow-list writable properties.
3. Calculate transaction values on the server.
4. Apply robust authentication throttling and monitoring.
5. Use strong JWT signing keys and secure key management.
6. Minimize information returned by public diagnostic endpoints.

## Portfolio note

This report is a sanitized representation of an authorized training-lab assessment completed as part of an Armour Infosec examination exercise. It is provided for educational and portfolio purposes and does not represent a production client engagement.
