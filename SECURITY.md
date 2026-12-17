# Security Policy

## Supported versions

Only the latest released version of `ssojet_flutter` receives security fixes.

## Reporting a vulnerability

Please do not open a public issue for a security problem.

Use GitHub private vulnerability reporting:
<https://github.com/ssojet/ssojet-flutter/security/advisories/new>

Include what you found, how to reproduce it, and the affected version. We aim to
acknowledge a report within 3 business days and will keep you updated until it is fixed.

## Scope

This package signs users in on a phone, so reports about any of these are especially welcome:

- a way to complete a sign-in with a `state`, `nonce` or PKCE verifier the app did not create;
- an ID token accepted with a bad signature, another issuer or audience, an expired time, or an algorithm other than RS256;
- a token written anywhere but the iOS Keychain / Android Keystore, or left behind after `signOut()`;
- a redirect accepted from a URL that is not exactly the configured `redirectUri`;
- a request carrying a token sent to anything but SSOJet over https;
- a sign-in shown in an embedded WebView.

Issues in the SSOJet service itself (the authorization server) belong with SSOJet support, not here.

## How the package is built to be safe

| Threat | Defence |
|---|---|
| Stolen authorization code (another app registers the same URL scheme) | PKCE with S256 on every sign-in (RFC 7636); a fresh 256-bit verifier from `Random.secure()` each time; `plain` is never sent. |
| Login CSRF / injected response | A fresh 256-bit `state`, compared in constant time before anything else in the response is read. Repeated parameters are refused. |
| ID token replay | A fresh `nonce` per sign-in, required in the ID token. |
| Forged ID token | RS256 signature checked against SSOJet's JWKS; `alg: none`, HMAC and every other algorithm refused before any key is fetched; `crit` headers refused; `iss`, `aud`, `azp`, `exp`, `iat`, `nbf`, `sub` checked (OIDC Core §3.1.3.7) with a 60 s leeway. Keys under 2048 bits refused. The RSA check builds the full PKCS#1 v1.5 encoding and compares it byte for byte (RFC 8017 §8.2.2), so Bleichenbacher-style forgeries do not parse. An unknown `kid` triggers at most one JWKS download per 30 s. |
| Mix-up (another issuer answers) | Discovery must declare exactly the configured issuer; an `iss` response parameter (RFC 9207) must match. |
| Embedded browser credential theft | The system browser only (ASWebAuthenticationSession, Auth Tab / Custom Tabs). On web and desktop, where `flutter_web_auth_2` would use a WebView or a local server, the package refuses to sign in (RFC 8252 §8.12). |
| Token theft from device storage | Keychain / Keystore via `flutter_secure_storage`; on iOS `first_unlock_this_device` (no iCloud sync, no restore to another device). No plaintext fallback: if secure storage is unavailable, sign-in fails. The PKCE verifier of a sign-in in progress is kept there too. |
| Refresh token reuse | Rotation: the newest refresh token is written first; one refresh at a time; a refused refresh token ends the session and deletes everything. A refreshed ID token must be for the same `sub`. |
| Downgrade to http | Every endpoint must be https, checked at discovery and again before each request. HTTP redirects are not followed. |
| Leaking tokens to logs | The package never logs; error messages and `toString()` never contain tokens, codes or verifiers. |
