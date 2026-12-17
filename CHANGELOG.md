# Changelog

## 0.1.0 (unreleased)

### Features

* `ssojet_flutter`: SSOJet sign-in for Flutter apps on iOS and Android. Authorization code flow with PKCE in the system browser (`flutter_web_auth_2`), ID token verified on the device in pure Dart (RS256 only), tokens in the Keychain/Keystore (`flutter_secure_storage`), automatic refresh with rotation and a single refresh in flight. Interrupted sign-ins can finish from a redirect link. `SSOJetClient` (a `ChangeNotifier`), `SSOJetProvider`, `SignedIn`, `SignedOut`, `SSOJetBuilder`.
