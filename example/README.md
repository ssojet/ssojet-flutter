# ssojet_flutter example

A minimal app that signs in with SSOJet: sign in (optionally to one
connection), show the user, get an access token, sign out.

Only `lib/` and `pubspec.yaml` are checked in. Generate the platform folders
once, then add the redirect scheme as the main README describes:

```bash
cd example
flutter create --platforms=ios,android --org com.example --project-name ssojet_flutter_example .
```

- `android/app/src/main/AndroidManifest.xml`: add the
  `com.linusu.flutter_web_auth_2.CallbackActivity` with
  `android:scheme="com.example.ssojetflutter"`.
- iOS needs nothing for a custom scheme with ASWebAuthenticationSession.

Run it against your SSOJet application (a **Native** app with token endpoint
authentication method **none**, callback URL `com.example.ssojetflutter://callback`):

```bash
flutter run --dart-define=SSOJET_DOMAIN=acme.auth.ssojet.com --dart-define=SSOJET_CLIENT_ID=YOUR_CLIENT_ID
```
