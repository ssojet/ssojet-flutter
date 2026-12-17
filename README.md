# ssojet_flutter

**Add enterprise SSO login to a Flutter app on iOS and Android.**
OAuth 2.0 with PKCE in the system browser, ID tokens verified on the device,
tokens in the iOS Keychain and Android Keystore.

[![pub](https://img.shields.io/pub/v/ssojet_flutter)](https://pub.dev/packages/ssojet_flutter)
[![CI](https://github.com/ssojet/ssojet-flutter/actions/workflows/ci.yml/badge.svg)](https://github.com/ssojet/ssojet-flutter/actions/workflows/ci.yml)
[![MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)

## How it works

The app is a public OAuth client, as [RFC 8252](https://www.rfc-editor.org/rfc/rfc8252)
("OAuth 2.0 for Native Apps") describes. There is no backend in between and no
client secret in the app.

```
App ── signIn() ──▶ system browser ──▶ SSOJet (SAML, OIDC, Okta, Entra ID, ...)
    ◀── com.example.app://callback?code=...&state=... ──
App ── code + PKCE verifier ──▶ SSOJet /oauth2/token ──▶ access, refresh and ID tokens
    verifies the ID token (RS256, iss, aud, exp, nonce), stores tokens in the Keychain/Keystore
```

- **System browser only**: `ASWebAuthenticationSession` on iOS, an Auth Tab or
  Custom Tab on Android, through
  [`flutter_web_auth_2`](https://pub.dev/packages/flutter_web_auth_2).
  Never an embedded WebView.
- **PKCE (S256), `state` and `nonce`** are fresh 256-bit values from the
  platform CSPRNG for every sign-in.
- **The ID token is verified on the device** against SSOJet's published keys,
  in pure Dart (RS256 only).
- **Tokens live in secure storage only**, through
  [`flutter_secure_storage`](https://pub.dev/packages/flutter_secure_storage).
  There is no `shared_preferences` or file fallback.
- **Access tokens refresh automatically**, one refresh at a time, with
  refresh-token rotation.

The API mirrors [`@ssojet/react-native`](https://github.com/ssojet/ssojet-react-native):
`signIn`, `signOut`, `getAccessToken`, the user from the ID token, and
`SignedIn` / `SignedOut`.

## Requirements

- Flutter 3.47 or later, Dart 3.13 or later.
- iOS 13+ and Android 7+ (API 24, what `flutter_secure_storage` needs).
- iOS and Android only. On web and desktop, `flutter_web_auth_2` would sign in
  through a WebView or a local server and there is no Keychain/Keystore, so
  this package refuses (`unsupportedPlatform`, `storageUnavailable`).
- Developed and tested with Flutter 3.50.3.

## Configure SSOJet

In the SSOJet dashboard:

1. Create an application and choose **Native** as the type.
2. Set its token endpoint authentication method to **none** (a public client).
   Without it, SSOJet treats the app as confidential and refuses to refresh
   tokens without a client secret, which a mobile app must never contain.
3. Add your redirect URI as an allowed callback URL, exactly as the app will
   send it, for example `com.example.myapp://callback`.
4. Copy the domain (e.g. `acme.auth.ssojet.com`) and the client ID.

Use a reverse-domain scheme you own (`com.example.myapp`), not a short word
like `myapp`, so another app is unlikely to register the same one
([RFC 8252 §7.1](https://www.rfc-editor.org/rfc/rfc8252#section-7.1)). PKCE
protects the code even if one does.

## Install

```bash
flutter pub add ssojet_flutter
```

### Android

Add the callback activity of `flutter_web_auth_2` to
`android/app/src/main/AndroidManifest.xml`, inside `<application>`, with your
scheme:

```xml
<activity
  android:name="com.linusu.flutter_web_auth_2.CallbackActivity"
  android:exported="true"
  android:taskAffinity="">
  <intent-filter android:label="flutter_web_auth_2">
    <action android:name="android.intent.action.VIEW" />
    <category android:name="android.intent.category.DEFAULT" />
    <category android:name="android.intent.category.BROWSABLE" />
    <data android:scheme="com.example.myapp" />
  </intent-filter>
</activity>
```

Set `minSdk` to at least 24 in `android/app/build.gradle(.kts)`.

Keep the tokens out of Android backups. They are encrypted with a Keystore
key that is never backed up, so a restored copy cannot be decrypted anyway, but
it is cleaner to exclude them. In `AndroidManifest.xml` set
`android:allowBackup="false"` on `<application>`, or exclude
`flutter_secure_storage`'s shared preferences in your backup rules.

### iOS

Nothing to add for a custom scheme: `ASWebAuthenticationSession` receives the
redirect itself.

## Quick start

```dart
import 'package:flutter/material.dart';
import 'package:ssojet_flutter/ssojet_flutter.dart';

void main() {
  runApp(
    const SSOJetProvider(
      options: SSOJetOptions(
        domain: 'acme.auth.ssojet.com',
        clientId: 'YOUR_CLIENT_ID',
        redirectUri: 'com.example.myapp://callback',
      ),
      child: MaterialApp(home: Home()),
    ),
  );
}

class Home extends StatelessWidget {
  const Home({super.key});

  @override
  Widget build(BuildContext context) {
    final auth = SSOJetProvider.of(context); // rebuilds when the session changes
    if (!auth.isLoaded) return const Center(child: CircularProgressIndicator());

    return Column(
      children: [
        SignedOut(
          child: FilledButton(onPressed: auth.signIn, child: const Text('Sign in')),
        ),
        SignedIn(
          child: Column(
            children: [
              Text('Hello ${auth.user?.name ?? auth.user?.email}'),
              OutlinedButton(onPressed: auth.signOut, child: const Text('Sign out')),
            ],
          ),
        ),
      ],
    );
  }
}
```

Call your API with a fresh access token:

```dart
final token = await SSOJetProvider.of(context, listen: false).getAccessToken();
if (token != null) {
  await http.get(uri, headers: {'Authorization': 'Bearer $token'});
}
```

Handle the result of a sign-in:

```dart
try {
  final result = await auth.signIn();
  switch (result) {
    case SignInSuccess(:final user):
      print('Signed in as ${user.sub}');
    case SignInCancelled():
      return; // the user closed the browser
  }
} on SSOJetException catch (e) {
  showMessage(e.code.value); // see Errors below
}
```

## Sign a user in through one customer's identity provider

```dart
auth.signIn(connectionId: 'conn_123');      // straight to one connection
auth.signIn(loginHint: 'jane@acme.com');    // route by email domain
auth.signIn(prompt: 'login');               // ask for credentials even if SSOJet has a session
```

## API

### `SSOJetOptions`

| Field | Default | |
|---|---|---|
| `domain` | required | Your SSOJet domain, e.g. `acme.auth.ssojet.com`. https only. |
| `clientId` | required | The Native application's client ID. |
| `redirectUri` | required | Registered callback URL, e.g. `com.example.myapp://callback`. Compared exactly with where the browser returns. No query or fragment. |
| `scope` | `openid profile email offline_access` | Must include `openid`. `offline_access` is what gets a refresh token. |
| `issuer` | `https://<domain>/` | Only for the `/v1/` endpoints (`https://<domain>/v1/`) or a custom token issuer. |
| `authorizationParams` | `{}` | Extra parameters for every sign-in (e.g. `ui_locales`). Cannot override `state`, `nonce`, PKCE or the redirect. |
| `postLogoutRedirectUri` | `redirectUri` | Used once SSOJet supports federated sign-out (see [Signing out](#signing-out)). |
| `clockTolerance` | 60 s | Allowed clock skew when checking token times. |
| `refreshLeeway` | 60 s | Refresh this long before the access token expires. |
| `timeout` | 15 s | Timeout for each request to SSOJet. |

### `SSOJetClient`

`SSOJetClient(options, {store, browser, links, httpClient, clock})` is a
`ChangeNotifier`. Create one per app, or let `SSOJetProvider(options: ...)`
create it.

| Member | |
|---|---|
| `state` | `SSOJetState`: `isLoaded`, `isSignedIn`, `user`, `error`. Also `isLoaded`, `isSignedIn`, `user` directly. |
| `initialize()` | Reads the stored session (no network) and finishes an interrupted sign-in. Idempotent; every method calls it. |
| `signIn({connectionId, loginHint, prompt, params, ephemeralSession})` | Opens the system browser. Completes with `SignInSuccess(user)` or `SignInCancelled()`; throws `SSOJetException`. `ephemeralSession: true` asks iOS for a private session that shares no cookies with Safari. |
| `getAccessToken({forceRefresh})` | A valid access token, refreshed first when it expires within `refreshLeeway`; `null` when signed out or the session has ended. Concurrent calls share one refresh. Throws `networkError` / `refreshFailed` on a transient failure (the user stays signed in). |
| `signOut({federated})` | Deletes every stored token. See [Signing out](#signing-out). |
| `handleRedirectUrl(url)` | Finishes a sign-in from a redirect your app received another way. |

`SSOJetUser` has `sub`, `email`, `name` and `claims` (every ID token claim
about the user, never a token).

### Widgets

| | |
|---|---|
| `SSOJetProvider(client: ... \| options: ..., child: ...)` | An `InheritedNotifier` over the client. With `options` it creates the client and disposes it with the provider; with `client` you own it. Calls `initialize()`. |
| `SSOJetProvider.of(context, {listen = true})` | The client; the widget rebuilds when the session changes. `maybeOf` returns null without a provider; `of` throws `missingProvider`. |
| `context.ssojet`, `context.ssojetUser` | Shortcuts for the above. |
| `SignedIn(child:, fallback:)`, `SignedOut(child:, fallback:)` | Build `child` only once the session is known to be signed in, or signed out. Neither shows `child` while loading. |
| `SSOJetBuilder(builder: (context, client, state) => ...)` | Builds with the current state. |

## Signing out

`signOut()` deletes the access, refresh and ID tokens from the device first,
always, then:

- revokes the refresh token, if SSOJet's discovery document advertises a
  `revocation_endpoint`;
- ends the SSOJet browser session in the system browser, if it advertises an
  `end_session_endpoint` (skip with `signOut(federated: false)`).

Both are read from discovery at run time, so they start working without an app
update once SSOJet publishes them. Until then sign-out is local: the refresh
token stays valid on the server until it expires, and SSOJet's own session
cookie in the system browser remains, so the next `signIn()` may complete
without a password. If the user must re-enter credentials, use
`signIn(prompt: 'login')`, or on iOS `signIn(ephemeralSession: true)`.

## App restarts and interrupted sign-ins

- The session is restored from the Keychain/Keystore on launch with no network
  request. The ID token's signature was checked when it was stored; on launch
  only its issuer and audience are checked against the current configuration.
- If the Keystore cannot be read (for example after an Android lock-screen
  change invalidates the key), the stored session is deleted and the user is
  signed out, with `state.error.code == SSOJetErrorCode.storageUnavailable`.
- Android may stop the app while the browser is open. The pending sign-in
  (`state`, `nonce`, PKCE verifier) is kept in secure storage for ten minutes,
  so the sign-in can still finish if the redirect reaches the app. Pass a
  `RedirectLinks` built on your deep-link package, or call
  `handleRedirectUrl(url)` from your router:

  ```dart
  // With app_links.
  class AppLinksRedirects implements RedirectLinks {
    final _links = AppLinks();
    @override
    Future<String?> initialLink() async => (await _links.getInitialLink())?.toString();
    @override
    Stream<String> get links => _links.uriLinkStream.map((u) => u.toString());
  }

  final client = SSOJetClient(options, links: AppLinksRedirects());
  ```

  Links that are not exactly the redirect URI are ignored and never consume a
  pending sign-in.

  **Limitation:** with the manifest above, the redirect goes to
  `flutter_web_auth_2`'s `CallbackActivity`, which drops it if the app's
  process was restarted while the browser was open, so no link source sees
  it. The user then sees the signed-out screen and taps "Sign in" again; the
  abandoned request expires. Recovering that case needs the redirect routed to
  an activity of your own, which is a change to how `flutter_web_auth_2`
  works and has to be tested on devices.

## Errors

Everything throws `SSOJetException`, with a `code` (`SSOJetErrorCode`, whose
`value` is the snake_case name every SSOJet SDK uses), and `oauthError` /
`status` when SSOJet sent them. Messages never contain tokens.

| `code` | Meaning |
|---|---|
| `invalidConfig` | An option is unusable (missing `clientId`, an `http` domain, a redirect URI with a query, a reserved parameter). |
| `storageUnavailable` | The Keychain/Keystore cannot be used. The package never falls back to anything else. |
| `networkError` | A request to SSOJet did not complete. |
| `discoveryFailed` | SSOJet's OpenID configuration was missing, for another issuer, or not https. |
| `loginInProgress` | `signIn()` was called while a sign-in was open. |
| `loginFailed` | SSOJet returned an error (`oauthError`, e.g. `access_denied`), the redirect was malformed, or the browser could not open. |
| `stateMismatch` | The response does not belong to the request the app made. Nothing was exchanged. |
| `redirectMismatch` | The browser returned somewhere other than `redirectUri`. |
| `tokenExchangeFailed` | SSOJet refused the authorization code. |
| `invalidIdToken` | The ID token failed verification. Nothing was stored. |
| `refreshFailed` | A refresh failed for a reason other than an ended session. The user stays signed in. |
| `sessionExpired` | The refresh token was refused. The user has been signed out (also reported through `state.error`). |
| `missingProvider` | `SSOJetProvider.of` found no provider. |
| `unsupportedPlatform` | Not iOS or Android. |

## Troubleshooting

| Symptom | Cause |
|---|---|
| The browser does not return to the app on Android | The `CallbackActivity` is missing from `AndroidManifest.xml`, or its scheme differs from the redirect URI's. |
| SSOJet shows "invalid redirect_uri" | `redirectUri` differs from the callback URL registered in SSOJet. They must match character for character. |
| `tokenExchangeFailed` with `invalid_client` | The SSOJet application is not a public (Native) client. |
| `refreshFailed` with `oauthError: invalid_client` | The application's token endpoint authentication method is not **none**. |
| `storageUnavailable` on a simulator, web or desktop | Secure storage is unavailable there. This package targets iOS and Android devices. |
| Signed straight back in after signing out | SSOJet's browser session is still alive. See [Signing out](#signing-out). |

## Universal links / App Links

`redirectUri` may be an `https` URL that the app claims through iOS Universal
Links or Android App Links. The package passes its host and path to
`ASWebAuthenticationSession` (iOS 17.4+). Custom schemes are the tested path;
test https redirects on real devices before relying on them.

## Testing your app

`SSOJetClient` takes a `SecureStore`, an `AuthBrowser`, an `http.Client` and a
clock, so you can run it against fakes in `flutter test` without a device.

## Example

[`example/`](./example) is a minimal app using every part of the API.

## Security

How each threat is handled is in [SECURITY.md](./SECURITY.md). Please report
security issues privately, as described there.

## License

[MIT](./LICENSE) © SSOJet
