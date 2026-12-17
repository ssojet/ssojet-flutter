/// Shows SSOJet's sign-in page to the user and returns where it redirected.
///
/// The default, `SystemBrowser`, uses ASWebAuthenticationSession on iOS and
/// an Auth Tab / Custom Tab on Android. A replacement must also use the
/// system browser: never an embedded WebView, which can read the user's
/// password (RFC 8252 §8.12).
abstract interface class AuthBrowser {
  /// Opens [url] and completes with the full URL SSOJet redirected to, or
  /// null when the user closed the browser.
  ///
  /// [redirectUri] is the configured redirect URI; the browser session must
  /// end only on a URL that starts with it.
  Future<String?> authenticate(
    String url, {
    required String redirectUri,
    required bool ephemeral,
  });
}

/// Delivers redirect URLs that reach the app outside `signIn()`: the link the
/// app was launched with, and links that arrive while it runs.
///
/// Wire this to your deep-link package (for example `app_links`) so a
/// sign-in can finish after Android stopped the app while the browser was
/// open. See the README.
abstract interface class RedirectLinks {
  /// The link that launched the app, if any.
  Future<String?> initialLink();

  /// Links that arrive while the app runs.
  Stream<String> get links;
}
