/// Why an SSOJet operation failed.
enum SSOJetErrorCode {
  /// An option is unusable (a missing `clientId`, an `http` domain, a redirect
  /// URI with a query, a reserved parameter).
  invalidConfig('invalid_config'),

  /// The Keychain / Keystore cannot be used. Tokens are never kept anywhere
  /// else.
  storageUnavailable('storage_unavailable'),

  /// A request to SSOJet did not complete (offline, timeout, DNS).
  networkError('network_error'),

  /// SSOJet's OpenID configuration was missing, malformed, not https or for
  /// another issuer.
  discoveryFailed('discovery_failed'),

  /// `signIn()` was called while another sign-in was still open.
  loginInProgress('login_in_progress'),

  /// SSOJet redirected back with an OAuth error (see
  /// [SSOJetException.oauthError]), or the redirect was malformed.
  loginFailed('login_failed'),

  /// The redirect's `state` is not the one this app sent. Possible CSRF;
  /// nothing was exchanged.
  stateMismatch('state_mismatch'),

  /// The browser returned to a URL other than the configured redirect URI.
  redirectMismatch('redirect_mismatch'),

  /// The token endpoint refused the authorization code.
  tokenExchangeFailed('token_exchange_failed'),

  /// The ID token failed verification (signature, `iss`, `aud`, `exp`,
  /// `nonce`, algorithm). Nothing was stored.
  invalidIdToken('invalid_id_token'),

  /// Refreshing the access token failed for a reason other than an ended
  /// session. The user stays signed in.
  refreshFailed('refresh_failed'),

  /// The refresh token was refused (expired, revoked or already used). The
  /// user has been signed out.
  sessionExpired('session_expired'),

  /// `SSOJetProvider.of` was called with no `SSOJetProvider` above it.
  missingProvider('missing_provider'),

  /// This platform has no system-browser sign-in or secure storage that the
  /// package accepts (anything other than iOS and Android).
  unsupportedPlatform('unsupported_platform');

  const SSOJetErrorCode(this.value);

  /// The snake_case name every SSOJet SDK uses for this code.
  final String value;
}

/// The one exception type this package throws.
///
/// Messages never contain a token, code, verifier or other secret.
class SSOJetException implements Exception {
  /// Creates an exception.
  const SSOJetException(
    this.code,
    this.message, {
    this.oauthError,
    this.status,
    this.cause,
  });

  /// What went wrong.
  final SSOJetErrorCode code;

  /// A human-readable explanation, safe to log.
  final String message;

  /// The OAuth `error` value from SSOJet, when it sent one (for example
  /// `access_denied` or `invalid_grant`).
  final String? oauthError;

  /// The HTTP status, when the error came from an HTTP response.
  final int? status;

  /// The underlying error, if any.
  final Object? cause;

  @override
  String toString() {
    final extra = [
      if (oauthError != null) 'oauthError: $oauthError',
      if (status != null) 'status: $status',
    ];
    final suffix = extra.isEmpty ? '' : ' (${extra.join(', ')})';
    return 'SSOJetException(${code.value}): $message$suffix';
  }
}
