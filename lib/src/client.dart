import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:http/http.dart' as http;

import 'package:ssojet_flutter/src/browser.dart';
import 'package:ssojet_flutter/src/config.dart';
import 'package:ssojet_flutter/src/discovery.dart';
import 'package:ssojet_flutter/src/errors.dart';
import 'package:ssojet_flutter/src/http.dart';
import 'package:ssojet_flutter/src/jwt.dart';
import 'package:ssojet_flutter/src/pkce.dart';
import 'package:ssojet_flutter/src/platform/keychain_store.dart';
import 'package:ssojet_flutter/src/platform/system_browser.dart';
import 'package:ssojet_flutter/src/storage.dart';
import 'package:ssojet_flutter/src/types.dart';
import 'package:ssojet_flutter/src/url.dart';

/// Used when the token response has no `expires_in`.
const Duration _defaultExpiresIn = Duration(seconds: 300);

SSOJetException _wrap(Object err, SSOJetErrorCode code, String message) =>
    err is SSOJetException ? err : SSOJetException(code, message, cause: err);

class _Tokens {
  const _Tokens(this.accessToken, this.expiresAt, this.refreshToken, this.id);
  final String accessToken;
  final DateTime expiresAt;
  final String? refreshToken;
  final String? id;
}

/// SSOJet sign-in for a Flutter app: authorization code flow with PKCE in the
/// system browser (RFC 8252), ID token verified on the device, tokens in the
/// Keychain / Keystore.
///
/// Create one per app and keep it for the app's lifetime (or let
/// `SSOJetProvider` create it). It is a [ChangeNotifier]: listeners run
/// whenever [state] changes.
class SSOJetClient extends ChangeNotifier {
  /// Creates a client. Throws [SSOJetException] with
  /// [SSOJetErrorCode.invalidConfig] if [options] are unusable.
  ///
  /// [store], [browser], [httpClient] and [clock] replace the platform
  /// defaults, mainly for tests. `links` lets a sign-in finish from a redirect
  /// the app receives outside `signIn()` (see `RedirectLinks`).
  SSOJetClient(
    SSOJetOptions options, {
    SecureStore? store,
    AuthBrowser? browser,
    this._links,
    http.Client? httpClient,
    DateTime Function()? clock,
  }) : config = resolveConfig(options),
       _browser = browser ?? const SystemBrowser(),
       _ownsHttpClient = httpClient == null,
       _now = clock ?? DateTime.now {
    _http = HttpTransport(httpClient ?? http.Client(), config.timeout);
    _store = SessionStore(store ?? KeychainStore(), config.clientId);
    _jwks = JwksCache(_http, () async => (await _getDiscovery()).jwksUri, _now);
  }

  /// The validated configuration.
  final ResolvedConfig config;

  final AuthBrowser _browser;
  final RedirectLinks? _links;
  final bool _ownsHttpClient;
  final DateTime Function() _now;
  late final HttpTransport _http;
  late final SessionStore _store;
  late final JwksCache _jwks;

  SSOJetState _state = SSOJetState.loading;
  StoredSession? _session;
  Future<Discovery>? _discovery;
  Future<void>? _initializing;
  bool _storageAvailable = false;
  bool _signingIn = false;
  Future<String?>? _refreshing;
  StreamSubscription<String>? _linkSub;
  bool _disposed = false;

  /// Bumped whenever the session is replaced or removed, so late results are
  /// dropped.
  int _generation = 0;

  // ------------------------------------------------------------------ state

  /// The current state.
  SSOJetState get state => _state;

  /// The signed-in user, or null.
  SSOJetUser? get user => _state.user;

  /// Whether a user is signed in.
  bool get isSignedIn => _state.isSignedIn;

  /// Whether the stored session has been read.
  bool get isLoaded => _state.isLoaded;

  void _setState(SSOJetState next) {
    if (_disposed) return;
    _state = next;
    notifyListeners();
  }

  void _setError(SSOJetException error) => _setState(_state.withError(error));

  @override
  void dispose() {
    _disposed = true;
    unawaited(_linkSub?.cancel());
    if (_ownsHttpClient) _http.client.close();
    super.dispose();
  }

  // ---------------------------------------------------------------- startup

  /// Restores the stored session and finishes a sign-in that was interrupted
  /// (Android may stop the app while the browser is open). Safe to call more
  /// than once; every other method calls it first.
  Future<void> initialize() => _initializing ??= _restore();

  Future<void> _restore() async {
    _storageAvailable = await _store.isAvailable();
    if (!_storageAvailable) {
      _setState(
        const SSOJetState(
          isLoaded: true,
          isSignedIn: false,
          error: SSOJetException(
            SSOJetErrorCode.storageUnavailable,
            'Secure storage (Keychain/Keystore) is not available',
          ),
        ),
      );
      return;
    }

    StoredSession? session;
    try {
      session = await _store.load();
    } on Object catch (cause) {
      // E.g. Android invalidated the Keystore key after a lock-screen change.
      // The tokens are unreadable; start clean rather than half signed in.
      await _ignore(_store.clear);
      _setState(
        SSOJetState(
          isLoaded: true,
          isSignedIn: false,
          error: SSOJetException(
            SSOJetErrorCode.storageUnavailable,
            'The stored session could not be read',
            cause: cause,
          ),
        ),
      );
      return;
    }

    final claims = session == null ? null : _readStoredClaims(session.idToken);
    if (session != null && claims != null) {
      _session = session;
      _setState(
        SSOJetState(
          isLoaded: true,
          isSignedIn: true,
          user: SSOJetUser.fromClaims(claims),
        ),
      );
    } else {
      if (session != null) await _ignore(_store.clear);
      _setState(SSOJetState.signedOut);
    }

    final links = _links;
    if (links != null) {
      _linkSub = links.links.listen(_onLink);
      await _resumeInterruptedSignIn(links);
    }
  }

  /// Claims of an ID token this app verified before storing it. The
  /// signature is not checked again (that would need the network on every
  /// cold start), but a token for another issuer or client is never
  /// accepted, which matters if the configuration changed between releases.
  Map<String, Object?>? _readStoredClaims(String idToken) {
    try {
      final payload = decodeJwt(idToken).payload;
      final aud = payload['aud'];
      final audOk =
          aud == config.clientId ||
          (aud is List && aud.contains(config.clientId));
      if (payload['iss'] != config.issuer || !audOk) return null;
      final sub = payload['sub'];
      if (sub is! String || sub.isEmpty) return null;
      return payload;
    } on SSOJetException {
      return null;
    }
  }

  Future<void> _resumeInterruptedSignIn(RedirectLinks links) async {
    String? url;
    try {
      url = await links.initialLink();
    } on Object {
      return;
    }
    if (url == null || !matchesRedirectUri(url, config.redirect)) return;
    await _finishFromLink(url);
  }

  void _onLink(String url) {
    if (_signingIn || !matchesRedirectUri(url, config.redirect)) return;
    unawaited(_finishFromLink(url));
  }

  Future<void> _finishFromLink(String url) async {
    try {
      final pending = await _store.loadPending(_now());
      if (pending == null) return;
      await _complete(url, pending);
    } on Object catch (err) {
      _setError(
        _wrap(err, SSOJetErrorCode.loginFailed, 'Could not finish sign-in'),
      );
    }
  }

  /// Finishes a sign-in from a redirect URL the app received some other way
  /// (for example from its own deep-link router). Returns null when the URL
  /// is not the redirect URI or no sign-in is waiting for it.
  Future<SSOJetUser?> handleRedirectUrl(String url) async {
    await initialize();
    // A deep link that is not our redirect URI must not consume (and so
    // cancel) a sign-in that is still in progress.
    if (!matchesRedirectUri(url, config.redirect)) return null;
    final pending = await _store.loadPending(_now());
    if (pending == null) return null;
    return await _complete(url, pending);
  }

  // -------------------------------------------------------------- discovery

  Future<Discovery> _getDiscovery() {
    final existing = _discovery;
    if (existing != null) return existing;
    final p = fetchDiscovery(
      _http,
      config.discoveryUrl,
      config.discoveryIssuer,
    );
    _discovery = p;
    // A failure is not cached: the next call tries again.
    unawaited(
      p.then<void>(
        (_) {},
        onError: (Object _) {
          if (identical(_discovery, p)) _discovery = null;
        },
      ),
    );
    return p;
  }

  // ---------------------------------------------------------------- sign in

  /// Opens SSOJet in the system browser (ASWebAuthenticationSession on iOS,
  /// an Auth Tab or Custom Tab on Android) and signs the user in.
  ///
  /// Completes with [SignInCancelled] if the user closes the browser; throws
  /// [SSOJetException] on any failure.
  ///
  /// - [connectionId] sends the user straight to one customer's identity
  ///   provider (`connection_id`).
  /// - [loginHint] routes by email domain or prefills the email
  ///   (`login_hint`).
  /// - [prompt] is OIDC `prompt`, e.g. `login` to ask for credentials again.
  /// - [params] are extra authorization parameters; they cannot override
  ///   `state`, `nonce`, PKCE or the redirect.
  /// - [ephemeralSession] asks iOS for a private browser session that shares
  ///   no cookies with Safari.
  Future<SignInResult> signIn({
    String? connectionId,
    String? loginHint,
    String? prompt,
    Map<String, String> params = const {},
    bool ephemeralSession = false,
  }) async {
    await initialize();
    if (!_storageAvailable) {
      throw const SSOJetException(
        SSOJetErrorCode.storageUnavailable,
        'Secure storage is not available; not signing in',
      );
    }
    if (_signingIn) {
      throw const SSOJetException(
        SSOJetErrorCode.loginInProgress,
        'A sign-in is already open',
      );
    }
    final extra = <String, String>{...config.authorizationParams};
    for (final e in params.entries) {
      if (reservedParams.contains(e.key)) {
        throw SSOJetException(
          SSOJetErrorCode.invalidConfig,
          'signIn params may not set "${e.key}"',
        );
      }
      extra[e.key] = e.value;
    }
    if (connectionId != null) extra['connection_id'] = connectionId;
    if (loginHint != null) extra['login_hint'] = loginHint;
    if (prompt != null) extra['prompt'] = prompt;

    _signingIn = true;
    try {
      final discovery = await _getDiscovery();
      final pkce = Pkce.generate();
      final pending = PendingSignIn(
        state: randomToken(),
        nonce: randomToken(),
        codeVerifier: pkce.verifier,
        redirectUri: config.redirectUri,
        createdAt: _now(),
      );
      final authUrl = appendQuery(discovery.authorizationEndpoint, {
        ...extra,
        'response_type': 'code',
        'client_id': config.clientId,
        'redirect_uri': config.redirectUri,
        'scope': config.scope,
        'state': pending.state,
        'nonce': pending.nonce,
        'code_challenge': pkce.challenge,
        'code_challenge_method': pkce.method,
      });

      // Persisted so the sign-in can finish if the OS stops the app while
      // the browser is in front.
      try {
        await _store.savePending(pending);
      } on Object catch (cause) {
        throw SSOJetException(
          SSOJetErrorCode.storageUnavailable,
          'Could not store the sign-in request securely',
          cause: cause,
        );
      }

      String? result;
      try {
        result = await _browser.authenticate(
          authUrl,
          redirectUri: config.redirectUri,
          ephemeral: ephemeralSession,
        );
      } on Object catch (cause) {
        await _ignore(_store.clearPending);
        throw _wrap(
          cause,
          SSOJetErrorCode.loginFailed,
          'Could not open the browser for sign-in',
        );
      }
      if (result == null) {
        await _ignore(_store.clearPending);
        return const SignInCancelled();
      }
      return SignInSuccess(await _complete(result, pending));
    } finally {
      _signingIn = false;
    }
  }

  /// Validates the redirect, exchanges the code, verifies the ID token and
  /// stores the session.
  Future<SSOJetUser> _complete(String url, PendingSignIn pending) async {
    // The pending sign-in is single-use whatever happens next.
    await _ignore(_store.clearPending);

    if (pending.redirectUri != config.redirectUri) {
      throw const SSOJetException(
        SSOJetErrorCode.redirectMismatch,
        'The sign-in was started with another redirect URI',
      );
    }
    if (!matchesRedirectUri(url, config.redirect)) {
      throw const SSOJetException(
        SSOJetErrorCode.redirectMismatch,
        'The browser returned to an unexpected URL',
      );
    }
    final Map<String, String> params;
    try {
      params = parseQuery(parseUrl(url)!.query ?? '');
    } on FormatException catch (cause) {
      throw SSOJetException(
        SSOJetErrorCode.loginFailed,
        'The redirect URL is malformed',
        cause: cause,
      );
    }

    // State first, before reading anything else the redirect claims.
    final state = params['state'];
    if (state == null || !constantTimeEquals(state, pending.state)) {
      throw const SSOJetException(
        SSOJetErrorCode.stateMismatch,
        'The sign-in response does not belong to this request',
      );
    }
    final discovery = await _getDiscovery();
    // RFC 9207: when the server names itself, it must be the expected one.
    final iss = params['iss'];
    if (iss != null && iss != discovery.issuer) {
      throw const SSOJetException(
        SSOJetErrorCode.loginFailed,
        'The sign-in response came from another issuer',
      );
    }
    final oauthError = params['error'];
    if (oauthError != null) {
      final description = params['error_description'];
      throw SSOJetException(
        SSOJetErrorCode.loginFailed,
        description != null && description.isNotEmpty
            ? description
            : 'SSOJet returned $oauthError',
        oauthError: oauthError,
      );
    }
    final code = params['code'];
    if (code == null || code.isEmpty) {
      throw const SSOJetException(
        SSOJetErrorCode.loginFailed,
        'The sign-in response has no code',
      );
    }

    final res = await _http.postForm(discovery.tokenEndpoint, {
      'grant_type': 'authorization_code',
      'code': code,
      'redirect_uri': config.redirectUri,
      'client_id': config.clientId,
      'code_verifier': pending.codeVerifier,
    });
    final body = res.object;
    if (res.status != 200 || body == null) {
      final err = body?['error'];
      throw SSOJetException(
        SSOJetErrorCode.tokenExchangeFailed,
        'Token endpoint answered ${res.status}',
        status: res.status,
        oauthError: err is String ? err : null,
      );
    }
    final tokens = _readTokenResponse(
      body,
      SSOJetErrorCode.tokenExchangeFailed,
    );
    final idToken = tokens.id;
    if (idToken == null) {
      throw const SSOJetException(
        SSOJetErrorCode.invalidIdToken,
        'The token response has no ID token',
      );
    }
    final claims = await verifyIdToken(
      idToken,
      _jwks,
      IdTokenCheck(
        issuer: config.issuer,
        clientId: config.clientId,
        clockTolerance: config.clockTolerance,
        nonce: pending.nonce,
        now: _now(),
      ),
    );

    final session = StoredSession(
      accessToken: tokens.accessToken,
      expiresAt: tokens.expiresAt,
      refreshToken: tokens.refreshToken,
      idToken: idToken,
    );
    _generation++;
    _refreshing = null;
    try {
      await _store.save(session);
    } on Object catch (cause) {
      throw SSOJetException(
        SSOJetErrorCode.storageUnavailable,
        'Could not store the session securely',
        cause: cause,
      );
    }
    _session = session;
    final user = SSOJetUser.fromClaims(claims);
    _setState(SSOJetState(isLoaded: true, isSignedIn: true, user: user));
    return user;
  }

  _Tokens _readTokenResponse(Map<String, Object?> body, SSOJetErrorCode code) {
    final access = body['access_token'];
    if (access is! String || access.isEmpty) {
      throw SSOJetException(code, 'The token response has no access token');
    }
    final type = body['token_type'];
    if (type is! String || type.toLowerCase() != 'bearer') {
      throw SSOJetException(code, 'The token response is not a Bearer token');
    }
    final raw = body['expires_in'];
    var expiresIn = _defaultExpiresIn;
    if (raw is num && raw > 0) {
      expiresIn = Duration(milliseconds: (raw * 1000).round());
    } else if (raw is String && RegExp(r'^[0-9]+$').hasMatch(raw)) {
      expiresIn = Duration(seconds: int.parse(raw));
    }
    final rt = body['refresh_token'];
    final id = body['id_token'];
    return _Tokens(
      access,
      _now().add(expiresIn),
      rt is String && rt.isNotEmpty ? rt : null,
      id is String && id.isNotEmpty ? id : null,
    );
  }

  // ----------------------------------------------------------------- tokens

  /// A valid access token for calling your API, refreshed first if it
  /// expires within `refreshLeeway`.
  ///
  /// Completes with null when nobody is signed in or the session has ended
  /// (refresh token refused). Throws [SSOJetException] with `networkError`
  /// or `refreshFailed` on a transient failure, leaving the user signed in.
  Future<String?> getAccessToken({bool forceRefresh = false}) async {
    await initialize();
    final session = _session;
    if (session == null) return null;
    final fresh = session.expiresAt
        .subtract(config.refreshLeeway)
        .isAfter(_now());
    if (fresh && !forceRefresh && session.accessToken.isNotEmpty) {
      return session.accessToken;
    }
    if (session.refreshToken == null) {
      await _endSession(
        'The access token expired and there is no refresh token',
      );
      return null;
    }
    // One refresh at a time: with rotation, a second concurrent refresh would
    // present a refresh token the first one just used up.
    final inflight = _refreshing;
    if (inflight != null) return await inflight;
    final next = _refresh(session);
    _refreshing = next;
    try {
      return await next;
    } finally {
      if (identical(_refreshing, next)) _refreshing = null;
    }
  }

  Future<String?> _refresh(StoredSession session) async {
    final generation = _generation;
    final discovery = await _getDiscovery();
    final res = await _http.postForm(discovery.tokenEndpoint, {
      'grant_type': 'refresh_token',
      'refresh_token': session.refreshToken!,
      'client_id': config.clientId,
    });
    if (generation != _generation) return _session?.accessToken;

    final body = res.object;
    if (res.status != 200 || body == null) {
      final err = body?['error'];
      final oauthError = err is String ? err : null;
      // RFC 6749 §5.2: invalid_grant means the refresh token is no good
      // (expired, revoked, or already used). The session is over.
      if (oauthError == 'invalid_grant') {
        await _endSession('The session has ended; sign in again', oauthError);
        return null;
      }
      throw SSOJetException(
        SSOJetErrorCode.refreshFailed,
        'Token refresh answered ${res.status}',
        status: res.status,
        oauthError: oauthError,
      );
    }

    final tokens = _readTokenResponse(body, SSOJetErrorCode.refreshFailed);
    var user = _state.user;
    var idToken = session.idToken;
    final newId = tokens.id;
    if (newId != null) {
      final previous = decodeJwt(session.idToken).payload['sub'] as String?;
      final claims = await verifyIdToken(
        newId,
        _jwks,
        IdTokenCheck(
          issuer: config.issuer,
          clientId: config.clientId,
          clockTolerance: config.clockTolerance,
          expectedSub: previous,
          now: _now(),
        ),
      );
      idToken = newId;
      user = SSOJetUser.fromClaims(claims);
    }
    if (generation != _generation) return _session?.accessToken;

    final next = StoredSession(
      accessToken: tokens.accessToken,
      expiresAt: tokens.expiresAt,
      // Rotation: SSOJet issues a new refresh token on every use and the old
      // one stops working. Keep the old one only if none was sent.
      refreshToken: tokens.refreshToken ?? session.refreshToken,
      idToken: idToken,
    );
    _session = next;
    try {
      await _store.save(next);
    } on Object catch (cause) {
      throw SSOJetException(
        SSOJetErrorCode.storageUnavailable,
        'Could not store the refreshed session',
        cause: cause,
      );
    }
    if (!identical(user, _state.user) || _state.error != null) {
      _setState(SSOJetState(isLoaded: true, isSignedIn: true, user: user));
    }
    return next.accessToken;
  }

  Future<void> _endSession(String message, [String? oauthError]) async {
    _generation++;
    _session = null;
    await _ignore(_store.clear);
    _setState(
      SSOJetState(
        isLoaded: true,
        isSignedIn: false,
        error: SSOJetException(
          SSOJetErrorCode.sessionExpired,
          message,
          oauthError: oauthError,
        ),
      ),
    );
  }

  // --------------------------------------------------------------- sign out

  /// Deletes every stored token, then (best effort) revokes the refresh
  /// token and ends the SSOJet browser session where SSOJet advertises the
  /// endpoints for it. The user is signed out locally even if those calls
  /// fail.
  ///
  /// [federated] `false` skips ending the SSOJet browser session.
  Future<void> signOut({bool federated = true}) async {
    await initialize();
    final session = _session;
    _generation++;
    _session = null;
    _refreshing = null;
    Object? clearError;
    try {
      await _store.clear();
    } on Object catch (e) {
      clearError = e;
    }
    _setState(SSOJetState.signedOut);
    if (clearError != null) {
      throw _wrap(
        clearError,
        SSOJetErrorCode.storageUnavailable,
        'Could not clear the stored session',
      );
    }
    if (session == null) return;

    final Discovery discovery;
    try {
      discovery = await _getDiscovery();
    } on Object {
      return;
    }
    final revocation = discovery.revocationEndpoint;
    final rt = session.refreshToken;
    if (revocation != null && rt != null) {
      await _ignore(
        () => _http.postForm(revocation, {
          'token': rt,
          'token_type_hint': 'refresh_token',
          'client_id': config.clientId,
        }),
      );
    }
    final endSession = discovery.endSessionEndpoint;
    if (endSession != null && federated) {
      final url = appendQuery(endSession, {
        'client_id': config.clientId,
        'id_token_hint': session.idToken,
        'post_logout_redirect_uri': config.postLogoutRedirectUri,
        'state': randomToken(),
      });
      await _ignore(
        () => _browser.authenticate(
          url,
          redirectUri: config.postLogoutRedirectUri,
          ephemeral: false,
        ),
      );
    }
  }
}

Future<void> _ignore(Future<void> Function() f) async {
  try {
    await f();
  } on Object {
    // Best effort.
  }
}
