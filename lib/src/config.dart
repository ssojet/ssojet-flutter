import 'package:meta/meta.dart';

import 'package:ssojet_flutter/src/errors.dart';
import 'package:ssojet_flutter/src/url.dart';

/// The scopes requested when none are configured. `offline_access` is what
/// gets a refresh token.
const String defaultScope = 'openid profile email offline_access';

/// Parameters the SDK sets itself. Overriding them would defeat PKCE, state
/// or nonce.
const Set<String> reservedParams = {
  'client_id',
  'redirect_uri',
  'response_type',
  'response_mode',
  'scope',
  'state',
  'nonce',
  'code_challenge',
  'code_challenge_method',
  'client_secret',
};

// Schemes that are never a valid native redirect target.
const Set<String> _forbiddenSchemes = {
  'http',
  'javascript',
  'data',
  'file',
  'vbscript',
  'about',
  'blob',
};

/// How to reach SSOJet and what to ask for.
@immutable
class SSOJetOptions {
  /// Creates options. Checked when the client is created; a bad value throws
  /// an [SSOJetException] with [SSOJetErrorCode.invalidConfig].
  const SSOJetOptions({
    required this.domain,
    required this.clientId,
    required this.redirectUri,
    this.scope = defaultScope,
    this.issuer,
    this.authorizationParams = const {},
    this.postLogoutRedirectUri,
    this.clockTolerance = const Duration(seconds: 60),
    this.refreshLeeway = const Duration(seconds: 60),
    this.timeout = const Duration(seconds: 15),
  });

  /// Your SSOJet domain, e.g. `acme.auth.ssojet.com`. A leading `https://` is
  /// tolerated; `http` is refused.
  final String domain;

  /// The client ID of a **Native** application in the SSOJet dashboard. There
  /// is no client secret.
  final String clientId;

  /// Where SSOJet sends the user back, exactly as registered as a callback
  /// URL in SSOJet, e.g. `com.example.myapp://callback`. Compared exactly
  /// with the URL the browser returns to.
  final String redirectUri;

  /// Space-separated scopes. Must include `openid`.
  final String scope;

  /// The exact `iss` your tokens carry. Leave unset unless the project uses
  /// the `/v1/` endpoints (`https://<domain>/v1/`) or a custom token issuer.
  final String? issuer;

  /// Extra parameters for every authorization request (e.g.
  /// `{'ui_locales': 'de'}`). Cannot override [reservedParams].
  final Map<String, String> authorizationParams;

  /// Where SSOJet returns after a federated sign-out, when it supports one.
  /// Defaults to [redirectUri].
  final String? postLogoutRedirectUri;

  /// Allowed clock skew when checking token times.
  final Duration clockTolerance;

  /// Refresh the access token this long before it expires.
  final Duration refreshLeeway;

  /// Timeout for each request to SSOJet.
  final Duration timeout;
}

/// [SSOJetOptions] after validation, with every derived value.
@immutable
class ResolvedConfig {
  /// Creates a resolved configuration. Use [resolveConfig].
  const ResolvedConfig({
    required this.domain,
    required this.clientId,
    required this.redirectUri,
    required this.redirect,
    required this.postLogoutRedirectUri,
    required this.scope,
    required this.issuer,
    required this.discoveryIssuer,
    required this.discoveryUrl,
    required this.authorizationParams,
    required this.clockTolerance,
    required this.refreshLeeway,
    required this.timeout,
  });

  /// Lower-cased host (and port), no scheme.
  final String domain;

  /// The client ID.
  final String clientId;

  /// The redirect URI exactly as configured.
  final String redirectUri;

  /// [redirectUri], parsed.
  final ParsedUrl redirect;

  /// Where a federated sign-out returns.
  final String postLogoutRedirectUri;

  /// Normalised scopes.
  final String scope;

  /// The `iss` ID tokens must carry.
  final String issuer;

  /// The issuer the discovery document must declare.
  final String discoveryIssuer;

  /// Where the discovery document is.
  final String discoveryUrl;

  /// Extra authorization parameters.
  final Map<String, String> authorizationParams;

  /// Allowed clock skew.
  final Duration clockTolerance;

  /// How early to refresh.
  final Duration refreshLeeway;

  /// Per-request timeout.
  final Duration timeout;
}

Never _fail(String message) =>
    throw SSOJetException(SSOJetErrorCode.invalidConfig, message);

String _required(String value, String field) {
  final v = value.trim();
  if (v.isEmpty) _fail('Missing required option: $field');
  return v;
}

/// Checks a native redirect URI: a private-use scheme or an https app link.
ParsedUrl validateRedirectUri(String value, String field) {
  final p = parseUrl(value);
  if (p == null) _fail('$field is not a valid absolute URI');
  if (_forbiddenSchemes.contains(p.scheme)) {
    _fail('$field may not use the ${p.scheme}: scheme');
  }
  if (p.scheme == 'https' && p.host.isEmpty) _fail('$field must have a host');
  if (p.query != null || p.fragment != null) {
    _fail('$field may not contain a query or fragment');
  }
  if (!p.hasAuthority && p.path.isEmpty) _fail('$field has no host or path');
  return p;
}

Duration _nonNegative(Duration value, String field) {
  if (value.isNegative) _fail('$field must not be negative');
  return value;
}

final RegExp _domain = RegExp(r'^[a-z0-9.-]+(:[0-9]{1,5})?$');

/// Validates [input] and derives the issuer and discovery URL.
ResolvedConfig resolveConfig(SSOJetOptions input) {
  final domain = _required(input.domain, 'domain')
      .replaceFirst(RegExp('^https://', caseSensitive: false), '')
      .replaceFirst(RegExp(r'/+$'), '')
      .toLowerCase();
  if (domain.isEmpty || !_domain.hasMatch(domain)) {
    _fail('domain must be a host name such as acme.auth.ssojet.com (https)');
  }
  final clientId = _required(input.clientId, 'clientId');
  final redirectUri = _required(input.redirectUri, 'redirectUri');
  final redirect = validateRedirectUri(redirectUri, 'redirectUri');
  final postLogout = input.postLogoutRedirectUri == null
      ? redirectUri
      : _required(input.postLogoutRedirectUri!, 'postLogoutRedirectUri');
  validateRedirectUri(postLogout, 'postLogoutRedirectUri');

  final scopes = input.scope.trim().split(RegExp(r'\s+'));
  if (!scopes.contains('openid')) _fail('scope must include "openid"');

  for (final k in input.authorizationParams.keys) {
    if (reservedParams.contains(k)) {
      _fail('authorizationParams may not set "$k"');
    }
  }

  final (issuer, discoveryIssuer) = _resolveIssuer(domain, input.issuer);

  return ResolvedConfig(
    domain: domain,
    clientId: clientId,
    redirectUri: redirectUri,
    redirect: redirect,
    postLogoutRedirectUri: postLogout,
    scope: scopes.join(' '),
    issuer: issuer,
    discoveryIssuer: discoveryIssuer,
    discoveryUrl: '$discoveryIssuer.well-known/openid-configuration',
    authorizationParams: Map.unmodifiable(input.authorizationParams),
    clockTolerance: _nonNegative(input.clockTolerance, 'clockTolerance'),
    refreshLeeway: _nonNegative(input.refreshLeeway, 'refreshLeeway'),
    timeout: _nonNegative(input.timeout, 'timeout'),
  );
}

/// Same rules as the other SSOJet SDKs. Default: issuer and discovery are
/// both `https://<domain>/`. An issuer on the domain with a path (`/v1/`)
/// has its discovery under that path. Any other value is a custom token
/// issuer: discovery stays on the domain and only `iss` is checked against
/// it.
(String, String) _resolveIssuer(String domain, String? configured) {
  final root = 'https://$domain/';
  if (configured == null) return (root, root);
  final value = configured.trim();
  if (value.isEmpty) _fail('issuer must not be empty when set');
  final p = parseUrl(value);
  final hostPort = p == null
      ? null
      : '${p.host}${p.port.isNotEmpty ? ':${p.port}' : ''}';
  if (p != null && p.hasAuthority && hostPort == domain) {
    if (p.scheme != 'https') {
      _fail('issuer on the SSOJet domain must use https');
    }
    if (p.query != null || p.fragment != null) {
      _fail('issuer must not contain a query or fragment');
    }
    final withSlash =
        'https://$domain${p.path.replaceFirst(RegExp(r'/*$'), '/')}';
    return (withSlash, withSlash);
  }
  return (value, root);
}
