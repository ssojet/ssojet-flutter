import 'package:meta/meta.dart';

import 'package:ssojet_flutter/src/errors.dart';
import 'package:ssojet_flutter/src/http.dart';
import 'package:ssojet_flutter/src/url.dart';

/// The parts of `/.well-known/openid-configuration` the client uses.
@immutable
class Discovery {
  /// Creates a discovery document.
  const Discovery({
    required this.issuer,
    required this.authorizationEndpoint,
    required this.tokenEndpoint,
    required this.jwksUri,
    this.revocationEndpoint,
    this.endSessionEndpoint,
  });

  /// `issuer`.
  final String issuer;

  /// `authorization_endpoint`.
  final String authorizationEndpoint;

  /// `token_endpoint`.
  final String tokenEndpoint;

  /// `jwks_uri`.
  final String jwksUri;

  /// `revocation_endpoint`, when advertised over https.
  final String? revocationEndpoint;

  /// `end_session_endpoint`, when advertised over https.
  final String? endSessionEndpoint;
}

Never _fail(String message, {int? status}) => throw SSOJetException(
  SSOJetErrorCode.discoveryFailed,
  message,
  status: status,
);

/// Reads and checks the discovery document at [url].
Future<Discovery> fetchDiscovery(
  HttpTransport http,
  String url,
  String expectedIssuer,
) async {
  final res = await http.getJson(url);
  final body = res.object;
  if (res.status != 200 || body == null) {
    _fail('OpenID configuration answered ${res.status}', status: res.status);
  }
  String requireHttps(String field) {
    final v = body[field];
    if (v is! String || v.isEmpty) _fail('OpenID configuration lacks $field');
    if (field != 'issuer' && !isHttpsUrl(v)) {
      _fail('$field must be an https URL');
    }
    return v;
  }

  final issuer = requireHttps('issuer');
  // OIDC Discovery §4.3: the issuer must be exactly the one we asked about.
  if (issuer != expectedIssuer) {
    _fail(
      'OpenID configuration is for issuer "$issuer", '
      'expected "$expectedIssuer"',
    );
  }
  final authorization = requireHttps('authorization_endpoint');
  final token = requireHttps('token_endpoint');
  final jwks = requireHttps('jwks_uri');

  // An optional endpoint that is not https is ignored, never used.
  String? optional(String field) {
    final v = body[field];
    return v is String && isHttpsUrl(v) ? v : null;
  }

  final methods = body['code_challenge_methods_supported'];
  if (methods is List && !methods.contains('S256')) {
    _fail('The server does not support PKCE with S256');
  }

  return Discovery(
    issuer: issuer,
    authorizationEndpoint: authorization,
    tokenEndpoint: token,
    jwksUri: jwks,
    revocationEndpoint: optional('revocation_endpoint'),
    endSessionEndpoint: optional('end_session_endpoint'),
  );
}
