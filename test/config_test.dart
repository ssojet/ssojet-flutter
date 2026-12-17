import 'package:flutter_test/flutter_test.dart';
import 'package:ssojet_flutter/src/config.dart';
import 'package:ssojet_flutter/src/errors.dart';

const _ok = SSOJetOptions(
  domain: 'acme.auth.ssojet.com',
  clientId: 'c1',
  redirectUri: 'com.example.app://callback',
);

SSOJetOptions _with({
  String domain = 'acme.auth.ssojet.com',
  String clientId = 'c1',
  String redirectUri = 'com.example.app://callback',
  String scope = defaultScope,
  String? issuer,
  Map<String, String> authorizationParams = const {},
  String? postLogoutRedirectUri,
  Duration clockTolerance = const Duration(seconds: 60),
  Duration timeout = const Duration(seconds: 15),
}) => SSOJetOptions(
  domain: domain,
  clientId: clientId,
  redirectUri: redirectUri,
  scope: scope,
  issuer: issuer,
  authorizationParams: authorizationParams,
  postLogoutRedirectUri: postLogoutRedirectUri,
  clockTolerance: clockTolerance,
  timeout: timeout,
);

Matcher _invalid(String fragment) => throwsA(
  isA<SSOJetException>()
      .having((e) => e.code, 'code', SSOJetErrorCode.invalidConfig)
      .having((e) => e.message, 'message', contains(fragment)),
);

void main() {
  test('defaults', () {
    final c = resolveConfig(_ok);
    expect(c.issuer, 'https://acme.auth.ssojet.com/');
    expect(c.discoveryIssuer, c.issuer);
    expect(
      c.discoveryUrl,
      'https://acme.auth.ssojet.com/.well-known/openid-configuration',
    );
    expect(c.scope, defaultScope);
    expect(c.postLogoutRedirectUri, c.redirectUri);
    expect(c.clockTolerance, const Duration(seconds: 60));
    expect(c.refreshLeeway, const Duration(seconds: 60));
  });

  test('normalises the domain and scopes', () {
    final c = resolveConfig(
      _with(
        domain: ' HTTPS://Acme.Auth.SSOJet.com/ ',
        scope: ' openid  email ',
      ),
    );
    expect(c.domain, 'acme.auth.ssojet.com');
    expect(c.scope, 'openid email');
  });

  test('accepts a domain with a port', () {
    expect(
      resolveConfig(_with(domain: 'localhost:8443')).issuer,
      'https://localhost:8443/',
    );
  });

  test('issuer under /v1 moves discovery with it', () {
    final c = resolveConfig(_with(issuer: 'https://acme.auth.ssojet.com/v1'));
    expect(c.issuer, 'https://acme.auth.ssojet.com/v1/');
    expect(
      c.discoveryUrl,
      'https://acme.auth.ssojet.com/v1/.well-known/openid-configuration',
    );
  });

  test('a custom issuer only changes the iss check', () {
    final c = resolveConfig(_with(issuer: 'urn:ssojet:acme'));
    expect(c.issuer, 'urn:ssojet:acme');
    expect(c.discoveryIssuer, 'https://acme.auth.ssojet.com/');
  });

  test('accepts an https redirect URI and a path-only URI', () {
    resolveConfig(_with(redirectUri: 'https://app.example.com/callback'));
    resolveConfig(_with(redirectUri: 'com.example.app:/callback'));
  });

  test('refuses bad values', () {
    expect(() => resolveConfig(_with(domain: ' ')), _invalid('domain'));
    expect(
      () => resolveConfig(_with(domain: 'http://x.com')),
      _invalid('domain must be'),
    );
    expect(
      () => resolveConfig(_with(domain: 'a.com/path')),
      _invalid('domain must be'),
    );
    expect(() => resolveConfig(_with(clientId: '')), _invalid('clientId'));
    expect(
      () => resolveConfig(_with(redirectUri: 'nope')),
      _invalid('not a valid absolute URI'),
    );
    expect(
      () => resolveConfig(_with(redirectUri: 'http://x.com/cb')),
      _invalid('http: scheme'),
    );
    expect(
      () => resolveConfig(_with(redirectUri: 'javascript://x')),
      _invalid('javascript: scheme'),
    );
    expect(
      () => resolveConfig(_with(redirectUri: 'https:///cb')),
      _invalid('must have a host'),
    );
    expect(
      () => resolveConfig(_with(redirectUri: 'app://cb?x=1')),
      _invalid('query or fragment'),
    );
    expect(
      () => resolveConfig(_with(redirectUri: 'app://cb#x')),
      _invalid('query or fragment'),
    );
    expect(
      () => resolveConfig(_with(redirectUri: 'app:')),
      _invalid('no host or path'),
    );
    expect(
      () => resolveConfig(_with(postLogoutRedirectUri: 'http://x/')),
      _invalid('postLogoutRedirectUri'),
    );
    expect(
      () => resolveConfig(_with(postLogoutRedirectUri: '')),
      _invalid('postLogoutRedirectUri'),
    );
    expect(
      () => resolveConfig(_with(scope: 'profile email')),
      _invalid('openid'),
    );
    expect(
      () => resolveConfig(_with(authorizationParams: {'state': 'x'})),
      _invalid('may not set "state"'),
    );
    expect(() => resolveConfig(_with(issuer: '')), _invalid('issuer'));
    expect(
      () => resolveConfig(_with(issuer: 'http://acme.auth.ssojet.com/')),
      _invalid('https'),
    );
    expect(
      () => resolveConfig(_with(issuer: 'https://acme.auth.ssojet.com/?x')),
      _invalid('query or fragment'),
    );
    expect(
      () => resolveConfig(_with(clockTolerance: const Duration(seconds: -1))),
      _invalid('clockTolerance'),
    );
  });

  test('every reserved parameter is refused', () {
    for (final k in reservedParams) {
      expect(
        () => resolveConfig(_with(authorizationParams: {k: 'x'})),
        _invalid(k),
      );
    }
  });

  test('error toString names the code but no secrets', () {
    const e = SSOJetException(
      SSOJetErrorCode.refreshFailed,
      'Token refresh answered 500',
      status: 500,
      oauthError: 'server_error',
    );
    expect(
      e.toString(),
      'SSOJetException(refresh_failed): Token refresh answered 500 '
      '(oauthError: server_error, status: 500)',
    );
    expect(
      const SSOJetException(SSOJetErrorCode.networkError, 'x').toString(),
      'SSOJetException(network_error): x',
    );
  });
}
