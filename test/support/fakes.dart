import 'dart:async';
import 'dart:convert';

import 'package:crypto/crypto.dart' as crypto;
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:ssojet_flutter/src/browser.dart';
import 'package:ssojet_flutter/src/pkce.dart';
import 'package:ssojet_flutter/src/storage.dart';

import 'keys.dart';

const domain = 'acme.auth.ssojet.com';
const issuer = 'https://$domain/';
const clientId = 'client_123';
const redirectUri = 'com.example.app://callback';

/// A clock the tests move by hand.
class FakeClock {
  FakeClock([DateTime? start]) : now = start ?? DateTime.utc(2026, 12, 1, 12);
  DateTime now;
  DateTime call() => now;
  void advance(Duration d) => now = now.add(d);
  int get seconds => now.millisecondsSinceEpoch ~/ 1000;
}

/// An in-memory [SecureStore] that can be told to fail.
class MemoryStore implements SecureStore {
  final Map<String, String> values = {};
  bool available = true;
  bool failReads = false;
  bool failWrites = false;
  bool failDeletes = false;
  bool throwOnAvailable = false;
  final List<String> writes = [];

  @override
  Future<bool> isAvailable() async {
    if (throwOnAvailable) throw StateError('probe failed');
    return available;
  }

  @override
  Future<String?> read(String key) async {
    if (failReads) throw StateError('read failed');
    return values[key];
  }

  @override
  Future<void> write(String key, String value) async {
    if (failWrites) throw StateError('write failed');
    writes.add(key);
    values[key] = value;
  }

  @override
  Future<void> delete(String key) async {
    if (failDeletes) throw StateError('delete failed');
    values.remove(key);
  }
}

/// A browser that hands the authorization URL to [onOpen] and returns what
/// it returns (null = the user closed it).
class FakeBrowser implements AuthBrowser {
  FakeBrowser(this.onOpen);

  FutureOr<String?> Function(String url) onOpen;
  final List<String> opened = [];
  final List<bool> ephemeral = [];

  @override
  Future<String?> authenticate(
    String url, {
    required String redirectUri,
    required bool ephemeral,
  }) async {
    opened.add(url);
    this.ephemeral.add(ephemeral);
    return await onOpen(url);
  }
}

class FakeLinks implements RedirectLinks {
  FakeLinks({this.initial});
  String? initial;
  bool throwInitial = false;
  final StreamController<String> controller = StreamController.broadcast();

  @override
  Future<String?> initialLink() async {
    if (throwInitial) throw StateError('no links');
    return initial;
  }

  @override
  Stream<String> get links => controller.stream;
}

class _Grant {
  _Grant(this.nonce, this.challenge, this.redirectUri);
  final String nonce;
  final String challenge;
  final String redirectUri;
}

/// An in-process OpenID provider behind a [MockClient].
class MockOidc {
  MockOidc({required this.clock, TestKey? key}) : key = key ?? sharedKey;

  static final TestKey sharedKey = TestKey.generate();

  final FakeClock clock;
  TestKey key;
  late List<Map<String, Object?>> jwks = [key.jwk()];

  Map<String, Object?> discoveryOverrides = {};
  int discoveryStatus = 200;
  int jwksStatus = 200;
  int discoveryHits = 0;
  int jwksHits = 0;
  int tokenHits = 0;
  final List<Map<String, String>> tokenRequests = [];
  final List<Map<String, String>> revocations = [];
  final List<http.Request> requests = [];

  /// Replaces the token endpoint's answer entirely when set.
  FutureOr<http.Response> Function(Map<String, String> form)? tokenOverride;

  /// Claims added to (or, with null values, removed from) every ID token.
  Map<String, Object?> idClaims = {};

  /// When false, refresh answers carry no ID token.
  bool idTokenOnRefresh = true;
  bool rotateRefreshTokens = true;
  bool throwNetwork = false;
  String? lastNonce;
  Future<void>? jwksDelay;
  int expiresIn = 3600;

  final Map<String, _Grant> _codes = {};
  final Set<String> _liveRefreshTokens = {};
  int _counter = 0;

  String get sub => 'user_1';

  Map<String, Object?> get discovery => {
    'issuer': issuer,
    'authorization_endpoint': '${issuer}oauth2/authorize',
    'token_endpoint': '${issuer}oauth2/token',
    'jwks_uri': '$issuer.well-known/jwks.json',
    'code_challenge_methods_supported': ['S256'],
    ...discoveryOverrides,
  };

  String idToken({String? nonce, Map<String, Object?> extra = const {}}) {
    final claims = <String, Object?>{
      'iss': issuer,
      'sub': sub,
      'aud': clientId,
      'exp': clock.seconds + 300,
      'iat': clock.seconds,
      'email': 'jane@acme.com',
      'name': 'Jane Doe',
      'nonce': ?nonce,
      ...idClaims,
      ...extra,
    }..removeWhere((_, v) => v == null);
    return key.jwt(claims);
  }

  /// What the browser does: SSOJet authenticates the user and redirects.
  String authorize(String url, {Map<String, String>? overrideQuery}) {
    final q = Uri.parse(url).queryParameters;
    final code = 'code_${_counter++}';
    _codes[code] = _Grant(
      q['nonce']!,
      q['code_challenge']!,
      q['redirect_uri']!,
    );
    final params =
        overrideQuery ?? {'code': code, 'state': q['state']!, 'iss': issuer};
    return '${q['redirect_uri']}?${Uri(queryParameters: params).query}';
  }

  String _newRefresh() {
    final rt = 'rt_${_counter++}';
    _liveRefreshTokens.add(rt);
    return rt;
  }

  http.Response _json(int status, Object body) => http.Response(
    jsonEncode(body),
    status,
    headers: {'content-type': 'application/json'},
  );

  Future<http.Response> _token(Map<String, String> form) async {
    tokenHits++;
    tokenRequests.add(form);
    final override = tokenOverride;
    if (override != null) return await override(form);
    if (form['client_id'] != clientId) {
      return _json(401, {'error': 'invalid_client'});
    }
    switch (form['grant_type']) {
      case 'authorization_code':
        final grant = _codes.remove(form['code']);
        if (grant == null) return _json(400, {'error': 'invalid_grant'});
        final verifier = form['code_verifier'] ?? '';
        final challenge = base64UrlNoPad(
          crypto.sha256.convert(ascii.encode(verifier)).bytes,
        );
        if (challenge != grant.challenge ||
            form['redirect_uri'] != grant.redirectUri) {
          return _json(400, {'error': 'invalid_grant'});
        }
        return _json(200, {
          'access_token': 'at_${_counter++}',
          'token_type': 'Bearer',
          'expires_in': expiresIn,
          'refresh_token': _newRefresh(),
          'id_token': idToken(nonce: grant.nonce),
        });
      case 'refresh_token':
        final rt = form['refresh_token'];
        if (!_liveRefreshTokens.contains(rt)) {
          return _json(400, {'error': 'invalid_grant'});
        }
        if (rotateRefreshTokens) _liveRefreshTokens.remove(rt);
        return _json(200, {
          'access_token': 'at_${_counter++}',
          'token_type': 'bearer',
          'expires_in': expiresIn,
          if (rotateRefreshTokens) 'refresh_token': _newRefresh(),
          if (idTokenOnRefresh) 'id_token': idToken(),
        });
    }
    return _json(400, {'error': 'unsupported_grant_type'});
  }

  late final MockClient client = MockClient((req) async {
    requests.add(req);
    if (throwNetwork) throw http.ClientException('offline');
    final url = req.url.toString();
    if (url == '$issuer.well-known/openid-configuration') {
      discoveryHits++;
      return _json(discoveryStatus, discovery);
    }
    if (url == discovery['jwks_uri']) {
      jwksHits++;
      final delay = jwksDelay;
      if (delay != null) await delay;
      return _json(jwksStatus, {'keys': jwks});
    }
    if (url == discovery['token_endpoint']) {
      return await _token(Uri.splitQueryString(req.body));
    }
    if (url == discovery['revocation_endpoint']) {
      revocations.add(Uri.splitQueryString(req.body));
      return http.Response('', 200);
    }
    return http.Response('not found', 404);
  });
}
