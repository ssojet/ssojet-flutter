import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:meta/meta.dart';

import 'package:ssojet_flutter/src/errors.dart';
import 'package:ssojet_flutter/src/http.dart';
import 'package:ssojet_flutter/src/pkce.dart';
import 'package:ssojet_flutter/src/rsa.dart';

const int _maxTokenLength = 16 * 1024;

/// Minimum time between two JWKS downloads, so tokens naming unknown `kid`s
/// cannot make the app hammer SSOJet.
const Duration jwksCooldown = Duration(seconds: 30);

SSOJetException _invalid(String message, [Object? cause]) =>
    SSOJetException(SSOJetErrorCode.invalidIdToken, message, cause: cause);

Map<String, Object?> _segment(String segment, String what) {
  Object? value;
  try {
    value = jsonDecode(utf8.decode(base64UrlDecode(segment)));
  } on FormatException catch (cause) {
    throw _invalid('ID token $what is not valid base64url JSON', cause);
  }
  if (value is! Map<String, Object?>) {
    throw _invalid('ID token $what is not a JSON object');
  }
  return value;
}

/// A compact JWS split and decoded, not verified.
@immutable
class DecodedJwt {
  /// Creates a decoded token.
  const DecodedJwt(this.header, this.payload, this.signingInput, this.sig);

  /// The protected header.
  final Map<String, Object?> header;

  /// The claims.
  final Map<String, Object?> payload;

  /// `base64url(header).base64url(payload)`, the bytes that were signed.
  final String signingInput;

  /// The signature bytes.
  final Uint8List sig;
}

/// Splits a compact JWS and decodes header and payload. Verifies nothing:
/// only for reading back a token this app already verified.
DecodedJwt decodeJwt(String token) {
  if (token.isEmpty || token.length > _maxTokenLength) {
    throw _invalid('ID token is missing or too large');
  }
  final parts = token.split('.');
  if (parts.length != 3) {
    throw _invalid('ID token is not a compact JWS (it may be encrypted)');
  }
  if (parts.any((p) => p.isEmpty)) throw _invalid('ID token has an empty part');
  final Uint8List sig;
  try {
    sig = base64UrlDecode(parts[2]);
  } on FormatException catch (cause) {
    throw _invalid('ID token signature is not valid base64url', cause);
  }
  return DecodedJwt(
    _segment(parts[0], 'header'),
    _segment(parts[1], 'payload'),
    '${parts[0]}.${parts[1]}',
    sig,
  );
}

/// SSOJet's signing keys, downloaded on demand and kept for the life of the
/// client.
class JwksCache {
  /// Creates a cache that reads the key set from the URL `uri` returns.
  JwksCache(this._http, this._uri, this._now);

  final HttpTransport _http;
  final Future<String> Function() _uri;
  final DateTime Function() _now;

  Map<String, RsaPublicKey> _keys = const {};
  List<RsaPublicKey> _anonymous = const [];
  DateTime? _lastFetch;
  Future<void>? _inflight;

  /// The key for [kid], downloading the key set at most once per
  /// [jwksCooldown] when it is not known.
  Future<RsaPublicKey?> getKey(String? kid) async {
    final found = _lookup(kid);
    if (found != null) return found;
    final inflight = _inflight;
    if (inflight != null) {
      await inflight;
      return _lookup(kid);
    }
    final last = _lastFetch;
    if (last != null && _now().difference(last) < jwksCooldown) return null;
    await (_inflight ??= _download().whenComplete(() => _inflight = null));
    return _lookup(kid);
  }

  RsaPublicKey? _lookup(String? kid) {
    if (kid != null) return _keys[kid];
    // A token without `kid` is accepted only when exactly one key could have
    // signed it.
    final all = [..._keys.values, ..._anonymous];
    return all.length == 1 ? all.single : null;
  }

  Future<void> _download() async {
    _lastFetch = _now();
    final res = await _http.getJson(await _uri());
    final keysJson = res.object?['keys'];
    if (res.status != 200 || keysJson is! List) {
      throw SSOJetException(
        SSOJetErrorCode.invalidIdToken,
        'SSOJet signing keys answered ${res.status}',
        status: res.status,
      );
    }
    final keys = <String, RsaPublicKey>{};
    final anonymous = <RsaPublicKey>[];
    for (final jwk in keysJson) {
      if (jwk is! Map<String, Object?> || jwk['kty'] != 'RSA') continue;
      if (jwk['use'] != null && jwk['use'] != 'sig') continue;
      if (jwk['alg'] != null && jwk['alg'] != 'RS256') continue;
      final ops = jwk['key_ops'];
      if (ops is List && !ops.contains('verify')) continue;
      final RsaPublicKey key;
      try {
        key = RsaPublicKey.fromJwk(jwk);
      } on FormatException {
        continue;
      }
      final kid = jwk['kid'];
      if (kid is String) {
        keys[kid] = key;
      } else {
        anonymous.add(key);
      }
    }
    _keys = keys;
    _anonymous = anonymous;
  }
}

/// What an ID token must satisfy.
@immutable
class IdTokenCheck {
  /// Creates the expectations.
  const IdTokenCheck({
    required this.issuer,
    required this.clientId,
    required this.clockTolerance,
    required this.now,
    this.nonce,
    this.expectedSub,
  });

  /// Exact `iss`.
  final String issuer;

  /// Must be in `aud`.
  final String clientId;

  /// Allowed skew for `exp`, `iat` and `nbf`.
  final Duration clockTolerance;

  /// The current time.
  final DateTime now;

  /// Required on a token from the code exchange; null on refresh.
  final String? nonce;

  /// On refresh, the `sub` of the signed-in user (OIDC Core §12.2).
  final String? expectedSub;
}

/// Verifies an ID token as OIDC Core §3.1.3.7 requires: an RS256 signature by
/// a key from SSOJet's JWKS, then `iss`, `aud`/`azp`, `exp`, `iat`, `nbf`,
/// `nonce` and `sub`. Claims are read only after the signature checks out.
Future<Map<String, Object?>> verifyIdToken(
  String token,
  JwksCache jwks,
  IdTokenCheck check,
) async {
  final jwt = decodeJwt(token);
  final header = jwt.header;
  final payload = jwt.payload;

  // Only RS256, the one algorithm SSOJet signs with. This also refuses `none`
  // and every HMAC algorithm (which a public key would "verify").
  if (header['alg'] != 'RS256') {
    throw _invalid('ID token algorithm "${header['alg']}" is not accepted');
  }
  if (header.containsKey('crit')) {
    throw _invalid('ID token has critical header parameters');
  }
  final kid = header['kid'];
  if (kid != null && kid is! String) throw _invalid('ID token kid is invalid');

  final key = await jwks.getKey(kid as String?);
  if (key == null) throw _invalid('ID token is signed by an unknown key');
  if (!verifyRs256(key, ascii.encode(jwt.signingInput), jwt.sig)) {
    throw _invalid('ID token signature is invalid');
  }

  if (payload['iss'] != check.issuer) {
    throw _invalid('ID token issuer does not match');
  }
  final aud = payload['aud'];
  final audiences = switch (aud) {
    final String a => [a],
    final List<Object?> list => list,
    _ => null,
  };
  if (audiences == null || !audiences.contains(check.clientId)) {
    throw _invalid('ID token audience does not include this client');
  }
  final azp = payload['azp'];
  if (azp != null && azp != check.clientId) {
    throw _invalid('ID token authorized party is another client');
  }
  if (audiences.length > 1 && azp == null) {
    throw _invalid('ID token has several audiences and no authorized party');
  }

  final now = check.now.millisecondsSinceEpoch / 1000;
  final tol = check.clockTolerance.inMilliseconds / 1000;
  final exp = payload['exp'];
  if (exp is! num) throw _invalid('ID token has no expiry');
  if (now > exp + tol) throw _invalid('ID token has expired');
  final iat = payload['iat'];
  if (iat is! num) throw _invalid('ID token has no issue time');
  if (iat > now + tol) throw _invalid('ID token was issued in the future');
  final nbf = payload['nbf'];
  if (nbf != null && (nbf is! num || nbf > now + tol)) {
    throw _invalid('ID token is not valid yet');
  }

  final nonce = check.nonce;
  if (nonce != null) {
    final got = payload['nonce'];
    if (got is! String || !constantTimeEquals(got, nonce)) {
      throw _invalid('ID token nonce does not match the sign-in request');
    }
  }
  final sub = payload['sub'];
  if (sub is! String || sub.isEmpty) throw _invalid('ID token has no subject');
  if (check.expectedSub != null && sub != check.expectedSub) {
    throw _invalid('Refreshed ID token is for a different user');
  }
  return payload;
}
