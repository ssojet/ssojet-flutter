import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:ssojet_flutter/src/errors.dart';
import 'package:ssojet_flutter/src/http.dart';
import 'package:ssojet_flutter/src/jwt.dart';
import 'package:ssojet_flutter/src/pkce.dart';
import 'package:ssojet_flutter/src/rsa.dart';

import 'support/fakes.dart';
import 'support/keys.dart';

void main() {
  final key = MockOidc.sharedKey;
  final clock = FakeClock();
  late List<Map<String, Object?>> keys;
  late int hits;
  late int status;
  late JwksCache jwks;

  setUp(() {
    keys = [key.jwk()];
    hits = 0;
    status = 200;
    clock.now = DateTime.utc(2026, 12, 1, 12);
    final client = MockClient((req) async {
      hits++;
      return http.Response(jsonEncode({'keys': keys}), status);
    });
    jwks = JwksCache(
      HttpTransport(client, const Duration(seconds: 5)),
      () async => 'https://$domain/jwks',
      clock.call,
    );
  });

  Map<String, Object?> claims([Map<String, Object?> extra = const {}]) =>
      <String, Object?>{
        'iss': issuer,
        'sub': 'user_1',
        'aud': clientId,
        'exp': clock.seconds + 300,
        'iat': clock.seconds,
        'nonce': 'n1',
        ...extra,
      }..removeWhere((_, v) => v == null);

  IdTokenCheck check({String? nonce = 'n1', String? expectedSub}) =>
      IdTokenCheck(
        issuer: issuer,
        clientId: clientId,
        clockTolerance: const Duration(seconds: 60),
        now: clock.now,
        nonce: nonce,
        expectedSub: expectedSub,
      );

  Matcher rejects(String fragment) => throwsA(
    isA<SSOJetException>()
        .having((e) => e.code, 'code', SSOJetErrorCode.invalidIdToken)
        .having((e) => e.message, 'message', contains(fragment)),
  );

  test('accepts a valid token', () async {
    final c = await verifyIdToken(key.jwt(claims()), jwks, check());
    expect(c['sub'], 'user_1');
    expect(hits, 1);
    // Cached: no second download.
    await verifyIdToken(key.jwt(claims()), jwks, check());
    expect(hits, 1);
  });

  test(
    'accepts several audiences with azp, and leeway on exp/iat/nbf',
    () async {
      await verifyIdToken(
        key.jwt(
          claims({
            'aud': [clientId, 'other'],
            'azp': clientId,
            'exp': clock.seconds - 30,
            'iat': clock.seconds + 30,
            'nbf': clock.seconds + 30,
          }),
        ),
        jwks,
        check(),
      );
    },
  );

  test('refresh checks skip nonce but pin sub', () async {
    await verifyIdToken(
      key.jwt(claims({'nonce': null})),
      jwks,
      check(nonce: null, expectedSub: 'user_1'),
    );
    await expectLater(
      verifyIdToken(
        key.jwt(claims()),
        jwks,
        check(nonce: null, expectedSub: 'someone_else'),
      ),
      rejects('different user'),
    );
  });

  test('bad signature', () async {
    final t = key.jwt(claims());
    final parts = t.split('.');
    final forged = key.jwt(claims({'sub': 'admin'})).split('.');
    await expectLater(
      verifyIdToken('${forged[0]}.${forged[1]}.${parts[2]}', jwks, check()),
      rejects('signature is invalid'),
    );
  });

  test('a token signed by another key with the same kid', () async {
    final other = TestKey.generate();
    await expectLater(
      verifyIdToken(other.jwt(claims()), jwks, check()),
      rejects('signature is invalid'),
    );
  });

  final cases = <String, (Map<String, Object?>, String)>{
    'wrong iss': ({'iss': 'https://evil.example.com/'}, 'issuer'),
    'missing iss': ({'iss': null}, 'issuer'),
    'wrong aud': ({'aud': 'other'}, 'audience'),
    'aud not a string or list': ({'aud': 5}, 'audience'),
    'azp is another client': ({'azp': 'other'}, 'authorized party'),
    'several aud without azp': (
      {
        'aud': [clientId, 'other'],
      },
      'no authorized party',
    ),
    'expired': ({'exp': 1}, 'expired'),
    'missing exp': ({'exp': null}, 'no expiry'),
    'exp a string': ({'exp': '9999999999'}, 'no expiry'),
    'missing iat': ({'iat': null}, 'no issue time'),
    'iat in the future': ({'iat': 9999999999}, 'future'),
    'nbf in the future': ({'nbf': 9999999999}, 'not valid yet'),
    'nbf not a number': ({'nbf': 'x'}, 'not valid yet'),
    'nonce mismatch': ({'nonce': 'other'}, 'nonce'),
    'nonce missing': ({'nonce': null}, 'nonce'),
    'missing sub': ({'sub': null}, 'subject'),
    'empty sub': ({'sub': ''}, 'subject'),
  };
  for (final MapEntry(key: name, value: c) in cases.entries) {
    test(name, () async {
      await expectLater(
        verifyIdToken(key.jwt(claims(c.$1)), jwks, check()),
        rejects(c.$2),
      );
    });
  }

  test('alg none is refused', () async {
    await expectLater(
      verifyIdToken(unsignedJwt({'alg': 'none'}, claims(), ''), jwks, check()),
      rejects('empty part'),
    );
    await expectLater(
      verifyIdToken(unsignedJwt({'alg': 'none'}, claims()), jwks, check()),
      rejects('"none" is not accepted'),
    );
  });

  test('HS256 signed with the public key is refused', () async {
    await expectLater(
      verifyIdToken(
        unsignedJwt({'alg': 'HS256', 'kid': 'k1'}, claims()),
        jwks,
        check(),
      ),
      rejects('"HS256" is not accepted'),
    );
    expect(hits, 0, reason: 'refused before any key is fetched');
  });

  test('other algorithms and headers are refused', () async {
    for (final alg in ['RS384', 'PS256', 'ES256', null]) {
      await expectLater(
        verifyIdToken(unsignedJwt({'alg': ?alg}, claims()), jwks, check()),
        rejects('is not accepted'),
      );
    }
    await expectLater(
      verifyIdToken(
        key.jwt(
          claims(),
          header: {
            'alg': 'RS256',
            'kid': 'k1',
            'crit': ['x'],
          },
        ),
        jwks,
        check(),
      ),
      rejects('critical'),
    );
    await expectLater(
      verifyIdToken(
        key.jwt(claims(), header: {'alg': 'RS256', 'kid': 5}),
        jwks,
        check(),
      ),
      rejects('kid is invalid'),
    );
  });

  test('malformed tokens', () async {
    for (final t in [
      '',
      'a.b',
      'a.b.c.d',
      '..',
      '!!.e30.c2ln',
      'e30.!!.c2ln',
      'e30.e30.!!',
      '${base64UrlNoPad(utf8.encode('[1]'))}.e30.c2ln',
      'x' * 20000,
    ]) {
      await expectLater(
        verifyIdToken(t, jwks, check()),
        throwsA(isA<SSOJetException>()),
        reason: t.length > 50 ? 'long' : t,
      );
    }
  });

  test('unknown kid refetches once, then waits out the cooldown', () async {
    final rotated = TestKey.generate(kid: 'k2');
    // First use: download, k2 unknown.
    await expectLater(
      verifyIdToken(rotated.jwt(claims()), jwks, check()),
      rejects('unknown key'),
    );
    expect(hits, 1);
    // SSOJet rotates; within the cooldown no new download happens.
    keys = [key.jwk(), rotated.jwk()];
    await expectLater(
      verifyIdToken(rotated.jwt(claims()), jwks, check()),
      rejects('unknown key'),
    );
    expect(hits, 1);
    // After the cooldown, exactly one refetch finds it.
    clock.advance(jwksCooldown);
    await verifyIdToken(rotated.jwt(claims()), jwks, check());
    expect(hits, 2);
    await verifyIdToken(rotated.jwt(claims()), jwks, check());
    expect(hits, 2);
  });

  test('a known key needs no fetch and an unknown kid triggers one', () async {
    await verifyIdToken(key.jwt(claims()), jwks, check());
    clock.advance(const Duration(minutes: 5));
    final rotated = TestKey.generate(kid: 'k9');
    keys = [rotated.jwk()];
    await verifyIdToken(rotated.jwt(claims()), jwks, check());
    expect(hits, 2);
  });

  test('concurrent lookups share one download', () async {
    await Future.wait([
      verifyIdToken(key.jwt(claims()), jwks, check()),
      verifyIdToken(key.jwt(claims()), jwks, check()),
    ]);
    expect(hits, 1);
  });

  test('a token without kid needs exactly one candidate key', () async {
    keys = [key.jwk()];
    await verifyIdToken(key.jwt(claims(), omitKid: true), jwks, check());
    final other = TestKey.generate(kid: null);
    keys = [key.jwk(), other.jwk()];
    clock.advance(jwksCooldown);
    final jwks2 = JwksCache(
      HttpTransport(
        MockClient((_) async => http.Response(jsonEncode({'keys': keys}), 200)),
        const Duration(seconds: 5),
      ),
      () async => 'https://$domain/jwks',
      clock.call,
    );
    await expectLater(
      verifyIdToken(key.jwt(claims(), omitKid: true), jwks2, check()),
      rejects('unknown key'),
    );
  });

  test('unusable JWKs are skipped', () async {
    final small = TestKey.generate(kid: 'small', bits: 1024);
    keys = [
      {'kty': 'EC', 'kid': 'k1'},
      key.jwk(extra: {'use': 'enc'}),
      key.jwk(extra: {'alg': 'RS512'}),
      key.jwk(
        extra: {
          'key_ops': ['encrypt'],
        },
      ),
      key.jwk(extra: {'n': '!!'}),
      key.jwk(extra: {'e': null}),
      small.jwk(),
    ];
    await expectLater(
      verifyIdToken(key.jwt(claims()), jwks, check()),
      rejects('unknown key'),
    );
    await expectLater(
      verifyIdToken(small.jwt(claims()), jwks, check()),
      rejects('unknown key'),
    );
  });

  test('a failing JWKS endpoint is an invalid_id_token error', () async {
    status = 500;
    await expectLater(
      verifyIdToken(key.jwt(claims()), jwks, check()),
      rejects('signing keys answered 500'),
    );
  });

  group('RsaPublicKey', () {
    test('refuses bad exponents', () {
      final jwk = key.jwk();
      for (final e in ['AQ', 'Ag', 'AAAC']) {
        expect(
          () => RsaPublicKey.fromJwk({...jwk, 'e': e}),
          throwsFormatException,
        );
      }
      expect(
        () => RsaPublicKey.fromJwk(const {'n': 5, 'e': 'AQAB'}),
        throwsFormatException,
      );
    });

    test('verifyRs256 refuses wrong lengths and out-of-range signatures', () {
      final k = RsaPublicKey.fromJwk(key.jwk());
      final msg = utf8.encode('hello');
      final sig = key.sign(msg);
      expect(verifyRs256(k, msg, sig), isTrue);
      expect(verifyRs256(k, utf8.encode('hellO'), sig), isFalse);
      expect(verifyRs256(k, msg, sig.sublist(1)), isFalse);
      expect(verifyRs256(k, msg, List.filled(sig.length, 0xff)), isFalse);
    });
  });
}
