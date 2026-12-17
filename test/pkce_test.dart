import 'dart:convert';

import 'package:crypto/crypto.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:ssojet_flutter/src/pkce.dart';

void main() {
  test('randomToken is 256 bits of base64url and unique', () {
    final seen = <String>{};
    for (var i = 0; i < 200; i++) {
      final t = randomToken();
      expect(t, matches(RegExp(r'^[A-Za-z0-9_-]{43}$')));
      expect(seen.add(t), isTrue);
    }
  });

  test('PKCE uses S256 (RFC 7636 appendix B vector)', () {
    final p = Pkce('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk');
    expect(p.challenge, 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM');
    expect(p.method, 'S256');
  });

  test('Pkce.generate matches its own challenge', () {
    final p = Pkce.generate();
    expect(p.verifier.length, 43);
    expect(
      p.challenge,
      base64UrlNoPad(sha256.convert(ascii.encode(p.verifier)).bytes),
    );
  });

  test('constantTimeEquals', () {
    expect(constantTimeEquals('abc', 'abc'), isTrue);
    expect(constantTimeEquals('abc', 'abd'), isFalse);
    expect(constantTimeEquals('abc', 'ab'), isFalse);
    expect(constantTimeEquals('', ''), isTrue);
    expect(constantTimeEquals('', 'a'), isFalse);
  });

  test('base64UrlDecode', () {
    expect(base64UrlDecode('AQID'), [1, 2, 3]);
    expect(base64UrlDecode('AQ'), [1]);
    expect(() => base64UrlDecode('A'), throwsFormatException);
    expect(() => base64UrlDecode('A+B/'), throwsFormatException);
  });
}
