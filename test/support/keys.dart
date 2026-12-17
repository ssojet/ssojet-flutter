import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:pointycastle/export.dart';
import 'package:ssojet_flutter/src/pkce.dart';

/// An RSA key pair generated for the tests, with helpers to sign JWTs.
class TestKey {
  TestKey._(this.publicKey, this.privateKey, this.kid);

  /// Generates a fresh key (2048 bits unless [bits] says otherwise).
  factory TestKey.generate({String? kid = 'k1', int bits = 2048}) {
    final seed = Uint8List.fromList(
      List.generate(32, (_) => Random.secure().nextInt(256)),
    );
    final rnd = FortunaRandom()..seed(KeyParameter(seed));
    final gen = RSAKeyGenerator()
      ..init(
        ParametersWithRandom(
          RSAKeyGeneratorParameters(BigInt.from(65537), bits, 64),
          rnd,
        ),
      );
    final pair = gen.generateKeyPair();
    return TestKey._(pair.publicKey, pair.privateKey, kid);
  }

  final RSAPublicKey publicKey;
  final RSAPrivateKey privateKey;
  final String? kid;

  static List<int> _bytes(BigInt v) {
    final out = <int>[];
    var x = v;
    while (x > BigInt.zero) {
      out.insert(0, (x & BigInt.from(0xff)).toInt());
      x = x >> 8;
    }
    return out;
  }

  /// The public JWK.
  Map<String, Object?> jwk({Map<String, Object?> extra = const {}}) => {
    'kty': 'RSA',
    'use': 'sig',
    'alg': 'RS256',
    'kid': ?kid,
    'n': base64UrlNoPad(_bytes(publicKey.modulus!)),
    'e': base64UrlNoPad(_bytes(publicKey.exponent!)),
    ...extra,
  };

  /// RS256 signature of [input].
  Uint8List sign(List<int> input) {
    final signer = RSASigner(SHA256Digest(), '0609608648016503040201')
      ..init(true, PrivateKeyParameter<RSAPrivateKey>(privateKey));
    return signer.generateSignature(Uint8List.fromList(input)).bytes;
  }

  /// A signed compact JWT.
  String jwt(
    Map<String, Object?> claims, {
    Map<String, Object?>? header,
    bool omitKid = false,
  }) {
    final h =
        header ?? {'alg': 'RS256', 'typ': 'JWT', if (!omitKid) 'kid': ?kid};
    final input =
        '${base64UrlNoPad(utf8.encode(jsonEncode(h)))}.'
        '${base64UrlNoPad(utf8.encode(jsonEncode(claims)))}';
    return '$input.${base64UrlNoPad(sign(ascii.encode(input)))}';
  }
}

/// A JWT with an arbitrary header and signature, for negative tests.
String unsignedJwt(
  Map<String, Object?> header,
  Map<String, Object?> claims, [
  String signature = 'c2ln',
]) =>
    '${base64UrlNoPad(utf8.encode(jsonEncode(header)))}.'
    '${base64UrlNoPad(utf8.encode(jsonEncode(claims)))}.$signature';
