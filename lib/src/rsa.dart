import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:meta/meta.dart';

import 'package:ssojet_flutter/src/pkce.dart';

/// An RSA public key from a JWK.
@immutable
class RsaPublicKey {
  /// Creates a key. Use [RsaPublicKey.fromJwk].
  const RsaPublicKey(this.modulus, this.exponent);

  /// Imports the `n` and `e` members of an RSA JWK.
  ///
  /// Refuses keys under 2048 bits or over 8192 bits, and exponents that are
  /// even or smaller than 3. Throws [FormatException].
  factory RsaPublicKey.fromJwk(Map<String, Object?> jwk) {
    final n = jwk['n'];
    final e = jwk['e'];
    if (n is! String || e is! String) {
      throw const FormatException('RSA JWK needs n and e');
    }
    final modulus = _toBigInt(base64UrlDecode(n));
    final exponent = _toBigInt(base64UrlDecode(e));
    if (modulus.bitLength < 2048 || modulus.bitLength > 8192) {
      throw const FormatException('RSA key size is not accepted');
    }
    if (exponent < BigInt.from(3) || exponent.isEven || exponent >= modulus) {
      throw const FormatException('RSA exponent is not accepted');
    }
    return RsaPublicKey(modulus, exponent);
  }

  /// The modulus `n`.
  final BigInt modulus;

  /// The public exponent `e`.
  final BigInt exponent;

  /// Length of the modulus in bytes.
  int get byteLength => (modulus.bitLength + 7) >> 3;
}

BigInt _toBigInt(List<int> bytes) {
  var result = BigInt.zero;
  for (final b in bytes) {
    result = (result << 8) | BigInt.from(b);
  }
  return result;
}

Uint8List _toBytes(BigInt value, int length) {
  final out = Uint8List(length);
  var v = value;
  final mask = BigInt.from(0xff);
  for (var i = length - 1; i >= 0; i--) {
    out[i] = (v & mask).toInt();
    v = v >> 8;
  }
  return out;
}

// DER prefix of DigestInfo for SHA-256 (RFC 8017 §9.2, note 1).
const List<int> _sha256DigestInfo = [
  0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, //
  0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
];

/// RSASSA-PKCS1-v1_5 verification with SHA-256 (RS256), RFC 8017 §8.2.2.
///
/// The expected encoded message is built in full and compared byte for byte,
/// rather than parsed out of the signature, so malformed paddings and
/// Bleichenbacher-style forgeries cannot slip through a lenient parser.
bool verifyRs256(RsaPublicKey key, List<int> message, List<int> signature) {
  final k = key.byteLength;
  if (signature.length != k) return false;
  final s = _toBigInt(signature);
  if (s >= key.modulus) return false;
  final em = _toBytes(s.modPow(key.exponent, key.modulus), k);

  final hash = crypto.sha256.convert(message).bytes;
  final t = [..._sha256DigestInfo, ...hash];
  if (k < t.length + 11) return false;
  final expected = Uint8List(k)
    ..[0] = 0x00
    ..[1] = 0x01;
  final psEnd = k - t.length - 1;
  for (var i = 2; i < psEnd; i++) {
    expected[i] = 0xff;
  }
  expected[psEnd] = 0x00;
  expected.setRange(psEnd + 1, k, t);

  var diff = 0;
  for (var i = 0; i < k; i++) {
    diff |= em[i] ^ expected[i];
  }
  return diff == 0;
}
