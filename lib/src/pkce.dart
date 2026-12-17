import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:meta/meta.dart';

final Random _secure = Random.secure();

/// Base64url without padding (RFC 7515 §2).
String base64UrlNoPad(List<int> bytes) =>
    base64Url.encode(bytes).replaceAll('=', '');

/// Decodes base64url with or without padding. Throws [FormatException].
Uint8List base64UrlDecode(String input) {
  if (!RegExp(r'^[A-Za-z0-9_-]*$').hasMatch(input) || input.length % 4 == 1) {
    throw const FormatException('Not base64url');
  }
  return base64Url.decode(base64Url.normalize(input));
}

/// [length] bytes from the platform CSPRNG.
Uint8List randomBytes(int length) {
  final out = Uint8List(length);
  for (var i = 0; i < length; i++) {
    out[i] = _secure.nextInt(256);
  }
  return out;
}

/// A 256-bit random value, base64url (43 characters). Used for `state`,
/// `nonce` and the PKCE verifier.
String randomToken() => base64UrlNoPad(randomBytes(32));

/// A PKCE pair (RFC 7636). Only S256 is ever produced.
@immutable
class Pkce {
  /// Creates a pair from a verifier.
  Pkce(this.verifier)
    : challenge = base64UrlNoPad(
        crypto.sha256.convert(ascii.encode(verifier)).bytes,
      );

  /// A fresh pair with a 256-bit verifier.
  factory Pkce.generate() => Pkce(randomToken());

  /// The secret sent with the code exchange.
  final String verifier;

  /// `BASE64URL(SHA256(verifier))`, sent with the authorization request.
  final String challenge;

  /// Always `S256`; `plain` is never sent.
  String get method => 'S256';
}

/// Compares two strings in time that depends only on their lengths.
bool constantTimeEquals(String a, String b) {
  final x = utf8.encode(a);
  final y = utf8.encode(b);
  var diff = x.length ^ y.length;
  final n = max(x.length, y.length);
  for (var i = 0; i < n; i++) {
    final p = i < x.length ? x[i] : 0;
    final q = i < y.length ? y[i] : 0;
    diff |= p ^ q;
  }
  return diff == 0;
}
