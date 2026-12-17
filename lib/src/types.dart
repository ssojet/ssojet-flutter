import 'package:meta/meta.dart';

import 'package:ssojet_flutter/src/errors.dart';

/// Claims kept out of [SSOJetUser.claims]: they describe the token, not the
/// user.
const Set<String> _nonUserClaims = {
  'nonce',
  'at_hash',
  'c_hash',
  's_hash',
  'sid',
  'auth_time',
  'jti',
};

/// The signed-in user, from the verified ID token. Same shape as in the
/// other SSOJet SDKs.
@immutable
class SSOJetUser {
  /// Creates a user.
  const SSOJetUser({
    required this.sub,
    this.email,
    this.name,
    this.claims = const {},
  });

  /// Builds a user from verified ID token claims.
  factory SSOJetUser.fromClaims(Map<String, Object?> claims) {
    final email = claims['email'];
    final name = claims['name'];
    return SSOJetUser(
      sub: claims['sub']! as String,
      email: email is String ? email : null,
      name: name is String ? name : null,
      claims: Map.unmodifiable({
        for (final e in claims.entries)
          if (!_nonUserClaims.contains(e.key)) e.key: e.value,
      }),
    );
  }

  /// Stable user identifier (the ID token's `sub`).
  final String sub;

  /// The `email` claim, when present.
  final String? email;

  /// The `name` claim, when present.
  final String? name;

  /// Every claim about the user from the ID token. Never a token.
  final Map<String, Object?> claims;

  @override
  String toString() => 'SSOJetUser(sub: $sub)';
}

/// A snapshot of the client's state.
@immutable
class SSOJetState {
  /// Creates a state.
  const SSOJetState({
    required this.isLoaded,
    required this.isSignedIn,
    this.user,
    this.error,
  });

  /// Before the stored session has been read.
  static const SSOJetState loading = SSOJetState(
    isLoaded: false,
    isSignedIn: false,
  );

  /// Known to be signed out.
  static const SSOJetState signedOut = SSOJetState(
    isLoaded: true,
    isSignedIn: false,
  );

  /// False until the stored session has been read from the keychain.
  final bool isLoaded;

  /// True when there is a session.
  final bool isSignedIn;

  /// The signed-in user, or null.
  final SSOJetUser? user;

  /// The last error from a background operation (restoring the session, an
  /// interrupted sign-in, an ended session), or null.
  final SSOJetException? error;

  /// A copy with [error] replaced.
  SSOJetState withError(SSOJetException? error) => SSOJetState(
    isLoaded: true,
    isSignedIn: isSignedIn,
    user: user,
    error: error,
  );
}

/// What `signIn()` completes with. Failures throw [SSOJetException].
sealed class SignInResult {
  const SignInResult();
}

/// The user signed in.
final class SignInSuccess extends SignInResult {
  /// Creates a success.
  const SignInSuccess(this.user);

  /// Who signed in.
  final SSOJetUser user;
}

/// The user closed the browser before finishing.
final class SignInCancelled extends SignInResult {
  /// Creates a cancellation.
  const SignInCancelled();
}
