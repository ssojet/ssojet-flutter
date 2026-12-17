import 'dart:convert';

import 'package:meta/meta.dart';

import 'package:ssojet_flutter/src/errors.dart';

/// Where the client keeps tokens between launches.
///
/// The default, `KeychainStore`, uses the iOS Keychain and Android
/// Keystore. Implement this only to add something stronger (for example a
/// biometric-gated store); never back it with plain files or preferences.
abstract interface class SecureStore {
  /// Whether the store can be used on this device at all.
  Future<bool> isAvailable();

  /// The value for [key], or null.
  Future<String?> read(String key);

  /// Stores [value] under [key].
  Future<void> write(String key, String value);

  /// Removes [key]. Not an error when it is absent.
  Future<void> delete(String key);
}

/// What is kept on the device between launches.
@immutable
class StoredSession {
  /// Creates a session.
  const StoredSession({
    required this.accessToken,
    required this.expiresAt,
    required this.idToken,
    this.refreshToken,
  });

  /// The access token. Empty when only the refresh token survived.
  final String accessToken;

  /// When the access token expires. Epoch zero when unknown.
  final DateTime expiresAt;

  /// The refresh token, when SSOJet issued one.
  final String? refreshToken;

  /// The ID token this app verified before storing it.
  final String idToken;
}

/// A sign-in that has opened the browser but not come back yet.
@immutable
class PendingSignIn {
  /// Creates a pending sign-in.
  const PendingSignIn({
    required this.state,
    required this.nonce,
    required this.codeVerifier,
    required this.redirectUri,
    required this.createdAt,
  });

  /// The `state` sent.
  final String state;

  /// The `nonce` sent.
  final String nonce;

  /// The PKCE verifier.
  final String codeVerifier;

  /// The redirect URI the request used.
  final String redirectUri;

  /// When the browser was opened.
  final DateTime createdAt;

  Map<String, Object> _toJson() => {
    'state': state,
    'nonce': nonce,
    'codeVerifier': codeVerifier,
    'redirectUri': redirectUri,
    'createdAt': createdAt.millisecondsSinceEpoch,
  };
}

/// A pending sign-in older than this is discarded.
const Duration pendingTtl = Duration(minutes: 10);

final DateTime _epoch = DateTime.fromMillisecondsSinceEpoch(0, isUtc: true);

/// Lays the session out over a [SecureStore]: one entry per token, because
/// Keychain/Keystore entries are meant to be small.
class SessionStore {
  /// Creates a session store for [clientId].
  SessionStore(this._store, String clientId)
    : _prefix =
          'ssojet.'
          '${clientId.replaceAll(RegExp('[^A-Za-z0-9._-]'), '_')}.';

  final SecureStore _store;
  final String _prefix;

  String get _at => '${_prefix}at';
  String get _rt => '${_prefix}rt';
  String get _idt => '${_prefix}idt';
  String get _meta => '${_prefix}meta';
  String get _pending => '${_prefix}pending';

  /// Whether the underlying store works.
  Future<bool> isAvailable() async {
    try {
      return await _store.isAvailable();
    } on Object {
      return false;
    }
  }

  /// The stored session, or null.
  Future<StoredSession?> load() async {
    final accessToken = await _store.read(_at);
    final refreshToken = await _store.read(_rt);
    final idToken = await _store.read(_idt);
    final meta = await _store.read(_meta);
    if (idToken == null || idToken.isEmpty) return null;
    if ((accessToken ?? '').isEmpty && (refreshToken ?? '').isEmpty) {
      return null;
    }
    var expiresAt = _epoch;
    if (meta != null) {
      try {
        final parsed = jsonDecode(meta);
        if (parsed is Map && parsed['expiresAt'] is int) {
          expiresAt = DateTime.fromMillisecondsSinceEpoch(
            parsed['expiresAt'] as int,
            isUtc: true,
          );
        }
      } on FormatException {
        expiresAt = _epoch;
      }
    }
    // Without the metadata the access token's age is unknown: treat it as
    // expired so the next getAccessToken() refreshes.
    final hasAccess = accessToken != null && accessToken.isNotEmpty;
    return StoredSession(
      accessToken: accessToken ?? '',
      expiresAt: hasAccess ? expiresAt : _epoch,
      refreshToken: (refreshToken ?? '').isEmpty ? null : refreshToken,
      idToken: idToken,
    );
  }

  /// Writes a session. The order matters for refresh-token rotation: the
  /// metadata goes first (deleted) and last (written), and the new refresh
  /// token is stored before anything else. If the app dies part-way, the
  /// next launch finds the newest refresh token and no expiry, and refreshes.
  Future<void> save(StoredSession session) async {
    await _store.delete(_meta);
    final rt = session.refreshToken;
    if (rt != null) {
      await _store.write(_rt, rt);
    } else {
      await _store.delete(_rt);
    }
    await _store.write(_idt, session.idToken);
    await _store.write(_at, session.accessToken);
    await _store.write(
      _meta,
      jsonEncode({'expiresAt': session.expiresAt.millisecondsSinceEpoch}),
    );
  }

  /// Removes every token. Each delete is attempted even if another fails;
  /// throws [SSOJetErrorCode.storageUnavailable] if any did.
  Future<void> clear() async {
    Object? failure;
    for (final key in [_meta, _at, _rt, _idt, _pending]) {
      try {
        await _store.delete(key);
      } on Object catch (e) {
        failure ??= e;
      }
    }
    if (failure != null) {
      throw SSOJetException(
        SSOJetErrorCode.storageUnavailable,
        'Could not clear the stored session',
        cause: failure,
      );
    }
  }

  /// Remembers a sign-in in progress. Kept in secure storage: the verifier is
  /// a secret.
  Future<void> savePending(PendingSignIn pending) =>
      _store.write(_pending, jsonEncode(pending._toJson()));

  /// The sign-in in progress, if one was started less than [pendingTtl] ago.
  /// Anything else stored there is deleted.
  Future<PendingSignIn?> loadPending(DateTime now) async {
    final raw = await _store.read(_pending);
    if (raw == null) return null;
    try {
      final p = jsonDecode(raw);
      if (p is Map<String, Object?> &&
          p['state'] is String &&
          p['nonce'] is String &&
          p['codeVerifier'] is String &&
          p['redirectUri'] is String &&
          p['createdAt'] is int) {
        final createdAt = DateTime.fromMillisecondsSinceEpoch(
          p['createdAt']! as int,
          isUtc: true,
        );
        final age = now.difference(createdAt);
        if (!age.isNegative && age < pendingTtl) {
          return PendingSignIn(
            state: p['state']! as String,
            nonce: p['nonce']! as String,
            codeVerifier: p['codeVerifier']! as String,
            redirectUri: p['redirectUri']! as String,
            createdAt: createdAt,
          );
        }
      }
    } on FormatException {
      // Discarded below.
    }
    await clearPending();
    return null;
  }

  /// Forgets the sign-in in progress.
  Future<void> clearPending() => _store.delete(_pending);
}
