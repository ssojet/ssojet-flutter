import 'package:flutter/foundation.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';

import 'package:ssojet_flutter/src/storage.dart';

/// The default iOS options: readable after the first unlock so a background
/// refresh works, never synced to iCloud or restored to another device.
const IOSOptions defaultIOSOptions = IOSOptions(
  accessibility: KeychainAccessibility.first_unlock_this_device,
  accountName: 'ssojet_flutter',
);

/// The default Android options: AES-GCM data encryption with the key
/// wrapped by an Android Keystore key.
const AndroidOptions defaultAndroidOptions = AndroidOptions(
  storageNamespace: 'ssojet_flutter',
);

/// Tokens in the iOS Keychain and Android Keystore, through
/// `flutter_secure_storage`.
///
/// There is deliberately no fallback. On any other platform (web, desktop)
/// [isAvailable] is false and signing in fails with `storageUnavailable`,
/// rather than tokens going into local storage or a file.
class KeychainStore implements SecureStore {
  /// Creates the default store. Pass [storage] to change Keychain or
  /// Keystore options (for example a stricter accessibility class).
  KeychainStore({
    FlutterSecureStorage? storage,
    @visibleForTesting this._platform,
    @visibleForTesting this._isWeb = kIsWeb,
  }) : _storage =
           storage ??
           const FlutterSecureStorage(
             iOptions: defaultIOSOptions,
             aOptions: defaultAndroidOptions,
           );

  final FlutterSecureStorage _storage;
  final TargetPlatform? _platform;
  final bool _isWeb;

  @override
  Future<bool> isAvailable() async {
    final platform = _platform ?? defaultTargetPlatform;
    if (_isWeb ||
        (platform != TargetPlatform.iOS &&
            platform != TargetPlatform.android)) {
      return false;
    }
    try {
      await _storage.containsKey(key: 'ssojet.probe');
      return true;
    } on Object {
      return false;
    }
  }

  @override
  Future<String?> read(String key) => _storage.read(key: key);

  @override
  Future<void> write(String key, String value) =>
      _storage.write(key: key, value: value);

  @override
  Future<void> delete(String key) => _storage.delete(key: key);
}
