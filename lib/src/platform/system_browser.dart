import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_web_auth_2/flutter_web_auth_2.dart';

import 'package:ssojet_flutter/src/browser.dart';
import 'package:ssojet_flutter/src/errors.dart';
import 'package:ssojet_flutter/src/url.dart';

/// Signature of `FlutterWebAuth2.authenticate`, injectable for tests.
typedef WebAuthenticate = Future<String> Function({
  required String url,
  required String callbackUrlScheme,
  FlutterWebAuth2Options options,
});

/// The system browser through `flutter_web_auth_2`:
/// ASWebAuthenticationSession on iOS, an Auth Tab or Custom Tab on Android.
///
/// Other platforms are refused: `flutter_web_auth_2` signs in through a
/// WebView or a local HTTP server there, which this package does not accept.
class SystemBrowser implements AuthBrowser {
  /// Creates the default browser.
  const SystemBrowser({
    @visibleForTesting this._authenticate,
    @visibleForTesting this._platform,
    @visibleForTesting this._isWeb = kIsWeb,
  });

  final WebAuthenticate? _authenticate;
  final TargetPlatform? _platform;
  final bool _isWeb;

  @override
  Future<String?> authenticate(
    String url, {
    required String redirectUri,
    required bool ephemeral,
  }) async {
    final platform = _platform ?? defaultTargetPlatform;
    if (_isWeb ||
        (platform != TargetPlatform.iOS &&
            platform != TargetPlatform.android)) {
      throw const SSOJetException(
        SSOJetErrorCode.unsupportedPlatform,
        'Sign-in is supported on iOS and Android only',
      );
    }
    final redirect = parseUrl(redirectUri)!;
    final https = redirect.scheme == 'https';
    final options = FlutterWebAuth2Options(
      preferEphemeral: ephemeral,
      httpsHost: https ? redirect.host : null,
      httpsPath: https ? redirect.path : null,
    );
    final run = _authenticate ?? FlutterWebAuth2.authenticate;
    try {
      return await run(
        url: url,
        callbackUrlScheme: redirect.scheme,
        options: options,
      );
    } on PlatformException catch (e) {
      if (e.code == 'CANCELED' || e.code == 'CANCELLED') return null;
      rethrow;
    }
  }
}
