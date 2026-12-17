import 'package:flutter/services.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:flutter_web_auth_2/flutter_web_auth_2.dart';
import 'package:ssojet_flutter/ssojet_flutter.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('SystemBrowser', () {
    late List<(String, String, FlutterWebAuth2Options)> calls;
    late Future<String> Function() answer;

    setUp(() {
      calls = [];
      answer = () async => 'com.example.app://callback?code=1';
    });

    SystemBrowser browser({TargetPlatform? platform, bool isWeb = false}) =>
        SystemBrowser(
          platform: platform ?? TargetPlatform.android,
          isWeb: isWeb,
          authenticate:
              ({
                required url,
                required callbackUrlScheme,
                options = const FlutterWebAuth2Options(),
              }) {
                calls.add((url, callbackUrlScheme, options));
                return answer();
              },
        );

    test('custom scheme on Android and iOS', () async {
      for (final p in [TargetPlatform.android, TargetPlatform.iOS]) {
        final r = await browser(platform: p).authenticate(
          'https://x/auth',
          redirectUri: 'com.example.app://callback',
          ephemeral: true,
        );
        expect(r, 'com.example.app://callback?code=1');
      }
      expect(calls.first.$2, 'com.example.app');
      expect(calls.first.$3.preferEphemeral, isTrue);
      expect(calls.first.$3.httpsHost, isNull);
    });

    test('https redirect sets host and path', () async {
      await browser().authenticate(
        'https://x/auth',
        redirectUri: 'https://app.example.com/cb',
        ephemeral: false,
      );
      expect(calls.single.$2, 'https');
      expect(calls.single.$3.httpsHost, 'app.example.com');
      expect(calls.single.$3.httpsPath, '/cb');
      expect(calls.single.$3.preferEphemeral, isFalse);
    });

    test('CANCELED is a null result; other errors propagate', () async {
      answer = () async =>
          throw PlatformException(code: 'CANCELED', message: 'closed');
      expect(
        await browser().authenticate(
          'u',
          redirectUri: 'a://b',
          ephemeral: false,
        ),
        isNull,
      );
      answer = () async => throw PlatformException(code: 'FAILED');
      await expectLater(
        browser().authenticate('u', redirectUri: 'a://b', ephemeral: false),
        throwsA(isA<PlatformException>()),
      );
    });

    test('refuses web and desktop, which would use a WebView', () async {
      for (final b in [
        browser(isWeb: true),
        browser(platform: TargetPlatform.windows),
        browser(platform: TargetPlatform.linux),
        browser(platform: TargetPlatform.macOS),
      ]) {
        await expectLater(
          b.authenticate('u', redirectUri: 'a://b', ephemeral: false),
          throwsA(
            isA<SSOJetException>().having(
              (e) => e.code,
              'code',
              SSOJetErrorCode.unsupportedPlatform,
            ),
          ),
        );
      }
      expect(calls, isEmpty);
    });

    test('defaults to the real plugin', () {
      expect(const SystemBrowser(), isA<AuthBrowser>());
    });
  });

  group('KeychainStore', () {
    setUp(() => FlutterSecureStorage.setMockInitialValues({}));

    test('reads, writes and deletes through flutter_secure_storage', () async {
      final s = KeychainStore(platform: TargetPlatform.iOS);
      expect(await s.isAvailable(), isTrue);
      await s.write('k', 'v');
      expect(await s.read('k'), 'v');
      await s.delete('k');
      expect(await s.read('k'), isNull);
    });

    test('is unavailable on web and desktop', () async {
      expect(await KeychainStore(isWeb: true).isAvailable(), isFalse);
      for (final p in [
        TargetPlatform.linux,
        TargetPlatform.windows,
        TargetPlatform.macOS,
        TargetPlatform.fuchsia,
      ]) {
        expect(await KeychainStore(platform: p).isAvailable(), isFalse);
      }
    });

    test('a failing keystore is unavailable', () async {
      final s = KeychainStore(
        platform: TargetPlatform.android,
        storage: _ThrowingStorage(),
      );
      expect(await s.isAvailable(), isFalse);
    });

    test('defaults never sync to iCloud', () {
      expect(
        defaultIOSOptions.toMap()['accessibility'],
        KeychainAccessibility.first_unlock_this_device.name,
      );
      expect(defaultIOSOptions.toMap()['synchronizable'], 'false');
      expect(defaultAndroidOptions, isA<AndroidOptions>());
    });
  });
}

class _ThrowingStorage extends FlutterSecureStorage {
  @override
  Future<bool> containsKey({
    required String key,
    AppleOptions? iOptions,
    AndroidOptions? aOptions,
    LinuxOptions? lOptions,
    WebOptions? webOptions,
    AppleOptions? mOptions,
    WindowsOptions? wOptions,
  }) async => throw PlatformException(code: 'KEYSTORE');
}
