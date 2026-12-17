import 'package:flutter_test/flutter_test.dart';
import 'package:ssojet_flutter/src/url.dart';

void main() {
  group('parseUrl', () {
    test('parses a custom scheme redirect', () {
      final p = parseUrl('com.Example.App://Callback/x?a=1#f')!;
      expect(p.scheme, 'com.example.app');
      expect(p.host, 'callback');
      expect(p.hasAuthority, isTrue);
      expect(p.path, '/x');
      expect(p.query, 'a=1');
      expect(p.fragment, 'f');
    });

    test('parses a URI without authority', () {
      final p = parseUrl('com.example.app:/callback')!;
      expect(p.hasAuthority, isFalse);
      expect(p.host, '');
      expect(p.path, '/callback');
      expect(p.query, isNull);
    });

    test('keeps the port', () {
      final p = parseUrl('https://a.example.com:8443/x')!;
      expect(p.port, '8443');
      expect(p.host, 'a.example.com');
    });

    for (final bad in [
      'no-scheme',
      'https://user@host/',
      r'https://host\@evil/',
      'https://ho st/',
      'https://[::1]/',
      'https://host:abc/',
      'https://hÃ¶st/',
      '1http://x',
      '',
      'https://host/${'a' * 9000}',
    ]) {
      final name = bad.length > 40 ? '${bad.substring(0, 20)}...' : bad;
      test('refuses "$name"', () => expect(parseUrl(bad), isNull));
    }
  });

  test('isHttpsUrl', () {
    expect(isHttpsUrl('https://x.com/a'), isTrue);
    expect(isHttpsUrl('http://x.com/a'), isFalse);
    expect(isHttpsUrl('https:///a'), isFalse);
    expect(isHttpsUrl('nope'), isFalse);
  });

  group('parseQuery', () {
    test('decodes', () {
      expect(parseQuery(''), isEmpty);
      expect(parseQuery('a=1&b=x+y&c=%2F&d&&e='), {
        'a': '1',
        'b': 'x y',
        'c': '/',
        'd': '',
        'e': '',
      });
    });
    test('refuses repeated parameters', () {
      expect(() => parseQuery('a=1&a=2'), throwsFormatException);
    });
    test('refuses malformed escapes', () {
      expect(() => parseQuery('a=%zz'), throwsFormatException);
    });
  });

  group('appendQuery', () {
    test('adds a query', () {
      expect(appendQuery('https://x/a', {'k': 'v w'}), 'https://x/a?k=v+w');
    });
    test('extends an existing query', () {
      expect(appendQuery('https://x/a?b=1', {'k': 'v'}), 'https://x/a?b=1&k=v');
      expect(appendQuery('https://x/a?', {'k': 'v'}), 'https://x/a?k=v');
      expect(
        appendQuery('https://x/a?b=1&', {'k': 'v'}),
        'https://x/a?b=1&k=v',
      );
    });
    test('drops the fragment and handles no params', () {
      expect(appendQuery('https://x/a#f', {}), 'https://x/a');
    });
  });

  group('matchesRedirectUri', () {
    final redirect = parseUrl('com.example.app://callback')!;
    test('accepts the same URI with a query', () {
      expect(
        matchesRedirectUri('com.example.app://callback?code=1', redirect),
        isTrue,
      );
      expect(
        matchesRedirectUri('COM.EXAMPLE.APP://CALLBACK', redirect),
        isTrue,
      );
    });
    for (final bad in [
      'com.example.app://callback/',
      'com.example.app://callbackx',
      'com.example.app://callback:1',
      'com.example.evil://callback',
      'com.example.app:callback',
      'com.example.app://evil@callback',
      'garbage',
    ]) {
      test(
        'refuses $bad',
        () => expect(matchesRedirectUri(bad, redirect), isFalse),
      );
    }
  });
}
