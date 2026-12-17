import 'dart:async';
import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:ssojet_flutter/src/storage.dart';
import 'package:ssojet_flutter/ssojet_flutter.dart';

import 'support/fakes.dart';
import 'support/keys.dart';

Matcher _code(SSOJetErrorCode code) =>
    throwsA(isA<SSOJetException>().having((e) => e.code, 'code', code));

void main() {
  late FakeClock clock;
  late MockOidc oidc;
  late MemoryStore store;
  late FakeBrowser browser;

  setUp(() {
    clock = FakeClock();
    oidc = MockOidc(clock: clock);
    store = MemoryStore();
    browser = FakeBrowser(oidc.authorize);
  });

  SSOJetClient make({
    SSOJetOptions options = const SSOJetOptions(
      domain: domain,
      clientId: clientId,
      redirectUri: redirectUri,
    ),
    RedirectLinks? links,
  }) => SSOJetClient(
    options,
    store: store,
    browser: browser,
    links: links,
    httpClient: oidc.client,
    clock: clock.call,
  );

  group('initialize', () {
    test('starts signed out with an empty store', () async {
      final c = make();
      expect(c.state.isLoaded, isFalse);
      await c.initialize();
      expect(c.isLoaded, isTrue);
      expect(c.isSignedIn, isFalse);
      expect(c.user, isNull);
      expect(oidc.requests, isEmpty, reason: 'no network on launch');
    });

    test(
      'storage unavailable: signed out with an error, sign-in refused',
      () async {
        store.available = false;
        final c = make();
        await c.initialize();
        expect(c.state.error?.code, SSOJetErrorCode.storageUnavailable);
        await expectLater(
          c.signIn(),
          _code(SSOJetErrorCode.storageUnavailable),
        );
        expect(browser.opened, isEmpty);
      },
    );

    test('a throwing availability probe counts as unavailable', () async {
      store.throwOnAvailable = true;
      final c = make();
      await c.initialize();
      expect(c.state.error?.code, SSOJetErrorCode.storageUnavailable);
    });

    test('an unreadable store is cleared', () async {
      final c1 = make();
      await c1.signIn();
      store.failReads = true;
      final c2 = make();
      await c2.initialize();
      expect(c2.isSignedIn, isFalse);
      expect(c2.state.error?.code, SSOJetErrorCode.storageUnavailable);
      expect(store.values, isEmpty);
    });

    test('restores a stored session without the network', () async {
      await make().signIn();
      final before = oidc.requests.length;
      final c = make();
      await c.initialize();
      expect(c.isSignedIn, isTrue);
      expect(c.user?.sub, 'user_1');
      expect(oidc.requests.length, before);
    });

    test('drops a stored session for another client or issuer', () async {
      await make().signIn();
      final c = make(
        options: const SSOJetOptions(
          domain: domain,
          clientId: clientId,
          redirectUri: redirectUri,
          issuer: 'https://$domain/v1/',
        ),
      );
      await c.initialize();
      expect(c.isSignedIn, isFalse);
      expect(store.values, isEmpty);
    });

    test('drops a stored session whose ID token is garbage', () async {
      final s = SessionStore(store, clientId);
      await s.save(
        StoredSession(
          accessToken: 'at',
          expiresAt: clock.now.add(const Duration(hours: 1)),
          idToken: 'garbage',
        ),
      );
      final c = make();
      await c.initialize();
      expect(c.isSignedIn, isFalse);
      expect(store.values, isEmpty);
    });

    test('initialize is idempotent', () async {
      final c = make();
      final a = c.initialize();
      final b = c.initialize();
      expect(identical(a, b), isTrue);
      await a;
    });
  });

  group('signIn', () {
    test('signs in with PKCE S256, state and nonce', () async {
      final c = make();
      var notified = 0;
      c.addListener(() => notified++);
      final result = await c.signIn();
      expect(result, isA<SignInSuccess>());
      final user = (result as SignInSuccess).user;
      expect(user.sub, 'user_1');
      expect(user.email, 'jane@acme.com');
      expect(user.name, 'Jane Doe');
      expect(user.claims.containsKey('nonce'), isFalse);
      expect(user.claims['iss'], issuer);
      expect(c.isSignedIn, isTrue);
      expect(notified, greaterThan(0));

      final q = Uri.parse(browser.opened.single).queryParameters;
      expect(q['response_type'], 'code');
      expect(q['client_id'], clientId);
      expect(q['redirect_uri'], redirectUri);
      expect(q['scope'], defaultScope);
      expect(q['code_challenge_method'], 'S256');
      expect(q['code_challenge'], matches(RegExp(r'^[A-Za-z0-9_-]{43}$')));
      expect(q['state'], matches(RegExp(r'^[A-Za-z0-9_-]{43}$')));
      expect(q['nonce'], matches(RegExp(r'^[A-Za-z0-9_-]{43}$')));
      expect(q['state'], isNot(q['nonce']));

      final form = oidc.tokenRequests.single;
      expect(form['grant_type'], 'authorization_code');
      expect(form['code_verifier'], matches(RegExp(r'^[A-Za-z0-9_-]{43}$')));
      expect(form.containsKey('client_secret'), isFalse);
      final tokenReq = oidc.requests.firstWhere(
        (r) => r.url.path == '/oauth2/token',
      );
      expect(
        tokenReq.headers['content-type'],
        'application/x-www-form-urlencoded',
      );
      expect(tokenReq.headers['cache-control'], 'no-store');

      // Tokens are stored, and the pending request is gone.
      expect(
        store.values.keys,
        containsAll(<String>[
          'ssojet.$clientId.at',
          'ssojet.$clientId.rt',
          'ssojet.$clientId.idt',
          'ssojet.$clientId.meta',
        ]),
      );
      expect(store.values.containsKey('ssojet.$clientId.pending'), isFalse);
      expect(await c.getAccessToken(), startsWith('at_'));
    });

    test('every sign-in uses fresh state, nonce and verifier', () async {
      final c = make();
      await c.signIn();
      await c.signIn();
      final a = Uri.parse(browser.opened[0]).queryParameters;
      final b = Uri.parse(browser.opened[1]).queryParameters;
      expect(a['state'], isNot(b['state']));
      expect(a['nonce'], isNot(b['nonce']));
      expect(a['code_challenge'], isNot(b['code_challenge']));
    });

    test('passes options and extra parameters', () async {
      final c = make(
        options: const SSOJetOptions(
          domain: domain,
          clientId: clientId,
          redirectUri: redirectUri,
          authorizationParams: {'ui_locales': 'de'},
        ),
      );
      await c.signIn(
        connectionId: 'conn_1',
        loginHint: 'jane@acme.com',
        prompt: 'login',
        params: {'acr_values': 'mfa'},
        ephemeralSession: true,
      );
      final q = Uri.parse(browser.opened.single).queryParameters;
      expect(q['connection_id'], 'conn_1');
      expect(q['login_hint'], 'jane@acme.com');
      expect(q['prompt'], 'login');
      expect(q['acr_values'], 'mfa');
      expect(q['ui_locales'], 'de');
      expect(browser.ephemeral.single, isTrue);
    });

    test('refuses reserved parameters', () async {
      final c = make();
      for (final k in ['state', 'nonce', 'code_challenge', 'redirect_uri']) {
        await expectLater(
          c.signIn(params: {k: 'x'}),
          _code(SSOJetErrorCode.invalidConfig),
        );
      }
      expect(browser.opened, isEmpty);
    });

    test('a closed browser is a cancellation', () async {
      browser.onOpen = (_) => null;
      final c = make();
      expect(await c.signIn(), isA<SignInCancelled>());
      expect(c.isSignedIn, isFalse);
      expect(store.values, isEmpty);
    });

    test(
      'a browser failure is login_failed and clears the pending request',
      () async {
        browser.onOpen = (_) => throw StateError('no browser');
        final c = make();
        await expectLater(c.signIn(), _code(SSOJetErrorCode.loginFailed));
        expect(store.values, isEmpty);
      },
    );

    test('an SSOJetException from the browser is passed through', () async {
      browser.onOpen = (_) => throw const SSOJetException(
        SSOJetErrorCode.unsupportedPlatform,
        'no',
      );
      await expectLater(
        make().signIn(),
        _code(SSOJetErrorCode.unsupportedPlatform),
      );
    });

    test('only one sign-in at a time', () async {
      final gate = Completer<String?>();
      browser.onOpen = (url) => gate.future;
      final c = make();
      final first = c.signIn();
      await pumpEventQueue();
      await expectLater(c.signIn(), _code(SSOJetErrorCode.loginInProgress));
      gate.complete(null);
      expect(await first, isA<SignInCancelled>());
    });

    test('pending request cannot be stored: nothing opens', () async {
      store.failWrites = true;
      final c = make();
      await expectLater(c.signIn(), _code(SSOJetErrorCode.storageUnavailable));
      expect(browser.opened, isEmpty);
    });

    test('state mismatch: nothing is exchanged', () async {
      browser.onOpen = (url) {
        oidc.authorize(url);
        return '$redirectUri?code=code_0&state=forged';
      };
      await expectLater(make().signIn(), _code(SSOJetErrorCode.stateMismatch));
      expect(oidc.tokenHits, 0);
    });

    test('missing state: nothing is exchanged', () async {
      browser.onOpen = (url) => '$redirectUri?code=x';
      await expectLater(make().signIn(), _code(SSOJetErrorCode.stateMismatch));
      expect(oidc.tokenHits, 0);
    });

    test('a repeated parameter is refused', () async {
      browser.onOpen = (url) {
        final state = Uri.parse(url).queryParameters['state'];
        return '$redirectUri?state=$state&code=a&code=b';
      };
      await expectLater(make().signIn(), _code(SSOJetErrorCode.loginFailed));
      expect(oidc.tokenHits, 0);
    });

    test('a redirect to another URI is refused', () async {
      browser.onOpen = (url) {
        final state = Uri.parse(url).queryParameters['state'];
        return 'com.example.evil://callback?state=$state&code=a';
      };
      await expectLater(
        make().signIn(),
        _code(SSOJetErrorCode.redirectMismatch),
      );
      expect(oidc.tokenHits, 0);
    });

    test('an OAuth error is login_failed with oauthError', () async {
      browser.onOpen = (url) {
        final query = Uri(
          queryParameters: {
            'state': Uri.parse(url).queryParameters['state'],
            'error': 'access_denied',
            'error_description': 'User said no',
          },
        ).query;
        return '$redirectUri?$query';
      };
      await expectLater(
        make().signIn(),
        throwsA(
          isA<SSOJetException>()
              .having((e) => e.code, 'code', SSOJetErrorCode.loginFailed)
              .having((e) => e.oauthError, 'oauthError', 'access_denied')
              .having((e) => e.message, 'message', 'User said no'),
        ),
      );
    });

    test('an OAuth error without a description', () async {
      browser.onOpen = (url) {
        final state = Uri.parse(url).queryParameters['state'];
        return '$redirectUri?state=$state&error=server_error';
      };
      await expectLater(
        make().signIn(),
        throwsA(
          isA<SSOJetException>().having(
            (e) => e.message,
            'message',
            'SSOJet returned server_error',
          ),
        ),
      );
    });

    test('mix-up: an iss parameter for another issuer is refused', () async {
      browser.onOpen = (url) {
        final state = Uri.parse(url).queryParameters['state'];
        return '$redirectUri?state=$state&code=a&iss=https%3A%2F%2Fevil%2F';
      };
      await expectLater(make().signIn(), _code(SSOJetErrorCode.loginFailed));
      expect(oidc.tokenHits, 0);
    });

    test('a response without a code', () async {
      browser.onOpen = (url) {
        final state = Uri.parse(url).queryParameters['state'];
        return '$redirectUri?state=$state';
      };
      await expectLater(make().signIn(), _code(SSOJetErrorCode.loginFailed));
    });

    test('token endpoint refusal is token_exchange_failed', () async {
      oidc.tokenOverride = (_) =>
          http.Response(jsonEncode({'error': 'invalid_client'}), 401);
      await expectLater(
        make().signIn(),
        throwsA(
          isA<SSOJetException>()
              .having(
                (e) => e.code,
                'code',
                SSOJetErrorCode.tokenExchangeFailed,
              )
              .having((e) => e.status, 'status', 401)
              .having((e) => e.oauthError, 'oauthError', 'invalid_client'),
        ),
      );
      expect(store.values, isEmpty);
    });

    test('a token endpoint answering garbage', () async {
      oidc.tokenOverride = (_) => http.Response('<html>', 200);
      await expectLater(
        make().signIn(),
        _code(SSOJetErrorCode.tokenExchangeFailed),
      );
    });

    for (final entry in <String, Map<String, Object?>>{
      'no access token': {'token_type': 'Bearer', 'id_token': 'x'},
      'not Bearer': {'access_token': 'a', 'token_type': 'mac', 'id_token': 'x'},
    }.entries) {
      test('a token response with ${entry.key}', () async {
        oidc.tokenOverride = (_) => http.Response(jsonEncode(entry.value), 200);
        await expectLater(
          make().signIn(),
          _code(SSOJetErrorCode.tokenExchangeFailed),
        );
      });
    }

    test('a token response without an ID token', () async {
      oidc.tokenOverride = (_) => http.Response(
        jsonEncode({'access_token': 'a', 'token_type': 'Bearer'}),
        200,
      );
      await expectLater(make().signIn(), _code(SSOJetErrorCode.invalidIdToken));
    });

    test(
      'an ID token with the wrong nonce is refused and nothing stored',
      () async {
        oidc.idClaims = {'nonce': 'replayed'};
        await expectLater(
          make().signIn(),
          _code(SSOJetErrorCode.invalidIdToken),
        );
        expect(store.values, isEmpty);
      },
    );

    test('an ID token for another audience is refused', () async {
      oidc.idClaims = {'aud': 'someone_else'};
      await expectLater(make().signIn(), _code(SSOJetErrorCode.invalidIdToken));
    });

    test('network failure is network_error', () async {
      final c = make();
      await c.initialize();
      oidc.throwNetwork = true;
      await expectLater(c.signIn(), _code(SSOJetErrorCode.networkError));
    });

    test('the session cannot be stored', () async {
      final c = make();
      await c.initialize();
      browser.onOpen = (url) {
        final r = oidc.authorize(url);
        store.failWrites = true;
        return r;
      };
      await expectLater(c.signIn(), _code(SSOJetErrorCode.storageUnavailable));
      expect(c.isSignedIn, isFalse);
    });

    test('expires_in as a string, and missing', () async {
      oidc.tokenOverride = (form) => http.Response(
        jsonEncode({
          'access_token': 'a1',
          'token_type': 'Bearer',
          'expires_in': '120',
          'id_token': oidc.idToken(nonce: oidc.lastNonce),
        }),
        200,
      );
      browser.onOpen = (url) {
        oidc.lastNonce = Uri.parse(url).queryParameters['nonce'];
        return oidc.authorize(url);
      };
      final c = make();
      await c.signIn();
      // 120 s minus 60 s leeway: still fresh after 30 s, stale after 61 s.
      clock.advance(const Duration(seconds: 30));
      expect(await c.getAccessToken(), 'a1');
      clock.advance(const Duration(seconds: 31));
      // No refresh token: the session ends.
      expect(await c.getAccessToken(), isNull);
      expect(c.state.error?.code, SSOJetErrorCode.sessionExpired);
    });
  });

  group('discovery', () {
    test('is fetched once and cached', () async {
      final c = make();
      await c.signIn();
      await c.signIn();
      expect(oidc.discoveryHits, 1);
    });

    test('a failure is not cached', () async {
      oidc.discoveryStatus = 500;
      final c = make();
      await expectLater(c.signIn(), _code(SSOJetErrorCode.discoveryFailed));
      oidc.discoveryStatus = 200;
      expect(await c.signIn(), isA<SignInSuccess>());
      expect(oidc.discoveryHits, 2);
    });

    final bad = <String, Map<String, Object?>>{
      'another issuer': {'issuer': 'https://evil.example.com/'},
      'missing token endpoint': {'token_endpoint': null},
      'http token endpoint': {'token_endpoint': 'http://$domain/token'},
      'http authorization endpoint': {
        'authorization_endpoint': 'http://$domain/auth',
      },
      'no S256': {
        'code_challenge_methods_supported': ['plain'],
      },
    };
    for (final MapEntry(key: name, value: override) in bad.entries) {
      test('refuses $name', () async {
        oidc.discoveryOverrides = override;
        await expectLater(
          make().signIn(),
          _code(SSOJetErrorCode.discoveryFailed),
        );
        expect(browser.opened, isEmpty);
      });
    }
  });

  group('getAccessToken', () {
    test('null when signed out', () async {
      expect(await make().getAccessToken(), isNull);
    });

    test('returns the cached token while fresh', () async {
      final c = make();
      await c.signIn();
      final t = await c.getAccessToken();
      expect(await c.getAccessToken(), t);
      expect(oidc.tokenHits, 1);
    });

    test('refreshes within the leeway, with rotation', () async {
      final c = make();
      await c.signIn();
      final first = await c.getAccessToken();
      final rt1 = store.values['ssojet.$clientId.rt'];
      clock.advance(const Duration(seconds: 3600 - 59));
      final second = await c.getAccessToken();
      expect(second, isNot(first));
      final form = oidc.tokenRequests.last;
      expect(form['grant_type'], 'refresh_token');
      expect(form['refresh_token'], rt1);
      expect(form['client_id'], clientId);
      expect(store.values['ssojet.$clientId.rt'], isNot(rt1));
      expect(store.values['ssojet.$clientId.at'], second);
    });

    test('forceRefresh refreshes a fresh token', () async {
      final c = make();
      await c.signIn();
      await c.getAccessToken(forceRefresh: true);
      expect(oidc.tokenHits, 2);
    });

    test('concurrent callers share one refresh', () async {
      final c = make();
      await c.signIn();
      clock.advance(const Duration(hours: 2));
      final results = await Future.wait([
        c.getAccessToken(),
        c.getAccessToken(),
        c.getAccessToken(forceRefresh: true),
      ]);
      expect(results.toSet().length, 1);
      expect(oidc.tokenHits, 2);
      // And the next one after it settles starts a new refresh.
      await c.getAccessToken(forceRefresh: true);
      expect(oidc.tokenHits, 3);
    });

    test('keeps the old refresh token when none is returned', () async {
      oidc.rotateRefreshTokens = false;
      final c = make();
      await c.signIn();
      final rt = store.values['ssojet.$clientId.rt'];
      await c.getAccessToken(forceRefresh: true);
      expect(store.values['ssojet.$clientId.rt'], rt);
    });

    test('refresh without an ID token keeps the user', () async {
      oidc.idTokenOnRefresh = false;
      final c = make();
      await c.signIn();
      final user = c.user;
      await c.getAccessToken(forceRefresh: true);
      expect(c.user, same(user));
    });

    test('refresh updates the user from a new ID token', () async {
      final c = make();
      await c.signIn();
      oidc.idClaims = {'name': 'Jane Smith'};
      await c.getAccessToken(forceRefresh: true);
      expect(c.user?.name, 'Jane Smith');
    });

    test('a refreshed ID token for another user is refused', () async {
      final c = make();
      await c.signIn();
      oidc.idClaims = {'sub': 'intruder'};
      await expectLater(
        c.getAccessToken(forceRefresh: true),
        _code(SSOJetErrorCode.invalidIdToken),
      );
      expect(c.user?.sub, 'user_1');
    });

    test('invalid_grant ends the session', () async {
      final c = make();
      await c.signIn();
      oidc.tokenOverride = (_) =>
          http.Response(jsonEncode({'error': 'invalid_grant'}), 400);
      expect(await c.getAccessToken(forceRefresh: true), isNull);
      expect(c.isSignedIn, isFalse);
      expect(c.state.error?.code, SSOJetErrorCode.sessionExpired);
      expect(c.state.error?.oauthError, 'invalid_grant');
      expect(store.values, isEmpty);
    });

    test('a server error keeps the user signed in', () async {
      final c = make();
      await c.signIn();
      oidc.tokenOverride = (_) =>
          http.Response(jsonEncode({'error': 'server_error'}), 503);
      await expectLater(
        c.getAccessToken(forceRefresh: true),
        throwsA(
          isA<SSOJetException>()
              .having((e) => e.code, 'code', SSOJetErrorCode.refreshFailed)
              .having((e) => e.status, 'status', 503)
              .having((e) => e.oauthError, 'oauthError', 'server_error'),
        ),
      );
      oidc.tokenOverride = (_) => http.Response('', 502);
      await expectLater(
        c.getAccessToken(forceRefresh: true),
        _code(SSOJetErrorCode.refreshFailed),
      );
      expect(c.isSignedIn, isTrue);
    });

    test('offline keeps the user signed in', () async {
      final c = make();
      await c.signIn();
      oidc.throwNetwork = true;
      await expectLater(
        c.getAccessToken(forceRefresh: true),
        _code(SSOJetErrorCode.networkError),
      );
      expect(c.isSignedIn, isTrue);
      oidc.throwNetwork = false;
      expect(await c.getAccessToken(forceRefresh: true), isNotNull);
    });

    test('a refreshed session that cannot be stored', () async {
      final c = make();
      await c.signIn();
      store.failWrites = true;
      await expectLater(
        c.getAccessToken(forceRefresh: true),
        _code(SSOJetErrorCode.storageUnavailable),
      );
    });

    test('a refresh that finishes after sign-out is dropped', () async {
      final c = make();
      await c.signIn();
      final gate = Completer<void>();
      oidc.tokenOverride = (form) async {
        await gate.future;
        return http.Response(
          jsonEncode({'access_token': 'late', 'token_type': 'Bearer'}),
          200,
        );
      };
      final pending = c.getAccessToken(forceRefresh: true);
      await pumpEventQueue();
      await c.signOut();
      gate.complete();
      expect(await pending, isNull);
      expect(store.values, isEmpty);
      expect(c.isSignedIn, isFalse);
    });

    test('a refresh whose ID token check finishes after sign-out', () async {
      final c = make();
      await c.signIn();
      // SSOJet rotated its key: the refresh must download the JWKS again,
      // and the user signs out while it does.
      final rotated = TestKey.generate(kid: 'k2');
      oidc
        ..jwks = [MockOidc.sharedKey.jwk(), rotated.jwk()]
        ..key = rotated;
      clock.advance(const Duration(seconds: 31));
      final gate = Completer<void>();
      oidc.jwksDelay = gate.future;
      final pending = c.getAccessToken(forceRefresh: true);
      while (oidc.jwksHits < 2) {
        await pumpEventQueue();
      }
      await c.signOut();
      gate.complete();
      expect(await pending, isNull);
      expect(store.values, isEmpty);
      expect(c.isSignedIn, isFalse);
    });

    test('a restored session without metadata refreshes first', () async {
      await make().signIn();
      store.values.remove('ssojet.$clientId.meta');
      final c = make();
      await c.initialize();
      expect(c.isSignedIn, isTrue);
      await c.getAccessToken();
      expect(oidc.tokenHits, 2);
    });
  });

  group('signOut', () {
    test('deletes every token and notifies', () async {
      final c = make();
      await c.signIn();
      var notified = 0;
      c.addListener(() => notified++);
      await c.signOut();
      expect(store.values, isEmpty);
      expect(c.isSignedIn, isFalse);
      expect(c.state.error, isNull);
      expect(notified, 1);
      expect(await c.getAccessToken(), isNull);
    });

    test('when signed out it does nothing remote', () async {
      final c = make();
      await c.signOut();
      expect(oidc.requests, isEmpty);
    });

    test('revokes and ends the SSOJet session when advertised', () async {
      oidc.discoveryOverrides = {
        'revocation_endpoint': '${issuer}oauth2/revoke',
        'end_session_endpoint': '${issuer}oauth2/logout',
      };
      final c = make();
      await c.signIn();
      final rt = store.values['ssojet.$clientId.rt'];
      browser.onOpen = (_) => null;
      await c.signOut();
      expect(oidc.revocations.single, {
        'token': rt,
        'token_type_hint': 'refresh_token',
        'client_id': clientId,
      });
      final logout = Uri.parse(browser.opened.last);
      expect(logout.path, '/oauth2/logout');
      expect(logout.queryParameters['client_id'], clientId);
      expect(logout.queryParameters['post_logout_redirect_uri'], redirectUri);
      expect(logout.queryParameters['id_token_hint'], isNotEmpty);
    });

    test('federated: false skips the browser', () async {
      oidc.discoveryOverrides = {
        'end_session_endpoint': '${issuer}oauth2/logout',
        'revocation_endpoint': 'http://$domain/insecure',
      };
      final c = make();
      await c.signIn();
      await c.signOut(federated: false);
      expect(browser.opened.length, 1);
      expect(oidc.revocations, isEmpty, reason: 'http endpoint ignored');
    });

    test('remote failures do not matter', () async {
      oidc.discoveryOverrides = {
        'revocation_endpoint': '${issuer}oauth2/revoke',
        'end_session_endpoint': '${issuer}oauth2/logout',
      };
      final c = make();
      await c.signIn();
      oidc.throwNetwork = true;
      browser.onOpen = (_) => throw StateError('no browser');
      await c.signOut();
      expect(c.isSignedIn, isFalse);
    });

    test('discovery failing after sign-in does not matter', () async {
      final c = make();
      await make().signIn();
      oidc.discoveryStatus = 500;
      await c.initialize();
      await c.signOut();
      expect(c.isSignedIn, isFalse);
    });

    test(
      'a store that cannot be cleared is reported, but signed out',
      () async {
        final c = make();
        await c.signIn();
        store.failDeletes = true;
        await expectLater(
          c.signOut(),
          _code(SSOJetErrorCode.storageUnavailable),
        );
        expect(c.isSignedIn, isFalse);
      },
    );
  });

  group('interrupted sign-in', () {
    Future<String> startAndAbandon() async {
      // The browser opens, then the OS stops the app: the redirect never
      // reaches signIn().
      final redirect = Completer<String>();
      final c = make();
      browser.onOpen = (url) {
        redirect.complete(oidc.authorize(url));
        return Completer<String?>().future; // never completes
      };
      unawaited(c.signIn());
      return await redirect.future;
    }

    test('finishes from the launch link', () async {
      final url = await startAndAbandon();
      final links = FakeLinks(initial: url);
      final c = make(links: links);
      await c.initialize();
      expect(c.isSignedIn, isTrue);
      expect(c.user?.sub, 'user_1');
    });

    test('finishes from a link that arrives later', () async {
      final url = await startAndAbandon();
      final links = FakeLinks();
      final c = make(links: links);
      await c.initialize();
      expect(c.isSignedIn, isFalse);
      links.controller
        ..add('https://unrelated.example.com/')
        ..add(url);
      await pumpEventQueue();
      expect(c.isSignedIn, isTrue);
    });

    test('handleRedirectUrl finishes it', () async {
      final url = await startAndAbandon();
      final c = make();
      expect(await c.handleRedirectUrl('com.example.app://other?x'), isNull);
      final user = await c.handleRedirectUrl(url);
      expect(user?.sub, 'user_1');
      // Single use.
      expect(await c.handleRedirectUrl(url), isNull);
    });

    test('an unrelated link does not consume the pending sign-in', () async {
      final url = await startAndAbandon();
      final links = FakeLinks(initial: 'com.example.app://elsewhere');
      final c = make(links: links);
      await c.initialize();
      expect(c.isSignedIn, isFalse);
      expect(await c.handleRedirectUrl(url), isNotNull);
    });

    test('an expired pending sign-in is discarded', () async {
      final url = await startAndAbandon();
      clock.advance(pendingTtl);
      final c = make(links: FakeLinks(initial: url));
      await c.initialize();
      expect(c.isSignedIn, isFalse);
      expect(store.values, isEmpty);
    });

    test('a forged link is reported as an error, not a sign-in', () async {
      await startAndAbandon();
      final links = FakeLinks(initial: '$redirectUri?code=x&state=forged');
      final c = make(links: links);
      await c.initialize();
      expect(c.isSignedIn, isFalse);
      expect(c.state.error?.code, SSOJetErrorCode.stateMismatch);
    });

    test('no pending sign-in: links are ignored', () async {
      final links = FakeLinks(initial: '$redirectUri?code=x&state=y');
      final c = make(links: links);
      await c.initialize();
      expect(c.state.error, isNull);
      expect(oidc.tokenHits, 0);
    });

    test('a failing link source is ignored', () async {
      final links = FakeLinks()..throwInitial = true;
      final c = make(links: links);
      await c.initialize();
      expect(c.isLoaded, isTrue);
      expect(c.state.error, isNull);
    });

    test('links during signIn are left to signIn', () async {
      final links = FakeLinks();
      final c = make(links: links);
      await c.initialize();
      final gate = Completer<String?>();
      browser.onOpen = (url) {
        final r = oidc.authorize(url);
        links.controller.add(r);
        unawaited(Future<void>(() => gate.complete(r)));
        return gate.future;
      };
      expect(await c.signIn(), isA<SignInSuccess>());
      await pumpEventQueue();
      expect(oidc.tokenHits, 1);
      expect(c.state.error, isNull);
    });

    test('a pending request from another redirect URI is refused', () async {
      final s = SessionStore(store, clientId);
      await s.savePending(
        PendingSignIn(
          state: 's',
          nonce: 'n',
          codeVerifier: 'v',
          redirectUri: 'com.example.old://callback',
          createdAt: clock.now,
        ),
      );
      await expectLater(
        make().handleRedirectUrl('$redirectUri?state=s&code=c'),
        _code(SSOJetErrorCode.redirectMismatch),
      );
    });

    test('dispose stops listening', () async {
      final links = FakeLinks();
      final c = make(links: links);
      await c.initialize();
      c.dispose();
      expect(links.controller.hasListener, isFalse);
    });
  });

  test('a client with its own http.Client closes it on dispose', () async {
    final c = SSOJetClient(
      const SSOJetOptions(
        domain: domain,
        clientId: clientId,
        redirectUri: redirectUri,
      ),
      store: store,
      browser: browser,
    );
    await c.initialize();
    c.dispose();
  });

  test('a disposed client ignores late state changes', () async {
    final c = make();
    final init = c.initialize();
    c.dispose();
    await init;
    expect(c.isLoaded, isFalse);
  });

  test('SSOJetUser.toString has no claims', () {
    const u = SSOJetUser(sub: 's1', email: 'a@b.c');
    expect(u.toString(), 'SSOJetUser(sub: s1)');
  });
}
