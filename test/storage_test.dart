import 'package:flutter_test/flutter_test.dart';
import 'package:ssojet_flutter/src/errors.dart';
import 'package:ssojet_flutter/src/storage.dart';

import 'support/fakes.dart';

void main() {
  late MemoryStore mem;
  late SessionStore store;
  final now = DateTime.utc(2026, 12, 2);

  setUp(() {
    mem = MemoryStore();
    store = SessionStore(mem, 'client/with:odd chars');
  });

  test('keys are namespaced by a sanitised client ID', () async {
    await store.savePending(
      PendingSignIn(
        state: 's',
        nonce: 'n',
        codeVerifier: 'v',
        redirectUri: 'r',
        createdAt: now,
      ),
    );
    expect(mem.values.keys.single, 'ssojet.client_with_odd_chars.pending');
  });

  test('save writes the refresh token first and the metadata last', () async {
    await store.save(
      StoredSession(
        accessToken: 'at',
        expiresAt: now,
        refreshToken: 'rt',
        idToken: 'idt',
      ),
    );
    expect(mem.writes.map((k) => k.split('.').last), [
      'rt',
      'idt',
      'at',
      'meta',
    ]);
    final s = (await store.load())!;
    expect(s.accessToken, 'at');
    expect(s.refreshToken, 'rt');
    expect(s.idToken, 'idt');
    expect(s.expiresAt, now);
  });

  test('save without a refresh token deletes the old one', () async {
    await store.save(
      StoredSession(
        accessToken: 'at',
        expiresAt: now,
        refreshToken: 'rt',
        idToken: 'idt',
      ),
    );
    await store.save(
      StoredSession(accessToken: 'at2', expiresAt: now, idToken: 'idt'),
    );
    expect((await store.load())!.refreshToken, isNull);
  });

  test('load: nothing, or not enough, is no session', () async {
    expect(await store.load(), isNull);
    mem.values['ssojet.client_with_odd_chars.idt'] = 'idt';
    expect(await store.load(), isNull);
    mem.values['ssojet.client_with_odd_chars.rt'] = 'rt';
    final s = (await store.load())!;
    expect(s.accessToken, '');
    expect(s.expiresAt.millisecondsSinceEpoch, 0);
  });

  test('load: bad metadata means unknown expiry', () async {
    mem.values
      ..['ssojet.client_with_odd_chars.idt'] = 'idt'
      ..['ssojet.client_with_odd_chars.at'] = 'at'
      ..['ssojet.client_with_odd_chars.meta'] = '{nope';
    expect((await store.load())!.expiresAt.millisecondsSinceEpoch, 0);
    mem.values['ssojet.client_with_odd_chars.meta'] = '{"expiresAt":"x"}';
    expect((await store.load())!.expiresAt.millisecondsSinceEpoch, 0);
  });

  test('clear attempts every delete and reports failure', () async {
    mem.failDeletes = true;
    await expectLater(
      store.clear(),
      throwsA(
        isA<SSOJetException>().having(
          (e) => e.code,
          'code',
          SSOJetErrorCode.storageUnavailable,
        ),
      ),
    );
  });

  group('pending', () {
    PendingSignIn pending(DateTime at) => PendingSignIn(
      state: 's',
      nonce: 'n',
      codeVerifier: 'v',
      redirectUri: 'r',
      createdAt: at,
    );

    test('round trips within the TTL', () async {
      await store.savePending(pending(now));
      final p = (await store.loadPending(now.add(const Duration(minutes: 9))))!;
      expect(p.state, 's');
      expect(p.nonce, 'n');
      expect(p.codeVerifier, 'v');
      expect(p.redirectUri, 'r');
      expect(p.createdAt, now);
    });

    test('expires', () async {
      await store.savePending(pending(now));
      expect(await store.loadPending(now.add(pendingTtl)), isNull);
      expect(mem.values, isEmpty);
    });

    test('from the future is discarded', () async {
      await store.savePending(pending(now.add(const Duration(minutes: 1))));
      expect(await store.loadPending(now), isNull);
    });

    test('garbage is discarded', () async {
      for (final raw in ['{', '[]', '{"state":1}']) {
        mem.values['ssojet.client_with_odd_chars.pending'] = raw;
        expect(await store.loadPending(now), isNull);
        expect(mem.values, isEmpty);
      }
    });

    test('clearPending', () async {
      await store.savePending(pending(now));
      await store.clearPending();
      expect(await store.loadPending(now), isNull);
    });
  });
}
