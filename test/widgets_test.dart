import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:ssojet_flutter/ssojet_flutter.dart';

import 'support/fakes.dart';

void main() {
  late FakeClock clock;
  late MockOidc oidc;
  late MemoryStore store;
  late FakeBrowser browser;
  late SSOJetClient client;

  setUp(() {
    clock = FakeClock();
    oidc = MockOidc(clock: clock);
    store = MemoryStore();
    browser = FakeBrowser(oidc.authorize);
    client = SSOJetClient(
      const SSOJetOptions(
        domain: domain,
        clientId: clientId,
        redirectUri: redirectUri,
      ),
      store: store,
      browser: browser,
      httpClient: oidc.client,
      clock: clock.call,
    );
  });

  Widget app(Widget child) => Directionality(
    textDirection: TextDirection.ltr,
    child: SSOJetProvider(client: client, child: child),
  );

  testWidgets('SignedIn / SignedOut follow the session', (tester) async {
    await tester.pumpWidget(
      app(
        const Column(
          children: [
            SignedIn(child: Text('in')),
            SignedOut(fallback: Text('not out'), child: Text('out')),
          ],
        ),
      ),
    );
    // Before the store is read neither shows.
    expect(find.text('in'), findsNothing);
    expect(find.text('out'), findsNothing);
    expect(find.text('not out'), findsOneWidget);

    await tester.runAsync(client.initialize);
    await tester.pump();
    expect(find.text('out'), findsOneWidget);
    expect(find.text('in'), findsNothing);

    await tester.runAsync(client.signIn);
    await tester.pump();
    expect(find.text('in'), findsOneWidget);
    expect(find.text('out'), findsNothing);
    expect(find.text('not out'), findsOneWidget);

    await tester.runAsync(client.signOut);
    await tester.pump();
    expect(find.text('out'), findsOneWidget);
  });

  testWidgets('SSOJetBuilder and context extensions', (tester) async {
    await tester.runAsync(client.signIn);
    await tester.pumpWidget(
      app(
        Column(
          children: [
            SSOJetBuilder(
              builder: (context, c, state) =>
                  Text('builder ${state.user?.email}'),
            ),
            Builder(
              builder: (context) => Text(
                'ext ${context.ssojetUser?.sub} ${context.ssojet.isSignedIn}',
              ),
            ),
          ],
        ),
      ),
    );
    expect(find.text('builder jane@acme.com'), findsOneWidget);
    expect(find.text('ext user_1 true'), findsOneWidget);
  });

  testWidgets('of() without a provider is missing_provider', (tester) async {
    late Object error;
    await tester.pumpWidget(
      Builder(
        builder: (context) {
          expect(SSOJetProvider.maybeOf(context), isNull);
          expect(SSOJetProvider.maybeOf(context, listen: false), isNull);
          try {
            SSOJetProvider.of(context);
          } on SSOJetException catch (e) {
            error = e;
          }
          return const SizedBox();
        },
      ),
    );
    expect(
      error,
      isA<SSOJetException>().having(
        (e) => e.code,
        'code',
        SSOJetErrorCode.missingProvider,
      ),
    );
  });

  testWidgets('of(listen: false) does not rebuild', (tester) async {
    var builds = 0;
    await tester.pumpWidget(
      app(
        Builder(
          builder: (context) {
            builds++;
            SSOJetProvider.of(context, listen: false);
            return const SizedBox();
          },
        ),
      ),
    );
    await tester.runAsync(client.initialize);
    await tester.pump();
    expect(builds, 1);
  });

  testWidgets('a provider created from options owns its client', (
    tester,
  ) async {
    SSOJetClient? seen;
    await tester.pumpWidget(
      SSOJetProvider(
        options: const SSOJetOptions(
          domain: domain,
          clientId: clientId,
          redirectUri: redirectUri,
        ),
        child: Builder(
          builder: (context) {
            seen = SSOJetProvider.of(context);
            return const SizedBox();
          },
        ),
      ),
    );
    expect(seen, isNotNull);
    expect(seen!.config.clientId, clientId);
    // Removing the provider disposes the client it created.
    await tester.pumpWidget(const SizedBox());
    expect(() => seen!.addListener(() {}), throwsFlutterError);
  });

  testWidgets('a provider does not dispose a client it was given', (
    tester,
  ) async {
    await tester.pumpWidget(app(const SizedBox()));
    await tester.pumpWidget(const SizedBox());
    client.addListener(() {});
  });
}
