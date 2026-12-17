import 'package:material_ui/material_ui.dart';
import 'package:ssojet_flutter/ssojet_flutter.dart';

// Values from the SSOJet dashboard. The redirect URI must be registered there
// exactly, and its scheme in Info.plist and AndroidManifest.xml (README).
const _options = SSOJetOptions(
  domain: String.fromEnvironment(
    'SSOJET_DOMAIN',
    defaultValue: 'acme.auth.ssojet.com',
  ),
  clientId: String.fromEnvironment(
    'SSOJET_CLIENT_ID',
    defaultValue: 'YOUR_CLIENT_ID',
  ),
  redirectUri: 'com.example.ssojetflutter://callback',
);

void main() {
  runApp(const SSOJetProvider(options: _options, child: ExampleApp()));
}

class ExampleApp extends StatelessWidget {
  const ExampleApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'SSOJet example',
      theme: ThemeData(colorSchemeSeed: Colors.indigo),
      home: const HomePage(),
    );
  }
}

class HomePage extends StatefulWidget {
  const HomePage({super.key});

  @override
  State<HomePage> createState() => _HomePageState();
}

class _HomePageState extends State<HomePage> {
  final _connection = TextEditingController();
  String? _message;
  bool _busy = false;

  @override
  void dispose() {
    _connection.dispose();
    super.dispose();
  }

  Future<void> _run(Future<String?> Function() action) async {
    setState(() {
      _busy = true;
      _message = null;
    });
    try {
      final message = await action();
      if (mounted) setState(() => _message = message);
    } on SSOJetException catch (e) {
      if (mounted) setState(() => _message = 'Error: ${e.code.value}');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<String?> _signIn(SSOJetClient client) async {
    final connection = _connection.text.trim();
    final result = await client.signIn(
      connectionId: connection.isEmpty ? null : connection,
    );
    return switch (result) {
      SignInSuccess(:final user) => 'Signed in as ${user.email ?? user.sub}',
      SignInCancelled() => 'Cancelled',
    };
  }

  Future<String?> _callApi(SSOJetClient client) async {
    final token = await client.getAccessToken();
    if (token == null) return 'Signed out';
    // Send it as `Authorization: Bearer <token>` to your API. Never log it.
    return 'Got an access token (${token.length} characters)';
  }

  @override
  Widget build(BuildContext context) {
    final client = SSOJetProvider.of(context);
    final state = client.state;
    return Scaffold(
      appBar: AppBar(title: const Text('SSOJet example')),
      body: Padding(
        padding: const EdgeInsets.all(24),
        child: !state.isLoaded
            ? const Center(child: CircularProgressIndicator())
            : Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  SignedOut(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        TextField(
                          controller: _connection,
                          decoration: const InputDecoration(
                            labelText: 'Connection ID (optional)',
                          ),
                        ),
                        const SizedBox(height: 16),
                        FilledButton(
                          onPressed: _busy
                              ? null
                              : () => _run(() => _signIn(client)),
                          child: const Text('Sign in'),
                        ),
                      ],
                    ),
                  ),
                  SignedIn(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        Text(
                          'Hello ${state.user?.name ?? state.user?.email}',
                          style: Theme.of(context).textTheme.titleLarge,
                        ),
                        Text('sub: ${state.user?.sub}'),
                        const SizedBox(height: 16),
                        FilledButton(
                          onPressed: _busy
                              ? null
                              : () => _run(() => _callApi(client)),
                          child: const Text('Get access token'),
                        ),
                        const SizedBox(height: 8),
                        OutlinedButton(
                          onPressed: _busy
                              ? null
                              : () => _run(() async {
                                  await client.signOut();
                                  return 'Signed out';
                                }),
                          child: const Text('Sign out'),
                        ),
                      ],
                    ),
                  ),
                  if (state.error != null)
                    Padding(
                      padding: const EdgeInsets.only(top: 16),
                      child: Text('Last error: ${state.error!.code.value}'),
                    ),
                  if (_message != null)
                    Padding(
                      padding: const EdgeInsets.only(top: 16),
                      child: Text(_message!),
                    ),
                ],
              ),
      ),
    );
  }
}
