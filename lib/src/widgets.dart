import 'package:flutter/widgets.dart';

import 'package:ssojet_flutter/src/client.dart';
import 'package:ssojet_flutter/src/config.dart';
import 'package:ssojet_flutter/src/errors.dart';
import 'package:ssojet_flutter/src/types.dart';

/// Makes an [SSOJetClient] available to the widgets below it, and rebuilds
/// the ones that depend on it whenever the session changes.
///
/// Give it either [client] (one you created and own, for example to use it
/// outside the widget tree as well) or [options] (the provider creates the
/// client, and disposes it when the provider is removed). The provider
/// calls [SSOJetClient.initialize] once.
///
/// ```dart
/// SSOJetProvider(
///   options: const SSOJetOptions(
///     domain: 'acme.auth.ssojet.com',
///     clientId: 'YOUR_CLIENT_ID',
///     redirectUri: 'com.example.myapp://callback',
///   ),
///   child: const MyApp(),
/// )
/// ```
class SSOJetProvider extends StatefulWidget {
  /// Creates a provider.
  const SSOJetProvider({
    required this.child,
    this.client,
    this.options,
    super.key,
  }) : assert(
         (client == null) != (options == null),
         'Pass exactly one of client or options',
       );

  /// A client you created; the provider does not dispose it.
  final SSOJetClient? client;

  /// Options for a client the provider creates and disposes. Read once.
  final SSOJetOptions? options;

  /// The widget below this one.
  final Widget child;

  /// The client of the nearest provider. With [listen] true (the default)
  /// the calling widget rebuilds when the session changes.
  ///
  /// Throws [SSOJetException] with [SSOJetErrorCode.missingProvider] when
  /// there is no provider above [context].
  static SSOJetClient of(BuildContext context, {bool listen = true}) {
    final client = maybeOf(context, listen: listen);
    if (client == null) {
      throw const SSOJetException(
        SSOJetErrorCode.missingProvider,
        'SSOJetProvider.of() was called with no SSOJetProvider above it',
      );
    }
    return client;
  }

  /// Like [of], but null when there is no provider.
  static SSOJetClient? maybeOf(BuildContext context, {bool listen = true}) {
    if (listen) {
      return context
          .dependOnInheritedWidgetOfExactType<_SSOJetScope>()
          ?.notifier;
    }
    return context.getInheritedWidgetOfExactType<_SSOJetScope>()?.notifier;
  }

  @override
  State<SSOJetProvider> createState() => _SSOJetProviderState();
}

class _SSOJetProviderState extends State<SSOJetProvider> {
  late final SSOJetClient _client;
  late final bool _owned;

  @override
  void initState() {
    super.initState();
    _owned = widget.client == null;
    // Created once: a new client per build would lose the session in memory
    // and re-read the keychain.
    _client = widget.client ?? SSOJetClient(widget.options!);
    // Errors are reported through the client's state.
    _client.initialize().ignore();
  }

  @override
  void dispose() {
    if (_owned) _client.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) =>
      _SSOJetScope(notifier: _client, child: widget.child);
}

class _SSOJetScope extends InheritedNotifier<SSOJetClient> {
  const _SSOJetScope({required super.notifier, required super.child});
}

/// Shortcuts on [BuildContext].
extension SSOJetContext on BuildContext {
  /// The nearest [SSOJetClient]; the widget rebuilds when the session
  /// changes. Same as `SSOJetProvider.of(context)`.
  SSOJetClient get ssojet => SSOJetProvider.of(this);

  /// The signed-in user, or null; the widget rebuilds when it changes.
  SSOJetUser? get ssojetUser => SSOJetProvider.of(this).user;
}

/// Builds [child] only once the user is known to be signed in.
class SignedIn extends StatelessWidget {
  /// Creates the widget.
  const SignedIn({required this.child, this.fallback, super.key});

  /// Shown when signed in.
  final Widget child;

  /// Shown otherwise (also while loading). Nothing by default.
  final Widget? fallback;

  @override
  Widget build(BuildContext context) {
    final state = SSOJetProvider.of(context).state;
    return state.isLoaded && state.isSignedIn
        ? child
        : (fallback ?? const SizedBox.shrink());
  }
}

/// Builds [child] only once the user is known to be signed out.
class SignedOut extends StatelessWidget {
  /// Creates the widget.
  const SignedOut({required this.child, this.fallback, super.key});

  /// Shown when signed out.
  final Widget child;

  /// Shown otherwise (also while loading). Nothing by default.
  final Widget? fallback;

  @override
  Widget build(BuildContext context) {
    final state = SSOJetProvider.of(context).state;
    return state.isLoaded && !state.isSignedIn
        ? child
        : (fallback ?? const SizedBox.shrink());
  }
}

/// Builds with the current [SSOJetState], rebuilding when it changes.
class SSOJetBuilder extends StatelessWidget {
  /// Creates the widget.
  const SSOJetBuilder({required this.builder, super.key});

  /// Called with the client and its state.
  final Widget Function(
    BuildContext context,
    SSOJetClient client,
    SSOJetState state,
  )
  builder;

  @override
  Widget build(BuildContext context) {
    final client = SSOJetProvider.of(context);
    return builder(context, client, client.state);
  }
}
