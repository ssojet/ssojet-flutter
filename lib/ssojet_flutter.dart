/// SSOJet sign-in for Flutter apps on iOS and Android.
///
/// Authorization code flow with PKCE in the system browser (RFC 8252), ID
/// tokens verified on the device, tokens in the Keychain / Keystore.
library;

export 'src/browser.dart' show AuthBrowser, RedirectLinks;
export 'src/client.dart' show SSOJetClient;
export 'src/config.dart' show SSOJetOptions, defaultScope, reservedParams;
export 'src/errors.dart' show SSOJetErrorCode, SSOJetException;
export 'src/platform/keychain_store.dart'
    show KeychainStore, defaultAndroidOptions, defaultIOSOptions;
export 'src/platform/system_browser.dart' show SystemBrowser;
export 'src/storage.dart' show SecureStore;
export 'src/types.dart'
    show SSOJetState, SSOJetUser, SignInCancelled, SignInResult, SignInSuccess;
export 'src/widgets.dart'
    show SSOJetBuilder, SSOJetContext, SSOJetProvider, SignedIn, SignedOut;
