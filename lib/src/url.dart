// A strict URL parser for the few shapes this package handles.
//
// Security decisions (is this https, is this our redirect URI) are made on
// this parser rather than on `Uri`, which accepts and normalises far more
// (backslashes, userinfo, IPv6 literals, non-ASCII) than a redirect URI or an
// SSOJet endpoint ever needs. Anything unusual is refused.

import 'package:meta/meta.dart';

/// The parts of an absolute URI that this package compares.
@immutable
class ParsedUrl {
  /// Creates a parsed URL. Use [parseUrl].
  const ParsedUrl({
    required this.scheme,
    required this.host,
    required this.port,
    required this.hasAuthority,
    required this.path,
    required this.query,
    required this.fragment,
  });

  /// Lower-cased, without the colon.
  final String scheme;

  /// Lower-cased host (no userinfo, no port). Empty without an authority.
  final String host;

  /// Port digits, or empty.
  final String port;

  /// Whether the URL has a `//authority` part at all.
  final bool hasAuthority;

  /// The path, exactly as written.
  final String path;

  /// Raw query, without `?`. Null when there is no `?`.
  final String? query;

  /// Raw fragment, without `#`. Null when there is no `#`.
  final String? fragment;
}

// RFC 3986 Appendix B, with the scheme made mandatory (RFC 3986 §3.1 syntax).
final RegExp _uri = RegExp(
  r'^([a-zA-Z][a-zA-Z0-9+.-]*):(//([^/?#]*))?([^?#]*)(\?([^#]*))?(#(.*))?$',
);
// A registered name or IPv4 address (no IPv6 literals, no userinfo).
final RegExp _host = RegExp(r'^[a-zA-Z0-9.-]*$');
final RegExp _port = RegExp(r'^[0-9]{1,5}$');
// Printable ASCII only: no whitespace, control characters or non-ASCII, each
// of which URL parsers interpret differently.
final RegExp _printable = RegExp(r'^[\x21-\x7e]+$');

/// Parses [url], or returns null for anything that is not a clean absolute
/// URI.
ParsedUrl? parseUrl(String url) {
  if (url.length > 8192 || !_printable.hasMatch(url)) return null;
  if (url.contains(r'\')) return null;
  final m = _uri.firstMatch(url);
  if (m == null) return null;
  final authority = m.group(3);
  var host = '';
  var port = '';
  if (authority != null) {
    if (authority.contains('@')) return null;
    final colon = authority.lastIndexOf(':');
    if (colon >= 0) {
      host = authority.substring(0, colon);
      port = authority.substring(colon + 1);
      if (!_port.hasMatch(port)) return null;
    } else {
      host = authority;
    }
    if (!_host.hasMatch(host)) return null;
  }
  return ParsedUrl(
    scheme: m.group(1)!.toLowerCase(),
    host: host.toLowerCase(),
    port: port,
    hasAuthority: authority != null,
    path: m.group(4) ?? '',
    query: m.group(5) == null ? null : (m.group(6) ?? ''),
    fragment: m.group(7) == null ? null : (m.group(8) ?? ''),
  );
}

/// True for an `https://host...` URL with a host.
bool isHttpsUrl(String url) {
  final p = parseUrl(url);
  return p != null && p.scheme == 'https' && p.host.isNotEmpty;
}

/// Parses an `application/x-www-form-urlencoded` query.
///
/// Throws [FormatException] on a malformed escape or a parameter that appears
/// more than once (RFC 6749 §3.1: parameters MUST NOT be repeated).
Map<String, String> parseQuery(String query) {
  final out = <String, String>{};
  if (query.isEmpty) return out;
  for (final pair in query.split('&')) {
    if (pair.isEmpty) continue;
    final eq = pair.indexOf('=');
    final rawKey = eq < 0 ? pair : pair.substring(0, eq);
    final rawValue = eq < 0 ? '' : pair.substring(eq + 1);
    final String key;
    final String value;
    try {
      key = Uri.decodeQueryComponent(rawKey);
      value = Uri.decodeQueryComponent(rawValue);
    } on Object {
      throw const FormatException('Malformed percent-escape in the query');
    }
    if (out.containsKey(key)) {
      throw FormatException('Parameter "$key" appears more than once');
    }
    out[key] = value;
  }
  return out;
}

/// Encodes [params] as `application/x-www-form-urlencoded`.
String encodeForm(Map<String, String> params) => params.entries
    .map(
      (e) =>
          '${Uri.encodeQueryComponent(e.key)}='
          '${Uri.encodeQueryComponent(e.value)}',
    )
    .join('&');

/// [url] with [params] appended to its query string (any fragment dropped).
String appendQuery(String url, Map<String, String> params) {
  final hash = url.indexOf('#');
  final base = hash < 0 ? url : url.substring(0, hash);
  final query = encodeForm(params);
  if (query.isEmpty) return base;
  final String sep;
  if (!base.contains('?')) {
    sep = '?';
  } else if (base.endsWith('?') || base.endsWith('&')) {
    sep = '';
  } else {
    sep = '&';
  }
  return '$base$sep$query';
}

/// True when [received] is the redirect URI: same scheme, host, port and
/// path, compared exactly (RFC 8252 §8.10; OAuth 2.0 Security BCP §4.1). Only
/// the query, which carries the response, may differ.
bool matchesRedirectUri(String received, ParsedUrl redirectUri) {
  final p = parseUrl(received);
  if (p == null) return false;
  return p.scheme == redirectUri.scheme &&
      p.hasAuthority == redirectUri.hasAuthority &&
      p.host == redirectUri.host &&
      p.port == redirectUri.port &&
      p.path == redirectUri.path;
}
