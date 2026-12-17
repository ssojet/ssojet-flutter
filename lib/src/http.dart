import 'dart:async';
import 'dart:convert';

import 'package:http/http.dart' as http;
import 'package:meta/meta.dart';

import 'package:ssojet_flutter/src/errors.dart';
import 'package:ssojet_flutter/src/url.dart';

/// A status code and the response body parsed as JSON (null when the body is
/// empty or not JSON).
@immutable
class JsonResponse {
  /// Creates a response.
  const JsonResponse(this.status, this.body);

  /// The HTTP status code.
  final int status;

  /// The parsed body.
  final Object? body;

  /// The body as a JSON object, or null.
  Map<String, Object?>? get object {
    final b = body;
    return b is Map<String, Object?> ? b : null;
  }
}

/// Sends the few requests the client makes: discovery, JWKS, token,
/// revocation. Every one goes to an https URL, with a timeout, and without
/// cookies (a public client has nothing but its own parameters).
class HttpTransport {
  /// Creates a transport over [client].
  HttpTransport(this.client, this.timeout);

  /// The underlying client.
  final http.Client client;

  /// Timeout for each request.
  final Duration timeout;

  Future<JsonResponse> _send(http.BaseRequest request) async {
    // Defence in depth: discovery already refuses non-https endpoints.
    final target = parseUrl(request.url.toString());
    if (target == null || target.scheme != 'https' || target.host.isEmpty) {
      throw const SSOJetException(
        SSOJetErrorCode.invalidConfig,
        'Refusing to send a request to a non-https URL',
      );
    }
    final http.Response res;
    try {
      final streamed = await client.send(request).timeout(timeout);
      res = await http.Response.fromStream(streamed).timeout(timeout);
    } on Object catch (cause) {
      throw SSOJetException(
        SSOJetErrorCode.networkError,
        'Request to ${target.host} failed',
        cause: cause,
      );
    }
    Object? body;
    if (res.bodyBytes.isNotEmpty) {
      try {
        body = jsonDecode(utf8.decode(res.bodyBytes));
      } on FormatException {
        body = null;
      }
    }
    return JsonResponse(res.statusCode, body);
  }

  /// GETs JSON from [url].
  Future<JsonResponse> getJson(String url) {
    final req = http.Request('GET', Uri.parse(url))
      ..followRedirects = false
      ..headers.addAll({
        'Accept': 'application/json',
        'Cache-Control': 'no-cache',
      });
    return _send(req);
  }

  /// POSTs [form] as `application/x-www-form-urlencoded` to [url].
  Future<JsonResponse> postForm(String url, Map<String, String> form) {
    final req = http.Request('POST', Uri.parse(url))
      ..followRedirects = false
      ..headers.addAll({
        'Accept': 'application/json',
        // Token responses must never be stored by an HTTP cache.
        'Cache-Control': 'no-store',
        'Content-Type': 'application/x-www-form-urlencoded',
      })
      ..bodyBytes = utf8.encode(encodeForm(form));
    return _send(req);
  }
}
