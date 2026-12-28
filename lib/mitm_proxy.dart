import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'mitm_ca.dart';

/// A real on-device intercepting proxy, in the Burp Suite mould: it listens on
/// a port, forwards HTTP and (when the CA is trusted) MITM-decrypts HTTPS, and
/// can hold each request so the tester can view, edit, forward or drop it.
/// Authorized testing only - point only devices and traffic you control at it.

const _hopByHop = {
  'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
  'te', 'trailer', 'transfer-encoding', 'upgrade', 'proxy-connection',
};

/// A parsed request flowing through the proxy. [rawText] is the editable form
/// shown during interception; edits are re-parsed with [parseRaw].
class ProxyRequest {
  ProxyRequest({
    required this.method,
    required this.scheme,
    required this.host,
    required this.port,
    required this.path,
    required this.headers,
    required this.body,
  });

  String method;
  String scheme; // http | https
  String host;
  int port;
  String path; // path?query
  List<MapEntry<String, String>> headers;
  List<int> body;

  String get url {
    final showPort = (scheme == 'http' && port != 80) || (scheme == 'https' && port != 443);
    return '$scheme://$host${showPort ? ':$port' : ''}$path';
  }

  String get authority => '$host${(scheme == 'https' ? port != 443 : port != 80) ? ':$port' : ''}';

  /// Editable raw request text (request line + headers + blank line + body).
  String get rawText {
    final b = StringBuffer()..write('$method $path HTTP/1.1\r\n');
    var hasHost = false;
    for (final h in headers) {
      if (h.key.toLowerCase() == 'host') hasHost = true;
      b.write('${h.key}: ${h.value}\r\n');
    }
    if (!hasHost) b.write('Host: $authority\r\n');
    b.write('\r\n');
    if (body.isNotEmpty) b.write(utf8.decode(body, allowMalformed: true));
    return b.toString();
  }

  /// Re-parse edited raw text, keeping scheme/host/port (the connection target).
  ProxyRequest parseRawEdit(String raw) {
    final crlf = raw.indexOf('\r\n\r\n');
    final sepdx = crlf >= 0 ? crlf : raw.indexOf('\n\n');
    final headPart = sepdx >= 0 ? raw.substring(0, sepdx) : raw;
    final bodyPart = sepdx >= 0 ? raw.substring(sepdx).trimLeft() : '';
    final lines = const LineSplitter().convert(headPart);
    if (lines.isEmpty) return this;
    final rl = lines.first.split(' ');
    final newMethod = rl.isNotEmpty ? rl[0] : method;
    final newPath = rl.length > 1 ? rl[1] : path;
    final hs = <MapEntry<String, String>>[];
    var h = host;
    var p = port;
    for (final line in lines.skip(1)) {
      final i = line.indexOf(':');
      if (i <= 0) continue;
      final k = line.substring(0, i).trim();
      final v = line.substring(i + 1).trim();
      if (k.toLowerCase() == 'host') {
        final hp = v.split(':');
        h = hp.first;
        if (hp.length > 1) p = int.tryParse(hp[1]) ?? p;
      }
      hs.add(MapEntry(k, v));
    }
    return ProxyRequest(
      method: newMethod, scheme: scheme, host: h, port: p, path: newPath,
      headers: hs, body: bodyPart.codeUnits,
    );
  }
}

/// A completed request/response pair captured by the proxy.
class ProxyExchange {
  ProxyExchange({
    required this.id,
    required this.method,
    required this.url,
    required this.scheme,
    required this.at,
    this.status = 0,
    this.reason = '',
    this.reqHeaders = const [],
    this.reqBody = '',
    this.respHeaders = const [],
    this.respBody = '',
    this.respBytes = 0,
    this.elapsedMs = 0,
    this.edited = false,
    this.dropped = false,
    this.error,
  });
  final int id;
  final String method, url, scheme;
  final DateTime at;
  List<MapEntry<String, String>> reqHeaders;
  String reqBody;
  int status;
  String reason;
  List<MapEntry<String, String>> respHeaders;
  String respBody;
  int respBytes;
  int elapsedMs;
  bool edited;
  bool dropped;
  String? error;
}

/// Decision returned by the intercept handler.
class InterceptResult {
  InterceptResult.forward(this.request) : drop = false;
  InterceptResult.drop() : request = null, drop = true;
  final ProxyRequest? request;
  final bool drop;
}

class MitmProxy {
  MitmProxy({required this.ca});
  final MitmCa ca;

  ServerSocket? _server;
  final _ctxCache = <String, SecurityContext>{};
  int _counter = 0;
  bool get running => _server != null;
  int get port => _server?.port ?? 0;

  /// Called when interception is on; return a decision (edited/forwarded or dropped).
  Future<InterceptResult> Function(ProxyRequest req)? onIntercept;
  bool Function()? interceptEnabled;
  void Function(ProxyExchange ex)? onExchange;
  void Function(String msg)? onLog;

  SecurityContext _ctxFor(String host) => _ctxCache.putIfAbsent(host, () {
        return SecurityContext(withTrustedRoots: false)
          ..useCertificateChainBytes(ca.chainBytes(host))
          ..usePrivateKeyBytes(ca.leafKeyPem.codeUnits);
      });

  Future<void> start({int port = 8080}) async {
    await stop();
    _server = await ServerSocket.bind(InternetAddress.anyIPv4, port);
    onLog?.call('Proxy listening on 0.0.0.0:${_server!.port}');
    _server!.listen(_handleClient, onError: (e) => onLog?.call('accept error: $e'));
  }

  Future<void> stop() async {
    await _server?.close();
    _server = null;
  }

  /// The device's LAN IPv4, so the user can point another device's proxy at it.
  static Future<String?> lanAddress() async {
    try {
      final ifaces = await NetworkInterface.list(type: InternetAddressType.IPv4, includeLoopback: false);
      for (final i in ifaces) {
        for (final a in i.addresses) {
          if (!a.isLoopback) return a.address;
        }
      }
    } catch (_) {}
    return null;
  }

  // ---- connection handling ----------------------------------------------

  void _handleClient(Socket socket) {
    final buf = BytesBuilder();
    var handled = false;
    late StreamSubscription<Uint8List> sub;
    sub = socket.listen((data) {
      if (handled) return;
      buf.add(data);
      final bytes = buf.toBytes();
      final idx = _headerEnd(bytes);
      if (idx < 0) return; // keep reading headers
      handled = true;
      final headerText = latin1.decode(bytes.sublist(0, idx));
      final leftover = bytes.sublist(idx + 4);
      final firstLine = headerText.split('\r\n').first;
      final parts = firstLine.split(' ');
      final method = parts.isNotEmpty ? parts[0].toUpperCase() : '';
      if (method == 'CONNECT') {
        final target = parts.length > 1 ? parts[1] : '';
        final hp = target.split(':');
        final host = hp.first;
        final hostPort = hp.length > 1 ? int.tryParse(hp[1]) ?? 443 : 443;
        sub.pause();
        socket.add(ascii.encode('HTTP/1.1 200 Connection Established\r\n\r\n'));
        _upgradeTls(socket, sub, Uint8List.fromList(leftover), host, hostPort);
      } else {
        // Plain HTTP proxy request: absolute-URI in the request line.
        _handlePlainHttp(socket, sub, headerText, Uint8List.fromList(leftover));
      }
    }, onError: (_) => socket.destroy(), onDone: () { if (!handled) socket.destroy(); });
  }

  Future<void> _upgradeTls(Socket socket, StreamSubscription<Uint8List> sub, Uint8List leftover, String host, int port) async {
    SecureSocket secure;
    try {
      // The Socket overload reclaims our (paused) subscription via _detachRaw;
      // any bytes already read past the CONNECT headers go in bufferedData.
      secure = await SecureSocket.secureServer(socket, _ctxFor(host), bufferedData: leftover);
    } catch (e) {
      onLog?.call('TLS MITM failed for $host: $e (is the CA installed & trusted?)');
      socket.destroy();
      return;
    }
    await _serveMessages(secure, scheme: 'https', host: host, port: port);
  }

  Future<void> _handlePlainHttp(Socket socket, StreamSubscription<Uint8List> sub, String headerText, Uint8List leftover) async {
    // Reconstruct a readable stream: cancel the raw subscription and rebuild
    // from leftover + the rest of the socket. Simpler: parse what we have and
    // read the body from leftover (plain HTTP proxy bodies are small/rare).
    sub.cancel();
    final req = _parseAbsolute(headerText, leftover);
    if (req == null) { socket.destroy(); return; }
    await _process(req, (bytes) { socket.add(bytes); }, () => socket.close());
  }

  /// Read one-or-more HTTP messages off a (decrypted) socket and serve each.
  Future<void> _serveMessages(SecureSocket secure, {required String scheme, required String host, required int port}) async {
    final buf = BytesBuilder();
    var closed = false;
    secure.listen((data) async {
      if (closed) return;
      buf.add(data);
      final bytes = buf.toBytes();
      final idx = _headerEnd(bytes);
      if (idx < 0) return;
      final headerText = latin1.decode(bytes.sublist(0, idx));
      final afterHeaders = bytes.sublist(idx + 4);
      final contentLen = _contentLength(headerText);
      if (afterHeaders.length < contentLen) return; // wait for full body
      closed = true;
      final body = afterHeaders.sublist(0, contentLen);
      final req = _parseOrigin(headerText, scheme, host, port, body);
      if (req == null) { secure.destroy(); return; }
      await _process(req, (b) { secure.add(b); }, () => secure.close());
    }, onError: (_) => secure.destroy(), onDone: () => secure.destroy());
  }

  /// Intercept (if on), forward to origin, capture, and write the response.
  Future<void> _process(ProxyRequest req, void Function(List<int>) write, Future Function() done) async {
    final id = ++_counter;
    var edited = false;
    try {
      if (interceptEnabled?.call() ?? false) {
        final decision = await (onIntercept?.call(req) ?? Future.value(InterceptResult.forward(req)));
        if (decision.drop) {
          onExchange?.call(ProxyExchange(id: id, method: req.method, url: req.url, scheme: req.scheme, at: DateTime.now(), dropped: true, reqHeaders: List.of(req.headers), reqBody: utf8.decode(req.body, allowMalformed: true)));
          write(ascii.encode('HTTP/1.1 502 Dropped by Obsidian\r\nConnection: close\r\nContent-Length: 0\r\n\r\n'));
          await done();
          return;
        }
        if (decision.request != null && decision.request != req) {
          req = decision.request!;
          edited = true;
        }
      }
      final sw = Stopwatch()..start();
      final client = HttpClient()
        ..connectionTimeout = const Duration(seconds: 15)
        ..badCertificateCallback = (_, _, _) => true;
      final r = await client.openUrl(req.method, Uri.parse(req.url));
      r.followRedirects = false;
      for (final h in req.headers) {
        final lk = h.key.toLowerCase();
        if (_hopByHop.contains(lk) || lk == 'content-length' || lk == 'host') continue;
        try { r.headers.add(h.key, h.value); } catch (_) {}
      }
      if (req.body.isNotEmpty) r.add(req.body);
      final resp = await r.close().timeout(const Duration(seconds: 30));
      final respBytes = <int>[];
      await for (final c in resp) {
        respBytes.addAll(c);
        if (respBytes.length > 4000000) break;
      }
      sw.stop();
      client.close(force: true);

      // Serialize the response back to the client.
      final headerLines = <MapEntry<String, String>>[];
      final out = BytesBuilder();
      out.add(ascii.encode('HTTP/1.1 ${resp.statusCode} ${resp.reasonPhrase}\r\n'));
      resp.headers.forEach((name, values) {
        if (_hopByHop.contains(name.toLowerCase()) || name.toLowerCase() == 'content-length') return;
        for (final v in values) {
          headerLines.add(MapEntry(name, v));
          out.add(ascii.encode('$name: $v\r\n'));
        }
      });
      out.add(ascii.encode('Content-Length: ${respBytes.length}\r\nConnection: close\r\n\r\n'));
      out.add(respBytes);
      write(out.toBytes());
      await done();

      onExchange?.call(ProxyExchange(
        id: id, method: req.method, url: req.url, scheme: req.scheme, at: DateTime.now(),
        reqHeaders: List.of(req.headers), reqBody: utf8.decode(req.body, allowMalformed: true),
        status: resp.statusCode, reason: resp.reasonPhrase, respHeaders: headerLines,
        respBody: utf8.decode(respBytes, allowMalformed: true), respBytes: respBytes.length,
        elapsedMs: sw.elapsedMilliseconds, edited: edited,
      ));
    } catch (e) {
      onExchange?.call(ProxyExchange(
        id: id, method: req.method, url: req.url, scheme: req.scheme, at: DateTime.now(),
        reqHeaders: List.of(req.headers), reqBody: utf8.decode(req.body, allowMalformed: true),
        edited: edited, error: '$e',
      ));
      try {
        write(ascii.encode('HTTP/1.1 502 Obsidian proxy error\r\nConnection: close\r\nContent-Length: 0\r\n\r\n'));
        await done();
      } catch (_) {}
    }
  }

  // ---- parsing -----------------------------------------------------------

  static int _headerEnd(List<int> b) {
    for (var i = 0; i + 3 < b.length; i++) {
      if (b[i] == 13 && b[i + 1] == 10 && b[i + 2] == 13 && b[i + 3] == 10) return i;
    }
    return -1;
  }

  static int _contentLength(String headerText) {
    for (final line in headerText.split('\r\n')) {
      final i = line.indexOf(':');
      if (i > 0 && line.substring(0, i).trim().toLowerCase() == 'content-length') {
        return int.tryParse(line.substring(i + 1).trim()) ?? 0;
      }
    }
    return 0;
  }

  static List<MapEntry<String, String>> _parseHeaders(List<String> lines) {
    final hs = <MapEntry<String, String>>[];
    for (final line in lines) {
      final i = line.indexOf(':');
      if (i <= 0) continue;
      hs.add(MapEntry(line.substring(0, i).trim(), line.substring(i + 1).trim()));
    }
    return hs;
  }

  /// Parse a plain-HTTP proxy request: "GET http://host/path HTTP/1.1".
  static ProxyRequest? _parseAbsolute(String headerText, List<int> body) {
    final lines = headerText.split('\r\n');
    if (lines.isEmpty) return null;
    final rl = lines.first.split(' ');
    if (rl.length < 2) return null;
    final uri = Uri.tryParse(rl[1]);
    if (uri == null || uri.host.isEmpty) return null;
    return ProxyRequest(
      method: rl[0].toUpperCase(), scheme: uri.scheme.isEmpty ? 'http' : uri.scheme,
      host: uri.host, port: uri.hasPort ? uri.port : 80,
      path: uri.path.isEmpty ? '/' : (uri.hasQuery ? '${uri.path}?${uri.query}' : uri.path),
      headers: _parseHeaders(lines.skip(1).toList()), body: body,
    );
  }

  /// Parse an origin-form request read off a MITM'd TLS socket.
  static ProxyRequest? _parseOrigin(String headerText, String scheme, String host, int port, List<int> body) {
    final lines = headerText.split('\r\n');
    if (lines.isEmpty) return null;
    final rl = lines.first.split(' ');
    if (rl.length < 2) return null;
    final headers = _parseHeaders(lines.skip(1).toList());
    var h = host;
    var p = port;
    for (final e in headers) {
      if (e.key.toLowerCase() == 'host') {
        final hp = e.value.split(':');
        h = hp.first;
        if (hp.length > 1) p = int.tryParse(hp[1]) ?? port;
      }
    }
    return ProxyRequest(
      method: rl[0].toUpperCase(), scheme: scheme, host: h, port: p,
      path: rl[1].isEmpty ? '/' : rl[1], headers: headers, body: body,
    );
  }
}
