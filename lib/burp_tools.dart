import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';

/// Burp-style manual tooling: a real HTTP request workbench (Repeater), an
/// encoder/decoder (Decoder) and a response/text diff (Comparer). Everything
/// here makes real requests and real transforms - no stubs. Authorized use only.

// ===========================================================================
// Repeater - craft, send and replay arbitrary HTTP requests.
// ===========================================================================

/// The full result of one sent request: the request as sent and the response
/// exactly as received (status line, every header, body, timing, size).
class HttpExchange {
  HttpExchange({
    required this.method,
    required this.url,
    required this.reqHeaders,
    required this.reqBody,
    required this.at,
    this.status = 0,
    this.reason = '',
    this.httpVersion = '',
    this.respHeaders = const [],
    this.respBody = '',
    this.elapsedMs = 0,
    this.respBytes = 0,
    this.error,
  });

  final String method, url;
  final Map<String, String> reqHeaders;
  final String reqBody;
  final DateTime at;

  final int status;
  final String reason;       // e.g. "OK", "Not Found"
  final String httpVersion;  // e.g. "1.1"
  final List<MapEntry<String, String>> respHeaders; // ordered, duplicates kept
  final String respBody;
  final int elapsedMs;
  final int respBytes;
  final String? error;

  bool get ok => error == null;
  bool get redirect => status >= 300 && status < 400;

  String get statusLine => status == 0 ? '-' : 'HTTP/$httpVersion $status ${reason.isEmpty ? '' : reason}'.trim();

  /// The response rendered as raw headers + body, the way Burp shows it.
  String get rawResponse {
    final b = StringBuffer()..writeln(statusLine);
    for (final h in respHeaders) {
      b.writeln('${h.key}: ${h.value}');
    }
    b.writeln();
    b.write(respBody);
    return b.toString();
  }

  /// The request rendered raw, the way Burp shows it.
  String get rawRequest {
    final uri = Uri.tryParse(url);
    final pathQuery = uri == null ? url : (uri.hasQuery ? '${uri.path}?${uri.query}' : (uri.path.isEmpty ? '/' : uri.path));
    final b = StringBuffer()..writeln('$method $pathQuery HTTP/1.1');
    if (uri != null) b.writeln('Host: ${uri.host}${uri.hasPort ? ':${uri.port}' : ''}');
    for (final e in reqHeaders.entries) {
      b.writeln('${e.key}: ${e.value}');
    }
    b.writeln();
    b.write(reqBody);
    return b.toString();
  }

  Map<String, dynamic> toJson() => {
        'method': method,
        'url': url,
        'reqHeaders': reqHeaders,
        'reqBody': reqBody,
        'at': at.toIso8601String(),
        'status': status,
        'reason': reason,
        'httpVersion': httpVersion,
        'respHeaders': [for (final h in respHeaders) [h.key, h.value]],
        'respBody': respBody,
        'elapsedMs': elapsedMs,
        'respBytes': respBytes,
        'error': error,
      };

  static HttpExchange fromJson(Map<String, dynamic> j) => HttpExchange(
        method: j['method'] as String? ?? 'GET',
        url: j['url'] as String? ?? '',
        reqHeaders: Map<String, String>.from(j['reqHeaders'] as Map? ?? {}),
        reqBody: j['reqBody'] as String? ?? '',
        at: DateTime.tryParse(j['at'] as String? ?? '') ?? DateTime.now(),
        status: (j['status'] as num?)?.toInt() ?? 0,
        reason: j['reason'] as String? ?? '',
        httpVersion: j['httpVersion'] as String? ?? '',
        respHeaders: [
          for (final h in (j['respHeaders'] as List? ?? const []))
            MapEntry((h as List)[0] as String, h[1] as String),
        ],
        respBody: j['respBody'] as String? ?? '',
        elapsedMs: (j['elapsedMs'] as num?)?.toInt() ?? 0,
        respBytes: (j['respBytes'] as num?)?.toInt() ?? 0,
        error: j['error'] as String?,
      );
}

class Repeater {
  /// Parse a raw "Header: value" block (one per line) into an ordered map.
  static Map<String, String> parseHeaderBlock(String text) {
    final out = <String, String>{};
    for (final line in const LineSplitter().convert(text)) {
      final t = line.trim();
      if (t.isEmpty) continue;
      final i = t.indexOf(':');
      if (i <= 0) continue;
      out[t.substring(0, i).trim()] = t.substring(i + 1).trim();
    }
    return out;
  }

  /// Send a fully-specified request and capture the complete exchange.
  static Future<HttpExchange> send({
    required String method,
    required String url,
    Map<String, String> headers = const {},
    String body = '',
    bool followRedirects = false,
    Duration timeout = const Duration(seconds: 20),
  }) async {
    final at = DateTime.now();
    var u = url.trim();
    if (!RegExp(r'^https?://', caseSensitive: false).hasMatch(u)) u = 'http://$u';
    final uri = Uri.tryParse(u);
    if (uri == null || uri.host.isEmpty) {
      return HttpExchange(
        method: method, url: u, reqHeaders: headers, reqBody: body, at: at,
        error: 'Invalid URL',
      );
    }
    final client = HttpClient()
      ..connectionTimeout = const Duration(seconds: 12)
      ..badCertificateCallback = (_, _, _) => true;
    final sw = Stopwatch()..start();
    try {
      final req = await client.openUrl(method.toUpperCase(), uri).timeout(timeout);
      req.followRedirects = followRedirects;
      req.maxRedirects = 10;
      // User headers win; set a default UA only if none given.
      var hasUa = false;
      headers.forEach((k, v) {
        if (k.toLowerCase() == 'user-agent') hasUa = true;
        if (k.toLowerCase() == 'content-length') return; // computed from body
        try { req.headers.set(k, v); } catch (_) {}
      });
      if (!hasUa) req.headers.set(HttpHeaders.userAgentHeader, 'Obsidian-Repeater/1.0');
      if (body.isNotEmpty) req.add(utf8.encode(body));
      final resp = await req.close().timeout(timeout);
      final bytes = <int>[];
      await for (final chunk in resp) {
        bytes.addAll(chunk);
        if (bytes.length > 4000000) break; // 4 MB cap
      }
      sw.stop();
      final respHeaders = <MapEntry<String, String>>[];
      resp.headers.forEach((name, values) {
        for (final v in values) {
          respHeaders.add(MapEntry(name, v));
        }
      });
      return HttpExchange(
        method: method.toUpperCase(),
        url: u,
        reqHeaders: headers,
        reqBody: body,
        at: at,
        status: resp.statusCode,
        reason: resp.reasonPhrase,
        httpVersion: _versionOf(resp),
        respHeaders: respHeaders,
        respBody: utf8.decode(bytes, allowMalformed: true),
        elapsedMs: sw.elapsedMilliseconds,
        respBytes: bytes.length,
      );
    } catch (e) {
      sw.stop();
      return HttpExchange(
        method: method.toUpperCase(), url: u, reqHeaders: headers, reqBody: body, at: at,
        elapsedMs: sw.elapsedMilliseconds,
        error: switch (e) {
          SocketException(:final message) => 'Network error: $message',
          HandshakeException() => 'TLS handshake failed',
          TimeoutException() => 'Timed out',
          _ => '$e',
        },
      );
    } finally {
      client.close(force: true);
    }
  }

  static String _versionOf(HttpClientResponse r) {
    // dart:io's HttpClient speaks HTTP/1.1 on the wire.
    return '1.1';
  }

  static const commonMethods = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS', 'TRACE'];
}

// ===========================================================================
// Decoder / Encoder - real transforms used constantly in web testing.
// ===========================================================================

enum CodecOp {
  smartDecode,
  urlEncode, urlDecode,
  htmlEncode, htmlDecode,
  base64Encode, base64Decode, base64UrlDecode,
  hexEncode, hexDecode,
  decimalEncode, decimalDecode,
  octalEncode, octalDecode,
  binaryEncode, binaryDecode,
  gzipCompress, gzipDecompress,
  deflateCompress, deflateInflate,
  md5, sha1, sha224, sha256, sha384, sha512,
  jwtDecode, jwtEncode,
}

extension CodecOpLabel on CodecOp {
  String get label => switch (this) {
        CodecOp.smartDecode => 'Smart decode',
        CodecOp.urlEncode => 'URL encode',
        CodecOp.urlDecode => 'URL decode',
        CodecOp.htmlEncode => 'HTML encode',
        CodecOp.htmlDecode => 'HTML decode',
        CodecOp.base64Encode => 'Base64 encode',
        CodecOp.base64Decode => 'Base64 decode',
        CodecOp.base64UrlDecode => 'Base64URL decode',
        CodecOp.hexEncode => 'Hex encode (ASCII hex)',
        CodecOp.hexDecode => 'Hex decode (ASCII hex)',
        CodecOp.decimalEncode => 'Decimal encode',
        CodecOp.decimalDecode => 'Decimal decode',
        CodecOp.octalEncode => 'Octal encode',
        CodecOp.octalDecode => 'Octal decode',
        CodecOp.binaryEncode => 'Binary encode',
        CodecOp.binaryDecode => 'Binary decode',
        CodecOp.gzipCompress => 'GZIP compress',
        CodecOp.gzipDecompress => 'GZIP decompress',
        CodecOp.deflateCompress => 'Deflate',
        CodecOp.deflateInflate => 'Inflate',
        CodecOp.md5 => 'MD5',
        CodecOp.sha1 => 'SHA-1',
        CodecOp.sha224 => 'SHA-224',
        CodecOp.sha256 => 'SHA-256',
        CodecOp.sha384 => 'SHA-384',
        CodecOp.sha512 => 'SHA-512',
        CodecOp.jwtDecode => 'JWT decode',
        CodecOp.jwtEncode => 'JWT encode / sign',
      };

  /// Hashes and GZIP/deflate-to-base64 produce opaque output, so chaining
  /// "use as input" only makes sense for the reversible text transforms.
  bool get isHash => this == CodecOp.md5 || this == CodecOp.sha1 || this == CodecOp.sha224 ||
      this == CodecOp.sha256 || this == CodecOp.sha384 || this == CodecOp.sha512;

  /// True for the forward transforms (encode / compress / hash). The Encoder tab
  /// shows these; the Decoder tab shows the rest (decode / decompress / smart /
  /// JWT).
  bool get isEncode => switch (this) {
        CodecOp.urlEncode || CodecOp.htmlEncode || CodecOp.base64Encode ||
        CodecOp.hexEncode || CodecOp.decimalEncode || CodecOp.octalEncode || CodecOp.binaryEncode ||
        CodecOp.gzipCompress || CodecOp.deflateCompress ||
        CodecOp.md5 || CodecOp.sha1 || CodecOp.sha224 ||
        CodecOp.sha256 || CodecOp.sha384 || CodecOp.sha512 ||
        CodecOp.jwtEncode =>
          true,
        _ => false,
      };
}

class Codecs {
  static String apply(CodecOp op, String input, {String secret = '', String jwtAlg = 'HS256'}) {
    switch (op) {
      case CodecOp.smartDecode:
        return smartDecode(input);
      case CodecOp.urlEncode:
        return Uri.encodeQueryComponent(input);
      case CodecOp.urlDecode:
        return Uri.decodeQueryComponent(input);
      case CodecOp.htmlEncode:
        return htmlEncode(input);
      case CodecOp.htmlDecode:
        return htmlDecode(input);
      case CodecOp.base64Encode:
        return base64.encode(utf8.encode(input));
      case CodecOp.base64Decode:
        return utf8.decode(base64.decode(_pad(input)), allowMalformed: true);
      case CodecOp.base64UrlDecode:
        return utf8.decode(base64Url.decode(_pad(input.replaceAll('-', '+').replaceAll('_', '/'))), allowMalformed: true);
      case CodecOp.hexEncode:
        return utf8.encode(input).map((b) => b.toRadixString(16).padLeft(2, '0')).join();
      case CodecOp.hexDecode:
        return _hexDecode(input);
      case CodecOp.decimalEncode:
        return utf8.encode(input).map((b) => b.toString()).join(' ');
      case CodecOp.decimalDecode:
        return _radixDecode(input, 10);
      case CodecOp.octalEncode:
        return utf8.encode(input).map((b) => b.toRadixString(8).padLeft(3, '0')).join(' ');
      case CodecOp.octalDecode:
        return _radixDecode(input, 8);
      case CodecOp.binaryEncode:
        return utf8.encode(input).map((b) => b.toRadixString(2).padLeft(8, '0')).join(' ');
      case CodecOp.binaryDecode:
        return _binaryDecode(input);
      case CodecOp.gzipCompress:
        return base64.encode(gzip.encode(utf8.encode(input)));
      case CodecOp.gzipDecompress:
        return utf8.decode(gzip.decode(base64.decode(_pad(input))), allowMalformed: true);
      case CodecOp.deflateCompress:
        return base64.encode(ZLibCodec().encode(utf8.encode(input)));
      case CodecOp.deflateInflate:
        return utf8.decode(ZLibCodec().decode(base64.decode(_pad(input))), allowMalformed: true);
      case CodecOp.md5:
        return md5.convert(utf8.encode(input)).toString();
      case CodecOp.sha1:
        return sha1.convert(utf8.encode(input)).toString();
      case CodecOp.sha224:
        return sha224.convert(utf8.encode(input)).toString();
      case CodecOp.sha256:
        return sha256.convert(utf8.encode(input)).toString();
      case CodecOp.sha384:
        return sha384.convert(utf8.encode(input)).toString();
      case CodecOp.sha512:
        return sha512.convert(utf8.encode(input)).toString();
      case CodecOp.jwtDecode:
        return jwtDecode(input);
      case CodecOp.jwtEncode:
        return jwtEncode(input, alg: jwtAlg, secret: secret);
    }
  }

  /// Decode whitespace-separated numbers in [radix] into text.
  static String _radixDecode(String input, int radix) {
    final tokens = input.trim().split(RegExp(r'[\s,]+')).where((t) => t.isNotEmpty);
    final bytes = <int>[];
    for (final t in tokens) {
      final v = int.tryParse(t, radix: radix);
      if (v == null || v < 0 || v > 255) throw FormatException('"$t" is not a byte in base $radix');
      bytes.add(v);
    }
    return utf8.decode(bytes, allowMalformed: true);
  }

  /// Decode binary - tolerates spaces, or a continuous multiple-of-8 string.
  static String _binaryDecode(String input) {
    final bits = input.replaceAll(RegExp(r'[^01]'), '');
    if (bits.isEmpty || bits.length % 8 != 0) {
      throw const FormatException('Binary must be a whole number of 8-bit bytes');
    }
    final bytes = <int>[];
    for (var i = 0; i < bits.length; i += 8) {
      bytes.add(int.parse(bits.substring(i, i + 8), radix: 2));
    }
    return utf8.decode(bytes, allowMalformed: true);
  }

  /// Best-effort one-layer auto decode, like Burp's "Smart decode".
  static String smartDecode(String input) {
    final s = input.trim();
    if (s.isEmpty) throw const FormatException('Nothing to decode');
    // JWT: three base64url parts separated by dots.
    if (RegExp(r'^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$').hasMatch(s)) {
      return jwtDecode(s);
    }
    // Percent-encoding.
    if (RegExp(r'%[0-9A-Fa-f]{2}').hasMatch(s)) {
      try { return Uri.decodeFull(s); } catch (_) {}
    }
    // HTML entities.
    if (RegExp(r'&(#\d+|#x[0-9a-fA-F]+|[a-zA-Z]+);').hasMatch(s)) {
      return htmlDecode(s);
    }
    // Continuous hex.
    if (RegExp(r'^[0-9a-fA-F\s:]+$').hasMatch(s) && s.replaceAll(RegExp(r'[\s:]'), '').length.isEven) {
      final out = _hexDecode(s);
      if (_mostlyPrintable(out)) return out;
    }
    // Base64 / Base64URL.
    final b64 = s.replaceAll(RegExp(r'\s'), '');
    if (b64.length >= 4 && RegExp(r'^[A-Za-z0-9+/_=-]+$').hasMatch(b64)) {
      try {
        final out = utf8.decode(base64.decode(_pad(b64.replaceAll('-', '+').replaceAll('_', '/'))), allowMalformed: true);
        if (_mostlyPrintable(out)) return out;
      } catch (_) {}
    }
    throw const FormatException('Could not detect an encoding to decode');
  }

  static bool _mostlyPrintable(String s) {
    if (s.isEmpty) return false;
    final printable = s.runes.where((r) => r == 9 || r == 10 || r == 13 || (r >= 32 && r < 127) || r > 160).length;
    return printable / s.runes.length >= 0.85;
  }

  static String _pad(String s) {
    final t = s.trim();
    final m = t.length % 4;
    return m == 0 ? t : t + ('=' * (4 - m));
  }

  static String _hexDecode(String input) {
    // Tolerate "0x" prefixes and space / colon / comma / dash / dot separators.
    final clean = input.replaceAll(RegExp(r'0[xX]'), '').replaceAll(RegExp(r'[\s:,.\-]'), '');
    if (clean.isEmpty) throw const FormatException('No hex digits found');
    if (clean.length.isOdd) throw const FormatException('Hex needs an even number of digits');
    final bytes = <int>[];
    for (var i = 0; i < clean.length; i += 2) {
      final v = int.tryParse(clean.substring(i, i + 2), radix: 16);
      if (v == null) throw const FormatException('Not valid hex');
      bytes.add(v);
    }
    return utf8.decode(bytes, allowMalformed: true);
  }

  static String htmlEncode(String s) => s
      .replaceAll('&', '&amp;')
      .replaceAll('<', '&lt;')
      .replaceAll('>', '&gt;')
      .replaceAll('"', '&quot;')
      .replaceAll("'", '&#39;');

  static String htmlDecode(String s) {
    var out = s
        .replaceAll('&lt;', '<')
        .replaceAll('&gt;', '>')
        .replaceAll('&quot;', '"')
        .replaceAll('&#39;', "'")
        .replaceAll('&apos;', "'");
    // Numeric entities &#NN; and &#xNN;
    out = out.replaceAllMapped(RegExp(r'&#x([0-9a-fA-F]+);'), (m) => String.fromCharCode(int.parse(m.group(1)!, radix: 16)));
    out = out.replaceAllMapped(RegExp(r'&#(\d+);'), (m) => String.fromCharCode(int.parse(m.group(1)!)));
    return out.replaceAll('&amp;', '&');
  }

  /// Decode a JWT into pretty-printed header + payload (signature left as-is).
  static String jwtDecode(String token) {
    final parts = token.trim().split('.');
    if (parts.length < 2) throw const FormatException('Not a JWT (needs header.payload.signature)');
    String seg(String s) => utf8.decode(base64Url.decode(_pad(s.replaceAll('-', '+').replaceAll('_', '/'))), allowMalformed: true);
    String pretty(String raw) {
      try {
        return const JsonEncoder.withIndent('  ').convert(jsonDecode(raw));
      } catch (_) {
        return raw;
      }
    }
    final b = StringBuffer()
      ..writeln('── Header ──')
      ..writeln(pretty(seg(parts[0])))
      ..writeln()
      ..writeln('── Payload ──')
      ..writeln(pretty(seg(parts[1])));
    if (parts.length > 2) {
      b..writeln()..writeln('── Signature (base64url, not verified) ──')..writeln(parts[2]);
    }
    return b.toString();
  }

  /// Build a JWT from a JSON payload. [alg] is HS256/HS384/HS512 (signed with
  /// [secret]) or "none" (unsigned, for the alg:none bypass test). The input may
  /// be a bare payload JSON ({"user":"admin"}) or the pretty output of a JWT
  /// decode, from which the payload block is lifted, so "Use as input" works.
  static String jwtEncode(String input, {String alg = 'HS256', String secret = ''}) {
    var t = input.trim();
    // Lift the payload JSON out of a decoded token's pretty output if present.
    const marker = '── Payload ──';
    final at = t.indexOf(marker);
    if (at >= 0) {
      var seg = t.substring(at + marker.length);
      final next = seg.indexOf('──');
      if (next >= 0) seg = seg.substring(0, next);
      t = seg.trim();
    }
    if (t.isEmpty) throw const FormatException('Enter a JSON payload, e.g. {"user":"admin"}');
    final Object? payload;
    try {
      payload = jsonDecode(t);
    } catch (_) {
      throw const FormatException('Payload must be valid JSON');
    }
    String b64(List<int> bytes) => base64Url.encode(bytes).replaceAll('=', '');
    String b64json(Object? o) => b64(utf8.encode(jsonEncode(o)));
    final header = {'alg': alg, 'typ': 'JWT'};
    final signingInput = '${b64json(header)}.${b64json(payload)}';
    if (alg == 'none') return '$signingInput.';
    final Hmac mac;
    switch (alg) {
      case 'HS256':
        mac = Hmac(sha256, utf8.encode(secret));
      case 'HS384':
        mac = Hmac(sha384, utf8.encode(secret));
      case 'HS512':
        mac = Hmac(sha512, utf8.encode(secret));
      default:
        throw FormatException('Unsupported algorithm: $alg');
    }
    final sig = b64(mac.convert(utf8.encode(signingInput)).bytes);
    return '$signingInput.$sig';
  }

  /// The JWT signing algorithms the encoder offers.
  static const jwtAlgs = ['HS256', 'HS384', 'HS512', 'none'];
}

// ===========================================================================
// Intruder - mark positions in a request, substitute payload sets, tabulate.
// A general HTTP fuzzer in the Burp Intruder mould (authorized testing only):
// it REPORTS every response for you to interpret - it never auto-extracts
// credentials, logs in, or exploits anything.
// ===========================================================================

/// How payloads map onto the marked positions.
enum AttackType { sniper, batteringRam, pitchfork, clusterBomb }

extension AttackTypeLabel on AttackType {
  String get label => switch (this) {
        AttackType.sniper => 'Sniper',
        AttackType.batteringRam => 'Battering ram',
        AttackType.pitchfork => 'Pitchfork',
        AttackType.clusterBomb => 'Cluster bomb',
      };
  String get blurb => switch (this) {
        AttackType.sniper => 'One payload set; one position at a time (others keep their base value).',
        AttackType.batteringRam => 'One payload set; the same payload goes into every position at once.',
        AttackType.pitchfork => 'One set per position; payloads advance in lockstep (1↔1, 2↔2 …).',
        AttackType.clusterBomb => 'One set per position; every combination is tried (e.g. user × password).',
      };
  /// Pitchfork and cluster bomb take a payload set per marked position.
  bool get perPosition => this == AttackType.pitchfork || this == AttackType.clusterBomb;
}

/// A fully specified attack: the base request (with `§base§` markers), the
/// payload sets, an optional grep-match regex, and the attack type.
class IntruderConfig {
  IntruderConfig({
    required this.attack,
    required this.method,
    required this.url,
    this.headersRaw = '',
    this.body = '',
    this.payloadSets = const [],
    this.grepMatch,
    this.followRedirects = false,
  });
  final AttackType attack;
  final String method, url, headersRaw, body;
  final List<List<String>> payloadSets; // one (sniper/ram) or per-position
  final String? grepMatch;
  final bool followRedirects;
}

class IntruderResult {
  IntruderResult({
    required this.id,
    required this.payloads,
    required this.status,
    required this.length,
    required this.elapsedMs,
    required this.matched,
    this.error,
  });
  final int id;
  final List<String> payloads;
  final int status, length, elapsedMs;
  final bool matched;
  final String? error;
}

class Intruder {
  static final _marker = RegExp('§([^§]*)§');

  /// The base value inside each `§…§` marker, in order across url, headers, body.
  static List<String> positions(IntruderConfig c) =>
      positionsIn([c.url, c.headersRaw, c.body]);

  static List<String> positionsIn(List<String> parts) {
    final out = <String>[];
    for (final p in parts) {
      for (final m in _marker.allMatches(p)) {
        out.add(m.group(1)!);
      }
    }
    return out;
  }

  /// Resolve one assignment (payload per position; null keeps the base) into
  /// the concrete url, header block and body.
  static (String, String, String) resolve(IntruderConfig c, List<String?> assignment) {
    var idx = 0;
    String part(String s) => s.replaceAllMapped(_marker, (m) {
          final v = idx < assignment.length ? (assignment[idx] ?? m.group(1)!) : m.group(1)!;
          idx++;
          return v;
        });
    return (part(c.url), part(c.headersRaw), part(c.body));
  }

  /// Build the list of payload assignments for the attack. Each assignment has
  /// one entry per position (null = keep the base value). Bounded by [cap].
  static List<List<String?>> assignments(AttackType attack, int positions, List<List<String>> sets, {int cap = 5000}) {
    final out = <List<String?>>[];
    if (positions == 0) return out;
    List<String> setFor(int i) => sets.isEmpty ? const [] : (i < sets.length ? sets[i] : sets.last);

    switch (attack) {
      case AttackType.sniper:
        final set = setFor(0);
        for (var i = 0; i < positions; i++) {
          for (final p in set) {
            final a = List<String?>.filled(positions, null);
            a[i] = p;
            out.add(a);
            if (out.length >= cap) return out;
          }
        }
      case AttackType.batteringRam:
        for (final p in setFor(0)) {
          out.add(List<String?>.filled(positions, p));
          if (out.length >= cap) return out;
        }
      case AttackType.pitchfork:
        final use = [for (var i = 0; i < positions; i++) setFor(i)];
        final minLen = use.map((s) => s.length).fold<int>(use.isEmpty ? 0 : use.first.length, (a, b) => a < b ? a : b);
        for (var k = 0; k < minLen; k++) {
          out.add([for (var i = 0; i < positions; i++) use[i][k]]);
          if (out.length >= cap) return out;
        }
      case AttackType.clusterBomb:
        final use = [for (var i = 0; i < positions; i++) setFor(i)];
        if (use.any((s) => s.isEmpty)) return out;
        var combos = <List<String?>>[<String?>[]];
        for (final set in use) {
          final next = <List<String?>>[];
          for (final prefix in combos) {
            for (final p in set) {
              next.add([...prefix, p]);
              if (next.length >= cap) break;
            }
          }
          combos = next;
          if (combos.length >= cap) break;
        }
        for (final c in combos.take(cap)) {
          out.add(c);
        }
    }
    return out;
  }

  /// Run the attack, streaming a result per request as it completes.
  static Stream<IntruderResult> run(
    IntruderConfig cfg, {
    bool Function()? isCancelled,
    int concurrency = 8,
    int cap = 5000,
  }) {
    final controller = StreamController<IntruderResult>();
    () async {
      try {
        final posCount = positions(cfg).length;
        final sets = cfg.attack.perPosition
            ? cfg.payloadSets
            : (cfg.payloadSets.isEmpty ? const <List<String>>[] : [cfg.payloadSets.first]);
        final plans = assignments(cfg.attack, posCount, sets, cap: cap);
        final re = (cfg.grepMatch != null && cfg.grepMatch!.trim().isNotEmpty)
            ? RegExp(cfg.grepMatch!, caseSensitive: false, dotAll: true)
            : null;
        var next = 0;
        Future<void> worker() async {
          while (true) {
            if ((isCancelled?.call() ?? false) || controller.isClosed) return;
            final i = next++;
            if (i >= plans.length) return;
            final (url, headers, body) = resolve(cfg, plans[i]);
            final ex = await Repeater.send(
              method: cfg.method,
              url: url,
              headers: Repeater.parseHeaderBlock(headers),
              body: body,
              followRedirects: cfg.followRedirects,
            );
            if (controller.isClosed) return;
            controller.add(IntruderResult(
              id: i + 1,
              payloads: [for (final v in plans[i]) ?v],
              status: ex.status,
              length: ex.respBytes,
              elapsedMs: ex.elapsedMs,
              matched: re != null && ex.ok && re.hasMatch(ex.respBody),
              error: ex.error,
            ));
          }
        }
        await Future.wait([for (var w = 0; w < concurrency; w++) worker()]);
      } catch (e) {
        if (!controller.isClosed) {
          controller.add(IntruderResult(id: 0, payloads: const [], status: 0, length: 0, elapsedMs: 0, matched: false, error: '$e'));
        }
      } finally {
        if (!controller.isClosed) await controller.close();
      }
    }();
    return controller.stream;
  }

  static List<String> parseList(String text) => const LineSplitter()
      .convert(text)
      .map((l) => l.trimRight())
      .where((l) => l.isNotEmpty)
      .toList();
}

// ===========================================================================
// Comparer - line-level diff of two blobs (e.g. two responses).
// ===========================================================================

enum DiffOp { same, added, removed }

class DiffLine {
  const DiffLine(this.op, this.text);
  final DiffOp op;
  final String text;
}

class Comparer {
  /// A line-level diff using the classic LCS algorithm. Lines present only in
  /// [b] are "added"; lines only in [a] are "removed".
  static List<DiffLine> diffLines(String a, String b) {
    final x = const LineSplitter().convert(a);
    final y = const LineSplitter().convert(b);
    final n = x.length, m = y.length;
    // LCS length table.
    final lcs = List.generate(n + 1, (_) => List<int>.filled(m + 1, 0));
    for (var i = n - 1; i >= 0; i--) {
      for (var j = m - 1; j >= 0; j--) {
        lcs[i][j] = x[i] == y[j] ? lcs[i + 1][j + 1] + 1 : (lcs[i + 1][j] >= lcs[i][j + 1] ? lcs[i + 1][j] : lcs[i][j + 1]);
      }
    }
    final out = <DiffLine>[];
    var i = 0, j = 0;
    while (i < n && j < m) {
      if (x[i] == y[j]) {
        out.add(DiffLine(DiffOp.same, x[i])); i++; j++;
      } else if (lcs[i + 1][j] >= lcs[i][j + 1]) {
        out.add(DiffLine(DiffOp.removed, x[i])); i++;
      } else {
        out.add(DiffLine(DiffOp.added, y[j])); j++;
      }
    }
    while (i < n) { out.add(DiffLine(DiffOp.removed, x[i])); i++; }
    while (j < m) { out.add(DiffLine(DiffOp.added, y[j])); j++; }
    return out;
  }

  static ({int added, int removed, int same}) stats(List<DiffLine> d) => (
        added: d.where((l) => l.op == DiffOp.added).length,
        removed: d.where((l) => l.op == DiffOp.removed).length,
        same: d.where((l) => l.op == DiffOp.same).length,
      );
}
