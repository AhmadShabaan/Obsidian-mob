import 'dart:async';
import 'dart:io';

import 'rules.dart';

class HeaderCheck {
  const HeaderCheck(this.rule, this.passed, this.detail);
  final HeaderRule rule;
  final bool passed;
  final String detail;
  String get name => rule.name;
  int get weight => rule.weight;
}

class HeaderAudit {
  HeaderAudit(this.finalUrl, this.status, this.checks, this.redirects, this.server, this.rules);
  final RuleSet rules;
  final String finalUrl;
  final int status;
  final List<HeaderCheck> checks;
  final List<String> redirects;
  final String server;

  int get score {
    final total = checks.fold<int>(0, (s, c) => s + c.weight);
    final got = checks.where((c) => c.passed).fold<int>(0, (s, c) => s + c.weight);
    return total == 0 ? 0 : (got * 100 / total).round();
  }

  String get grade => rules.headerGrade(score);
}

class CertInfo {
  CertInfo({
    required this.subject,
    required this.issuer,
    required this.validFrom,
    required this.validTo,
    required this.trusted,
    required this.protocol,
    required this.latencyMs,
    this.sans = const [],
    this.keyInfo = '',
    this.hsts = '',
  });
  final String subject, issuer, protocol;
  final DateTime validFrom, validTo;
  final bool trusted;
  final int latencyMs;
  /// Subject Alternative Names, parsed from the certificate (every host it covers).
  final List<String> sans;
  /// Public-key algorithm and size, e.g. "RSA 2048-bit" or "EC prime256v1".
  final String keyInfo;
  /// The Strict-Transport-Security header, or '' if the server sends none.
  final String hsts;
  int get daysLeft => validTo.difference(DateTime.now()).inDays;
  bool get expired => daysLeft < 0;
  /// A weak key for an audit to flag (RSA under 2048 bits).
  bool get weakKey {
    final m = RegExp(r'RSA (\d+)-bit').firstMatch(keyInfo);
    return m != null && int.parse(m.group(1)!) < 2048;
  }
}

class NetTools {
  static String cleanHost(String input) {
    var h = input.trim();
    h = h.replaceFirst(RegExp(r'^[a-z]+://', caseSensitive: false), '');
    h = h.split('/').first.split(':').first;
    if (h.isEmpty || !RegExp(r'^[a-zA-Z0-9.\-]+$').hasMatch(h)) {
      throw const FormatException('Enter a hostname or IP address');
    }
    return h;
  }

  /// Measures TCP handshake time - works without root, unlike ICMP ping.
  static Stream<int?> tcpPing(String host, int port, {int count = 10}) async* {
    final address = (await InternetAddress.lookup(host).timeout(const Duration(seconds: 5))).first;
    for (var i = 0; i < count; i++) {
      final w = Stopwatch()..start();
      try {
        final s = await Socket.connect(address, port, timeout: const Duration(seconds: 2));
        final ms = w.elapsedMilliseconds;
        s.destroy();
        yield ms;
      } on SocketException catch (e) {
        yield {111, 61, 10061}.contains(e.osError?.errorCode) ? w.elapsedMilliseconds : null;
      } catch (_) {
        yield null;
      }
      await Future<void>.delayed(const Duration(milliseconds: 350));
    }
  }

  static Future<List<(String, String)>> dnsLookup(String host) async {
    final out = <(String, String)>[];
    final addresses = await InternetAddress.lookup(host).timeout(const Duration(seconds: 6));
    for (final a in addresses) {
      final type = a.type == InternetAddressType.IPv6 ? 'AAAA' : 'A';
      out.add((type, a.address));
    }
    for (final a in addresses.take(4)) {
      try {
        final r = await a.reverse().timeout(const Duration(seconds: 2));
        if (r.host != a.address) out.add(('PTR ${a.address}', r.host));
      } catch (_) {}
    }
    return out;
  }

  static Future<HeaderAudit> auditHeaders(String input, RuleSet rules) async {
    var url = input.trim();
    if (!url.contains('://')) url = 'https://$url';
    var uri = Uri.parse(url);
    if (!(uri.scheme == 'http' || uri.scheme == 'https') || uri.host.isEmpty) {
      throw const FormatException('Enter a web address like example.com');
    }
    // Accept imperfect/incomplete cert chains (e.g. a server that doesn't send
    // its intermediate - "unable to get local issuer certificate") so the audit
    // can still run; TLS trust itself is reported separately by the Scribe agent
    // and the certificate inspector.
    final client = HttpClient()
      ..connectionTimeout = const Duration(seconds: 6)
      ..badCertificateCallback = (_, _, _) => true;
    final redirects = <String>[];
    try {
      HttpClientResponse response;
      var hops = 0;
      while (true) {
        final req = await client.getUrl(uri).timeout(const Duration(seconds: 8));
        req.followRedirects = false;
        req.headers.set(HttpHeaders.userAgentHeader, 'Obsidian-Audit/2.0');
        response = await req.close().timeout(const Duration(seconds: 8));
        await response.drain<void>().timeout(const Duration(seconds: 8), onTimeout: () {});
        final loc = response.headers.value(HttpHeaders.locationHeader);
        if (response.isRedirect && loc != null && hops < 5) {
          redirects.add('${response.statusCode} → $loc');
          uri = uri.resolve(loc);
          hops++;
          continue;
        }
        break;
      }
      final checks = [
        for (final rule in rules.headerChecks) evaluate(rule, uri, response.headers),
      ];
      return HeaderAudit(uri.toString(), response.statusCode, checks, redirects,
          response.headers.value('server') ?? '', rules);
    } finally {
      client.close(force: true);
    }
  }

  /// Evaluates one rule-defined header check against a response.
  static HeaderCheck evaluate(HeaderRule rule, Uri uri, HttpHeaders h) {
    String? v(String name) => h.value(name);
    switch (rule.type) {
      case 'https':
        final ok = uri.scheme == 'https';
        return HeaderCheck(rule, ok, ok ? 'Final page served over TLS' : rule.missing);
      case 'present':
        final found = rule.headers.where((n) => v(n) != null).map((n) => '$n: ${v(n)}');
        final alt = rule.contains.entries
            .where((e) => (v(e.key) ?? '').toLowerCase().contains(e.value.toLowerCase()))
            .map((e) => '${e.key} contains ${e.value}');
        final hits = [...found, ...alt];
        return HeaderCheck(rule, hits.isNotEmpty, hits.isEmpty ? rule.missing : hits.join(' · '));
      case 'equals':
        final hits = rule.headers.where((n) => (v(n) ?? '').trim().toLowerCase() == rule.value.toLowerCase());
        final seen = rule.headers.map(v).whereType<String>().join(', ');
        return HeaderCheck(rule, hits.isNotEmpty,
            hits.isNotEmpty ? '${hits.first}: ${rule.value}' : seen.isEmpty ? rule.missing : 'Found "$seen", expected ${rule.value}');
      case 'no_version':
        final leaks = rule.headers
            .where((n) => v(n) != null && RegExp(r'\d').hasMatch(v(n)!))
            .map((n) => '$n: ${v(n)}');
        return HeaderCheck(rule, leaks.isEmpty, leaks.isEmpty ? 'No version information disclosed' : leaks.join(' · '));
      case 'cookie_flags':
        final cookies = h[HttpHeaders.setCookieHeader] ?? const <String>[];
        final weak = cookies.where((c) {
          final l = c.toLowerCase();
          return rule.headers.any((flag) => !l.contains(flag));
        }).length;
        return HeaderCheck(rule, weak == 0,
            cookies.isEmpty ? 'No cookies set' : weak == 0 ? 'All ${cookies.length} cookies flagged' : '$weak of ${cookies.length} cookies: ${rule.missing}');
      default:
        return HeaderCheck(rule, false, 'Unknown check type ${rule.type}');
    }
  }

  static Future<CertInfo> inspectCert(String host, int port) async {
    final w = Stopwatch()..start();
    var trusted = true;
    SecureSocket socket;
    try {
      socket = await SecureSocket.connect(host, port, timeout: const Duration(seconds: 6));
    } on HandshakeException {
      trusted = false;
      w.reset();
      // Reconnect only to read certificate metadata; no data is exchanged.
      socket = await SecureSocket.connect(host, port,
          timeout: const Duration(seconds: 6), onBadCertificate: (_) => true);
    }
    final latency = w.elapsedMilliseconds;
    final cert = socket.peerCertificate;
    final protocol = socket.selectedProtocol ?? 'TLS';
    socket.destroy();
    if (cert == null) throw const TlsException('Server sent no certificate');
    var sans = <String>[];
    var keyInfo = '';
    try {
      (sans, keyInfo) = _parseCert(cert.der);
    } catch (_) {}
    return CertInfo(
      subject: cert.subject,
      issuer: cert.issuer,
      validFrom: cert.startValidity,
      validTo: cert.endValidity,
      trusted: trusted,
      protocol: protocol,
      latencyMs: latency,
      sans: sans,
      keyInfo: keyInfo,
      hsts: await _hsts(host, port),
    );
  }

  /// Reads the Strict-Transport-Security header over HTTPS (best effort).
  static Future<String> _hsts(String host, int port) async {
    final client = HttpClient()
      ..connectionTimeout = const Duration(seconds: 5)
      ..badCertificateCallback = (_, _, _) => true;
    try {
      final req = await client.getUrl(Uri.parse('https://$host:$port/')).timeout(const Duration(seconds: 6));
      req.followRedirects = false;
      req.headers.set(HttpHeaders.userAgentHeader, 'Obsidian-Audit');
      final resp = await req.close().timeout(const Duration(seconds: 6));
      final v = resp.headers.value('strict-transport-security') ?? '';
      await resp.drain<void>().timeout(const Duration(seconds: 4), onTimeout: () {});
      return v;
    } catch (_) {
      return '';
    } finally {
      client.close(force: true);
    }
  }

  // --- minimal DER (X.509) reader: SANs and public-key size ---
  static (int tag, int start, int len, int next) _tlv(List<int> b, int off) {
    final tag = b[off];
    var i = off + 1;
    var len = b[i++];
    if (len & 0x80 != 0) {
      final n = len & 0x7f;
      len = 0;
      for (var k = 0; k < n; k++) {
        len = (len << 8) | b[i++];
      }
    }
    return (tag, i, len, i + len);
  }

  static List<(int, int, int, int)> _children(List<int> b, int start, int len) {
    final out = <(int, int, int, int)>[];
    var i = start;
    while (i < start + len) {
      final t = _tlv(b, i);
      out.add(t);
      i = t.$4;
    }
    return out;
  }

  static String _oid(List<int> b, int start, int len) {
    final parts = <int>[b[start] ~/ 40, b[start] % 40];
    var v = 0;
    for (var i = start + 1; i < start + len; i++) {
      v = (v << 7) | (b[i] & 0x7f);
      if (b[i] & 0x80 == 0) {
        parts.add(v);
        v = 0;
      }
    }
    return parts.join('.');
  }

  static (List<String>, String) _parseCert(List<int> der) {
    final sans = <String>[];
    var keyInfo = '';
    final cert = _tlv(der, 0); // outer SEQUENCE
    final tbs = _tlv(der, cert.$2); // tbsCertificate SEQUENCE
    for (final c in _children(der, tbs.$2, tbs.$3)) {
      // subjectPublicKeyInfo: SEQUENCE { AlgorithmIdentifier SEQUENCE, BIT STRING }
      if (c.$1 == 0x30) {
        final kids = _children(der, c.$2, c.$3);
        if (kids.length == 2 && kids[0].$1 == 0x30 && kids[1].$1 == 0x03) {
          final algOid = _oid(der, _tlv(der, kids[0].$2).$2, _tlv(der, kids[0].$2).$3);
          if (algOid == '1.2.840.113549.1.1.1') {
            // RSA: BIT STRING -> SEQUENCE { modulus INTEGER, exponent }
            final bit = kids[1];
            final inner = _tlv(der, bit.$2 + 1); // skip the unused-bits byte
            final modulus = _children(der, inner.$2, inner.$3).first;
            var bits = modulus.$3 * 8;
            if (der[modulus.$2] == 0x00) bits -= 8; // leading zero pad
            keyInfo = 'RSA $bits-bit';
          } else if (algOid == '1.2.840.10045.2.1') {
            // EC: the AlgorithmIdentifier's second element names the curve.
            final algKids = _children(der, kids[0].$2, kids[0].$3);
            var curve = 'EC';
            if (algKids.length >= 2 && algKids[1].$1 == 0x06) {
              curve = const {
                '1.2.840.10045.3.1.7': 'prime256v1 (P-256)',
                '1.3.132.0.34': 'secp384r1 (P-384)',
                '1.3.132.0.35': 'secp521r1 (P-521)',
              }[_oid(der, algKids[1].$2, algKids[1].$3)] ?? 'EC';
            }
            keyInfo = 'EC $curve';
          } else {
            keyInfo = 'key alg $algOid';
          }
        }
      }
      // extensions: [3] EXPLICIT SEQUENCE OF Extension
      if (c.$1 == 0xa3) {
        final seq = _tlv(der, c.$2);
        for (final ext in _children(der, seq.$2, seq.$3)) {
          final parts = _children(der, ext.$2, ext.$3);
          if (parts.isEmpty || parts[0].$1 != 0x06) continue;
          if (_oid(der, parts[0].$2, parts[0].$3) != '2.5.29.17') continue; // subjectAltName
          final octet = parts.lastWhere((p) => p.$1 == 0x04);
          final names = _tlv(der, octet.$2); // SEQUENCE OF GeneralName
          for (final gn in _children(der, names.$2, names.$3)) {
            if (gn.$1 == 0x82) sans.add(String.fromCharCodes(der.sublist(gn.$2, gn.$2 + gn.$3))); // dNSName
          }
        }
      }
    }
    return (sans, keyInfo);
  }
}

