import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';

import 'models.dart';
import 'net_tools.dart';
import 'rules.dart';

/// A one-pass, Nikto-style web server audit built from the app's existing
/// read-only building blocks: it grades security headers, enumerates allowed
/// HTTP methods (flagging write/debug methods and TRACE/XST), checks a curated
/// database of known-risky files and interfaces, and flags end-of-life server
/// software. Nothing is written to the target.

class WebCheck {
  WebCheck({required this.path, required this.severity, required this.title, required this.fix, this.match});
  final String path, title, fix;
  final Severity severity;
  final RegExp? match;

  static WebCheck fromMap(Map<String, dynamic> m) => WebCheck(
        path: m['path'] as String,
        severity: Severity.parse(m['severity']),
        title: m['title'] as String,
        fix: m['fix'] as String? ?? '',
        match: (m['match'] as String?)?.isNotEmpty == true
            ? RegExp(m['match'] as String, caseSensitive: false, multiLine: true)
            : null,
      );
}

class WebHit {
  WebHit(this.check, this.status, this.size, this.evidence);
  final WebCheck check;
  final int status, size;
  final String evidence;
}

class WebAuditReport {
  WebAuditReport({
    required this.finalUrl,
    required this.status,
    required this.server,
    required this.headerScore,
    required this.headerGrade,
    required this.allowedMethods,
    required this.traceEnabled,
    required this.outdated,
    required this.hits,
    required this.findings,
  });
  final String finalUrl, server, headerGrade;
  final int status, headerScore;
  final List<String> allowedMethods;
  final bool traceEnabled;
  final String? outdated;
  final List<WebHit> hits;
  final List<Finding> findings;
}

class WebAudit {
  static List<WebCheck>? _cache;

  static Future<List<WebCheck>> loadChecks() async {
    _cache ??= (jsonDecode(await rootBundle.loadString('assets/web_audit/checks.json')) as List)
        .map((m) => WebCheck.fromMap(m as Map<String, dynamic>))
        .toList();
    return _cache!;
  }

  static Future<WebAuditReport> run(String input, RuleSet rules,
      {bool Function()? isCancelled, void Function(String)? progress, List<WebCheck>? checks}) async {
    progress?.call('Fetching headers…');
    final header = await NetTools.auditHeaders(input, rules);
    final uri = Uri.parse(header.finalUrl);
    final root = '${uri.scheme}://${uri.authority}';
    final host = uri.host;

    progress?.call('Checking HTTP methods…');
    final (methods, trace) = await _methods(uri);

    progress?.call('Scanning known paths…');
    final hits = await _scan(root, checks ?? await loadChecks(), isCancelled, progress);

    final outdated = _outdated(header.server);

    final findings = <Finding>[];
    // Reuse the header tool's finding ids so they de-duplicate.
    for (final c in header.checks.where((c) => !c.passed)) {
      findings.add(Finding(
        id: 'headers:$host:${c.name}',
        title: 'Missing ${c.name} on $host',
        severity: c.rule.severity,
        fix: 'Configure the web server to send ${c.name}.',
        detail: c.detail,
        source: header.finalUrl,
      ));
    }
    if (trace) {
      findings.add(Finding(
        id: 'web:$host:trace',
        title: 'HTTP TRACE enabled on $host (Cross-Site Tracing)',
        severity: Severity.medium,
        fix: 'Disable the TRACE method on the web server.',
        detail: 'The server answered a TRACE request, which can enable XST attacks.',
        source: root,
      ));
    }
    final risky = methods.where((m) => const {'PUT', 'DELETE', 'CONNECT', 'PATCH', 'TRACE'}.contains(m)).toList();
    if (risky.isNotEmpty) {
      findings.add(Finding(
        id: 'web:$host:methods',
        title: 'Write/debug HTTP methods on $host: ${risky.join(', ')}',
        severity: Severity.medium,
        fix: 'Disable methods the application does not need (PUT, DELETE, PATCH, TRACE, CONNECT).',
        detail: 'Allow: ${methods.join(', ')}',
        source: root,
      ));
    }
    if (outdated != null) {
      findings.add(Finding(
        id: 'web:$host:server-version',
        title: 'Outdated server software on $host',
        severity: Severity.medium,
        fix: 'Upgrade to a supported release and remove version banners.',
        detail: outdated,
        source: root,
      ));
    }
    for (final h in hits) {
      findings.add(Finding(
        id: 'web:$host:${h.check.path}',
        title: '${h.check.title} on $host',
        severity: h.check.severity,
        fix: h.check.fix,
        detail: 'HTTP ${h.status} at ${h.check.path}${h.evidence.isEmpty ? '' : ' · ${h.evidence}'}',
        source: '$root${h.check.path}',
      ));
    }

    return WebAuditReport(
      finalUrl: header.finalUrl,
      status: header.status,
      server: header.server,
      headerScore: header.score,
      headerGrade: header.grade,
      allowedMethods: methods,
      traceEnabled: trace,
      outdated: outdated,
      hits: hits,
      findings: findings,
    );
  }

  // --- allowed methods + TRACE/XST ---
  static Future<(List<String>, bool)> _methods(Uri uri) async {
    final client = HttpClient()
      ..connectionTimeout = const Duration(seconds: 6)
      ..badCertificateCallback = (_, _, _) => true;
    var allow = <String>[];
    var trace = false;
    try {
      final req = await client.openUrl('OPTIONS', uri).timeout(const Duration(seconds: 7));
      req.headers.set(HttpHeaders.userAgentHeader, 'Obsidian-Audit');
      final resp = await req.close().timeout(const Duration(seconds: 7));
      allow = (resp.headers.value('allow') ?? '')
          .split(',')
          .map((s) => s.trim().toUpperCase())
          .where((s) => s.isNotEmpty)
          .toList();
      await resp.drain<void>().timeout(const Duration(seconds: 4), onTimeout: () {});
    } catch (_) {}
    try {
      final req = await client.openUrl('TRACE', uri).timeout(const Duration(seconds: 7));
      req.headers.set('X-Obsidian-Probe', 'xst-check');
      final resp = await req.close().timeout(const Duration(seconds: 7));
      final body = await resp.transform(utf8.decoder).join().timeout(const Duration(seconds: 4), onTimeout: () => '');
      trace = resp.statusCode == 200 && (body.contains('TRACE ') || body.toLowerCase().contains('x-obsidian-probe'));
    } catch (_) {}
    client.close(force: true);
    return (allow, trace);
  }

  // --- curated path scan with soft-404 baseline ---
  static Future<List<WebHit>> _scan(
      String root, List<WebCheck> checks, bool Function()? cancel, void Function(String)? progress) async {
    final client = HttpClient()
      ..connectionTimeout = const Duration(seconds: 6)
      ..badCertificateCallback = (_, _, _) => true;

    int? softStatus;
    final baseline = await _probe(client, root, '/obsidian_absent_${DateTime.now().millisecondsSinceEpoch}', null);
    if (baseline != null && baseline.$1 == 200) softStatus = 200;

    final hits = <WebHit>[];
    var next = 0;
    var done = 0;
    Future<void> worker() async {
      while (next < checks.length && !(cancel?.call() ?? false)) {
        final ch = checks[next++];
        final r = await _probe(client, root, ch.path, ch.match);
        done++;
        progress?.call('Scanning known paths… $done/${checks.length}');
        if (r == null) continue;
        final (status, size, matched, snippet) = r;
        final hit = ch.match != null
            ? matched // content-matched checks must actually match
            : status != 404 && !(softStatus == 200 && status == 200);
        if (hit) hits.add(WebHit(ch, status, size, snippet));
      }
    }

    await Future.wait([for (var i = 0; i < 10; i++) worker()]);
    client.close(force: true);
    hits.sort((a, b) => a.check.severity.index.compareTo(b.check.severity.index));
    return hits;
  }

  static Future<(int, int, bool, String)?> _probe(HttpClient client, String root, String path, RegExp? match) async {
    try {
      final req = await client.getUrl(Uri.parse('$root$path')).timeout(const Duration(seconds: 7));
      req.followRedirects = false;
      req.headers.set(HttpHeaders.userAgentHeader, 'Obsidian-Audit');
      final resp = await req.close().timeout(const Duration(seconds: 7));
      final body = <int>[];
      await resp.forEach((d) {
        if (body.length < 65536) body.addAll(d);
      }).timeout(const Duration(seconds: 7), onTimeout: () {});
      var matched = false;
      var snippet = '';
      if (match != null) {
        final text = utf8.decode(body, allowMalformed: true);
        final m = match.firstMatch(text);
        if (m != null) {
          matched = true;
          snippet = m.group(0)!.replaceAll(RegExp(r'\s+'), ' ').trim();
          if (snippet.length > 80) snippet = '${snippet.substring(0, 80)}…';
        }
      }
      return (resp.statusCode, body.length, matched, snippet);
    } catch (_) {
      return null;
    }
  }

  // --- end-of-life / outdated server software ---
  static final _eol = <(RegExp, List<int>, String)>[
    (RegExp(r'Apache/(\d+)\.(\d+)', caseSensitive: false), [2, 4], 'Apache httpd < 2.4 is end-of-life'),
    (RegExp(r'nginx/(\d+)\.(\d+)', caseSensitive: false), [1, 18], 'nginx < 1.18 is outdated'),
    (RegExp(r'Microsoft-IIS/(\d+)\.(\d+)', caseSensitive: false), [8, 0], 'IIS < 8.0 is end-of-life'),
    (RegExp(r'PHP/(\d+)\.(\d+)', caseSensitive: false), [8, 0], 'PHP < 8.0 is unsupported'),
    (RegExp(r'OpenSSL/(\d+)\.(\d+)\.(\d+)', caseSensitive: false), [3, 0, 0], 'OpenSSL < 3.0 is end-of-life'),
  ];

  static String? _outdated(String server) {
    if (server.isEmpty) return null;
    final notes = <String>[];
    for (final (re, min, note) in _eol) {
      final m = re.firstMatch(server);
      if (m == null) continue;
      final got = [for (var i = 1; i <= min.length; i++) int.tryParse(m.group(i) ?? '0') ?? 0];
      if (_less(got, min)) notes.add('$note (banner: ${m.group(0)}).');
    }
    return notes.isEmpty ? null : notes.join('\n');
  }

  static bool _less(List<int> a, List<int> b) {
    for (var i = 0; i < b.length; i++) {
      if (a[i] != b[i]) return a[i] < b[i];
    }
    return false;
  }
}
