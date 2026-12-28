import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:obsidian_audit/models.dart';
import 'package:obsidian_audit/rules.dart';
import 'package:obsidian_audit/web_audit.dart';

void main() {
  late RuleSet rules;
  setUp(() => rules = RuleSet.decode(File('assets/rules/default_rules.json').readAsStringSync()));

  test('bundled web-audit checks database parses and is well-formed', () {
    final list = (jsonDecode(File('assets/web_audit/checks.json').readAsStringSync()) as List)
        .cast<Map<String, dynamic>>();
    expect(list.length, greaterThanOrEqualTo(40));
    final paths = <String>{};
    for (final m in list) {
      final c = WebCheck.fromMap(m);
      expect(c.path.startsWith('/'), isTrue);
      expect(c.title, isNotEmpty);
      expect(paths.add(c.path), isTrue, reason: 'duplicate path ${c.path}');
    }
  });

  test('audits a web server end to end against a local target', () async {
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    server.listen((req) {
      final p = req.uri.path;
      final r = req.response;
      r.headers.set('server', 'Apache/2.2.15 (CentOS) PHP/5.6.40'); // both end-of-life
      if (req.method == 'OPTIONS') {
        r.headers.set('allow', 'GET, POST, OPTIONS, PUT, DELETE, TRACE');
        r.close();
        return;
      }
      if (req.method == 'TRACE') {
        r.statusCode = 200;
        r.write('TRACE ${req.uri} HTTP/1.1'); // echoes -> XST
        r.close();
        return;
      }
      switch (p) {
        case '/.git/HEAD':
          r.write('ref: refs/heads/main');
        case '/phpinfo.php':
          r.write('<title>phpinfo()</title> PHP Version 5.6.40');
        case '/server-status':
          r.write('<h1>Apache Server Status for localhost</h1>');
        case '/phpmyadmin/':
          r.write('phpMyAdmin login');
        default:
          r.statusCode = 404;
      }
      r.close();
    });
    final base = 'http://127.0.0.1:${server.port}';

    // A small, explicit checks list so the test does not depend on the bundle.
    final checks = [
      WebCheck(path: '/.git/HEAD', severity: Severity.high, title: 'Exposed Git repository', fix: 'x',
          match: RegExp(r'ref:\s*refs/', caseSensitive: false)),
      WebCheck(path: '/phpinfo.php', severity: Severity.medium, title: 'phpinfo() page exposed', fix: 'x',
          match: RegExp(r'PHP Version', caseSensitive: false)),
      WebCheck(path: '/server-status', severity: Severity.medium, title: 'Apache server-status exposed', fix: 'x',
          match: RegExp(r'Apache Server Status', caseSensitive: false)),
      WebCheck(path: '/phpmyadmin/', severity: Severity.medium, title: 'phpMyAdmin reachable', fix: 'x'),
      WebCheck(path: '/does-not-exist', severity: Severity.low, title: 'ghost', fix: 'x',
          match: RegExp('never-matches')),
    ];

    final r = await WebAudit.run(base, rules, checks: checks);
    await server.close(force: true);

    // Methods + TRACE
    expect(r.allowedMethods, contains('PUT'));
    expect(r.allowedMethods, contains('DELETE'));
    expect(r.traceEnabled, isTrue);

    // Outdated server (Apache < 2.4 and PHP < 8.0)
    expect(r.outdated, isNotNull);
    expect(r.outdated, contains('Apache'));
    expect(r.outdated, contains('PHP'));

    // Risky paths: the four real ones hit, the ghost does not
    final hitPaths = {for (final h in r.hits) h.check.path};
    expect(hitPaths, containsAll(['/.git/HEAD', '/phpinfo.php', '/server-status', '/phpmyadmin/']));
    expect(hitPaths, isNot(contains('/does-not-exist')));

    // Findings were aggregated (paths + methods + trace + outdated)
    final ids = {for (final f in r.findings) f.id};
    expect(ids, contains('web:127.0.0.1:/.git/HEAD'));
    expect(ids, contains('web:127.0.0.1:trace'));
    expect(ids, contains('web:127.0.0.1:methods'));
    expect(ids, contains('web:127.0.0.1:server-version'));
    // Sorted most-severe first
    expect(r.hits.first.check.severity.index, lessThanOrEqualTo(r.hits.last.check.severity.index));
  });

  test('a healthy server yields no risky-path hits', () async {
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    server.listen((req) {
      req.response.headers.set('server', 'nginx/1.25.3');
      if (req.method == 'OPTIONS') {
        req.response.headers.set('allow', 'GET, HEAD, POST');
      } else if (req.uri.path == '/') {
        req.response.write('ok');
      } else {
        req.response.statusCode = 404;
      }
      req.response.close();
    });
    final checks = [
      WebCheck(path: '/.git/HEAD', severity: Severity.high, title: 'git', fix: 'x', match: RegExp(r'ref:')),
      WebCheck(path: '/admin/', severity: Severity.low, title: 'admin', fix: 'x'),
    ];
    final r = await WebAudit.run('http://127.0.0.1:${server.port}', rules, checks: checks);
    await server.close(force: true);
    expect(r.hits, isEmpty);
    expect(r.outdated, isNull); // nginx 1.25 is current
    expect(r.traceEnabled, isFalse);
  });
}
