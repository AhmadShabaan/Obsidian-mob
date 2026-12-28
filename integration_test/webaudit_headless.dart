// Proves the Web server audit runs on the Android device against the REAL
// bundled checks database (verifies the asset loads on-device too). Starts a
// local vulnerable-looking HTTP server on the phone, audits it, checks the
// findings. Headless; results to logcat tagged WEBAUDIT.
import 'dart:io';

import 'package:flutter/widgets.dart';
import 'package:obsidian_audit/app_state.dart';
import 'package:obsidian_audit/web_audit.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  void say(String t) => print('WEBAUDIT $t'); // ignore: avoid_print
  var ok = true;
  try {
    final app = AppState();
    await app.load();

    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    server.listen((req) {
      final r = req.response;
      r.headers.set('server', 'Apache/2.2.15 (CentOS) PHP/5.6.40');
      if (req.method == 'OPTIONS') {
        r.headers.set('allow', 'GET, POST, OPTIONS, PUT, DELETE, TRACE');
        r.close();
        return;
      }
      if (req.method == 'TRACE') {
        r.statusCode = 200;
        r.write('TRACE ${req.uri} HTTP/1.1');
        r.close();
        return;
      }
      switch (req.uri.path) {
        case '/.git/HEAD':
          r.write('ref: refs/heads/main');
        case '/phpinfo.php':
          r.write('<title>phpinfo()</title> PHP Version 5.6.40');
        case '/server-status':
          r.write('<h1>Apache Server Status for localhost</h1>');
        default:
          r.statusCode = 404;
      }
      r.close();
    });

    // Uses the real bundled assets/web_audit/checks.json via rootBundle.
    final report = await WebAudit.run('http://127.0.0.1:${server.port}', app.rules);
    await server.close(force: true);

    final hitPaths = {for (final h in report.hits) h.check.path};
    say('bundled checks loaded=${(await WebAudit.loadChecks()).length}');
    say('server="${report.server}" grade=${report.headerGrade} methods=${report.allowedMethods}');
    say('trace=${report.traceEnabled} outdated=${report.outdated != null} hits=${hitPaths.toList()}');
    say('findings=${report.findings.length}');

    ok &= report.traceEnabled;
    ok &= report.outdated != null;
    ok &= hitPaths.contains('/.git/HEAD') && hitPaths.contains('/phpinfo.php') && hitPaths.contains('/server-status');
    ok &= report.allowedMethods.contains('PUT');
    say(ok ? 'PASS' : 'FAIL');
  } catch (e, st) {
    say('FAIL $e $st');
  }
}
