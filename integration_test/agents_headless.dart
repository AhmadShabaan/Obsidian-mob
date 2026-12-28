// Same checks as agents_test.dart without drawing anything, so it also runs
// while the phone is locked. Not a UI test. Results go to logcat.
import 'package:flutter/widgets.dart';
import 'package:obsidian_audit/app_state.dart';
import 'package:obsidian_audit/network_scanner.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  final app = AppState();
  await app.load();
  app.autoSync = false;
  final keepHistory = {for (final h in app.history) h.id};
  final keepFindings = {for (final f in app.findings) f.id};
  void say(String t) => print('AGENTS $t'); // ignore: avoid_print
  var failures = 0;
  void check(bool ok, String what) {
    if (!ok) {
      failures++;
      say('FAIL $what');
    }
  }
  app.targetController.text = '127.0.0.1';
  app.setAuthorized(true);
  try {
    // --dart-define=AGENT=u runs a single agent.
    const only = String.fromEnvironment('AGENT');
    for (final agent in ScanProfile.values.where((p) => only.isEmpty || p.name == only)) {
      app.portsController.text = agent == ScanProfile.ultron ? '1-1024,6379,8088,8902' : '6379,8088,8902';
      app.selectProfile(agent);
      app.setCheckVulns(agent == ScanProfile.u);
      // Exercise the whole script engine, offensive scripts included.
      if (agent == ScanProfile.ultron) app.setScriptCategory('offensive', true);
      final w = Stopwatch()..start();
      await app.startScan();
      final r = app.lastRecord!;
      say('${agent.agent} ${w.elapsedMilliseconds} ms os="${r.os}" udp=${r.udp.length}');
      for (final p in r.open) {
        say('  ${p.port} ${p.service} version="${p.version}"');
        for (final m in RegExp(r'\[[\w-]+\][^|]*').allMatches(p.evidence)) {
          if (!m.group(0)!.startsWith('[banner]') && !m.group(0)!.startsWith('[http]')) {
            say('    SCRIPT ${m.group(0)!.trim()}');
          }
        }
      }
      for (final v in r.vulns) {
        say('  LOOKUP ${v.headline}');
        for (final c in v.cves.take(3)) {
          say('    ${c.id} ${c.versionNote}');
        }
      }
      check(r.open.length >= 3, '${agent.agent}: open ports');
      final all = r.open.map((p) => p.version).join(', ');
      if (agent == ScanProfile.u || agent == ScanProfile.ultron) {
        for (final want in ['Redis 7.4.12', 'Jenkins 2.580.3', 'Jetty 12.1.14', 'VMware Authentication Daemon 1.10']) {
          check(all.contains(want), '${agent.agent}: $want');
        }
      }
      if (agent == ScanProfile.u) check(r.vulns.isNotEmpty && r.vulns.any((v) => v.error == null), 'live lookup');
      if (agent == ScanProfile.jarvis) check(r.open.every((p) => p.version.isEmpty), 'JARVIS is ports only');
      if (agent == ScanProfile.dume || agent == ScanProfile.ultron) check(r.udp.isNotEmpty, '${agent.agent}: UDP');
    }
    say(failures == 0 ? 'PASSED' : '$failures FAILED');
  } catch (e, st) {
    say('FAIL $e $st');
  } finally {
    app.history.removeWhere((h) => !keepHistory.contains(h.id));
    app.findings.removeWhere((f) => !keepFindings.contains(f.id));
    await app.saveHistory();
    await app.saveFindings();
    say('FINISHED');
  }
}
