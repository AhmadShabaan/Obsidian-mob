// On-device: version detection, live exploit lookup and the role of each agent.
// The test needs real services, supplied from the test computer with
// `adb reverse` (6379 Redis, 8088 Jenkins, 8902 VMware). The app itself does not.
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:obsidian_audit/app_state.dart';
import 'package:obsidian_audit/main.dart';
import 'package:obsidian_audit/network_scanner.dart';

import 'helpers.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('Every agent does its own job on the phone', (tester) async {
    final app = AppState();
    await tester.pumpWidget(ObsidianApp(state: app));
    await tester.runAsync(app.load);
    await settle(tester);
    app.autoSync = false;
    final keepHistory = {for (final h in app.history) h.id};
    final keepFindings = {for (final f in app.findings) f.id};
    void say(String t) => print('AGENTS $t'); // ignore: avoid_print
    app.targetController.text = '127.0.0.1';
    app.setAuthorized(true);
    try {
      for (final agent in ScanProfile.values) {
        // Ultron runs with its own default ports, the others on the lab ports.
        app.portsController.text = agent == ScanProfile.ultron ? '1-1024,6379,8088,8902' : '6379,8088,8902';
        app.selectProfile(agent);
        app.setCheckVulns(agent == ScanProfile.u);
        final w = Stopwatch()..start();
        await tester.runAsync(app.startScan);
        final r = app.lastRecord!;
        say('${agent.agent} ${w.elapsedMilliseconds} ms os="${r.os}" udp=${r.udp.length}');
        for (final p in r.open) {
          say('  ${p.port} ${p.service} version="${p.version}"');
        }
        for (final v in r.vulns) {
          say('  LOOKUP ${v.headline}');
        }
        expect(r.open.length, greaterThanOrEqualTo(3));
        if (agent == ScanProfile.u || agent == ScanProfile.ultron) {
          final all = r.open.map((p) => p.version).join(', ');
          for (final want in ['Redis 7.4.12', 'Jenkins 2.580.3', 'Jetty 12.1.14', 'VMware Authentication Daemon 1.10']) {
            expect(all, contains(want));
          }
        }
        if (agent == ScanProfile.jarvis) expect(r.open.every((p) => p.version.isEmpty), isTrue);
        await settle(tester);
        expect(tester.takeException(), isNull);
      }
      await tester.tap(navTab('Scan'));
      await settle(tester);
      expect(tester.takeException(), isNull);
      say('PASSED');
    } finally {
      await tester.runAsync(() async {
        app.history.removeWhere((h) => !keepHistory.contains(h.id));
        app.findings.removeWhere((f) => !keepFindings.contains(f.id));
        await app.saveHistory();
        await app.saveFindings();
      });
      say('FINISHED');
    }
    await tester.pumpWidget(const SizedBox());
  }, timeout: const Timeout(Duration(minutes: 8)));
}
