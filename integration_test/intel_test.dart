// On-device: version detection, safe scripts, live CVE lookup, UDP, discovery.
// Needs integration_test/fixtures/lab_targets.mjs running on the laptop and
// `adb reverse tcp:P tcp:P` for 2222, 8080, 2121, 6379.
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:obsidian_audit/app_state.dart';
import 'package:obsidian_audit/main.dart';
import 'package:obsidian_audit/network_scanner.dart';

import 'helpers.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('Detected versions are checked live for exploits in the wild', (tester) async {
    shotPrefix = 'vuln_';
    final app = AppState();
    await tester.pumpWidget(ObsidianApp(state: app));
    await tester.runAsync(app.load);
    await settle(tester);
    await clearShots(tester, 'vuln_');
    app.autoSync = false;

    // 1. Scan the lab target with the U agent (detection + safe scripts).
    app.targetController.text = '127.0.0.1';
    app.portsController.text = '2121,2222,6379,8080';
    app.selectProfile(ScanProfile.u);
    app.setSpeed(ScanSpeed.normal);
    app.setIncludeUdp(false);
    app.setCheckVulns(true);
    app.setAuthorized(true);
    await tester.tap(navTab('Scan'));
    await settle(tester);
    await shot(tester, 'scan_setup');
    final w = Stopwatch()..start();
    await tester.runAsync(app.startScan);
    w.stop();
    final rec = app.lastRecord!;
    final products = {for (final v in rec.vulns) v.hit.product.toLowerCase()};
    await report(tester, 'VULN scan+lookup ${(w.elapsedMilliseconds / 1000).toStringAsFixed(1)} s: '
        '${rec.vulns.map((v) => v.headline).join(' || ')}');
    expect(products, containsAll(['openssh', 'apache', 'vsftpd', 'redis']));
    final apache = rec.vulns.firstWhere((v) => v.hit.product == 'Apache');
    expect(apache.error, isNull);
    expect(apache.kevCount, greaterThan(0), reason: 'Apache 2.4.49 has CISA KEV entries');
    expect(app.vulnAlert, isNotNull);
    final titles = app.findings.map((f) => f.title).toList();
    expect(titles.any((t) => t.startsWith('Update Apache 2.4.49')), isTrue);
    expect(titles.any((t) => t.startsWith('Anonymous FTP login allowed')), isTrue);
    expect(titles.any((t) => t.startsWith('Redis answers without authentication')), isTrue);
    await report(tester, 'VULN findings: ${titles.where((t) => t.startsWith('Update') || t.contains('Anonymous') || t.contains('Redis')).join(' | ')}');

    // 2. Screens: alert + console, vulnerability cards, findings, report.
    await settle(tester);
    await tester.drag(find.byType(ListView).first, const Offset(0, -1400));
    await shot(tester, 'alert_console');
    await tester.scrollUntilVisible(find.textContaining('VERSION CHECK'), 300, scrollable: find.byType(Scrollable).first);
    await shot(tester, 'version_check');
    await tester.tap(find.textContaining('Apache 2.4.49').first);
    await settle(tester);
    await shot(tester, 'apache_cves');
    await tester.drag(find.byType(ListView).first, const Offset(0, -700));
    await shot(tester, 'apache_cves_more');
    await tester.tap(navTab('Findings'));
    await settle(tester);
    await shot(tester, 'findings');
    await tester.tap(find.textContaining('Update Apache 2.4.49').first);
    await settle(tester);
    await shot(tester, 'finding_detail');
    await tester.pageBack();
    await settle(tester);
    expect(tester.takeException(), isNull);

    // 3. Real UDP probe against the Wi-Fi gateway (DNS, NTP, ...).
    final gw = app.interfaces.isEmpty ? null : '${app.interfaces.first.subnetBase}.1';
    if (gw != null) {
      final udp = await tester.runAsync(() => NetworkScanner.scanUdp(InternetAddress(gw), app.rules));
      await report(tester, 'UDP $gw: ${udp!.map((u) => '${u.port}/${u.service}=${u.status}').join(', ')}');
    }

    // 4. Discovery with TCP + ICMP + multicast.
    if (app.interfaces.isNotEmpty) {
      final lw = Stopwatch()..start();
      await tester.runAsync(app.startSweep);
      await report(tester, 'DISCOVERY ${(lw.elapsedMilliseconds / 1000).toStringAsFixed(1)} s, ${app.lanHosts.length} hosts: '
          '${app.lanHosts.map((h) => '${h.ip}[${h.methods.join('+')}]').join(', ')}');
      await tester.tap(navTab('Discover'));
      await settle(tester);
      await tester.scrollUntilVisible(find.textContaining('LIVE HOSTS'), 300, scrollable: find.byType(Scrollable).first);
      await shot(tester, 'discovery_methods');
    }

    // Cleanup: keep the user's own data only.
    await tester.runAsync(() async {
      app.history.removeWhere((h) => h.target == '127.0.0.1');
      app.findings.removeWhere((f) => f.source.startsWith('127.0.0.1:'));
      await app.saveHistory();
      await app.saveFindings();
    });
    await tester.pumpWidget(const SizedBox());
  }, timeout: const Timeout(Duration(minutes: 10)));
}
