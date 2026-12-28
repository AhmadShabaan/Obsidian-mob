// Runs on the real phone:  flutter test integration_test -d <device>
import 'dart:io';


import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

import 'helpers.dart';
import 'package:obsidian_audit/app_state.dart';
import 'package:obsidian_audit/main.dart';
import 'package:obsidian_audit/models.dart';
import 'package:obsidian_audit/net_tools.dart';
import 'package:obsidian_audit/network_scanner.dart';
import 'package:obsidian_audit/rules.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('Obsidian end-to-end on device', (tester) async {
    final app = AppState();
    await tester.pumpWidget(ObsidianApp(state: app));
    await tester.runAsync(app.load);
    await settle(tester);
    final originalRules = app.rules.encode();
    final hadCustomRules = app.customRules;

    // 1. Shell renders, no demo data, every tab builds without exceptions.
    expect(find.text('Security posture'), findsOneWidget);
    await clearShots(tester, '');
    await shot(tester, 'dashboard');
    expect(app.findings.where((f) => f.id.startsWith('sample:')), isEmpty);
    for (final tab in ['Scan', 'Discover', 'Tools', 'Findings', 'Dashboard']) {
      await tester.tap(navTab(tab));
      await settle(tester);
      expect(tester.takeException(), isNull, reason: '$tab tab threw');
      if (tab != 'Dashboard') await shot(tester, 'tab_${tab.toLowerCase()}');
    }
    await tester.tap(navTab('Tools'));
    await settle(tester);
    await tester.tap(find.text('Detection rules'));
    await settle(tester);
    expect(find.text('Services'), findsOneWidget);
    await shot(tester, 'rules_services');
    for (final t in ['Evidence', 'Agents', 'More']) {
      await tester.tap(find.text(t));
      await settle(tester);
      await shot(tester, 'rules_${t.toLowerCase()}');
    }
    expect(tester.takeException(), isNull);
    await tester.pageBack();
    await settle(tester);
    for (final page in ['HTTP security headers', 'TLS certificate inspector', 'TCP ping', 'DNS lookup',
        'Local HTTP demo']) {
      await tester.tap(navTab('Tools'));
      await settle(tester);
      await tester.tap(find.text(page).first);
      await settle(tester);
      expect(tester.takeException(), isNull, reason: '$page page threw');
      await shot(tester, 'tool_${page.toLowerCase().replaceAll(RegExp('[^a-z]+'), '_')}');
      await tester.pageBack();
      await settle(tester);
    }
    await tester.tap(find.byTooltip('Scan history'));
    await settle(tester);
    expect(tester.takeException(), isNull);
    await shot(tester, 'history');
    await tester.pageBack();
    await settle(tester);
    await tester.tap(navTab('Findings'));
    await settle(tester);
    await tester.tap(find.text('Finding').last);
    await settle(tester);
    expect(find.text('New finding'), findsOneWidget);
    await shot(tester, 'finding_new');
    expect(tester.takeException(), isNull);
    await tester.pageBack();
    await settle(tester);
    await tester.tap(find.byTooltip('Firebase cloud sync'));
    await settle(tester);
    expect(find.text('Firebase cloud · SOC sync'), findsOneWidget);
    await shot(tester, 'firebase_cloud');
    await tester.pageBack();
    await settle(tester);

    // 2. Full 1-65535 scan of the phone's loopback with known listeners.
    final listeners = <ServerSocket>[];
    await tester.runAsync(() async {
      for (var i = 0; i < 3; i++) {
        final s = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
        s.listen((c) => c.destroy());
        listeners.add(s);
      }
      // Rule edit: mark the first listener's port as a critical service.
      final edited = RuleSet.decode(app.rules.encode());
      edited.services.add(ServiceRule(port: listeners.first.port, name: 'TestBackdoor',
          severity: Severity.critical, title: 'Test listener detected', fix: 'Close it'));
      await app.applyRules(edited);
    });
    app.targetController.text = '127.0.0.1';
    app.portsController.text = '1-65535';
    app.setSpeed(ScanSpeed.insane);
    app.setAuthorized(true);
    final w = Stopwatch()..start();
    await tester.runAsync(app.startScan);
    w.stop();
    final openPorts = app.lastRecord!.open.map((p) => p.port).toSet();
    await report(tester, 'BENCH full 1-65535 TCP-connect scan (Insane, loopback): '
        '${(w.elapsedMilliseconds / 1000).toStringAsFixed(1)} s, ${app.completed} ports tested, '
        '${(app.completed * 1000 / w.elapsedMilliseconds).round()} ports/s, '
        'open=${openPorts.toList()..sort()}, planted listeners=${listeners.map((s) => s.port).toList()} '
        '-> all found: ${openPorts.containsAll(listeners.map((s) => s.port))}');
    expect(app.completed, 65535);
    expect(openPorts, containsAll(listeners.map((s) => s.port)));
    expect(app.findings.any((f) => f.title.startsWith('Test listener detected')), isTrue);
    await settle(tester);
    await tester.tap(navTab('Scan'));
    await settle(tester);
    expect(find.textContaining('${listeners.first.port}/tcp', skipOffstage: false), findsWidgets);
    expect(tester.takeException(), isNull);
    await shot(tester, 'scan_65535_top');
    await tester.drag(find.byType(ListView).first, const Offset(0, -900));
    await shot(tester, 'scan_65535_console');
    await tester.drag(find.byType(ListView).first, const Offset(0, -900));
    await shot(tester, 'scan_65535_results');
    await tester.tap(find.byTooltip('Scan history'));
    await settle(tester);
    await shot(tester, 'history_after_scan');
    await tester.tap(find.text('127.0.0.1').first);
    await settle(tester);
    await shot(tester, 'scan_report_detail');
    await tester.pageBack();
    await settle(tester);
    await tester.pageBack();
    await settle(tester);
    await tester.tap(navTab('Findings'));
    await shot(tester, 'findings_after_scan');
    await tester.tap(navTab('Dashboard'));
    await shot(tester, 'dashboard_after_scan');

    // 3. Stop works on a long scan.
    app.portsController.text = '1-65535';
    app.setSpeed(ScanSpeed.polite);
    await tester.runAsync(() async {
      final run = app.startScan();
      await Future<void>.delayed(const Duration(milliseconds: 800));
      app.stopScan();
      await run;
    });
    expect(app.lastRecord!.stopped, isTrue);
    expect(app.completed, lessThan(65535));
    await report(tester, 'STOP button: long scan stopped after ${app.completed} ports as expected');

    // 4. LAN discovery on the Wi-Fi subnet.
    if (app.interfaces.isNotEmpty) {
      final lw = Stopwatch()..start();
      await tester.runAsync(app.startSweep);
      await report(tester, 'BENCH LAN sweep ${app.subnetController.text}.0/24: '
          '${(lw.elapsedMilliseconds / 1000).toStringAsFixed(1)} s, ${app.lanHosts.length} live hosts: '
          '${app.lanHosts.map((h) => '${h.ip} (${h.kind})').join(', ')}');
      expect(app.sweepDone, 254);
      await tester.tap(navTab('Discover'));
      await shot(tester, 'lan_discovery_results');
    }

    // 5. Network tools against the internet.
    await tester.runAsync(() async {
      final dns = await NetTools.dnsLookup('example.com');
      expect(dns, isNotEmpty);
      final audit = await NetTools.auditHeaders('github.com', app.rules);
      expect(audit.checks.length, app.rules.headerChecks.length);
      // ignore: avoid_print
      print('TOOLS header audit github.com: ${audit.grade} (${audit.score})');
      final cert = await NetTools.inspectCert('github.com', 443);
      expect(cert.trusted, isTrue);
      expect(cert.daysLeft, greaterThan(0));
      final pings = await NetTools.tcpPing('github.com', 443, count: 3).toList();
      expect(pings.whereType<int>(), isNotEmpty);
    });
    await report(tester, 'TOOLS github.com: DNS ok, header grade ok, TLS cert trusted, TCP ping ok');

    // 6. Same tools driven through their real screens, captured for the report.
    Future<void> runTool(String page, String host, String button, String shotName, int waitSecs) async {
      await tester.tap(navTab('Tools'));
      await settle(tester);
      await tester.tap(find.text(page).first);
      await settle(tester);
      await tester.enterText(find.byType(TextField).first, host);
      await tester.tap(find.text(button));
      for (var i = 0; i < waitSecs * 2; i++) {
        await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 500)));
        await tester.pump();
      }
      expect(tester.takeException(), isNull, reason: '$page threw');
      await shot(tester, shotName);
      await tester.pageBack();
      await settle(tester);
    }
    await runTool('HTTP security headers', 'github.com', 'Audit headers', 'result_header_audit', 8);
    await runTool('TLS certificate inspector', 'github.com', 'Inspect certificate', 'result_tls_cert', 6);
    await runTool('TCP ping', 'github.com', 'Start 15 probes', 'result_tcp_ping', 14);
    await runTool('DNS lookup', 'github.com', 'Resolve', 'result_dns', 5);

    // Cleanup: leave the user's data and rules as they were.
    await tester.runAsync(() async {
      for (final s in listeners) {
        await s.close();
      }
      app.history.removeWhere((h) => h.target == '127.0.0.1');
      app.findings.removeWhere((f) => f.source.startsWith('127.0.0.1:'));
      await app.saveHistory();
      await app.saveFindings();
      if (hadCustomRules) {
        await app.applyRules(RuleSet.decode(originalRules));
      } else {
        await app.resetRules();
      }
    });
    await tester.pumpWidget(const SizedBox());
  }, timeout: const Timeout(Duration(minutes: 15)));
}
