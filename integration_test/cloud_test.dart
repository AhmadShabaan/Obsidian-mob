// Firebase end-to-end on the phone. Run with:
//   flutter build apk -t integration_test/cloud_test.dart \
//     --dart-define=FB_KEY=<web api key> --dart-define=FB_PROJECT=<project id>
import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:obsidian_audit/app_state.dart';
import 'package:obsidian_audit/cloud_sync.dart';
import 'package:obsidian_audit/main.dart';
import 'package:obsidian_audit/network_scanner.dart';

import 'helpers.dart';

const fbKey = String.fromEnvironment('FB_KEY');
const fbProject = String.fromEnvironment('FB_PROJECT');

Future<void> tapText(WidgetTester t, String text) async {
  final f = find.text(text).first;
  await t.ensureVisible(f);
  await settle(t);
  await t.tap(f);
  await settle(t);
}

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('Firebase SOC sync end-to-end', (tester) async {
    expect(fbKey, isNotEmpty, reason: 'pass --dart-define=FB_KEY');
    shotPrefix = 'cloud_';
    final app = AppState();
    await tester.pumpWidget(ObsidianApp(state: app));
    await tester.runAsync(app.load);
    await settle(tester);
    await clearShots(tester, 'cloud_');
    final cloud = app.cloud;
    if (cloud.signedIn) cloud.signOut();

    // 1. Configure the project through the real screen.
    await tester.tap(find.byTooltip('Firebase cloud sync'));
    await settle(tester);
    await tester.enterText(find.byType(TextField).at(0), fbKey);
    await tester.enterText(find.byType(TextField).at(1), fbProject);
    await shot(tester, 'project_entered');
    await tapText(tester, 'Save project');
    expect(cloud.configured, isTrue);

    // 2. Anonymous analyst sign-in.
    await tapText(tester, 'Anonymous');
    await waitUntil(tester, () => cloud.signedIn && !app.cloudBusy);
    expect(cloud.signedIn, isTrue, reason: app.cloudStatus);
    await shot(tester, 'signed_in');
    await report(tester, 'CLOUD sign-in: ${app.cloudStatus} (uid ${cloud.uid})');
    await tester.pageBack();
    await settle(tester);

    // 3. A real scan auto-uploads to the evidence vault.
    final listener = await tester.runAsync(() => ServerSocket.bind(InternetAddress.loopbackIPv4, 0));
    listener!.listen((c) => c.destroy());
    app.targetController.text = '127.0.0.1';
    app.portsController.text = '${listener.port},6379,22,80';
    app.setSpeed(ScanSpeed.fast);
    app.setAuthorized(true);
    app.setAutoSync(true);
    await tester.runAsync(app.startScan);
    final record = app.lastRecord!;
    await waitUntil(tester, () => app.console.any((l) => l.contains('Cloud sync')), seconds: 30);
    expect(app.console.any((l) => l.contains('Cloud sync OK')), isTrue, reason: app.console.join('\n'));
    await tester.tap(find.descendant(of: find.byType(NavigationBar), matching: find.text('Scan')));
    await settle(tester);
    await tester.drag(find.byType(ListView).first, const Offset(0, -1100));
    await shot(tester, 'scan_auto_synced');

    // 4. Upload everything, then download and verify the SHA-256 seals.
    await tester.tap(find.byTooltip('Firebase cloud sync'));
    await settle(tester);
    await tapText(tester, 'Download & verify');
    await waitUntil(tester, () => !app.cloudBusy);
    expect(app.cloudStatus, contains('all integrity seals valid'), reason: app.cloudStatus);
    await shot(tester, 'vault_verified');
    await report(tester, 'CLOUD vault download: ${app.cloudStatus}');

    // 5. Tamper with the stored report in Firestore (attacker edits the JSON
    //    but cannot recompute a matching seal) -> must be detected.
    await tester.runAsync(() async {
      final docs = await cloud.scans();
      final doc = docs.firstWhere((d) => d.id == record.id);
      final evil = jsonDecode(doc.fields['json'] as String) as Map<String, dynamic>;
      (evil['open'] as List).clear(); // hide the open ports
      await cloud.put(cloud.scanPath(record.id), {...doc.fields, 'json': jsonEncode(evil)});
    });
    await tapText(tester, 'Download & verify');
    await waitUntil(tester, () => !app.cloudBusy);
    expect(app.cloudStatus, contains('FAILED integrity'), reason: app.cloudStatus);
    await tester.drag(find.byType(ListView).first, const Offset(0, 600));
    await shot(tester, 'tamper_detected');
    await report(tester, 'CLOUD tamper test: ${app.cloudStatus}');

    // 6. Publish detection rules to the team and pull them back.
    await tapText(tester, 'Publish');
    await waitUntil(tester, () => !app.cloudBusy);
    expect(app.cloudStatus, contains('Published'), reason: app.cloudStatus);
    await tapText(tester, 'Browse team rule sets');
    await waitUntil(tester, () => !app.cloudBusy);
    expect(find.text('team-default'), findsWidgets);
    await shot(tester, 'team_rules');
    await tapText(tester, 'Apply');
    await waitUntil(tester, () => !app.cloudBusy);
    expect(app.cloudStatus, contains('Applied team rule set'), reason: app.cloudStatus);
    await report(tester, 'CLOUD team rules: published and re-applied "team-default" (SHA-256 verified)');

    // 7. Append-only audit trail.
    await tapText(tester, 'Show audit log');
    await waitUntil(tester, () => !app.cloudBusy);
    final events = await tester.runAsync(cloud.auditLog);
    expect(events!.map((e) => e.fields['action']), containsAll(['sign-in', 'scan', 'download', 'rules-publish']));
    await tester.drag(find.byType(ListView).first, const Offset(0, -2500));
    await shot(tester, 'audit_log');
    await report(tester, 'CLOUD audit trail: ${events.length} events '
        '(${events.map((e) => e.fields['action']).toSet().join(', ')})');
    // Rules forbid editing the audit trail, even for its owner.
    final denied = await tester.runAsync(() async {
      try {
        await cloud.put('users/${cloud.uid}/audit/${events.first.id}', {'action': 'forged'});
        return false;
      } on CloudException {
        return true;
      }
    });
    expect(denied, isTrue);
    await report(tester, 'CLOUD audit trail is append-only: edit attempt denied by Firestore rules');

    // Cleanup: remove the test scan from the vault and phone; stay signed in.
    await tester.runAsync(() async {
      await listener.close();
      await cloud.delete(cloud.scanPath(record.id));
      app.history.removeWhere((h) => h.target == '127.0.0.1');
      app.findings.removeWhere((f) => f.source.startsWith('127.0.0.1:'));
      await app.saveHistory();
      await app.saveFindings();
      await app.resetRules();
      await app.saveCloud();
    });
    await tester.pumpWidget(const SizedBox());
  }, timeout: const Timeout(Duration(minutes: 6)));
}
