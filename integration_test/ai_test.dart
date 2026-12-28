// AI assistant end-to-end on the phone. Needs an NVIDIA key saved in the app.
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:obsidian_audit/ai_client.dart';
import 'package:obsidian_audit/app_state.dart';
import 'package:obsidian_audit/main.dart';
import 'package:obsidian_audit/network_scanner.dart';

import 'helpers.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('AI assistant chats naturally and explains a real scan', (tester) async {
    shotPrefix = 'ai_';
    final app = AppState();
    await tester.pumpWidget(ObsidianApp(state: app));
    await tester.runAsync(app.load);
    await settle(tester);
    await clearShots(tester, 'ai_');
    app.autoSync = false; // keep this test scan out of the Firebase vault

    // A real scan of the phone itself, using the JARVIS agent's rule ports.
    app.targetController.text = '127.0.0.1';
    app.portsController.clear();
    app.selectProfile(ScanProfile.jarvis);
    app.setSpeed(ScanSpeed.fast);
    app.setAuthorized(true);
    await tester.runAsync(app.startScan);
    await settle(tester);

    // 1. Open the assistant.
    await tester.tap(find.byTooltip('Explain assessment with AI'));
    await settle(tester);
    expect(find.text('Assessment assistant'), findsOneWidget);
    // Start from an empty conversation (earlier runs saved one).
    if (find.byTooltip('Clear conversation').evaluate().isNotEmpty) {
      await tester.tap(find.byTooltip('Clear conversation'));
      await settle(tester);
    }
    expect(find.text('Ask Obsidian'), findsOneWidget);
    // The key was pasted on the phone by its owner.
    final client = AiClient();
    final direct = await tester.runAsync(() async => await client.hasKey());
    expect(direct, isTrue, reason: 'Open AI settings on the phone, paste the NVIDIA key');
    await report(tester, 'AI mode: Direct to NVIDIA (key in Android Keystore)');
    await shot(tester, 'assistant');
    await tester.tap(find.byTooltip('AI settings'));
    await settle(tester);
    await shot(tester, 'settings');
    await tester.tapAt(const Offset(200, 120)); // close the sheet
    await settle(tester);

    // 2. Review exactly what will be sent.
    await tester.tap(find.textContaining('Review data to send'));
    await settle(tester);
    await shot(tester, 'evidence_preview');
    await tester.tap(find.textContaining('Review data to send'));
    await settle(tester);

    // 3. Consent gate: sending is blocked until consent is ticked.
    final send = find.byType(FilledButton);
    await tester.enterText(find.byType(TextField).last, 'hello');
    await settle(tester);
    expect(tester.widget<FilledButton>(send).onPressed, isNull);
    await tester.ensureVisible(find.byType(CheckboxListTile));
    await tester.tap(find.byType(CheckboxListTile));
    await settle(tester);
    expect(tester.widget<FilledButton>(send).onPressed, isNotNull);
    await shot(tester, 'consent_and_hello');

    Future<String> chat(String text) async {
      final field = find.byType(TextField).last;
      await tester.ensureVisible(field);
      await tester.tap(field);
      await settle(tester);
      await tester.enterText(field, text);
      // The soft keyboard resizes the screen; let the layout finish moving.
      await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 800)));
      await settle(tester);
      final typed = tester.widget<TextField>(field).controller!.text;
      final enabled = tester.widget<FilledButton>(send).onPressed != null;
      // ignore: avoid_print
      print('CHAT typed="$typed" sendEnabled=$enabled');
      expect(typed, text);
      expect(enabled, isTrue);
      await tester.tap(send);
      await settle(tester);
      expect(find.text(text, findRichText: true).evaluate().isNotEmpty ||
          find.textContaining('Replying').evaluate().isNotEmpty, isTrue, reason: 'message was not sent');
      await waitUntil(tester, () => find.text('Replying…').evaluate().isNotEmpty, seconds: 5);
      await waitUntil(tester, () => find.text('Replying…').evaluate().isEmpty, seconds: 150);
      expect(find.textContaining('Could not'), findsNothing);
      await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 600)));
      await settle(tester);
      return text;
    }

    // 4. A greeting gets a natural reply from the model (no canned text).
    await chat('hello');
    await shot(tester, 'greeting_reply');
    await report(tester, 'AI chat: greeting answered by NVIDIA Nemotron');

    // 5. Follow-up in the same conversation: an assessment question.
    await chat('Thanks! Can you summarize my assessment and what needs attention first?');
    await shot(tester, 'assessment_reply');
    await tester.drag(find.byType(ListView).first, const Offset(0, 500));
    await shot(tester, 'conversation');
    await report(tester, 'AI chat: multi-turn assessment reply received');

    // Cleanup: remove the test scan; the saved explanation stays for offline reading.
    await tester.runAsync(() async {
      app.history.removeWhere((h) => h.target == '127.0.0.1');
      app.findings.removeWhere((f) => f.source.startsWith('127.0.0.1:'));
      await app.saveHistory();
      await app.saveFindings();
    });
    await tester.pumpWidget(const SizedBox());
  }, timeout: const Timeout(Duration(minutes: 6)));
}
