// Proves the end-to-end promise: import a script FILE into Obsidian and a new
// check immediately works on a real service. Headless (runs while locked),
// results to logcat. Restores the app's rules/findings/history afterwards.
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:obsidian_audit/app_state.dart';
import 'package:obsidian_audit/network_scanner.dart';
import 'package:obsidian_audit/rules.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  final app = AppState();
  await app.load();
  app.autoSync = false;
  void say(String t) => print('CUSTOM $t'); // ignore: avoid_print

  // Snapshot so the test leaves no trace on the phone.
  final savedRules = app.rules.encode();
  final wasCustom = app.customRules;
  final keepHistory = {for (final h in app.history) h.id};
  final keepFindings = {for (final f in app.findings) f.id};

  try {
    // 1. Read the script FILE exactly as a user-supplied import would arrive.
    final fileText = await rootBundle.loadString('assets/scripts/redis-exposed.json');
    say('imported file bytes: ${fileText.length}');

    // 2. Install it into the engine (the same path the Import button uses).
    final n = await app.importScripts(fileText);
    final added = app.rules.scripts.where((s) => s.id == 'redis-exposed').toList();
    say('importScripts added=$n present=${added.length} type=${added.isEmpty ? '-' : added.first.type}');

    // 3. Scan a real Redis with an agent that runs scripts.
    app.targetController.text = '127.0.0.1';
    app.portsController.text = '6379';
    app.setAuthorized(true);
    app.selectProfile(ScanProfile.ultron);
    app.setScriptCategory('assessment', true);
    await app.startScan();
    final r = app.lastRecord!;

    final evidence = r.open.map((p) => NetworkScanner.cleanEvidence(p.evidence)).join(' ');
    say('open=${r.open.length} evidence="$evidence"');
    final fired = evidence.contains('[redis-exposed] matched Redis');
    final finding = app.findings.any((f) => f.id.contains('script:redis-exposed'));
    say('script fired=$fired  finding raised=$finding');
    say(fired && finding ? 'PASS' : 'FAIL (needs a live Redis on 6379)');
  } catch (e, st) {
    say('FAIL $e $st');
  } finally {
    // Restore rules and data to how the user left them.
    if (wasCustom) {
      await app.applyRules(RuleSet.decode(savedRules));
    } else {
      await app.resetRules();
    }
    app.history.removeWhere((h) => !keepHistory.contains(h.id));
    app.findings.removeWhere((f) => !keepFindings.contains(f.id));
    await app.saveHistory();
    await app.saveFindings();
    say('FINISHED');
  }
}
