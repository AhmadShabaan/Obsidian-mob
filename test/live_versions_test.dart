// Live check against real services on this computer. Skipped unless
// OBSIDIAN_LIVE_PORTS is set, e.g. "902,6379,8088".
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:obsidian_audit/network_scanner.dart';
import 'package:obsidian_audit/rules.dart';

void main() {
  final spec = Platform.environment['OBSIDIAN_LIVE_PORTS'] ?? '';
  final rules = RuleSet.decode(File('assets/rules/default_rules.json').readAsStringSync());
  for (final agent in ScanProfile.values) {
    test('${agent.agent} against real services', () async {
      final lo = InternetAddress.loopbackIPv4;
      final w = Stopwatch()..start();
      final open = [
        await for (final r in NetworkScanner.scan(lo, '127.0.0.1', NetworkScanner.parsePorts(spec), rules, concurrency: 16))
          if (r.status == 'open') r,
      ];
      await for (final r in NetworkScanner.examine(lo, '127.0.0.1', open, rules, rules.agents[agent.name]!.probes)) {
        // ignore: avoid_print
        print('${agent.agent} ${r.port} [${r.service}] version="${r.version}" evidence="${r.evidence}"');
      }
      // ignore: avoid_print
      print('${agent.agent} took ${w.elapsedMilliseconds} ms');
    }, skip: spec.isEmpty, timeout: const Timeout(Duration(minutes: 1)));
  }
}
