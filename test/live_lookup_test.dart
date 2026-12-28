// Live NVD / CISA KEV / EPSS lookup. Skipped unless OBSIDIAN_LIVE_LOOKUP=1.
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:obsidian_audit/rules.dart';
import 'package:obsidian_audit/vuln_intel.dart';

void main() {
  test('detected version text leads to live CVE results', () async {
    final rules = RuleSet.decode(File('assets/rules/default_rules.json').readAsStringSync());
    final intel = VulnIntel(rules);
    for (final h in parseVersionText(Platform.environment['OBSIDIAN_VERSIONS'] ?? 'OpenSSL 1.1.1k, Jenkins 2.440', 1, rules.intel.ignoreProducts)) {
      final r = await intel.lookup(h);
      // ignore: avoid_print
      print('LOOKUP cpe=${r.cpe} ${r.headline} | ${r.advice}');
      for (final c in r.cves.take(5)) {
        // ignore: avoid_print
        print('  LOOKUP ${c.id} CVSS ${c.score} kev=${c.kev} | ${c.versionNote}');
      }
      if (Platform.environment['OBSIDIAN_VERSIONS'] == null) expect(r.error, isNull);
      expect(r.cves.every((c) => c.id.startsWith('CVE-') && c.affected.isNotEmpty), isTrue);
      if (Platform.environment['OBSIDIAN_VERSIONS'] != null) continue;
      expect(r.totalCves, greaterThan(0));
      if (h.product == 'Jenkins') expect(r.cves.any((c) => c.id == 'CVE-2024-23897' && c.kev), isTrue);
    }
  }, skip: Platform.environment['OBSIDIAN_LIVE_LOOKUP'] != '1', timeout: const Timeout(Duration(minutes: 2)));
}
