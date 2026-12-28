// Headless harness that runs the REAL app engine (lib/wafw00f.dart) against
// live sites, so we can see which verdict it produces. Not shipped in the app.
//   dart run tool/waftest.dart example.com cloudflare.com ...
import 'dart:io';

import 'package:obsidian_audit/wafw00f.dart';

Future<void> main(List<String> args) async {
  final targets = args.isNotEmpty
      ? args
      : ['example.com', 'cloudflare.com', 'www.imperva.com', 'www.akamai.com'];
  for (final t in targets) {
    stdout.write('\n=== $t ===\n');
    try {
      final r = await Wafw00f.detect(t, onStep: (s) {});
      final verdict = r.hits.isNotEmpty
          ? 'NAMED WAF'
          : r.generic
              ? 'GENERIC WAF'
              : 'NO WAF';
      print('verdict      : $verdict');
      print('normal status: HTTP ${r.baselineStatus}');
      print('attack status: ${r.attackStatus == -1 ? 'no response' : 'HTTP ${r.attackStatus}'}');
      if (r.serverBanner.isNotEmpty) print('server       : ${r.serverBanner}');
      for (final h in r.hits) {
        print('  -> ${h.name} (${h.vendor}) :: ${h.evidence}');
      }
      for (final n in r.notes) {
        print('  note: $n');
      }
    } catch (e) {
      print('error: $e');
    }
  }
}
