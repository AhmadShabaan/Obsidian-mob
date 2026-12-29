// Live harness for the LAN discovery sweep: runs a real sweep against this
// machine's subnet with a stall watchdog. Run with:
//   flutter test test/lan_harness_test.dart -r expanded
// This is a developer harness, not a CI test.
import 'dart:async';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:obsidian_audit/lan_discovery.dart';
import 'package:obsidian_audit/rules.dart';

void main() {
  test('live LAN sweep completes without stalling', () async {
    final ifaces = await NetworkInterface.list(type: InternetAddressType.IPv4, includeLoopback: false);
    for (final i in ifaces) {
      // ignore: avoid_print
      print('iface ${i.name} ${i.addresses.map((a) => a.address).join(", ")}');
    }
    final addr = ifaces.expand((i) => i.addresses).firstWhere((a) => !a.isLoopback && !a.isLinkLocal);
    final base = addr.address.substring(0, addr.address.lastIndexOf('.'));
    // ignore: avoid_print
    print('sweeping $base.1-254');
    final rules = RuleSet.decode(File('assets/rules/default_rules.json').readAsStringSync());

    final watch = Stopwatch()..start();
    var lastProgressAt = watch.elapsedMilliseconds;
    var done = 0;
    var hosts = 0;
    var stalled = false;

    // Watchdog: no progress tick for 20 s while unfinished => stall.
    final watchdog = Timer.periodic(const Duration(seconds: 5), (t) {
      final idle = watch.elapsedMilliseconds - lastProgressAt;
      // ignore: avoid_print
      print('[t=${(watch.elapsedMilliseconds / 1000).toStringAsFixed(1)}s] done=$done hosts=$hosts idle=${(idle / 1000).toStringAsFixed(1)}s');
      if (idle > 20000 && done < 254 && !stalled) {
        stalled = true;
        t.cancel();
        fail('SWEEP STALLED: no progress for 20s with $done/254 done');
      }
    });

    await for (final h in LanDiscovery.sweep(base, rules, onProgress: (d) {
      done = d;
      lastProgressAt = watch.elapsedMilliseconds;
    })) {
      hosts++;
      // ignore: avoid_print
      print('host ${h.ip} kind=${h.kind} methods=${h.methods.join("+")} ports=${h.openPorts.join(",")}');
    }
    watchdog.cancel();
    // ignore: avoid_print
    print('COMPLETED in ${(watch.elapsedMilliseconds / 1000).toStringAsFixed(1)}s, $hosts hosts, done=$done');
    expect(done, 254);
  }, timeout: const Timeout(Duration(minutes: 6)));
}
