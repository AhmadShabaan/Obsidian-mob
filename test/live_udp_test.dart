// Confirms the hand-built UDP probe bytes actually elicit replies from real
// public servers. Network test, off by default:
//   OBSIDIAN_LIVE_UDP=1 flutter test test/live_udp_test.dart
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:obsidian_audit/rules.dart';

void main() {
  if (Platform.environment['OBSIDIAN_LIVE_UDP'] != '1') {
    test('live UDP (skipped; set OBSIDIAN_LIVE_UDP=1)', () {}, skip: true);
    return;
  }
  final rules = RuleSet.decode(File('assets/rules/default_rules.json').readAsStringSync());
  List<int> payload(int port) => rules.udpProbes.firstWhere((u) => u.port == port).payload;

  Future<bool> ask(String host, int port, List<int> data) async {
    final addr = (await InternetAddress.lookup(host)).first;
    final sock = await RawDatagramSocket.bind(InternetAddress.anyIPv4, 0);
    final got = <int>[];
    sock.listen((e) {
      if (e == RawSocketEvent.read) got.addAll(sock.receive()?.data ?? const []);
    });
    sock.send(data, addr, port);
    for (var i = 0; i < 30 && got.isEmpty; i++) {
      await Future<void>.delayed(const Duration(milliseconds: 100));
    }
    sock.close();
    // ignore: avoid_print
    print('UDP $host:$port -> ${got.isEmpty ? 'no reply' : '${got.length} bytes'}');
    return got.isNotEmpty;
  }

  test('DNS probe gets a reply from a public resolver', () async {
    expect(await ask('1.1.1.1', 53, payload(53)), isTrue);
  }, timeout: const Timeout(Duration(seconds: 15)));

  test('NTP probe gets a reply from a public time server', () async {
    expect(await ask('time.google.com', 123, payload(123)), isTrue);
  }, timeout: const Timeout(Duration(seconds: 15)));

  test('STUN binding request gets a reply from a public STUN server', () async {
    expect(await ask('stun.l.google.com', 19302, payload(3478)), isTrue);
  }, timeout: const Timeout(Duration(seconds: 15)));

  test('CoAP GET gets a reply from a public CoAP server', () async {
    // Two public servers; either answering confirms the packet is valid.
    final a = await ask('californium.eclipseprojects.io', 5683, payload(5683));
    final b = a ? true : await ask('coap.me', 5683, payload(5683));
    expect(a || b, isTrue);
  }, timeout: const Timeout(Duration(seconds: 25)));
}
