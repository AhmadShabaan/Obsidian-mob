// Proves the new recon tools actually run on the Android device (not just the
// desktop VM): content discovery against a local HTTP server, an SNMP GETNEXT
// walk against a local fake agent, and on-device DNS response parsing.
// Headless (runs while locked); results go to logcat, tagged RECON. Leaves no
// trace on the phone.
import 'dart:convert';
import 'dart:io';

import 'package:flutter/widgets.dart';
import 'package:obsidian_audit/pentest_tools.dart';

List<int> _tlv(int tag, List<int> body) => [tag, body.length, ...body];
List<int> _int(int v) => _tlv(0x02, [v]);
List<int> _str(String s) => _tlv(0x04, utf8.encode(s));

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  void say(String t) => print('RECON $t'); // ignore: avoid_print
  var ok = true;

  try {
    // 1. Content discovery against a local HTTP server on the phone.
    final http = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    http.listen((req) {
      if (req.uri.path == '/admin') {
        req.response.statusCode = 200;
        req.response.write('admin');
      } else {
        req.response.statusCode = 404;
      }
      req.response.close();
    });
    final found = await ContentScanner.scan('http://127.0.0.1:${http.port}', ['admin', 'nope', 'missing']).toList();
    await http.close(force: true);
    final paths = {for (final f in found) f.path};
    final contentOk = paths.contains('/admin') && !paths.contains('/missing');
    say('content discovery found=${paths.toList()} ok=$contentOk');
    ok &= contentOk;

    // 2. SNMP walk against a local fake agent on the phone.
    final agent = await RawDatagramSocket.bind(InternetAddress.loopbackIPv4, 0);
    var calls = 0;
    agent.listen((e) {
      if (e == RawSocketEvent.read) {
        final d = agent.receive();
        if (d == null) return;
        calls++;
        final vb = calls == 1
            ? _tlv(0x30, [...Snmp.encodeOid('1.3.6.1.2.1.1.5.0'), ..._str('obsidian-lab')])
            : _tlv(0x30, [...Snmp.encodeOid('1.3.6.1.2.1.1.5.0'), 0x82, 0x00]);
        final pdu = _tlv(0xa2, [..._int(1), ..._int(0), ..._int(0), ..._tlv(0x30, vb)]);
        agent.send(_tlv(0x30, [..._int(1), ..._str('public'), ...pdu]), d.address, d.port);
      }
    });
    final vars = await Snmp.walk(InternetAddress.loopbackIPv4, 'public', '1.3.6.1.2.1.1',
        port: agent.port, timeout: const Duration(seconds: 2)).toList();
    agent.close();
    final snmpOk = vars.length == 1 && vars.first.value == 'obsidian-lab';
    say('snmp walk vars=${vars.map((v) => '${v.oid}=${v.value}').toList()} ok=$snmpOk');
    ok &= snmpOk;

    // 3. DNS response parsing on-device (crafted A record with name compression).
    final msg = <int>[
      0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
      0x01, 0x61, 0x02, 0x62, 0x63, 0x00, 0x00, 0x01, 0x00, 0x01,
      0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 0x01, 0x02, 0x03, 0x04,
    ];
    final ans = DnsClient.parseAnswers(msg);
    final dnsOk = ans.length == 1 && ans.first.value == '1.2.3.4' && ans.first.name == 'a.bc';
    say('dns parse ${ans.map((r) => '${r.type} ${r.name} ${r.value}').toList()} ok=$dnsOk');
    ok &= dnsOk;

    // 4. Live DNS, only if the phone has internet (optional).
    try {
      final live = await DnsClient(InternetAddress('1.1.1.1')).query('one.one.one.one', 'A');
      say('dns live one.one.one.one -> ${live.map((r) => r.value).toList()}');
    } catch (e) {
      say('dns live skipped ($e)');
    }

    say(ok ? 'PASS' : 'FAIL');
  } catch (e, st) {
    say('FAIL $e $st');
  }
}
