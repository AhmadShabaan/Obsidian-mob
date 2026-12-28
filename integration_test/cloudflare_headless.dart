// Proves the Cloudflare origin audit runs on the Android device:
//   1. the IPv4 range matcher works on-device,
//   2. the Host-header origin-confirmation primitive works against a local
//      origin server (deterministic), and
//   3. a LIVE run against a real Cloudflare domain over the phone's own network
//      detects Cloudflare (reported; not hard-required in case there is no net).
// Headless; results to logcat tagged CFAUDIT.
import 'dart:io';

import 'package:flutter/widgets.dart';
import 'package:obsidian_audit/cloudflare_audit.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  void say(String t) => print('CFAUDIT $t'); // ignore: avoid_print
  var ok = true;
  try {
    // 1. Range matcher on-device.
    final rangeOk = isCloudflareIp('104.16.0.1') &&
        isCloudflareIp('172.64.5.6') &&
        !isCloudflareIp('8.8.8.8') &&
        !isCloudflareIp('203.0.113.9');
    say('range-matcher ok=$rangeOk');
    ok &= rangeOk;

    // 2. Host-header confirmation primitive against a local "origin".
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    server.listen((req) async {
      req.response.headers.contentType = ContentType.html;
      if ((req.headers.value('host') ?? '').startsWith('secret.example')) {
        req.response.write('<html><head><title>Origin Site</title></head><body>origin</body></html>');
      } else {
        req.response.statusCode = 404;
        req.response.write('default');
      }
      await req.response.close();
    });
    final matched = await CloudflareAudit.fetch('http://127.0.0.1:${server.port}/',
        hostHeader: 'secret.example.com');
    final unmatched = await CloudflareAudit.fetch('http://127.0.0.1:${server.port}/');
    await server.close(force: true);
    final hostOk = matched != null &&
        matched.$1 == 200 &&
        matched.$2.contains('Origin Site') &&
        unmatched != null &&
        unmatched.$1 == 404;
    say('host-header-confirm ok=$hostOk');
    ok &= hostOk;

    // 3. Live detection over the phone's network (reported, not required).
    try {
      final r = await CloudflareAudit.run('discord.com');
      say('live discord.com behindCloudflare=${r.behindCloudflare} '
          'candidates=${r.candidates.length} findings=${r.findings.length} '
          'evidence="${r.cfEvidence}"');
    } catch (e) {
      say('live run skipped/failed: $e');
    }

    say(ok ? 'PASS' : 'FAIL');
  } catch (e, st) {
    say('FAIL $e $st');
  }
}
