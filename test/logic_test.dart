import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:obsidian_audit/cloud_sync.dart';
import 'package:obsidian_audit/lan_discovery.dart';
import 'package:obsidian_audit/models.dart';
import 'package:obsidian_audit/net_tools.dart';
import 'package:obsidian_audit/network_scanner.dart';
import 'package:obsidian_audit/risk.dart';
import 'package:obsidian_audit/rules.dart';

PortResult open(int port, {String evidence = '', String version = ''}) => PortResult(
    port: port, status: 'open', latencyMs: 5, service: 'x', evidence: evidence, version: version);

void main() {
  final rulesText = File('assets/rules/default_rules.json').readAsStringSync();
  late RuleSet rules;
  late RiskEngine risk;
  setUp(() {
    rules = RuleSet.decode(rulesText);
    risk = RiskEngine(rules);
  });

  group('Rule set', () {
    test('default rules load and round-trip', () {
      final again = RuleSet.decode(rules.encode());
      expect(again.services.length, rules.services.length);
      expect(again.evidenceRules.length, rules.evidenceRules.length);
      expect(rules.agents.keys, containsAll(ScanProfile.values.map((p) => p.name)));
    });

    test('invalid rules are rejected with a clear message', () {
      final j = jsonDecode(rulesText) as Map<String, dynamic>;
      (j['services'] as List).add({'port': 70000, 'name': 'bad'});
      expect(() => RuleSet.decode(jsonEncode(j)), throwsA(isA<FormatException>()));
      final k = jsonDecode(rulesText) as Map<String, dynamic>;
      (k['evidenceRules'] as List).add({'id': 'x', 'pattern': '(', 'severity': 'Low', 'title': 't'});
      expect(() => RuleSet.decode(jsonEncode(k)), throwsFormatException);
      expect(() => RuleSet.decode('{oops'), throwsFormatException);
    });

    test('port specs resolve tags, ranges and full 65535 range', () {
      expect(rules.resolvePorts('tag:tls'), containsAll([443, 993, 8443]));
      expect(rules.resolvePorts('1-65535').length, 65535);
      expect(NetworkScanner.parsePorts('1-65535').length, 65535);
      expect(NetworkScanner.portsFor(ScanProfile.dume, const [], rules), containsAll([1, 1024, 27017]));
    });

    test('editing a rule changes detection — nothing is hard-coded', () {
      expect(risk.assess('h', [open(4444)]), isEmpty);
      rules.services.add(ServiceRule(port: 4444, name: 'Backdoor', severity: Severity.critical,
          title: 'Suspicious listener', fix: 'Investigate'));
      expect(risk.assess('h', [open(4444)]).single.severity, Severity.critical);
      rules.services.firstWhere((s) => s.port == 23).enabled = false;
      expect(risk.assess('h', [open(23)]), isEmpty);
    });

    test('device kinds come from device rules', () {
      expect(rules.deviceKind([53, 80]), 'Router / gateway');
      expect(rules.deviceKind([9999]), 'Host');
    });
  });

  group('RiskEngine', () {
    test('critical services produce critical findings and score', () {
      final f = risk.assess('host', [open(6379), open(23)]);
      expect(f.map((e) => e.severity), everyElement(Severity.critical));
      expect(risk.score('host', [open(6379), open(23)]), 80);
      expect(risk.grade(80), 'Critical');
    });

    test('info services raise nothing', () {
      expect(risk.assess('h', [open(22), open(443)]), isEmpty);
    });

    test('evidence rules match banners and versions', () {
      final f = risk.assess('h', [
        open(22, evidence: 'SSH-2.0-OpenSSH_7.4'),
        open(8080, evidence: 'HTTP 200 | Server: nginx/1.18.0', version: 'nginx/1.18.0'),
        open(8443, evidence: 'TLS handshake or certificate validation failed'),
      ]);
      expect(f.map((e) => e.id), containsAll([
        'scan:h:22:rule:ssh-outdated',
        'scan:h:8080:rule:server-version',
        'scan:h:8443:rule:tls-untrusted',
      ]));
      expect(f.firstWhere((e) => e.id.endsWith('ssh-outdated')).title, contains('OpenSSH_7.4'));
    });

    test('score is capped at 100', () {
      expect(risk.score('h', [for (final p in [23, 2375, 6379, 27017]) open(p)]), 100);
    });
  });

  group('Scanner', () {
    test('parsePorts handles ranges and dedupes', () {
      expect(NetworkScanner.parsePorts('80, 22, 20-22'), [20, 21, 22, 80]);
      expect(() => NetworkScanner.parsePorts('0'), throwsFormatException);
    });

    test('worker pool scans every port exactly once and finds open ones', () async {
      final servers = [for (var i = 0; i < 3; i++) await ServerSocket.bind(InternetAddress.loopbackIPv4, 0)];
      for (final s in servers) {
        s.listen((c) => c.destroy());
      }
      final openPorts = servers.map((s) => s.port).toSet();
      final ports = {...openPorts, for (var p = 40000; p < 40300; p++) p}.toList();
      final results = await NetworkScanner.scan(InternetAddress.loopbackIPv4, 'localhost', ports, rules,
          concurrency: 200, timeout: const Duration(milliseconds: 300)).toList();
      for (final s in servers) {
        await s.close();
      }
      expect(results.length, ports.length);
      expect(results.map((r) => r.port).toSet().length, ports.length);
      expect(results.where((r) => r.status == 'open').map((r) => r.port).toSet(), openPorts);
    });

    test('multi-core isolate scan finds every open port exactly once', () async {
      final servers = [for (var i = 0; i < 3; i++) await ServerSocket.bind(InternetAddress.loopbackIPv4, 0)];
      for (final s in servers) {
        s.listen((c) => c.destroy());
      }
      final openPorts = servers.map((s) => s.port).toSet();
      final lo = openPorts.reduce((a, b) => a < b ? a : b);
      final ports = {...openPorts, for (var p = lo - 1200; p < lo + 1200; p++) if (p > 0) p}.toList();
      final results = await NetworkScanner.scanParallel(InternetAddress.loopbackIPv4, 'localhost', ports,
          rules, concurrency: 240, ceilingMs: 400, isolates: 3).toList();
      for (final s in servers) {
        await s.close();
      }
      expect(results.length, ports.length);
      expect(results.map((r) => r.port).toSet().length, ports.length);
      expect(results.where((r) => r.status == 'open').map((r) => r.port).toSet(), containsAll(openPorts));
    }, timeout: const Timeout(Duration(minutes: 3)));

    test('adaptive timeout learns from samples within bounds', () {
      final a = AdaptiveTimeout(ceilingMs: 1200);
      expect(a.current.inMilliseconds, 1200); // no samples yet -> ceiling
      for (var i = 0; i < 20; i++) {
        a.add(2);
      }
      expect(a.current.inMilliseconds, 120); // fast host -> floor
      for (var i = 0; i < 20; i++) {
        a.add(700);
      }
      expect(a.current.inMilliseconds, greaterThan(700)); // loaded -> stays above latency
      expect(a.current.inMilliseconds, lessThanOrEqualTo(1200));
    });

    test('PortResult round-trips through JSON', () {
      final r = PortResult.fromJson(open(80, evidence: 'e', version: 'v').toJson());
      expect((r.port, r.evidence, r.version), (80, 'e', 'v'));
    });
  });

  test('ScanRecord and Finding serialization', () {
    final rec = ScanRecord(id: '1', target: 't', ip: '1.2.3.4', profile: 'p', started: DateTime(2026),
        durationMs: 10, tested: 4, stopped: false, open: [open(80)], riskScore: 3);
    expect(ScanRecord.fromJson(rec.toJson()).open.single.port, 80);
    final f = Finding.fromJson(Finding(id: 'a', title: 'T', severity: Severity.high, fix: 'F').toJson());
    expect((f.severity, f.status), (Severity.high, 'Open'));
  });

  test('ToolRun serialization round-trips', () {
    final t = ToolRun(id: '9', tool: 'SQL injection scanner', target: 'example.com',
        started: DateTime(2026, 2, 3, 4, 5), summary: '2 confirmed', findingsAdded: 2);
    final back = ToolRun.fromJson(t.toJson());
    expect((back.tool, back.target, back.summary, back.findingsAdded), ('SQL injection scanner', 'example.com', '2 confirmed', 2));
    expect(back.started, DateTime(2026, 2, 3, 4, 5));
  });

  test('LAN helpers', () {
    expect(LanDiscovery.validBase('192.168.1'), isTrue);
    expect(LanDiscovery.validBase('192.168.1.5'), isFalse);
  });

  test('cleanHost strips scheme, path and port', () {
    expect(NetTools.cleanHost('https://Example.com:8443/a/b'), 'Example.com');
    expect(() => NetTools.cleanHost('bad host'), throwsFormatException);
  });

  test('cloud integrity seal detects tampering', () {
    const json = '{"id":"1","open":[]}';
    final good = CloudDoc('1', {'json': json, 'sha256': CloudSync.sha256Of(json)}, null);
    final bad = CloudDoc('1', {'json': '{"id":"1","open":[{"port":4444}]}', 'sha256': CloudSync.sha256Of(json)}, null);
    expect(CloudSync.verify(good), isTrue);
    expect(CloudSync.verify(bad), isFalse);
  });
}
