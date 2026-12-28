import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:obsidian_audit/lan_discovery.dart';
import 'package:obsidian_audit/models.dart';
import 'package:obsidian_audit/network_scanner.dart';
import 'package:obsidian_audit/risk.dart';
import 'package:obsidian_audit/rules.dart';
import 'package:obsidian_audit/vuln_intel.dart';

final lo = InternetAddress.loopbackIPv4;
List<String> names(Detection d) => [for (final h in d.versions) '${h.product} ${h.version}'];

/// A tiny TCP service: sends [greeting] on connect and answers lines via [onLine].
Future<ServerSocket> fakeService({String? greeting, String? Function(String line)? onLine}) async {
  final server = await ServerSocket.bind(lo, 0);
  server.listen((c) {
    if (greeting != null) c.write(greeting);
    c.cast<List<int>>().transform(utf8.decoder).listen((data) {
      final reply = onLine?.call(data);
      if (reply != null) c.write(reply);
    }, onError: (_) {}, cancelOnError: true);
  });
  return server;
}

void main() {
  late RuleSet rules;
  setUp(() => rules = RuleSet.decode(File('assets/rules/default_rules.json').readAsStringSync()));

  group('Generic version extraction (no product lists)', () {
    test('finds every product/version and skips protocol words', () {
      final ign = rules.intel.ignoreProducts;
      List<String> f(String t) => [for (final h in extractVersions(t, 1, ign)) '${h.product} ${h.version}'];
      expect(f('SSH-2.0-OpenSSH_7.4p1 Debian-10'), ['OpenSSH 7.4p1']);
      expect(f('HTTP/1.1 200 OK | Server: Apache/2.4.49 (Unix) OpenSSL/1.1.1k PHP/7.4.3'),
          ['Apache 2.4.49', 'OpenSSL 1.1.1k', 'PHP 7.4.3']);
      expect(f('220 ProFTPD 1.3.5 Server (Debian)'), ['ProFTPD 1.3.5']);
      expect(f('220 (vsFTPd 2.3.4)'), ['vsFTPd 2.3.4']);
      expect(f('Server: nginx'), isEmpty);
      expect(f('[redis-info] # Server redis_version:6.0.9 redis_mode:standalone'), ['redis 6.0.9']);
      // A bare version is attributed to the port's service name from the rules.
      expect([for (final h in extractVersions('5.7.33-0ubuntu0.18.04.1 mysql_native_password', 3306, ign, fallbackProduct: 'MySQL'))
        '${h.product} ${h.version}'], ['MySQL 5.7.33']);
      expect(extractVersions('OpenSSH_7.4p1', 22, ign).single.base, '7.4');
    });

    test('version comparison and NVD range matching', () {
      expect(compareVersions('2.4.49', '2.4.50'), -1);
      expect(compareVersions('7.4', '7.4.0'), 0);
      expect(compareVersions('1.10', '1.9'), 1);
      const vp = 'apache:http_server';
      Map m(Map<String, String> extra, [String ver = '*']) =>
          {'vulnerable': true, 'criteria': 'cpe:2.3:a:apache:http_server:$ver:*:*:*:*:*:*:*', ...extra};
      expect(VulnIntel.matches(m({'versionStartIncluding': '2.4.49', 'versionEndExcluding': '2.4.51'}), vp, '2.4.49'),
          (true, '2.4.51'));
      expect(VulnIntel.matches(m({'versionEndExcluding': '2.4.49'}), vp, '2.4.49').$1, isFalse);
      expect(VulnIntel.matches(m({}, '2.4.49'), vp, '2.4.49').$1, isTrue);
      expect(VulnIntel.matches(m({}, '1.3'), vp, '2.4.49').$1, isFalse); // old CVE for another version
      expect(VulnIntel.matches(m({}), vp, '2.4.49').$1, isFalse); // unbounded "*" is too vague
      expect(VulnIntel.matches(m({}, '2.4.49')..['criteria'] = 'cpe:2.3:a:other:thing:2.4.49', vp, '2.4.49').$1, isFalse);
    });

    test('versions match exactly, including suffixes', () {
      expect(compareVersions('1.1.1k', '1.1.1l'), -1);
      expect(compareVersions('1.1.1', '1.1.1a'), -1);
      expect(compareVersions('2.0rc1', '2.0'), -1);
      expect(compareVersions('7.4p1', '7.4'), 0);
      expect(compareVersions('2.4.10', '2.4.9'), 1);
      Map m(String v, String update, [Map<String, String> range = const {}]) =>
          {'vulnerable': true, 'criteria': 'cpe:2.3:a:openssl:openssl:$v:$update:*:*:*:*:*:*', ...range};
      const vp = 'openssl:openssl';
      final fixedInL = m('*', '*', {'versionStartIncluding': '1.1.1', 'versionEndExcluding': '1.1.1l'});
      expect(VulnIntel.matches(fixedInL, vp, '1.1.1k'), (true, '1.1.1l'));
      expect(VulnIntel.matches(fixedInL, vp, '1.1.1l').$1, isFalse);
      expect(VulnIntel.matches(fixedInL, vp, '1.1.1w').$1, isFalse);
      expect(VulnIntel.matches(m('7.4', 'p1'), vp, '7.4p1').$1, isTrue);
      expect(VulnIntel.matches(m('7.4', 'p2'), vp, '7.4p1').$1, isFalse);
      expect(VulnIntel.rangeText(fixedInL), '1.1.1 up to (not including) 1.1.1l');
      expect(VulnIntel.rangeText(m('*', '*', {'versionEndIncluding': '2.441'})), '2.441 and earlier');
      expect(VulnIntel.rangeText(m('7.4', 'p1')), 'exactly 7.4p1');
    });

    test('product names match exactly or not at all', () {
      String? f(String p, List<String> c) => VulnIntel.bestProduct({for (final x in c) x: 1}, p);
      expect(f('Jenkins', ['jenkins:git', 'jenkins:jenkins', 'x:jenkins_client_plugin']), 'jenkins:jenkins');
      expect(f('Jenkins', ['jenkins:git']), isNull); // a plugin is not Jenkins
      expect(f('OpenSSH_for_Windows', ['openbsd:openssh']), 'openbsd:openssh');
      expect(f('Apache Tomcat', ['apache:tomcat']), 'apache:tomcat');
      expect(f('VMware Authentication Daemon', ['vmware:esx', 'vmware:vmware']), isNull);
    });

    test('report severity, advice and finding', () {
      VulnReport rep({int kev = 0, int ex = 0, double max = 5, String fix = ''}) => VulnReport(
          hit: const VersionHit('Apache', '2.4.49', 80, ''), cpe: 'apache:http_server', totalCves: 3,
          cves: [CveInfo(id: 'CVE-2021-41773', score: 9.8, severity: 'CRITICAL', summary: 's',
              exploitRefs: ['https://www.exploit-db.com/exploits/50383'], kev: kev > 0)],
          kevCount: kev, exploitCount: ex, maxScore: max, fixedIn: fix, checkedAt: DateTime(2026));
      expect(rep(kev: 1).severity, Severity.critical);
      expect(rep(ex: 1).severity, Severity.high);
      expect(rep(max: 5).severity, Severity.medium);
      expect(rep(fix: '2.4.51').advice, contains('2.4.51'));
      final f = rep(kev: 1, fix: '2.4.51').toFinding('10.0.0.5');
      expect(f.title, startsWith('Update Apache 2.4.49'));
      expect(f.detail, contains('EDB-50383'));
      expect(VulnReport.fromJson(rep(kev: 1).toJson()).cves.single.kev, isTrue);
    });
  });

  group('nmap-style detection and safe scripts (mock services)', () {
    test('greeting (NULL probe) identifies FTP and its version', () async {
      final s = await fakeService(greeting: '220 ProFTPD 1.3.5 Server ready\r\n');
      final d = await NetworkScanner.detect(lo, 'localhost', s.port, rules);
      await s.close();
      expect(d.service, 'FTP');
      expect(names(d), ['ProFTPD 1.3.5']);
    });

    test('silent service answers a probe; Server header gives the version', () async {
      final s = await fakeService(onLine: (l) => l.startsWith('GET ')
          ? 'HTTP/1.0 200 OK\r\nServer: nginx/1.18.0\r\nX-Powered-By: PHP/7.4.3\r\n\r\n<title>Hi</title>'
          : null);
      final d = await NetworkScanner.detect(lo, 'localhost', s.port, rules);
      await s.close();
      expect(d.evidence, startsWith('[GetRequest]'));
      expect(d.service, 'HTTP');
      expect(names(d), ['nginx 1.18.0', 'PHP 7.4.3']);
    });

    test('Server header far beyond 160 characters is still read', () async {
      final s = await fakeService(onLine: (l) => l.startsWith('GET ')
          ? 'HTTP/1.1 200 OK\r\nSet-Cookie: ${'x' * 600}\r\nServer: Apache/2.4.49 (Unix)\r\n\r\n' : null);
      final d = await NetworkScanner.detect(lo, 'localhost', s.port, rules);
      await s.close();
      expect(names(d), ['Apache 2.4.49']);
    });

    test('HTTP without a version keeps probing: the error page reveals it', () async {
      final s = await fakeService(onLine: (l) => l.startsWith('GET / ')
          ? 'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi'
          : l.startsWith('GET /obsidian') ? 'HTTP/1.1 404 Not Found\r\nServer: lighttpd/1.4.59\r\n\r\n' : null);
      final d = await NetworkScanner.detect(lo, 'localhost', s.port, rules);
      await s.close();
      expect(d.service, 'HTTP');
      expect(names(d), ['lighttpd 1.4.59']);
    });

    test('binary and JSON protocols give clean versions, hidden ones give none', () {
      List<String> v(String raw) => [for (final h in NetworkScanner.versionsFrom(raw, 1, rules)) '${h.product} ${h.version}'];
      expect(v('J\x00\x00\x00\x0a8.0.36\x00\x08\x00abc mysql_native_password'), ['MySQL 8.0.36']);
      expect(v('Y\x00\x00\x00\x0a5.5.5-10.6.12-MariaDB-0ubuntu0.22.04.1\x00'), ['MariaDB 10.6.12']);
      const q = '\x00\x45\x00\x06\x85\x80\x00\x01\x00\x01\x00\x00\x00\x00\x07version\x04bind\x00\x00\x10\x00\x03\xc0\x0c\x00\x10\x00\x03\x00\x00\x00\x00';
      expect(v('$q\x00\x0d\x0cdnsmasq-2.80'), ['dnsmasq 2.80']);
      expect(v('$q\x00\x15\x149.16.1-Ubuntu'), ['BIND 9.16.1']);
      expect(rules.identify(q)!.$1, 'DNS');
      expect(v('HTTP/1.1 200 OK\r\n\r\n{"version":{"number" : "7.10.2","lucene_version" : "8.7.0"}}'), ['Elasticsearch 7.10.2']);
      expect(v('220 VMware Authentication Daemon Version 1.10: SSL Required'), ['VMware Authentication Daemon 1.10']);
      expect(v('HTTP/1.1 303 See Other\r\nServer: Intel(R) Active Management Technology 12.1.1.1022\r\n\r\n'),
          ['Intel Active Management Technology 12.1.1.1022']);
      expect(v('HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n<p>see 192.168.1.1 or host 10.0.0.1, jQuery 3.1.2'), isEmpty);
      expect(v('220 mail at 192.168.1.10 ESMTP Postfix'), isEmpty);
      expect(v('SSH-2.0-OpenSSH_for_Windows_9.5'), ['OpenSSH_for_Windows 9.5']);
    });

    test('an HTTPS port that rejects plain HTTP is identified as HTTPS', () async {
      final s = await fakeService(onLine: (l) => l.startsWith('GET ')
          ? 'HTTP/1.0 400 Bad Request\r\n\r\nClient sent an HTTP request to an HTTPS server.\n' : null);
      final d = await NetworkScanner.detect(lo, 'localhost', s.port, rules);
      await s.close();
      expect(d.service, 'HTTPS');
    });

    test('version text round-trips for the exploit lookup', () {
      final ign = rules.intel.ignoreProducts;
      List<String> f(String t) => [for (final h in parseVersionText(t, 1, ign)) '${h.product}|${h.version}'];
      expect(f('VMware Authentication Daemon 1.10, OpenSSH 6.6.1p1'), ['VMware Authentication Daemon|1.10', 'OpenSSH|6.6.1p1']);
      expect(f('SSH-2.0-OpenSSH_7.4p1'), ['OpenSSH|7.4p1']); // scans saved by older versions
    });

    test('each agent does a different job and Ultron does all of them', () {
      Set<String> probes(ScanProfile p) => rules.agents[p.name]!.probes.toSet();
      final others = [for (final p in ScanProfile.values) if (p != ScanProfile.ultron) p];
      final jobs = {for (final p in others) '${rules.agents[p.name]!.ports} ${probes(p)}'};
      expect(jobs.length, others.length);
      expect([for (final p in others) if (probes(p).contains('detect')) p], [ScanProfile.u]);
      expect(probes(ScanProfile.ultron), AgentRule.probeTypes.toSet());
      final all = NetworkScanner.portsFor(ScanProfile.ultron, const [], rules).toSet();
      for (final p in others) {
        expect(all.containsAll(NetworkScanner.portsFor(p, const [], rules)), isTrue, reason: p.agent);
      }
    });

    test('examine applies only the selected agent checks', () async {
      final s = await fakeService(greeting: 'SSH-2.0-OpenSSH_7.4p1\r\n');
      final open = [PortResult(port: s.port, status: 'open', latencyMs: 1, service: 'unknown (no rule)')];
      Future<PortResult> run(List<String> p) => NetworkScanner.examine(lo, 'localhost', open, rules, p).first;
      expect((await run(['detect'])).version, 'OpenSSH 7.4p1');
      final banner = await run(['banner']);
      expect(banner.evidence, '[banner] SSH-2.0-OpenSSH_7.4p1');
      expect(banner.service, 'SSH');
      await s.close();
    });

    test('redis-info script output becomes a critical finding via evidence rules', () async {
      final s = await fakeService(onLine: (l) => l.startsWith('INFO') ? r'$40\r\n# Server\r\nredis_version:5.0.7\r\n' : null);
      final local = RuleSet.decode(rules.encode());
      local.scripts.add(ScriptRule(id: 'redis-info', type: 'redis-info', ports: '${s.port}'));
      final out = await NetworkScanner.runScripts(lo, 'localhost', s.port, local);
      await s.close();
      expect(out.single, contains('redis_version:5.0.7'));
      final findings = RiskEngine(local).assess('h', [
        PortResult(port: s.port, status: 'open', latencyMs: 1, service: 'Redis', evidence: out.single),
      ]);
      expect(findings.map((f) => f.title), contains(startsWith('Redis answers without authentication')));
    });

    test('ftp-anon reports an anonymous login', () async {
      final s = await fakeService(greeting: '220 ready\r\n', onLine: (l) => l.startsWith('USER')
          ? '331 Please specify the password.\r\n'
          : l.startsWith('PASS')
              ? '230 Login successful.\r\n'
              : '221 Bye\r\n');
      final local = RuleSet.decode(rules.encode());
      local.scripts.add(ScriptRule(id: 'ftp-anon', type: 'ftp-anon', ports: '${s.port}'));
      final out = await NetworkScanner.runScripts(lo, 'localhost', s.port, local);
      await s.close();
      expect(out.single, startsWith('[ftp-anon] 230'));
    });

    group('script categories and the new checks', () {
      RuleSet withScript(ServerSocket s, String type, {String category = 'scanning'}) {
        final r = RuleSet.decode(rules.encode());
        r.scripts
          ..clear()
          ..add(ScriptRule(id: type, type: type, ports: '${s.port}', category: category));
        return r;
      }

      test('every default script carries a known category', () {
        for (final s in rules.scripts) {
          expect(ScriptRule.categories, contains(s.category), reason: s.id);
        }
        // All three categories are represented.
        expect({for (final s in rules.scripts) s.category}, ScriptRule.categories.toSet());
      });

      test('scripts run only for the categories a scan turns on', () async {
        final s = await fakeService(greeting: '220 hi\r\n');
        final local = RuleSet.decode(rules.encode());
        local.scripts
          ..clear()
          ..add(ScriptRule(id: 'scan-x', type: 'tls-info', ports: '${s.port}', category: 'scanning'))
          ..add(ScriptRule(id: 'off-x', type: 'ftp-anon', ports: '${s.port}', category: 'offensive'));
        expect(local.scriptsFor(s.port, categories: {'scanning'}).map((x) => x.id), ['scan-x']);
        expect(local.scriptsFor(s.port, categories: {'scanning', 'offensive'}).length, 2);
        expect(local.scriptsFor(s.port, categories: {'assessment'}), isEmpty);
        await s.close();
      });

      test('http-methods flags writable verbs', () async {
        final s = await fakeService(onLine: (l) => l.startsWith('OPTIONS')
            ? 'HTTP/1.1 200 OK\r\nAllow: GET, POST, PUT, DELETE\r\nContent-Length: 0\r\n\r\n'
            : null);
        final out = await NetworkScanner.runScripts(lo, 'localhost', s.port, withScript(s, 'http-methods'));
        await s.close();
        expect(out.single, contains('writable methods: PUT, DELETE'));
      });

      test('cors-check spots a reflected origin', () async {
        final s = await fakeService(onLine: (l) => l.startsWith('GET')
            ? 'HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: https://obsidian-cors-probe.invalid\r\n'
                'Access-Control-Allow-Credentials: true\r\nContent-Length: 2\r\n\r\nhi'
            : null);
        final out = await NetworkScanner.runScripts(lo, 'localhost', s.port, withScript(s, 'cors-check', category: 'assessment'));
        await s.close();
        expect(out.single, contains('reflects arbitrary Origin with credentials'));
      });

      test('default-creds accepts a documented default and becomes a critical finding', () async {
        final s = await fakeService(onLine: (l) {
          // No Authorization header -> challenge; the admin:admin attempt succeeds.
          if (!l.startsWith('GET ')) return null;
          final token = base64.encode(ascii.encode('admin:admin'));
          return l.contains('Authorization: Basic $token')
              ? 'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi'
              : 'HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm="x"\r\nContent-Length: 0\r\n\r\n';
        });
        final local = withScript(s, 'default-creds', category: 'offensive');
        final out = await NetworkScanner.runScripts(lo, 'localhost', s.port, local, categories: {'offensive'});
        expect(out.single, contains('accepted default credentials "admin:admin"'));
        final findings = RiskEngine(local).assess('h', [
          PortResult(port: s.port, status: 'open', latencyMs: 1, service: 'HTTP', evidence: out.single),
        ]);
        await s.close();
        expect(findings.map((f) => f.severity), contains(Severity.critical));
        expect(findings.map((f) => f.title), contains(startsWith('Default credentials accepted')));
      });

      test('default-creds reports refusal without a wordlist', () async {
        final s = await fakeService(onLine: (l) => l.startsWith('GET ')
            ? 'HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm="x"\r\nContent-Length: 0\r\n\r\n'
            : null);
        final out = await NetworkScanner.runScripts(lo, 'localhost', s.port, withScript(s, 'default-creds', category: 'offensive'),
            categories: {'offensive'});
        await s.close();
        expect(out.single, contains('default credentials refused'));
      });

      test('smtp-open-relay accepts an external recipient without sending mail', () async {
        var sawData = false;
        final s = await fakeService(greeting: '220 mail ready\r\n', onLine: (l) {
          if (l.startsWith('EHLO')) return '250-mail\r\n250 OK\r\n';
          if (l.startsWith('MAIL FROM')) return '250 OK\r\n';
          if (l.startsWith('RCPT TO')) return '250 OK\r\n';
          if (l.startsWith('DATA')) sawData = true;
          return '221 bye\r\n';
        });
        final out = await NetworkScanner.runScripts(lo, 'localhost', s.port, withScript(s, 'smtp-open-relay', category: 'offensive'),
            categories: {'offensive'});
        await s.close();
        expect(out.single, contains('possible open relay'));
        expect(sawData, isFalse, reason: 'the relay test must never send message DATA');
      });

      test('the default UDP probe set loads and the known protocols are well-formed', () {
      final ports = {for (final u in rules.udpProbes) u.port};
      // Every common service the app ships a real request for.
      for (final p in [7, 19, 53, 69, 111, 123, 137, 161, 177, 500, 520, 1434, 1900, 3478, 5351, 5353, 5683, 11211, 27015]) {
        expect(ports, contains(p), reason: 'missing UDP probe for $p');
      }
      UdpProbe probe(int p) => rules.udpProbes.firstWhere((u) => u.port == p);
      // SNMP get-request carries the "public" community string.
      expect(String.fromCharCodes(probe(161).payload), contains('public'));
      // Memcached UDP frame header + the "version" command.
      expect(String.fromCharCodes(probe(11211).payload), endsWith('version\r\n'));
      // STUN binding request begins with the magic cookie after the 4-byte header.
      expect(probe(3478).payload.sublist(4, 8), [0x21, 0x12, 0xa4, 0x42]);
      // MS-SQL resolution ping is a single 0x02 byte.
      expect(probe(1434).payload, [0x02]);
      // NAT-PMP external-address request: version 0, opcode 0.
      expect(probe(5351).payload, [0x00, 0x00]);
      // No probe is empty (the validator forbids it) and none is absurdly large.
      for (final u in rules.udpProbes) {
        expect(u.payload, isNotEmpty, reason: '${u.port}');
        expect(u.payload.length, lessThan(600));
      }
    });

    test('an invalid script category is rejected when rules are parsed', () {
        final j = jsonDecode(rules.encode()) as Map<String, dynamic>;
        (j['scripts'] as List).add({'id': 'x', 'type': 'http-title', 'ports': '80', 'category': 'destroy'});
        expect(() => RuleSet.fromJson(j), throwsFormatException);
      });

      test('a custom script sends, matches, extracts a version and raises its finding', () async {
        final s = await fakeService(onLine: (l) => l.startsWith('INFO')
            ? '# Server\r\nredis_version:7.0.11\r\nredis_mode:standalone\r\n'
            : null);
        final local = RuleSet.decode(rules.encode());
        local.scripts
          ..clear()
          ..add(ScriptRule.fromMap({
            'id': 'redis-exposed', 'type': 'custom', 'category': 'assessment', 'ports': '${s.port}',
            'send': r'INFO server\r\n', 'match': r'redis_version:([\d.]+)', 'service': 'Redis', 'versionGroup': 1,
            'finding': {'severity': 'High', 'title': 'Redis reachable and answering', 'fix': 'Require auth.'},
          }));
        final out = await NetworkScanner.runScripts(lo, 'localhost', s.port, local, categories: {'assessment'});
        expect(out.single, startsWith('[redis-exposed] matched Redis 7.0.11'));
        expect(out.single, contains(NetworkScanner.findingMarker));
        final port = PortResult(port: s.port, status: 'open', latencyMs: 1, service: 'Redis', evidence: out.single);
        final findings = RiskEngine(local).assess('h', [port]);
        await s.close();
        expect(findings.map((f) => f.title), contains(startsWith('Redis reachable and answering')));
        expect(findings.firstWhere((f) => f.title.startsWith('Redis')).severity, Severity.high);
        expect(NetworkScanner.cleanEvidence(out.single), isNot(contains(NetworkScanner.findingMarker)));
        expect(NetworkScanner.cleanEvidence(out.single), contains('matched Redis 7.0.11'));
      });

      test('a custom script that does not match raises nothing', () async {
        final s = await fakeService(onLine: (_) => 'nothing useful here\r\n');
        final local = RuleSet.decode(rules.encode());
        local.scripts
          ..clear()
          ..add(ScriptRule.fromMap({
            'id': 'x', 'type': 'custom', 'category': 'assessment', 'ports': '${s.port}',
            'send': r'PING\r\n', 'match': r'redis_version:([\d.]+)',
            'finding': {'severity': 'High', 'title': 'should not fire'},
          }));
        final out = await NetworkScanner.runScripts(lo, 'localhost', s.port, local);
        await s.close();
        expect(out.single, contains('condition not met'));
        expect(RiskEngine(local).assess('h', [
          PortResult(port: s.port, status: 'open', latencyMs: 1, service: 'x', evidence: out.single),
        ]), isEmpty);
      });

      test('custom scripts round-trip through JSON and import validation', () {
        final r = ScriptRule.fromMap({
          'id': 'c', 'type': 'custom', 'ports': '1234', 'send': r'A\r\n', 'match': r'(\d+)',
          'tls': true, 'service': 'X', 'finding': {'severity': 'Low', 'title': 'T', 'fix': 'F'},
        });
        final back = ScriptRule.fromMap(r.toJson());
        expect(back.type, 'custom');
        expect(back.tls, isTrue);
        expect(back.hasFinding, isTrue);
        expect(back.findingSeverity, Severity.low);
        expect(back.sendBytes('h'), [0x41, 13, 10]);
        expect(() => ScriptRule.fromMap({'id': 'b', 'type': 'custom', 'ports': '1'}), throwsFormatException);
        expect(() => ScriptRule.fromMap({'id': 'b', 'type': 'custom', 'ports': '1', 'send': 'x', 'match': '([a-'}),
            throwsFormatException);
      });

      test('the bundled example script and sample import file are valid', () {
        expect(rules.scripts.any((s) => s.id == 'example-http-banner' && s.type == 'custom'), isTrue);
        final list = jsonDecode(File('assets/scripts/redis-exposed.json').readAsStringSync()) as List;
        final r = ScriptRule.fromMap(Map<String, dynamic>.from(list.single as Map));
        expect(r.hasFinding, isTrue);
        expect(r.service, 'Redis');
      });
    });

    test('UDP probe: reply means open, silence means open|filtered', () async {
      final echo = await RawDatagramSocket.bind(lo, 0);
      echo.listen((e) {
        final d = echo.receive();
        if (d != null) echo.send(utf8.encode('pong'), d.address, d.port);
      });
      final silent = await RawDatagramSocket.bind(lo, 0);
      final local = RuleSet.decode(rules.encode());
      local.udpProbes
        ..clear()
        ..addAll([
          UdpProbe(port: echo.port, name: 'echo', payloadHex: '70696e67'),
          UdpProbe(port: silent.port, name: 'silent', payloadHex: '00'),
        ]);
      final r = await NetworkScanner.scanUdp(lo, local, wait: const Duration(milliseconds: 600));
      echo.close();
      silent.close();
      expect({for (final x in r) x.service: x.status}, {'echo': 'open', 'silent': 'open|filtered'});
      expect(r.first.proto, 'udp');
    });
  });

  group('Rules: OS guess, probes, validation', () {
    test('OS guess uses evidence first, then ports', () {
      expect(rules.guessOs(['SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5'], {22})!.$1, 'Linux (Ubuntu)');
      expect(rules.guessOs(['nothing'], {135, 445, 3389})!.$1, 'Windows');
      expect(rules.guessOs(['nothing'], {9999}), isNull);
    });

    test('service probe escapes and invalid sections are rejected', () {
      expect(ServiceProbe(id: 'x', payload: r'GET\r\n\x00').bytes, [71, 69, 84, 13, 10, 0]);
      final j = jsonDecode(rules.encode()) as Map<String, dynamic>;
      (j['udpProbes'] as List).add({'port': 9, 'name': 'bad', 'payloadHex': 'abc'});
      expect(() => RuleSet.fromJson(j), throwsFormatException);
      final k = jsonDecode(rules.encode()) as Map<String, dynamic>;
      (k['scripts'] as List).add({'id': 'x', 'type': 'exploit-everything', 'ports': '1'});
      expect(() => RuleSet.fromJson(k), throwsFormatException);
      final m = jsonDecode(rules.encode()) as Map<String, dynamic>;
      (m['intel'] as Map)['nvdUrl'] = 'http://insecure.example';
      expect(() => RuleSet.fromJson(m), throwsFormatException);
    });

    test('ICMP ping via the system tool answers for loopback', () async {
      expect(await LanDiscovery.icmpPing('127.0.0.1'), isNotNull);
    });

    test('bundled script pack parses and every template is valid', () {
      final list = (jsonDecode(File('assets/scripts/pack.json').readAsStringSync()) as List)
          .cast<Map<String, dynamic>>();
      expect(list.length, greaterThanOrEqualTo(15));
      final ids = <String>{};
      for (final m in list) {
        final s = ScriptRule.fromMap(m);
        expect(s.type, 'custom');
        expect(s.sendBytes('example.com'), isNotEmpty, reason: '${s.id} sends nothing');
        expect(ScriptRule.categories.contains(s.category), isTrue);
        expect(ids.add(s.id), isTrue, reason: 'duplicate id ${s.id}');
      }
    });
  });
}
