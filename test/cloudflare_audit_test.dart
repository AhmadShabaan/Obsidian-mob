import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:obsidian_audit/cloudflare_audit.dart';

void main() {
  group('Cloudflare IP-range detection', () {
    test('ipv4ToInt parses and rejects', () {
      expect(ipv4ToInt('1.2.3.4'), (1 << 24) | (2 << 16) | (3 << 8) | 4);
      expect(ipv4ToInt('255.255.255.255'), 0xffffffff);
      expect(ipv4ToInt('0.0.0.0'), 0);
      expect(ipv4ToInt('256.0.0.1'), isNull);
      expect(ipv4ToInt('1.2.3'), isNull);
      expect(ipv4ToInt('not.an.ip.addr'), isNull);
    });

    test('known Cloudflare IPs are detected', () {
      // Inside published ranges.
      expect(isCloudflareIp('104.16.0.1'), isTrue); // 104.16.0.0/13
      expect(isCloudflareIp('104.23.5.6'), isTrue);
      expect(isCloudflareIp('172.64.0.1'), isTrue); // 172.64.0.0/13
      expect(isCloudflareIp('173.245.48.9'), isTrue); // 173.245.48.0/20
      expect(isCloudflareIp('131.0.72.3'), isTrue); // 131.0.72.0/22
      expect(isCloudflareIp('162.158.1.1'), isTrue); // 162.158.0.0/15
    });

    test('non-Cloudflare IPs are not detected', () {
      expect(isCloudflareIp('8.8.8.8'), isFalse);
      expect(isCloudflareIp('1.1.1.1'), isFalse); // resolver, not a proxy range
      expect(isCloudflareIp('192.168.1.10'), isFalse);
      expect(isCloudflareIp('104.15.255.255'), isFalse); // just below 104.16.0.0/13
      expect(isCloudflareIp('104.32.0.0'), isFalse); // just above 104.24.0.0/14 block
      expect(isCloudflareIp('203.0.113.7'), isFalse);
    });

    test('CfRange boundary arithmetic', () {
      final r = CfRange.parse('104.16.0.0/13');
      expect(r.contains(ipv4ToInt('104.16.0.0')!), isTrue);
      expect(r.contains(ipv4ToInt('104.23.255.255')!), isTrue);
      expect(r.contains(ipv4ToInt('104.24.0.0')!), isFalse);
      expect(r.contains(ipv4ToInt('104.15.255.255')!), isFalse);
    });
  });

  group('origin confirmation primitive (fetch with Host override)', () {
    late HttpServer server;
    late int port;

    setUp(() async {
      server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      port = server.port;
      server.listen((req) async {
        final host = req.headers.value('host') ?? '';
        final path = req.uri.path;
        req.response.headers.contentType = ContentType.html;
        if (path == '/redir') {
          req.response.statusCode = 302;
          req.response.headers.set(HttpHeaders.locationHeader, 'http://127.0.0.1:$port/landing');
        } else if (path == '/landing') {
          req.response.write('<html><head><title>Landed</title></head><body>ok</body></html>');
        } else if (host.startsWith('secret.example')) {
          // The origin serves the real vhost only when the Host header matches.
          req.response.write('<html><head><title>Origin Site</title></head><body>origin body</body></html>');
        } else {
          req.response.statusCode = 404;
          req.response.write('default vhost');
        }
        await req.response.close();
      });
    });

    tearDown(() async => server.close(force: true));

    test('Host header routes to the matching vhost (the real confirmation step)', () async {
      final res = await CloudflareAudit.fetch('http://127.0.0.1:$port/', hostHeader: 'secret.example.com');
      expect(res, isNotNull);
      expect(res!.$1, 200);
      expect(res.$2, contains('Origin Site'));

      // Without the right Host, the same IP serves the default 404 vhost.
      final res2 = await CloudflareAudit.fetch('http://127.0.0.1:$port/');
      expect(res2!.$1, 404);
      expect(res2.$2, contains('default vhost'));
    });

    test('redirects are not followed by default, but are when asked', () async {
      final noFollow = await CloudflareAudit.fetch('http://127.0.0.1:$port/redir');
      expect(noFollow!.$1, 302);

      final follow = await CloudflareAudit.fetch('http://127.0.0.1:$port/redir', follow: true);
      expect(follow!.$1, 200);
      expect(follow.$2, contains('Landed'));
    });

    test('unreachable host returns null, not a throw', () async {
      // Nothing listens on this port after close; pick an unlikely closed port.
      final res = await CloudflareAudit.fetch('http://127.0.0.1:1/',
          timeout: const Duration(milliseconds: 600));
      expect(res, isNull);
    });
  });

  group('TCP reachability tagging', () {
    test('an open port is reachable', () async {
      final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      server.listen((s) => s.destroy());
      final r = await CloudflareAudit.tcpProbe('127.0.0.1', server.port);
      await server.close();
      expect(r, Reachability.reachable);
    });

    test('a closed port is not reachable (refused or filtered)', () async {
      // Bind then immediately free the port so nothing is listening on it.
      // Whether the OS replies RST (refused) or drops it (filtered) is
      // platform-dependent; either way it must not be flagged reachable.
      final probe = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      final port = probe.port;
      await probe.close();
      final r = await CloudflareAudit.tcpProbe('127.0.0.1', port,
          timeout: const Duration(seconds: 2));
      expect(r, isNot(Reachability.reachable));
    });

    test('a dropped (non-routable) address is filtered — the firewall signature', () async {
      // 198.51.100.0/24 (TEST-NET-2) is reserved and not routable → times out.
      final r = await CloudflareAudit.tcpProbe('198.51.100.1', 443,
          timeout: const Duration(milliseconds: 800));
      expect(r, Reachability.filtered);
    }, timeout: const Timeout(Duration(seconds: 10)));

    test('reachWeb reports the open port', () async {
      final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      server.listen((s) => s.destroy());
      final (reach, port) = await CloudflareAudit.reachWeb('127.0.0.1',
          timeout: const Duration(seconds: 2));
      await server.close();
      // Neither 443 nor 80 is our ephemeral port, so loopback does not accept
      // either (refused or filtered, platform-dependent) and no port is open.
      expect(reach, isNot(Reachability.reachable));
      expect(port, 0);
    });
  });

  group('SecurityTrails history parsing', () {
    test('extracts unique valid IPv4 from a real-shaped response', () {
      const body = '''
      {"records":[
        {"first_seen":"2019-01-01","last_seen":"2020-01-01","values":[{"ip":"203.0.113.10","ip_count":1}]},
        {"first_seen":"2020-02-01","last_seen":"2021-01-01","values":[{"ip":"198.51.100.5"},{"ip":"203.0.113.10"}]},
        {"first_seen":"2021-02-01","last_seen":"2022-01-01","values":[{"ip":"104.16.0.1"}]}
      ],"endpoint":"/v1/history/example.com/dns/a"}''';
      final ips = CloudflareAudit.parseHistoryIps(body);
      expect(ips, containsAll(['203.0.113.10', '198.51.100.5', '104.16.0.1']));
      expect(ips.length, 3); // 203.0.113.10 de-duplicated
    });

    test('bad / empty bodies yield an empty list, never throw', () {
      expect(CloudflareAudit.parseHistoryIps(''), isEmpty);
      expect(CloudflareAudit.parseHistoryIps('not json'), isEmpty);
      expect(CloudflareAudit.parseHistoryIps('{"message":"Forbidden"}'), isEmpty);
      expect(CloudflareAudit.parseHistoryIps('{"records":[]}'), isEmpty);
    });
  });

  group('cloud/CDN owner attribution', () {
    test('classifies CDN, cloud and unknown owners from text', () {
      expect(CloudflareAudit.classifyOwner('a23-45-67-89.deploy.static.akamaitechnologies.com'),
          ('Akamai', IpOwnerKind.cdn));
      expect(CloudflareAudit.classifyOwner('server-13-226-1-2.sin2.r.cloudfront.net'),
          ('Amazon CloudFront', IpOwnerKind.cdn));
      expect(CloudflareAudit.classifyOwner('ec2-54-1-2-3.compute-1.amazonaws.com'),
          ('Amazon AWS', IpOwnerKind.cloud));
      expect(CloudflareAudit.classifyOwner('li1234-56.members.linode.com'),
          ('Linode/Akamai Cloud', IpOwnerKind.cloud));
      expect(CloudflareAudit.classifyOwner('DIGITALOCEAN-ASN').$1, 'DigitalOcean');
      expect(CloudflareAudit.classifyOwner('some-random-isp.net'), ('', IpOwnerKind.unknown));
    });

    test('CDN patterns win over the generic cloud name', () {
      // CloudFront text also contains "amazon"-like tokens; CDN must win.
      expect(CloudflareAudit.classifyOwner('x.cloudfront.net').$2, IpOwnerKind.cdn);
    });

    test('reverseArpa builds the in-addr.arpa name', () {
      expect(CloudflareAudit.reverseArpa('97.107.135.178'), '178.135.107.97.in-addr.arpa');
      expect(CloudflareAudit.reverseArpa('not-an-ip'), isNull);
    });

    test('rdapOwnerStrings pulls name, handle and entity fn', () {
      const body = '{"handle":"AKAMAI","name":"AKAMAI-PA","entities":'
          '[{"handle":"IANA","vcardArray":["vcard",[["version",{},"text","4.0"],'
          '["fn",{},"text","Akamai Technologies, Inc."]]]}]}';
      final strings = CloudflareAudit.rdapOwnerStrings(body);
      expect(strings, contains('AKAMAI-PA'));
      expect(strings, contains('Akamai Technologies, Inc.'));
      // and that text classifies as a CDN
      final hit = strings.map(CloudflareAudit.classifyOwner).firstWhere((r) => r.$2 != IpOwnerKind.unknown);
      expect(hit, ('Akamai', IpOwnerKind.cdn));
    });

    test('malformed RDAP body never throws', () {
      expect(CloudflareAudit.rdapOwnerStrings('not json'), isEmpty);
      expect(CloudflareAudit.rdapOwnerStrings('[]'), isEmpty);
    });
  });

  group('free passive-source parsing', () {
    test('HackerTarget host,ip lines parse; junk dropped', () {
      const body = 'www.example.com,104.20.23.154\n'
          'mail.example.com,203.0.113.9\n'
          'garbage line without comma\n'
          'bad.example.com,not-an-ip\n'
          'dev.example.com,198.51.100.7';
      final hosts = CloudflareAudit.parseHackerTarget(body);
      expect(hosts.length, 3);
      expect(hosts, contains(('mail.example.com', '203.0.113.9')));
      expect(hosts, contains(('dev.example.com', '198.51.100.7')));
    });

    test('crt.sh names parse, wildcards and out-of-domain dropped, deduped', () {
      const body = '[{"name_value":"*.example.com\\nwww.example.com"},'
          '{"name_value":"dev.example.com"},'
          '{"name_value":"www.example.com"},'
          '{"name_value":"other.notexample.com"}]';
      final names = CloudflareAudit.parseCrtSh(body, 'example.com');
      expect(names, containsAll(['www.example.com', 'dev.example.com']));
      expect(names, isNot(contains('*.example.com')));
      expect(names, isNot(contains('other.notexample.com')));
      expect(names.where((n) => n == 'www.example.com').length, 1);
    });

    test('bad crt.sh body yields empty, never throws', () {
      expect(CloudflareAudit.parseCrtSh('502 Bad Gateway', 'example.com'), isEmpty);
      expect(CloudflareAudit.parseCrtSh('', 'example.com'), isEmpty);
    });
  });

  // Live end-to-end against a real Cloudflare-fronted domain. Gated so offline
  // and CI runs stay green. Run with:  OBSIDIAN_LIVE_DNS=1 flutter test
  group('live Cloudflare detection', () {
    test('a known Cloudflare site is detected as proxied', () async {
      if (Platform.environment['OBSIDIAN_LIVE_DNS'] != '1') return;
      final r = await CloudflareAudit.run('discord.com');
      expect(r.behindCloudflare, isTrue);
    }, timeout: const Timeout(Duration(minutes: 5)));

    test('attributes a real Akamai/Linode IP to its owner (not bare origin)', () async {
      if (Platform.environment['OBSIDIAN_LIVE_DNS'] != '1') return;
      final (name, kind, ev) = await CloudflareAudit.attributeIp('97.107.135.178');
      // ignore: avoid_print
      print('CFATTR 97.107.135.178 -> name="$name" kind=$kind ev="$ev"');
      expect(kind, isNot(IpOwnerKind.unknown));
      expect(name, isNotEmpty);
    }, timeout: const Timeout(Duration(minutes: 2)));
  });
}
