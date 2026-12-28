import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:obsidian_audit/fingerprint.dart';
import 'package:obsidian_audit/subdomain_takeover.dart';

void main() {
  group('live recon (gated by OBSIDIAN_LIVE_DNS=1)', () {
    test('subdomain discovery returns a real inventory', () async {
      if (Platform.environment['OBSIDIAN_LIVE_DNS'] != '1') return;
      final r = await SubdomainTakeover.discover('github.com');
      // ignore: avoid_print
      print('SUBDISC github.com found=${r.found} resolving=${r.resolving} '
          'proneto=${r.takeoverProne} vuln=${r.vulnerable} '
          'sample=${r.entries.take(3).map((e) => '${e.subdomain}->${e.ips.isNotEmpty ? e.ips.first : e.cname}(${e.provider})').toList()}');
      expect(r.resolving, greaterThan(0));
    }, timeout: const Timeout(Duration(minutes: 4)));

    test('fingerprint runFull returns stack + security grade', () async {
      if (Platform.environment['OBSIDIAN_LIVE_DNS'] != '1') return;
      final r = await TechFingerprint.runFull('github.com');
      // ignore: avoid_print
      print('FPFULL github.com reachable=${r.reachable} status=${r.status} '
          'waf=${r.wafActive}(${r.wafNote}) tech=${r.results.map((x) => x.name).toList()} '
          'missingSec=${r.missingSecurity} banners=${r.banners}');
      expect(r.reachable, isTrue);
    }, timeout: const Timeout(Duration(minutes: 2)));
  });

  group('subdomain takeover fingerprinting', () {
    test('matches a CNAME target to its service', () {
      expect(SubdomainTakeover.fingerprintFor('victim.github.io')?.service, 'GitHub Pages');
      expect(SubdomainTakeover.fingerprintFor('x.s3-website-us-east-1.amazonaws.com')?.service, 'AWS/S3');
      expect(SubdomainTakeover.fingerprintFor('app.herokudns.com')?.service, 'Heroku');
      expect(SubdomainTakeover.fingerprintFor('shop.myshopify.com')?.service, 'Shopify');
      expect(SubdomainTakeover.fingerprintFor('acme.pantheonsite.io')?.service, 'Pantheon');
    });

    test('a CNAME to no known service does not match', () {
      expect(SubdomainTakeover.fingerprintFor('internal.example.com'), isNull);
      expect(SubdomainTakeover.fingerprintFor('mail.google.com'), isNull);
    });

    test('an unclaimed-resource body is detected, a live one is not', () {
      final gh = SubdomainTakeover.fingerprintFor('x.github.io')!;
      expect(SubdomainTakeover.unclaimedSignature(gh, "<h1>There isn't a GitHub Pages site here.</h1>"), isNotNull);
      expect(SubdomainTakeover.unclaimedSignature(gh, '<html><body>Welcome to my site</body></html>'), isNull);

      final s3 = SubdomainTakeover.fingerprintFor('x.s3.amazonaws.com')!;
      expect(SubdomainTakeover.unclaimedSignature(s3, '<Code>NoSuchBucket</Code>'), isNotNull);
    });
  });

  group('subdomain report + findings', () {
    SubdomainReport buildReport() {
      final r = SubdomainReport('example.com');
      final vuln = SubdomainEntry('old.example.com')
        ..cname = 'victim.github.io'
        ..takeoverService = 'GitHub Pages'
        ..vulnerable = true
        ..takeoverEvidence = 'Unclaimed — body shows "There isn\'t a GitHub Pages site here"';
      final live = SubdomainEntry('www.example.com')..ips.add('93.184.216.34');
      final dead = SubdomainEntry('ghost.example.com');
      r.entries.addAll([vuln, live, dead]);
      return r;
    }

    test('summary counts are correct', () {
      final r = buildReport();
      expect(r.found, 3);
      expect(r.resolving, 2); // vuln (cname) + live (A)
      expect(r.takeoverProne, 1);
      expect(r.vulnerable, 1);
    });

    test('only vulnerable entries become High findings', () {
      final findings = SubdomainTakeover.findings(buildReport());
      expect(findings.length, 1);
      expect(findings.first.severity.label, 'High');
      expect(findings.first.title, contains('old.example.com'));
    });
  });

  group('WAF & tech fingerprint evaluation', () {
    test('detects a WAF/CDN plus the stack, with versions', () {
      final results = TechFingerprint.evaluate(
        headers: {
          'server': 'cloudflare',
          'cf-ray': '7e8a1b2c3d4e-SIN',
          'x-powered-by': 'PHP/8.2.4',
        },
        cookies: ['__cfduid', 'wordpress_logged_in_abc'],
        body: '<meta name="generator" content="WordPress 6.5.2" /> /wp-content/themes/x',
      );
      final names = {for (final r in results) r.name: r};
      expect(names.containsKey('Cloudflare'), isTrue);
      expect(names['Cloudflare']!.category, 'WAF');
      expect(names.containsKey('PHP'), isTrue);
      expect(names['PHP']!.version, '8.2.4');
      expect(names.containsKey('WordPress'), isTrue);
      expect(names['WordPress']!.version, '6.5.2');
    });

    test('server version is captured and WAF/CDN sorts first', () {
      final results = TechFingerprint.evaluate(
        headers: {'server': 'nginx/1.25.3'},
        cookies: [],
        body: '<html ng-version="17.0.1"></html>',
      );
      final nginx = results.firstWhere((r) => r.name == 'nginx');
      expect(nginx.version, '1.25.3');
      expect(results.any((r) => r.name == 'Angular' && r.version == '17.0.1'), isTrue);
      final iServer = results.indexWhere((r) => r.category == 'Server');
      final iFront = results.indexWhere((r) => r.category == 'Frontend');
      expect(iServer, lessThan(iFront));
    });

    test('nothing recognizable yields an empty list and a null finding', () {
      final results = TechFingerprint.evaluate(headers: {'server': 'unknownd'}, cookies: [], body: 'hello');
      expect(results, isEmpty);
      expect(TechFingerprint.finding('example.com', results), isNull);
    });

    test('finding summarizes WAF and stack', () {
      final results = TechFingerprint.evaluate(
        headers: {'server': 'cloudflare', 'cf-ray': 'abc', 'x-powered-by': 'Express'},
        cookies: [],
        body: '',
      );
      final f = TechFingerprint.finding('example.com', results)!;
      expect(f.severity.label, 'Info');
      expect(f.detail, contains('Cloudflare'));
      expect(f.detail, contains('Express'));
    });
  });

  group('active WAF probe + security headers + banners', () {
    test('wafBlocked: WAF-ish status or block page counts, a plain 404 does not', () {
      expect(TechFingerprint.wafBlocked(200, 403, ''), isTrue);
      expect(TechFingerprint.wafBlocked(200, 406, ''), isTrue);
      expect(TechFingerprint.wafBlocked(200, 200, 'Access Denied — request blocked'), isTrue);
      expect(TechFingerprint.wafBlocked(200, 404, 'Not found'), isFalse);
      expect(TechFingerprint.wafBlocked(200, 200, 'normal page'), isFalse);
      // baseline itself failed → inconclusive, never a block
      expect(TechFingerprint.wafBlocked(500, 403, ''), isFalse);
    });

    test('securityHeaders reports present and missing', () {
      final grade = TechFingerprint.securityHeaders({
        'strict-transport-security': 'max-age=63072000',
        'x-content-type-options': 'nosniff',
      });
      final map = {for (final (n, p, _) in grade) n: p};
      expect(map['HSTS'], isTrue);
      expect(map['X-Content-Type-Options'], isTrue);
      expect(map['Content-Security-Policy'], isFalse);
      expect(map['X-Frame-Options'], isFalse);
    });

    test('banners picks only present identity headers', () {
      final b = TechFingerprint.banners({
        'server': 'nginx/1.25.3',
        'x-powered-by': 'PHP/8.2',
        'date': 'irrelevant',
      });
      expect(b['server'], 'nginx/1.25.3');
      expect(b['x-powered-by'], 'PHP/8.2');
      expect(b.containsKey('date'), isFalse);
    });
  });
}
