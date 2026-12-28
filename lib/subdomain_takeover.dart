import 'dart:io';

import 'cloudflare_audit.dart';
import 'models.dart';
import 'pentest_tools.dart';

/// A dangling-CNAME takeover signature: a subdomain whose CNAME points at one
/// of [cnamePatterns] and whose page contains one of [signatures] is pointing
/// at an UNCLAIMED resource on that service - an attacker can register it and
/// serve content from the victim's subdomain.
class TakeoverFingerprint {
  const TakeoverFingerprint(this.service, this.cnamePatterns, this.signatures);
  final String service;
  final List<String> cnamePatterns; // substrings expected in the CNAME target
  final List<String> signatures;    // substrings in the body of an unclaimed resource
}

/// Curated from the public "can-i-take-over-xyz" body of knowledge.
const takeoverFingerprints = <TakeoverFingerprint>[
  TakeoverFingerprint('GitHub Pages', ['github.io'],
      ["There isn't a GitHub Pages site here", 'For root URLs (like http://example.com/) you must provide an index.html file']),
  TakeoverFingerprint('AWS/S3', ['amazonaws.com', 's3-website', 's3.'],
      ['NoSuchBucket', 'The specified bucket does not exist']),
  TakeoverFingerprint('Heroku', ['herokudns.com', 'herokuapp.com', 'herokussl.com'],
      ['No such app', 'herokucdn.com/error-pages/no-such-app.html']),
  TakeoverFingerprint('Shopify', ['myshopify.com'],
      ['Sorry, this shop is currently unavailable']),
  TakeoverFingerprint('Fastly', ['fastly.net'],
      ['Fastly error: unknown domain']),
  TakeoverFingerprint('Pantheon', ['pantheonsite.io'],
      ['The gods are wise, but do not know of the site which you seek']),
  TakeoverFingerprint('Tumblr', ['domains.tumblr.com'],
      ["Whatever you were looking for doesn't currently exist at this address"]),
  TakeoverFingerprint('WordPress.com', ['wordpress.com'],
      ['Do you want to register']),
  TakeoverFingerprint('Bitbucket', ['bitbucket.io'],
      ['Repository not found']),
  TakeoverFingerprint('Ghost', ['ghost.io'],
      ['The thing you were looking for is no longer here', 'Domain error']),
  TakeoverFingerprint('Surge.sh', ['surge.sh'],
      ['project not found']),
  TakeoverFingerprint('Azure', ['azurewebsites.net', 'cloudapp.net', 'cloudapp.azure.com', 'trafficmanager.net', 'blob.core.windows.net', 'azureedge.net'],
      ['404 Web Site not found', 'The resource you are looking for has been removed']),
  TakeoverFingerprint('Zendesk', ['zendesk.com'],
      ['Help Center Closed']),
  TakeoverFingerprint('Readme.io', ['readme.io'],
      ["Project doesnt exist... yet!"]),
  TakeoverFingerprint('Unbounce', ['unbouncepages.com'],
      ['The requested URL was not found on this server']),
  TakeoverFingerprint('Netlify', ['netlify.app', 'netlify.com'],
      ['Not Found - Request ID']),
  TakeoverFingerprint('Cargo', ['cargocollective.com'],
      ['404 Not Found']),
];

/// Subdomain prefixes used to broaden discovery beyond the passive sources.
const _hintSubs = [
  'www', 'blog', 'dev', 'staging', 'stage', 'test', 'qa', 'uat', 'api', 'api-dev',
  'app', 'apps', 'docs', 'shop', 'store', 'status', 'support', 'help', 'mail',
  'webmail', 'smtp', 'imap', 'pop', 'mx', 'ns1', 'ns2', 'vpn', 'remote', 'portal',
  'admin', 'cpanel', 'whm', 'cdn', 'assets', 'static', 'media', 'img', 'images',
  'files', 'download', 'go', 'links', 'email', 'beta', 'demo', 'cname', 'intranet',
  'internal', 'corp', 'git', 'gitlab', 'jenkins', 'ci', 'grafana', 'kibana',
  'monitor', 'db', 'backup', 'old', 'new', 'dashboard', 'auth', 'login', 'sso',
  'm', 'mobile', 'cloud', 'host', 'server', 'ftp', 'dev-api', 'test-api',
];

/// One discovered subdomain and everything we learned about it.
class SubdomainEntry {
  SubdomainEntry(this.subdomain);
  final String subdomain;
  final List<String> ips = [];
  String cname = '';
  // Owner attribution of the first IP (reverse DNS + RDAP).
  String provider = '';
  IpOwnerKind providerKind = IpOwnerKind.unknown;
  // HTTP liveness: status code of a GET to the subdomain (0 = no response).
  int httpStatus = 0;
  String httpScheme = ''; // 'https' or 'http' - which one answered
  // Takeover.
  String takeoverService = ''; // non-empty when the CNAME is takeover-prone
  bool vulnerable = false;     // CNAME-prone AND page shows an unclaimed signature
  String takeoverEvidence = '';

  bool get resolves => ips.isNotEmpty || cname.isNotEmpty;
}

/// Summary of one discovery run.
class SubdomainReport {
  SubdomainReport(this.domain);
  final String domain;
  final List<SubdomainEntry> entries = [];
  int get found => entries.length;
  int get resolving => entries.where((e) => e.resolves).length;
  int get takeoverProne => entries.where((e) => e.takeoverService.isNotEmpty).length;
  int get vulnerable => entries.where((e) => e.vulnerable).length;
}

class SubdomainTakeover {
  /// Return the matching fingerprint for a CNAME target, or null.
  static TakeoverFingerprint? fingerprintFor(String cname) {
    final low = cname.toLowerCase();
    for (final fp in takeoverFingerprints) {
      if (fp.cnamePatterns.any(low.contains)) return fp;
    }
    return null;
  }

  /// Does [body] contain an "unclaimed" signature for [fp]? Returns the matched
  /// signature string, or null.
  static String? unclaimedSignature(TakeoverFingerprint fp, String body) {
    final low = body.toLowerCase();
    for (final s in fp.signatures) {
      if (low.contains(s.toLowerCase())) return s;
    }
    return null;
  }

  /// Collect candidate subdomains from the free passive sources + hints.
  static Future<List<String>> gatherSubdomains(
    String domain, {
    void Function(String)? progress,
  }) async {
    final subs = <String>{};
    progress?.call('Gathering subdomains (HackerTarget)…');
    final (ht, _) = await CloudflareAudit.hackerTargetHosts(domain);
    for (final (host, _) in ht) {
      subs.add(host);
    }
    progress?.call('Gathering subdomains (crt.sh)…');
    final (crt, _) = await CloudflareAudit.crtShSubdomains(domain);
    subs.addAll(crt);
    for (final h in _hintSubs) {
      subs.add('$h.$domain');
    }
    subs.remove(domain);
    return subs.where((s) => s.endsWith('.$domain')).toList();
  }

  /// Full discovery: resolve EVERY gathered subdomain (A + CNAME), attribute the
  /// owning network of each unique IP, and flag dangling-CNAME takeovers. This
  /// is a real subdomain inventory, not just a takeover check.
  static Future<SubdomainReport> discover(
    String domain, {
    List<String>? subdomains,
    InternetAddress? resolver,
    bool Function()? isCancelled,
    void Function(String)? progress,
    int maxResolve = 400,
  }) async {
    final dns = DnsClient(resolver ?? InternetAddress('1.1.1.1'));
    bool cancelled() => isCancelled?.call() ?? false;
    final report = SubdomainReport(domain);
    // Deterministic candidate set: dedupe, SORT, then cap - so the same
    // maxResolve names are examined on every run (not an arbitrary subset).
    final list = ((subdomains ?? await gatherSubdomains(domain, progress: progress))
            .toSet()
            .toList()
          ..sort())
        .take(maxResolve)
        .toList();

    // One retry on a failed/timed-out query so a transient DNS hiccup does not
    // drop a name that really resolves (a common cause of run-to-run drift).
    Future<List<DnsRecord>> resolveQuery(String name, String type) async {
      for (var attempt = 0; ; attempt++) {
        try {
          return await dns.query(name, type);
        } catch (_) {
          if (attempt >= 1) return const [];
          await Future.delayed(const Duration(milliseconds: 150));
        }
      }
    }

    // 1. Resolve A + CNAME for each, concurrently.
    var next = 0;
    var done = 0;
    final entries = <SubdomainEntry>[];
    Future<void> resolveWorker() async {
      while (true) {
        if (cancelled()) return;
        final i = next++;
        if (i >= list.length) return;
        final sub = list[i];
        progress?.call('Resolving $sub (${++done}/${list.length})…');
        final e = SubdomainEntry(sub);
        for (final r in await resolveQuery(sub, 'A')) {
          if (r.type == 'A') e.ips.add(r.value);
        }
        e.ips.sort(); // deterministic order, so e.ips.first is stable
        for (final r in await resolveQuery(sub, 'CNAME')) {
          if (r.type == 'CNAME') { e.cname = r.value.replaceAll(RegExp(r'\.$'), ''); break; }
        }
        // HTTP liveness probe for resolving hosts: record the status code so the
        // UI can show 200/301/403/404 etc. Try https first, then http.
        if (e.resolves) {
          for (final scheme in ['https', 'http']) {
            final res = await CloudflareAudit.fetch('$scheme://$sub/', follow: false, timeout: const Duration(seconds: 6));
            if (res != null) { e.httpStatus = res.$1; e.httpScheme = scheme; break; }
          }
        }
        // Takeover check if the CNAME points at a known service.
        if (e.cname.isNotEmpty) {
          final fp = fingerprintFor(e.cname);
          if (fp != null) {
            e.takeoverService = fp.service;
            var body = '';
            for (final scheme in ['https', 'http']) {
              final res = await CloudflareAudit.fetch('$scheme://$sub/', follow: true, timeout: const Duration(seconds: 8));
              if (res != null) { body = res.$2; if (e.httpStatus == 0) { e.httpStatus = res.$1; e.httpScheme = scheme; } break; }
            }
            final sig = unclaimedSignature(fp, body);
            if (sig != null) { e.vulnerable = true; e.takeoverEvidence = 'Unclaimed - body shows "$sig"'; }
            else { e.takeoverEvidence = 'CNAME → ${fp.service} (appears claimed)'; }
          }
        }
        if (e.resolves || e.takeoverService.isNotEmpty) entries.add(e);
      }
    }
    await Future.wait([for (var w = 0; w < 24; w++) resolveWorker()]);

    // 2. Attribute each unique IP to its owner (bounded RDAP/rDNS), then apply.
    if (!cancelled()) {
      final uniqueIps = <String>{for (final e in entries) if (e.ips.isNotEmpty) e.ips.first};
      // SORT before capping so the same IPs get attributed on every run.
      final ipList = (uniqueIps.toList()..sort()).take(40).toList();
      final owners = <String, (String, IpOwnerKind)>{};
      var ai = 0;
      Future<void> attrWorker() async {
        while (true) {
          if (cancelled()) return;
          final i = ai++;
          if (i >= ipList.length) return;
          final ip = ipList[i];
          progress?.call('Identifying owner of $ip…');
          final (name, kind, _) = await CloudflareAudit.attributeIp(ip, resolver: resolver);
          owners[ip] = (name, kind);
        }
      }
      await Future.wait([for (var w = 0; w < 8; w++) attrWorker()]);
      for (final e in entries) {
        if (e.ips.isNotEmpty && owners.containsKey(e.ips.first)) {
          final (name, kind) = owners[e.ips.first]!;
          e.provider = name;
          e.providerKind = kind;
        }
      }
    }

    // 3. Sort: vulnerable first, then takeover-prone, then resolving, then name.
    entries.sort((a, b) {
      int rank(SubdomainEntry e) => e.vulnerable ? 3 : (e.takeoverService.isNotEmpty ? 2 : (e.resolves ? 1 : 0));
      final r = rank(b).compareTo(rank(a));
      return r != 0 ? r : a.subdomain.compareTo(b.subdomain);
    });
    report.entries.addAll(entries);
    return report;
  }

  /// High-severity findings for the confirmed-vulnerable takeovers.
  static List<Finding> findings(SubdomainReport report) => [
        for (final e in report.entries.where((e) => e.vulnerable))
          Finding(
            id: 'takeover:${e.subdomain}',
            title: 'Possible subdomain takeover: ${e.subdomain} (${e.takeoverService})',
            severity: Severity.high,
            fix: 'Remove the dangling DNS record, or (re)claim the ${e.takeoverService} resource it points to. '
                'Until then an attacker can register that resource and serve content from ${e.subdomain}.',
            detail: '${e.subdomain} is a CNAME to ${e.cname} (${e.takeoverService}), and the target responds as unclaimed (${e.takeoverEvidence}). '
                'That is the classic subdomain-takeover condition. Confirm manually before acting.',
            source: report.domain,
          ),
      ];
}
