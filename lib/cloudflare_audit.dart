import 'dart:convert';
import 'dart:io';

import 'package:flutter_secure_storage/flutter_secure_storage.dart';

import 'models.dart';
import 'pentest_tools.dart';

/// Cloudflare's published IPv4 ranges (https://www.cloudflare.com/ips-v4).
/// Used to tell a proxied (Cloudflare) address apart from a leaked origin IP.
const cloudflareCidrs = [
  '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22',
  '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20',
  '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
  '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
];

/// Subdomain names that frequently point straight at the origin, bypassing the
/// proxy - the classic "they forgot to proxy mail/dev/cpanel" leak.
const _originHints = [
  'direct', 'direct-connect', 'origin', 'origin-www', 'www-origin', 'real',
  'ftp', 'sftp', 'ftps', 'cpanel', 'whm', 'cp', 'webmail', 'mail', 'mail1',
  'mail2', 'email', 'smtp', 'smtp1', 'imap', 'pop', 'pop3', 'mx', 'mx1', 'mx2',
  'autodiscover', 'autoconfig', 'exchange', 'owa',
  'dev', 'dev1', 'develop', 'development', 'staging', 'stage', 'test', 'testing',
  'qa', 'uat', 'beta', 'demo', 'sandbox', 'preview', 'old', 'old1', 'new',
  'legacy', 'backup', 'bak',
  'admin', 'admin1', 'administrator', 'portal', 'manage', 'manager', 'panel',
  'dashboard', 'console', 'intranet', 'internal', 'corp',
  'vpn', 'vpn1', 'vpn2', 'remote', 'gateway', 'gw', 'ssh', 'rdp', 'proxy',
  'server', 'server1', 'srv', 'host', 'node1', 'web', 'web1', 'web2',
  'ns1', 'ns2', 'ns3', 'dns', 'ns',
  'shop', 'store', 'api', 'api1', 'api2', 'app', 'apps', 'mobile', 'm',
  'secure', 'login', 'auth', 'sso', 'cdn-origin', 'static', 'assets', 'media',
  'files', 'upload', 'img', 'db', 'sql', 'mysql', 'phpmyadmin', 'pma',
  'git', 'gitlab', 'jenkins', 'ci', 'grafana', 'monitor', 'status',
];

/// A single IPv4 CIDR with a fast containment test.
class CfRange {
  CfRange(this.base, this.bits);
  final int base, bits;

  bool contains(int ip) {
    final mask = bits == 0 ? 0 : (0xffffffff << (32 - bits)) & 0xffffffff;
    return (ip & mask) == (base & mask);
  }

  static CfRange parse(String cidr) {
    final parts = cidr.split('/');
    final v = ipv4ToInt(parts[0])!;
    return CfRange(v, int.parse(parts[1]));
  }
}

/// Dotted-quad to 32-bit int, or null if it is not a valid IPv4 literal.
int? ipv4ToInt(String addr) {
  final o = addr.split('.');
  if (o.length != 4) return null;
  var v = 0;
  for (final part in o) {
    final n = int.tryParse(part);
    if (n == null || n < 0 || n > 255) return null;
    v = (v << 8) | n;
  }
  return v & 0xffffffff;
}

final _cfRanges = cloudflareCidrs.map(CfRange.parse).toList();

/// True when [addr] is an IPv4 address inside a Cloudflare range.
/// IPv6 is not range-checked here (origin discovery is IPv4-centric).
bool isCloudflareIp(String addr) {
  final v = ipv4ToInt(addr);
  if (v == null) return false;
  return _cfRanges.any((r) => r.contains(v));
}

/// Result of trying to open a TCP connection to a candidate's web ports.
enum Reachability {
  untested,
  reachable,  // a TCP connection to 443/80 succeeded
  refused,    // host answered but the port is closed (no web service)
  filtered,   // connection timed out / unreachable - likely firewalled
}

extension ReachabilityLabel on Reachability {
  String get label => switch (this) {
        Reachability.reachable => 'reachable',
        Reachability.refused => 'port closed',
        Reachability.filtered => 'filtered (maybe firewalled)',
        Reachability.untested => 'untested',
      };
}

/// Who owns an IP address.
///   cdn   - a CDN / edge / WAF network. An IP here is an EDGE, not a true
///           origin: reaching it only means you hit another front.
///   cloud - a cloud / VPS / hosting network. A real origin can legitimately
///           live here, so it stays a candidate, just annotated.
///   isp   - a telco / ISP / colo network (not obviously cloud).
///   unknown - could not attribute.
enum IpOwnerKind { unknown, isp, cloud, cdn }

extension IpOwnerKindLabel on IpOwnerKind {
  String get label => switch (this) {
        IpOwnerKind.cdn => 'CDN / edge',
        IpOwnerKind.cloud => 'cloud / hosting',
        IpOwnerKind.isp => 'ISP / colo',
        IpOwnerKind.unknown => 'unknown owner',
      };
}

/// A provider name match. [patterns] are case-insensitive substrings looked for
/// in reverse-DNS hostnames and RDAP org/netname text - NOT hardcoded IPs, so
/// this generalizes to every address a provider owns.
class ProviderSig {
  const ProviderSig(this.name, this.kind, this.patterns);
  final String name;
  final IpOwnerKind kind;
  final List<String> patterns;
}

/// Ordered most-specific first. CDN/edge networks come before generic clouds so
/// e.g. "cloudfront" wins over "amazon".
const providerSignatures = <ProviderSig>[
  // --- CDN / edge / WAF (an IP here is an edge, not the origin) ---
  ProviderSig('Cloudflare', IpOwnerKind.cdn, ['cloudflare']),
  ProviderSig('Amazon CloudFront', IpOwnerKind.cdn, ['cloudfront']),
  ProviderSig('Akamai', IpOwnerKind.cdn, ['akamai', 'akamaitechnologies', 'akamaighost']),
  ProviderSig('Fastly', IpOwnerKind.cdn, ['fastly']),
  ProviderSig('Imperva/Incapsula', IpOwnerKind.cdn, ['incapsula', 'imperva']),
  ProviderSig('Sucuri', IpOwnerKind.cdn, ['sucuri']),
  ProviderSig('StackPath', IpOwnerKind.cdn, ['stackpath', 'highwinds']),
  ProviderSig('Edgecast/Verizon', IpOwnerKind.cdn, ['edgecast', 'edgio']),
  ProviderSig('Limelight', IpOwnerKind.cdn, ['limelight', 'llnw']),
  ProviderSig('CDN77', IpOwnerKind.cdn, ['cdn77']),
  ProviderSig('BunnyCDN', IpOwnerKind.cdn, ['bunnycdn', 'bunny.net']),
  ProviderSig('KeyCDN', IpOwnerKind.cdn, ['keycdn']),
  ProviderSig('Gcore', IpOwnerKind.cdn, ['gcore', 'g-core']),
  // --- Cloud / VPS / hosting (an origin can legitimately live here) ---
  ProviderSig('Amazon AWS', IpOwnerKind.cloud, ['amazon', 'aws', 'amazonaws', 'ec2']),
  ProviderSig('Google Cloud', IpOwnerKind.cloud, ['google', 'googleusercontent', '1e100', 'gcp']),
  ProviderSig('Microsoft Azure', IpOwnerKind.cloud, ['azure', 'microsoft']),
  ProviderSig('DigitalOcean', IpOwnerKind.cloud, ['digitalocean', 'digital ocean']),
  ProviderSig('Linode/Akamai Cloud', IpOwnerKind.cloud, ['linode']),
  ProviderSig('OVH', IpOwnerKind.cloud, ['ovh']),
  ProviderSig('Hetzner', IpOwnerKind.cloud, ['hetzner']),
  ProviderSig('Vultr', IpOwnerKind.cloud, ['vultr', 'choopa']),
  ProviderSig('Leaseweb', IpOwnerKind.cloud, ['leaseweb']),
  ProviderSig('Oracle Cloud', IpOwnerKind.cloud, ['oracle']),
  ProviderSig('Alibaba Cloud', IpOwnerKind.cloud, ['alibaba', 'aliyun']),
  ProviderSig('Scaleway', IpOwnerKind.cloud, ['scaleway', 'online s.a.s', 'online.net']),
  ProviderSig('Contabo', IpOwnerKind.cloud, ['contabo']),
  ProviderSig('Rackspace', IpOwnerKind.cloud, ['rackspace']),
  ProviderSig('GoDaddy', IpOwnerKind.cloud, ['godaddy', 'secureserver']),
  ProviderSig('Namecheap', IpOwnerKind.cloud, ['namecheap']),
  ProviderSig('Hostinger', IpOwnerKind.cloud, ['hostinger']),
  ProviderSig('Bluehost/Unified Layer', IpOwnerKind.cloud, ['bluehost', 'unifiedlayer']),
  ProviderSig('HostGator', IpOwnerKind.cloud, ['hostgator', 'websitewelcome']),
  ProviderSig('DreamHost', IpOwnerKind.cloud, ['dreamhost']),
];

/// A possible origin IP, with where it came from, whether it is reachable, and
/// how strongly it was confirmed to be the real origin.
class OriginCandidate {
  OriginCandidate(this.ip, this.source, {this.subdomain});
  final String ip;
  final String source; // 'apex A record', 'MX <host>', 'SPF ip4', 'subdomain'
  final String? subdomain;
  Reachability reach = Reachability.untested;
  int openPort = 0; // the port that accepted a TCP connection, if any
  bool confirmed = false;
  int confidence = 0; // 0..100
  String evidence = '';
  String provider = '';                       // owner name, e.g. 'Akamai'
  IpOwnerKind providerKind = IpOwnerKind.unknown;
  String providerEvidence = '';               // how we attributed it
}

class CloudflareReport {
  CloudflareReport(this.domain);
  final String domain;
  bool behindCloudflare = false;
  String cfEvidence = '';
  String baselineTitle = '';
  int baselineBytes = 0;
  bool baselineOk = false;
  String enrichNote = ''; // passive-source status line, surfaced in the UI
  final candidates = <OriginCandidate>[];
  final findings = <Finding>[];

  OriginCandidate? get confirmedOrigin => candidates
      .where((c) => c.confirmed)
      .fold<OriginCandidate?>(null, (best, c) => best == null || c.confidence > best.confidence ? c : best);
}

/// Response of a single fetch: status, decoded body, Server header, cf-ray present.
typedef CfResp = (int status, String body, String server, bool cfRay);

class CloudflareAudit {
  static final _titleRe = RegExp(r'<title[^>]*>(.*?)</title>', caseSensitive: false, dotAll: true);

  static String _title(String body) {
    final m = _titleRe.firstMatch(body);
    return m == null ? '' : m.group(1)!.trim().replaceAll(RegExp(r'\s+'), ' ');
  }

  // --- SecurityTrails key (the user's own free-tier key; the app ships none) ---
  static const _stKeyName = 'securitytrails_api_key';
  static const FlutterSecureStorage _storage = FlutterSecureStorage();

  static Future<String?> securityTrailsKey() => _storage.read(key: _stKeyName);
  static Future<bool> hasSecurityTrailsKey() async =>
      (await _storage.read(key: _stKeyName))?.isNotEmpty ?? false;
  static Future<void> saveSecurityTrailsKey(String key) =>
      _storage.write(key: _stKeyName, value: key.trim());
  static Future<void> deleteSecurityTrailsKey() => _storage.delete(key: _stKeyName);

  /// Extract unique, valid IPv4 addresses from a SecurityTrails
  /// `/v1/history/<domain>/dns/a` response body. Tolerant of shape changes.
  static List<String> parseHistoryIps(String body) {
    final ips = <String>{};
    try {
      final json = jsonDecode(body);
      final records = (json is Map ? json['records'] : null);
      if (records is List) {
        for (final rec in records) {
          final values = (rec is Map ? rec['values'] : null);
          if (values is List) {
            for (final v in values) {
              final ip = (v is Map ? v['ip'] : null);
              if (ip is String && ipv4ToInt(ip) != null) ips.add(ip);
            }
          }
        }
      }
    } catch (_) {}
    return ips.toList();
  }

  /// ONE request to SecurityTrails for the domain's historical A records. The
  /// pre-Cloudflare IPs are prime origin candidates. Returns (ips, statusNote).
  /// Never throws - on any error it returns an empty list and a note.
  static Future<(List<String>, String)> securityTrailsHistory(String domain, String key) async {
    final client = HttpClient()..connectionTimeout = const Duration(seconds: 10);
    try {
      final uri = Uri.parse('https://api.securitytrails.com/v1/history/$domain/dns/a');
      final req = await client.getUrl(uri).timeout(const Duration(seconds: 12));
      req.headers.set('APIKEY', key);
      req.headers.set(HttpHeaders.acceptHeader, 'application/json');
      final resp = await req.close().timeout(const Duration(seconds: 12));
      final body = await resp.transform(utf8.decoder).join();
      if (resp.statusCode == 401 || resp.statusCode == 403) {
        return (<String>[], 'SecurityTrails: key rejected (${resp.statusCode})');
      }
      if (resp.statusCode == 429) {
        return (<String>[], 'SecurityTrails: monthly quota exceeded (429)');
      }
      if (resp.statusCode != 200) {
        return (<String>[], 'SecurityTrails: HTTP ${resp.statusCode}');
      }
      final ips = parseHistoryIps(body);
      return (ips, 'SecurityTrails: ${ips.length} historical IP(s)');
    } catch (e) {
      return (<String>[], 'SecurityTrails: request failed');
    } finally {
      client.close(force: true);
    }
  }

  /// Parse HackerTarget `hostname,ip` lines into (host, ipv4) pairs, dropping
  /// malformed lines and non-IPv4 right-hand sides.
  static List<(String, String)> parseHackerTarget(String body) {
    final out = <(String, String)>[];
    for (final line in const LineSplitter().convert(body)) {
      final parts = line.split(',');
      if (parts.length == 2 && ipv4ToInt(parts[1].trim()) != null) {
        out.add((parts[0].trim().toLowerCase(), parts[1].trim()));
      }
    }
    return out;
  }

  /// Parse crt.sh JSON into the set of this domain's subdomain names
  /// (wildcards dropped, only names within the domain kept).
  static List<String> parseCrtSh(String body, String domain) {
    final names = <String>{};
    try {
      final data = jsonDecode(body);
      if (data is List) {
        for (final row in data) {
          final nv = (row is Map ? row['name_value'] : null);
          if (nv is String) {
            for (final n in nv.split('\n')) {
              final h = n.trim().toLowerCase();
              if (h.isNotEmpty && !h.startsWith('*') && (h == domain || h.endsWith('.$domain'))) {
                names.add(h);
              }
            }
          }
        }
      }
    } catch (_) {}
    return names.toList();
  }

  /// FREE, keyless. HackerTarget host search returns `hostname,ip` lines for a
  /// domain (reverse-DNS / passive data), so it hands us subdomain + IP pairs
  /// directly. Rate-limited per source IP; on a limit it returns an error line.
  static Future<(List<(String, String)>, String)> hackerTargetHosts(String domain) async {
    final client = HttpClient()..connectionTimeout = const Duration(seconds: 10);
    try {
      final req = await client
          .getUrl(Uri.parse('https://api.hackertarget.com/hostsearch/?q=$domain'))
          .timeout(const Duration(seconds: 12));
      req.headers.set(HttpHeaders.userAgentHeader, 'Mozilla/5.0 (Obsidian audit)');
      final resp = await req.close().timeout(const Duration(seconds: 12));
      final body = await resp.transform(utf8.decoder).join();
      if (resp.statusCode != 200) return (<(String, String)>[], 'HackerTarget: HTTP ${resp.statusCode}');
      final low = body.toLowerCase();
      if (low.contains('api count exceeded') || low.contains('too many') || low.startsWith('error')) {
        return (<(String, String)>[], 'HackerTarget: rate-limited');
      }
      final out = parseHackerTarget(body);
      return (out, 'HackerTarget: ${out.length} host(s)');
    } catch (_) {
      return (<(String, String)>[], 'HackerTarget: unavailable');
    } finally {
      client.close(force: true);
    }
  }

  /// FREE, keyless (best-effort - crt.sh is often rate-limited / down).
  /// Certificate Transparency log subdomains for the domain.
  static Future<(List<String>, String)> crtShSubdomains(String domain) async {
    final client = HttpClient()..connectionTimeout = const Duration(seconds: 12);
    try {
      final req = await client
          .getUrl(Uri.parse('https://crt.sh/?q=%25.$domain&output=json'))
          .timeout(const Duration(seconds: 15));
      req.headers.set(HttpHeaders.userAgentHeader, 'Mozilla/5.0 (Obsidian audit)');
      final resp = await req.close().timeout(const Duration(seconds: 20));
      final body = await resp.transform(utf8.decoder).join();
      if (resp.statusCode != 200) return (<String>[], 'crt.sh: HTTP ${resp.statusCode}');
      final names = parseCrtSh(body, domain);
      return (names, 'crt.sh: ${names.length} name(s)');
    } catch (_) {
      return (<String>[], 'crt.sh: unavailable');
    } finally {
      client.close(force: true);
    }
  }

  /// Match free text (an rDNS hostname or an RDAP org name) to a provider.
  /// Pure - unit-tested directly. Returns ('', unknown) when nothing matches.
  static (String, IpOwnerKind) classifyOwner(String text) {
    final low = text.toLowerCase();
    for (final sig in providerSignatures) {
      if (sig.patterns.any(low.contains)) return (sig.name, sig.kind);
    }
    return ('', IpOwnerKind.unknown);
  }

  /// Reverse-DNS name for an IPv4 address: 4.3.2.1.in-addr.arpa.
  static String? reverseArpa(String ip) {
    final o = ip.split('.');
    if (o.length != 4 || o.any((p) => int.tryParse(p) == null)) return null;
    return '${o[3]}.${o[2]}.${o[1]}.${o[0]}.in-addr.arpa';
  }

  /// Pull candidate owner strings out of an RDAP /ip JSON body: the network
  /// name/handle plus every entity's vCard "fn". Tolerant of shape.
  static List<String> rdapOwnerStrings(String body) {
    final out = <String>[];
    try {
      final data = jsonDecode(body);
      if (data is Map) {
        for (final k in ['name', 'handle', 'type']) {
          final v = data[k];
          if (v is String && v.isNotEmpty) out.add(v);
        }
        final remarks = data['remarks'];
        if (remarks is List) {
          for (final r in remarks) {
            final d = (r is Map ? r['description'] : null);
            if (d is List) {
              out.addAll(d.whereType<String>());
            }
          }
        }
        final entities = data['entities'];
        if (entities is List) {
          for (final e in entities) {
            if (e is! Map) continue;
            final h = e['handle'];
            if (h is String) out.add(h);
            final vcard = e['vcardArray'];
            if (vcard is List && vcard.length > 1 && vcard[1] is List) {
              for (final entry in (vcard[1] as List)) {
                if (entry is List && entry.length > 3 && entry[0] == 'fn' && entry[3] is String) {
                  out.add(entry[3] as String);
                }
              }
            }
          }
        }
      }
    } catch (_) {}
    return out;
  }

  /// Attribute an IP to its owning network using reverse DNS first (cheap) and
  /// then RDAP (authoritative, free, keyless). Returns the provider name, its
  /// kind, and a short evidence string. No hardcoded IPs - it reads whoever
  /// actually owns the address.
  static Future<(String, IpOwnerKind, String)> attributeIp(
    String ip, {
    InternetAddress? resolver,
    Duration timeout = const Duration(seconds: 8),
  }) async {
    // 1. Reverse DNS - the PTR hostname often names the provider directly.
    String? ptr;
    final arpa = reverseArpa(ip);
    if (arpa != null) {
      try {
        final dns = DnsClient(resolver ?? InternetAddress('1.1.1.1'));
        for (final r in await dns.query(arpa, 'PTR')) {
          if (r.type == 'PTR' && r.value.isNotEmpty) { ptr = r.value.replaceAll(RegExp(r'\.$'), ''); break; }
        }
      } catch (_) {}
    }
    if (ptr != null) {
      final (name, kind) = classifyOwner(ptr);
      if (kind != IpOwnerKind.unknown) return (name, kind, 'rDNS $ptr');
    }

    // 2. RDAP - authoritative network ownership from the regional registry.
    final client = HttpClient()
      ..connectionTimeout = timeout
      ..badCertificateCallback = (_, _, _) => true;
    try {
      final req = await client.getUrl(Uri.parse('https://rdap.org/ip/$ip')).timeout(timeout);
      req.headers.set(HttpHeaders.userAgentHeader, 'Mozilla/5.0 (Obsidian audit)');
      req.followRedirects = true;
      req.maxRedirects = 5;
      final resp = await req.close().timeout(timeout);
      final body = await resp.transform(utf8.decoder).join();
      if (resp.statusCode == 200) {
        final strings = rdapOwnerStrings(body);
        for (final s in strings) {
          final (name, kind) = classifyOwner(s);
          if (kind != IpOwnerKind.unknown) return (name, kind, 'RDAP: $s');
        }
        // Owner found but not a known cloud/CDN: report it as an ISP/colo.
        if (strings.isNotEmpty) {
          return (strings.first, IpOwnerKind.isp, 'RDAP: ${strings.first}');
        }
      }
    } catch (_) {
    } finally {
      client.close(force: true);
    }

    // 3. Fall back to whatever rDNS gave, even if unclassified.
    if (ptr != null) return (ptr, IpOwnerKind.unknown, 'rDNS $ptr');
    return ('', IpOwnerKind.unknown, '');
  }

  /// Fetch a URL. [hostHeader] overrides Host (to probe an origin IP directly);
  /// [follow] enables redirect-following (used for the baseline, never for a
  /// direct-IP probe, so a redirect back to Cloudflare can't fake a match).
  static Future<CfResp?> fetch(
    String url, {
    String? hostHeader,
    bool follow = false,
    Duration timeout = const Duration(seconds: 8),
  }) async {
    final client = HttpClient()
      ..connectionTimeout = timeout
      ..idleTimeout = timeout
      ..badCertificateCallback = (_, _, _) => true;
    try {
      final req = await client.getUrl(Uri.parse(url)).timeout(timeout);
      if (hostHeader != null) req.headers.set(HttpHeaders.hostHeader, hostHeader);
      req.headers.set(HttpHeaders.userAgentHeader, 'Mozilla/5.0 (Obsidian audit)');
      req.followRedirects = follow;
      req.maxRedirects = follow ? 5 : 0;
      final resp = await req.close().timeout(timeout);
      final server = resp.headers.value('server') ?? '';
      final cfRay = resp.headers.value('cf-ray') != null;
      final bytes = <int>[];
      await for (final chunk in resp) {
        bytes.addAll(chunk);
        if (bytes.length > 200000) break;
      }
      return (resp.statusCode, utf8.decode(bytes, allowMalformed: true), server, cfRay);
    } catch (_) {
      return null;
    } finally {
      client.close(force: true);
    }
  }

  /// Try a raw TCP connection to [ip]:[port]. A successful connect means the
  /// host is up and the service is reachable; a refusal means the host is up
  /// but the port is closed; a timeout means the packets were dropped - the
  /// classic signature of a firewall sitting in front of the origin.
  static Future<Reachability> tcpProbe(String ip, int port,
      {Duration timeout = const Duration(seconds: 4)}) async {
    try {
      final socket = await Socket.connect(ip, port, timeout: timeout);
      socket.destroy();
      return Reachability.reachable;
    } on SocketException catch (e) {
      final msg = (e.osError?.message ?? e.message).toLowerCase();
      final code = e.osError?.errorCode;
      // ECONNREFUSED: Linux/Android 111, Windows 10061.
      if (code == 111 || code == 10061 || msg.contains('refused')) {
        return Reachability.refused;
      }
      // Timed out / host unreachable / network unreachable → filtered.
      return Reachability.filtered;
    } catch (_) {
      return Reachability.filtered;
    }
  }

  /// Reachability across the two web ports: reachable wins, then refused
  /// (host up, no web), otherwise filtered (dropped - likely firewalled).
  static Future<(Reachability, int)> reachWeb(String ip,
      {Duration timeout = const Duration(seconds: 4)}) async {
    var worst = Reachability.filtered;
    for (final port in [443, 80]) {
      final r = await tcpProbe(ip, port, timeout: timeout);
      if (r == Reachability.reachable) return (r, port);
      if (r == Reachability.refused) worst = Reachability.refused;
    }
    return (worst, 0);
  }

  static Future<CloudflareReport> run(
    String domain, {
    InternetAddress? resolver,
    String? stKey, // optional SecurityTrails key: one history request per run
    bool Function()? isCancelled,
    void Function(String)? progress,
  }) async {
    final report = CloudflareReport(domain);
    final dns = DnsClient(resolver ?? InternetAddress('1.1.1.1'));
    bool cancelled() => isCancelled?.call() ?? false;

    // Resolve with one retry: a transient DNS hiccup must not silently drop an
    // origin candidate, which is the main cause of the results changing run to
    // run. Deterministic input → deterministic candidate set.
    Future<List<DnsRecord>> resolve(String name, String type) async {
      for (var attempt = 0; attempt < 2; attempt++) {
        try {
          final r = await dns.query(name, type);
          if (r.isNotEmpty) return r;
        } catch (_) {}
        if (attempt == 0) await Future<void>.delayed(const Duration(milliseconds: 150));
      }
      return const <DnsRecord>[];
    }

    // 1. Baseline: fetch the real site through Cloudflare (follow redirects).
    progress?.call('Fetching $domain through Cloudflare…');
    final baseline = await fetch('https://$domain/', follow: true);
    if (baseline != null) {
      report
        ..baselineOk = true
        ..baselineTitle = _title(baseline.$2)
        ..baselineBytes = baseline.$2.length;
      if (baseline.$3.toLowerCase().contains('cloudflare') || baseline.$4) {
        report
          ..behindCloudflare = true
          ..cfEvidence = baseline.$4 ? 'cf-ray response header present' : 'Server: ${baseline.$3}';
      }
    }

    // 2. Apex A records - confirm Cloudflare, and flag any apex IP that is NOT Cloudflare.
    progress?.call('Resolving A records…');
    final apexA = <String>[];
    try {
      for (final r in await resolve(domain, 'A')) {
        if (r.type == 'A') apexA.add(r.value);
      }
    } catch (_) {}
    final apexCf = apexA.where(isCloudflareIp).toList();
    if (apexCf.isNotEmpty) {
      report.behindCloudflare = true;
      if (report.cfEvidence.isEmpty) report.cfEvidence = 'apex resolves into Cloudflare (${apexCf.first})';
    }
    for (final ip in apexA.where((ip) => !isCloudflareIp(ip))) {
      report.candidates.add(OriginCandidate(ip, 'apex A record'));
    }

    // 3. MX / mail hosts (never proxied by Cloudflare).
    progress?.call('Checking MX / mail hosts…');
    try {
      for (final r in await resolve(domain, 'MX')) {
        if (cancelled()) break;
        final host = r.value.split(' ').last.replaceAll(RegExp(r'\.$'), '');
        if (host.isEmpty) continue;
        for (final a in await resolve(host, 'A')) {
          if (a.type == 'A' && !isCloudflareIp(a.value)) {
            report.candidates.add(OriginCandidate(a.value, 'MX $host', subdomain: host));
          }
        }
      }
    } catch (_) {}

    // 4. SPF ip4: entries from TXT.
    progress?.call('Parsing SPF / TXT…');
    try {
      for (final r in await resolve(domain, 'TXT')) {
        if (!r.value.toLowerCase().contains('v=spf1')) continue;
        for (final m in RegExp(r'ip4:(\d+\.\d+\.\d+\.\d+)').allMatches(r.value)) {
          final ip = m.group(1)!;
          if (!isCloudflareIp(ip)) report.candidates.add(OriginCandidate(ip, 'SPF ip4'));
        }
      }
    } catch (_) {}

    // 5. Origin-revealing subdomains.
    for (final name in _originHints) {
      if (cancelled()) break;
      progress?.call('Probing $name.$domain…');
      try {
        for (final a in await resolve('$name.$domain', 'A')) {
          if (a.type == 'A' && !isCloudflareIp(a.value)) {
            report.candidates.add(OriginCandidate(a.value, 'subdomain', subdomain: '$name.$domain'));
          }
        }
      } catch (_) {}
    }

    // 5b. Passive enrichment - FREE and keyless by default, so it works for
    //     everyone: HackerTarget host search (hostname+IP pairs) and crt.sh
    //     Certificate Transparency logs. SecurityTrails runs only if the user
    //     has set their own key. Every IP still flows into the connect+confirm
    //     engine below - nothing from these sources is trusted blindly.
    final notes = <String>[];

    if (!cancelled()) {
      progress?.call('Querying HackerTarget (free)…');
      final (htHosts, htNote) = await hackerTargetHosts(domain);
      notes.add(htNote);
      for (final (host, ip) in htHosts) {
        if (!isCloudflareIp(ip)) {
          report.candidates.add(OriginCandidate(ip, 'hostsearch', subdomain: host));
        }
      }
    }

    if (!cancelled()) {
      progress?.call('Querying Certificate Transparency (crt.sh)…');
      final (names, crtNote) = await crtShSubdomains(domain);
      notes.add(crtNote);
      // Resolve a bounded number of names we have not already seen.
      final known = report.candidates.map((c) => c.subdomain).whereType<String>().toSet();
      final fresh = names.where((n) => n != domain && !known.contains(n)).take(150);
      for (final host in fresh) {
        if (cancelled()) break;
        try {
          for (final a in await dns.query(host, 'A')) {
            if (a.type == 'A' && !isCloudflareIp(a.value)) {
              report.candidates.add(OriginCandidate(a.value, 'crt.sh', subdomain: host));
            }
          }
        } catch (_) {}
      }
    }

    if (stKey != null && stKey.trim().isNotEmpty && !cancelled()) {
      progress?.call('Querying SecurityTrails DNS history…');
      final (histIps, stN) = await securityTrailsHistory(domain, stKey.trim());
      notes.add(stN);
      for (final ip in histIps.where((ip) => !isCloudflareIp(ip))) {
        report.candidates.add(OriginCandidate(ip, 'SecurityTrails history'));
      }
    }

    report.enrichNote = notes.join('  ·  ');

    // Deduplicate by IP, keeping the first (most meaningful) source.
    final seen = <String, OriginCandidate>{};
    for (final c in report.candidates) {
      seen.putIfAbsent(c.ip, () => c);
    }
    // Order DETERMINISTICALLY before the cap: by source priority (authoritative
    // DNS first, then free passive sources), then by numeric IP. The passive
    // sources (HackerTarget, crt.sh) return their hosts in a network-dependent
    // order, so without this the surviving 200 - and hence the reported IPs -
    // drifted between runs. Sorting fixes the set and the probe order without
    // hardcoding any address.
    int sourceRank(String s) {
      if (s.startsWith('apex')) return 0;
      if (s.startsWith('MX')) return 1;
      if (s.startsWith('SPF')) return 2;
      if (s == 'subdomain') return 3;
      if (s == 'hostsearch') return 4;
      if (s == 'crt.sh') return 5;
      return 6; // SecurityTrails history + anything else
    }
    int ipKey(String ip) {
      final p = ip.split('.');
      if (p.length != 4) return 0;
      var k = 0;
      for (final o in p) {
        k = (k << 8) | ((int.tryParse(o) ?? 0) & 0xff);
      }
      return k;
    }
    final ordered = seen.values.toList()
      ..sort((a, b) {
        final r = sourceRank(a.source).compareTo(sourceRank(b.source));
        return r != 0 ? r : ipKey(a.ip).compareTo(ipKey(b.ip));
      });
    // Cap how many we actively connect to. The sources are free, so this is
    // generous (200); the probe loop below runs concurrently so even a full
    // batch finishes quickly.
    const maxProbe = 200;
    report.candidates
      ..clear()
      ..addAll(ordered.take(maxProbe));
    if (ordered.length > maxProbe) {
      report.enrichNote = '${report.enrichNote}  ·  probing first $maxProbe of ${ordered.length} candidates';
    }

    // 6. For each candidate: first try a raw TCP connection. If it connects the
    //    IP is reachable → confirm it by fetching with the real Host header. If
    //    the connection is dropped (timeout) we tag it as filtered - reachable
    //    only from behind a firewall, so still a real lead worth reporting.
    //    Run with a bounded worker pool so hundreds of probes stay fast.
    const concurrency = 24;
    final list = report.candidates;
    var next = 0;
    var done = 0;

    Future<void> probeOne(OriginCandidate c) async {
      final (reach, port) = await reachWeb(c.ip, timeout: const Duration(seconds: 3));
      c
        ..reach = reach
        ..openPort = port;
      if (reach != Reachability.reachable) return;

      for (final scheme in ['https', 'http']) {
        final res = await fetch('$scheme://${c.ip}/', hostHeader: domain);
        if (res == null) continue;
        final title = _title(res.$2);
        final bytes = res.$2.length;
        var conf = 20; // reachable + answered on this scheme
        final ev = <String>['$scheme ${res.$1}'];
        if (title.isNotEmpty && title == report.baselineTitle) {
          conf += 60;
          ev.add('page title matches the site');
        } else if (report.baselineBytes > 0 &&
            bytes > 0 &&
            (bytes - report.baselineBytes).abs() < report.baselineBytes * 0.15) {
          conf += 35;
          ev.add('body size matches the site');
        }
        if (!res.$3.toLowerCase().contains('cloudflare') && !res.$4) {
          conf += 20;
          ev.add('no Cloudflare headers');
        }
        if (conf > c.confidence) {
          c
            ..confidence = conf
            ..evidence = ev.join(', ')
            ..confirmed = conf >= 70;
        }
        if (c.confirmed) break;
      }
      // Reachable but content did not match the site: still note it responded.
      if (c.evidence.isEmpty) c.evidence = 'TCP connect on port $port succeeded';
    }

    Future<void> worker() async {
      while (true) {
        if (cancelled()) return;
        final i = next++;
        if (i >= list.length) return;
        progress?.call('Probing ${list[i].ip} (${++done}/${list.length})…');
        await probeOne(list[i]);
      }
    }

    await Future.wait([for (var w = 0; w < concurrency; w++) worker()]);

    // 6b. Attribute the interesting candidates (reachable / filtered) to their
    //     owning network via reverse DNS + RDAP. An IP on a CDN/edge network is
    //     a FRONT, not a true origin, so we demote any such "confirmed" match.
    final toAttribute = report.candidates
        .where((c) => c.reach == Reachability.reachable || c.reach == Reachability.filtered)
        .take(30)
        .toList();
    if (toAttribute.isNotEmpty && !cancelled()) {
      var ai = 0;
      Future<void> attrWorker() async {
        while (true) {
          if (cancelled()) return;
          final i = ai++;
          if (i >= toAttribute.length) return;
          final c = toAttribute[i];
          progress?.call('Identifying owner of ${c.ip}…');
          final (name, kind, ev) = await attributeIp(c.ip, resolver: resolver);
          c
            ..provider = name
            ..providerKind = kind
            ..providerEvidence = ev;
          // A CDN/edge IP is not an origin - strip the confirmation.
          if (kind == IpOwnerKind.cdn && c.confirmed) {
            c
              ..confirmed = false
              ..confidence = c.confidence > 40 ? 40 : c.confidence
              ..evidence = 'CDN/edge (${name.isEmpty ? 'unknown CDN' : name}) - a front, not the origin. ${c.evidence}';
          }
        }
      }
      await Future.wait([for (var w = 0; w < 8; w++) attrWorker()]);
    }

    // 7. Findings.
    final origin = report.confirmedOrigin;
    if (origin != null) {
      report.findings.add(Finding(
        id: 'cloudflare:$domain:origin',
        title: 'Cloudflare origin IP exposed: ${origin.ip}',
        severity: Severity.high,
        fix: 'Lock the origin firewall to accept HTTP(S) only from Cloudflare IP ranges (or use Authenticated Origin Pulls / a cloudflared tunnel), then rotate the origin IP.',
        detail: 'Connecting to ${origin.ip} directly with Host: $domain returned the site (${origin.evidence}). '
            'This lets an attacker bypass the Cloudflare WAF, rate limiting and DDoS protection by hitting the origin directly. '
            'Source: ${origin.source}${origin.subdomain == null ? '' : ' (${origin.subdomain})'}.'
            '${origin.provider.isEmpty ? '' : ' Hosted on ${origin.provider} (${origin.providerKind.label}).'}',
        source: domain,
      ));
    }
    for (final c in report.candidates.where((c) => !c.confirmed)) {
      final where = c.subdomain ?? c.source;
      // Reachable, non-Cloudflare host that answered directly (but content did
      // not clearly match) - a strong lead worth manual checking.
      if (c.reach == Reachability.reachable) {
        final owner = c.provider.isEmpty ? '' : ' Owner: ${c.provider} (${c.providerKind.label})${c.providerEvidence.isEmpty ? '' : ' - ${c.providerEvidence}'}.';
        if (c.providerKind == IpOwnerKind.cdn) {
          // Another CDN/edge network - a front, not the origin. Low value.
          report.findings.add(Finding(
            id: 'cloudflare:$domain:edge:${c.ip}',
            title: 'CDN/edge host ${c.ip} - ${c.provider} ($where)',
            severity: Severity.low,
            fix: 'This address belongs to a CDN/edge provider, so it is another front rather than the protected origin. No action beyond noting that $where resolves to ${c.provider}.',
            detail: '${c.ip} answered a direct connection but is owned by ${c.provider}, a CDN/edge network, so it is not the true origin.$owner',
            source: domain,
          ));
        } else {
          report.findings.add(Finding(
            id: 'cloudflare:$domain:reachable:${c.ip}',
            title: 'Reachable non-Cloudflare host ${c.ip} ($where)',
            severity: Severity.medium,
            fix: 'Confirm whether this host is the protected site\'s origin. If so, firewall it to accept traffic only from Cloudflare ranges and rotate the IP.',
            detail: '${c.ip} accepted a direct TCP connection on port ${c.openPort} (${c.evidence}). '
                'It is outside Cloudflare\'s ranges and reached via $where, so it bypasses Cloudflare - a likely origin or related infrastructure.$owner',
            source: domain,
          ));
        }
      } else if (c.reach == Reachability.filtered) {
        // Dropped our packets → probably firewalled. Still reveals the IP.
        report.findings.add(Finding(
          id: 'cloudflare:$domain:filtered:${c.ip}',
          title: 'Possible origin ${c.ip} ($where) - connection filtered',
          severity: Severity.low,
          fix: 'If this IP is the origin, keep it firewalled, but note the DNS record still discloses it - move the record behind Cloudflare or to a dedicated IP.',
          detail: '${c.ip} (via $where) is a non-Cloudflare IP whose web ports did not answer - the connection was dropped, which usually means a firewall is blocking direct access (good), but the DNS record still leaks the address.',
          source: domain,
        ));
      } else if (c.subdomain != null) {
        // Port closed / no web service, but the record still leaks infra.
        report.findings.add(Finding(
          id: 'cloudflare:$domain:leak:${c.subdomain}',
          title: 'Non-proxied record ${c.subdomain} → ${c.ip}',
          severity: Severity.low,
          fix: 'If this host shares infrastructure with the protected site, proxy it through Cloudflare or move it to a separate IP so it cannot be used to locate the origin.',
          detail: '${c.subdomain} resolves to ${c.ip} (outside Cloudflare, ${c.reach.label}, source: ${c.source}). '
              'Attackers enumerate records like this to find the origin behind Cloudflare.',
          source: domain,
        ));
      }
    }
    if (report.behindCloudflare && origin == null && report.candidates.isEmpty) {
      report.findings.add(Finding(
        id: 'cloudflare:$domain:clean',
        title: '$domain is behind Cloudflare with no obvious origin leak',
        severity: Severity.info,
        fix: 'No action needed - keep DNS records proxied and the origin firewalled to Cloudflare ranges.',
        detail: 'No origin IP could be confirmed from DNS side-channels (${report.cfEvidence.isEmpty ? 'Cloudflare detected' : report.cfEvidence}).',
        source: domain,
      ));
    }

    return report;
  }
}
