import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'pentest_tools.dart';

/// theHarvester-style OSINT for a single authorized domain, implemented
/// phone-native with no third-party scraping:
///
///  * [EmailHarvest] crawls the target's OWN website (bounded, same-domain)
///    and extracts e-mail addresses + a guessed address pattern.
///  * [Dig] is a dig(1)-style DNS client (A/AAAA/MX/NS/TXT/CNAME/SOA/ANY,
///    reverse -x, custom @resolver, +trace, +short) built on [DnsClient].
///
/// Authorized reconnaissance only.

// ===========================================================================
// E-mail harvesting (authorized site crawl)
// ===========================================================================
class HarvestedEmail {
  HarvestedEmail(this.address);
  final String address;
  final Set<String> sources = {}; // page URLs it was seen on
}

class EmailHarvestResult {
  EmailHarvestResult({
    required this.onDomain,
    required this.offDomain,
    required this.pattern,
    required this.pagesCrawled,
    required this.pages,
    required this.mx,
    required this.spf,
    required this.dmarc,
    required this.note,
  });

  final List<HarvestedEmail> onDomain; // emails @ the target domain
  final List<HarvestedEmail> offDomain; // other emails seen on the site
  final String pattern; // e.g. "first.last@" (inferred) or ''
  final int pagesCrawled;
  final List<String> pages;
  final List<String> mx; // mail exchangers
  final String spf; // SPF record (from TXT) or ''
  final String dmarc; // DMARC record or ''
  final String note;

  int get total => onDomain.length + offDomain.length;
}

class EmailHarvest {
  EmailHarvest._();

  static final _emailRe = RegExp(
      r'[A-Za-z0-9._%+\-]+@[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?)+');
  static final _hrefRe = RegExp(r'''href\s*=\s*["']([^"'#]+)["']''', caseSensitive: false);
  // Local-parts / TLDs that are almost always noise, not real mailboxes.
  static const _junkTlds = {'png', 'jpg', 'jpeg', 'gif', 'svg', 'webp', 'css', 'js', 'ico'};
  static const _junkLocal = {'you', 'your', 'email', 'name', 'user', 'username', 'example'};

  /// Crawl [domainOrUrl]'s own site and harvest e-mail addresses.
  static Future<EmailHarvestResult> run(
    String domainOrUrl, {
    int maxPages = 20,
    void Function(int pages, int found)? onProgress,
    bool Function()? isCancelled,
  }) async {
    final host = _host(domainOrUrl);
    final emails = <String, HarvestedEmail>{};

    final client = HttpClient()
      ..connectionTimeout = const Duration(seconds: 8)
      ..userAgent = 'Mozilla/5.0 (compatible; ObsidianAudit/1.0)'
      ..maxConnectionsPerHost = 6;

    final visited = <String>{};
    final queue = <String>['https://$host', 'https://$host/', 'https://www.$host'];
    var note = '';

    try {
      while (queue.isNotEmpty && visited.length < maxPages) {
        if (isCancelled?.call() ?? false) { note = 'Stopped.'; break; }
        final url = queue.removeAt(0);
        final norm = _stripFragment(url);
        if (visited.contains(norm)) continue;
        visited.add(norm);
        onProgress?.call(visited.length, emails.length);

        final page = await _fetch(client, norm);
        if (page == null) continue;

        // Harvest e-mails from this page.
        for (final m in _emailRe.allMatches(page)) {
          final addr = _clean(m.group(0)!);
          if (addr == null) continue;
          emails.putIfAbsent(addr, () => HarvestedEmail(addr)).sources.add(norm);
        }
        // mailto: links carry addresses even when text is obfuscated.
        for (final h in _hrefRe.allMatches(page)) {
          final href = h.group(1)!;
          if (href.toLowerCase().startsWith('mailto:')) {
            final raw = Uri.decodeFull(href.substring(7).split('?').first);
            final addr = _clean(raw);
            if (addr != null) emails.putIfAbsent(addr, () => HarvestedEmail(addr)).sources.add(norm);
          }
        }
        // Enqueue same-site links.
        for (final h in _hrefRe.allMatches(page)) {
          final next = _resolveLink(norm, h.group(1)!, host);
          if (next != null && !visited.contains(next) && !queue.contains(next)) {
            queue.add(next);
          }
        }
      }
    } on SocketException catch (e) {
      if (visited.isEmpty) note = 'Could not reach the site: ${e.message}';
    } catch (e) {
      if (visited.isEmpty) note = 'Crawl failed: $e';
    } finally {
      client.close(force: true);
    }

    // Split on/off the target registrable domain.
    final onDom = <HarvestedEmail>[];
    final offDom = <HarvestedEmail>[];
    for (final e in emails.values) {
      final dom = e.address.split('@').last.toLowerCase();
      (dom == host || dom.endsWith('.$host') || host.endsWith('.$dom') ? onDom : offDom).add(e);
    }
    onDom.sort((a, b) => a.address.compareTo(b.address));
    offDom.sort((a, b) => a.address.compareTo(b.address));

    // Infra: MX + SPF + DMARC via DNS (quick, independent of the crawl).
    final (mx, spf, dmarc) = await _mailInfra(host);

    if (note.isEmpty && emails.isEmpty) {
      note = 'No e-mail addresses found on ${visited.length} page(s). '
          'The site may publish none publicly, or use a contact form.';
    }

    return EmailHarvestResult(
      onDomain: onDom,
      offDomain: offDom,
      pattern: _pattern(onDom, host),
      pagesCrawled: visited.length,
      pages: visited.toList(),
      mx: mx,
      spf: spf,
      dmarc: dmarc,
      note: note,
    );
  }

  static Future<String?> _fetch(HttpClient client, String url) async {
    try {
      final req = await client.getUrl(Uri.parse(url)).timeout(const Duration(seconds: 10));
      req.followRedirects = true;
      req.maxRedirects = 5;
      req.headers.set(HttpHeaders.acceptHeader, 'text/html,application/xhtml+xml');
      final resp = await req.close().timeout(const Duration(seconds: 12));
      final ct = resp.headers.contentType?.mimeType ?? '';
      if (resp.statusCode >= 400) return null;
      if (ct.isNotEmpty && !ct.contains('html') && !ct.contains('xml') && !ct.contains('text')) {
        return null;
      }
      // Cap body to ~600 KB to stay light on a phone.
      final bytes = <int>[];
      await for (final chunk in resp) {
        bytes.addAll(chunk);
        if (bytes.length > 600 * 1024) break;
      }
      return utf8.decode(bytes, allowMalformed: true);
    } catch (_) {
      return null;
    }
  }

  static String? _clean(String raw) {
    final a = raw.trim().toLowerCase();
    if (!a.contains('@')) return null;
    final parts = a.split('@');
    if (parts.length != 2) return null;
    final local = parts[0];
    final domain = parts[1];
    if (local.isEmpty || domain.isEmpty || !domain.contains('.')) return null;
    final tld = domain.split('.').last;
    if (_junkTlds.contains(tld) || tld.length < 2) return null;
    if (_junkLocal.contains(local)) return null;
    // Guard against asset artifacts like "logo@2x.png" the regex might clip.
    if (RegExp(r'^\d+x$').hasMatch(local)) return null;
    return a;
  }

  static String? _resolveLink(String base, String href, String host) {
    final h = href.trim();
    final lower = h.toLowerCase();
    if (lower.startsWith('mailto:') || lower.startsWith('tel:') ||
        lower.startsWith('javascript:') || lower.startsWith('data:')) {
      return null;
    }
    Uri? u;
    try {
      u = Uri.parse(base).resolve(h);
    } catch (_) {
      return null;
    }
    if (u.scheme != 'http' && u.scheme != 'https') return null;
    final uh = u.host.toLowerCase();
    if (!(uh == host || uh == 'www.$host' || uh.endsWith('.$host'))) return null;
    // Skip obvious binary/asset paths.
    final path = u.path.toLowerCase();
    if (RegExp(r'\.(png|jpe?g|gif|svg|webp|css|js|ico|pdf|zip|mp4|woff2?)$').hasMatch(path)) {
      return null;
    }
    return _stripFragment(u.toString());
  }

  static String _stripFragment(String url) {
    final i = url.indexOf('#');
    return i < 0 ? url : url.substring(0, i);
  }

  static String _host(String input) {
    var s = input.trim();
    if (!s.contains('://')) s = 'https://$s';
    final h = Uri.parse(s).host.toLowerCase();
    return h.startsWith('www.') ? h.substring(4) : h;
  }

  /// Guess the corporate e-mail pattern from the harvested on-domain locals.
  static String _pattern(List<HarvestedEmail> onDom, String host) {
    final locals = onDom.map((e) => e.address.split('@').first).toList();
    if (locals.length < 2) return '';
    int firstDotLast = 0, flast = 0, first = 0;
    for (final l in locals) {
      if (RegExp(r'^[a-z]+\.[a-z]+$').hasMatch(l)) { firstDotLast++; }
      else if (RegExp(r'^[a-z][a-z]+$').hasMatch(l) && l.length <= 12) { first++; }
      else if (RegExp(r'^[a-z][a-z]+$').hasMatch(l)) { flast++; }
    }
    final best = {
      'first.last@$host': firstDotLast,
      'flast@$host': flast,
      'first@$host': first,
    };
    final top = best.entries.reduce((a, b) => a.value >= b.value ? a : b);
    return top.value == 0 ? '' : '${top.key}  (inferred from ${locals.length} addresses)';
  }

  static Future<(List<String>, String, String)> _mailInfra(String host) async {
    final mx = <String>[];
    var spf = '';
    var dmarc = '';
    try {
      final c = DnsClient(InternetAddress('1.1.1.1'));
      for (final r in await c.query(host, 'MX')) {
        mx.add(r.value);
      }
      for (final r in await c.query(host, 'TXT')) {
        if (r.value.toLowerCase().contains('v=spf1')) spf = r.value;
      }
      for (final r in await c.query('_dmarc.$host', 'TXT')) {
        if (r.value.toLowerCase().contains('v=dmarc1')) dmarc = r.value;
      }
    } catch (_) {}
    return (mx, spf, dmarc);
  }
}

// ===========================================================================
// dig-style DNS client
// ===========================================================================
enum DigType {
  a('A', 'IPv4 address (A) record'),
  aaaa('AAAA', 'IPv6 address (AAAA) record'),
  mx('MX', 'Mail servers (MX) for the domain'),
  ns('NS', 'Authoritative name servers (NS)'),
  txt('TXT', 'TXT records — SPF, DMARC, domain verification'),
  cname('CNAME', 'Canonical name (CNAME) alias'),
  soa('SOA', 'Start of authority (SOA) record'),
  any('ANY', 'All records (many servers refuse this — RFC 8482)'),
  ptr('PTR', 'Reverse lookup: IP → host name  (dig -x)'),
  axfr('AXFR', 'Zone transfer — dump the ENTIRE zone (only a misconfigured server allows it)');

  const DigType(this.code, this.desc);
  final String code;
  final String desc;
}

class DigResult {
  DigResult({
    required this.command,
    required this.records,
    required this.ms,
    required this.note,
    required this.trace,
    this.axfrVulnerableNs,
  });
  final String command;
  final List<DnsRecord> records;
  final int ms;
  final String note;
  final List<String> trace; // populated when +trace / AXFR shows per-step lines
  /// Name server that allowed a full zone transfer (AXFR), if any — the UI
  /// records this as a High finding.
  final String? axfrVulnerableNs;
}

class Dig {
  Dig._();

  /// One of the IPv4 root servers (a.root-servers.net) — the fixed entry point
  /// for an iterative +trace, exactly as dig uses the root hints.
  static const _rootServer = '198.41.0.4';

  static Future<DigResult> run(
    String target, {
    required DigType type,
    String resolver = '1.1.1.1',
    bool reverse = false,
    bool trace = false,
    String axfrServer = '', // AXFR only: a specific @server (IP or hostname); blank = all NS
  }) async {
    final sw = Stopwatch()..start();
    final t = target.trim();

    // Reverse lookup (-x): turn the IP into its .arpa name and force PTR.
    String queryName = t;
    DigType qType = type;
    if (reverse) {
      final arpa = _reverseName(t);
      if (arpa == null) {
        return DigResult(command: 'dig -x $t', records: const [], ms: 0,
            note: 'Enter a valid IP address for a reverse (-x) lookup.', trace: const []);
      }
      queryName = arpa;
      qType = DigType.ptr;
    }

    final cmd = _command(t, type, resolver: resolver, reverse: reverse, trace: trace, axfrServer: axfrServer.trim());

    try {
      // Zone transfer (AXFR): either against a specific @server, or by
      // discovering the domain's NS set and trying each over TCP.
      if (type == DigType.axfr && !reverse) {
        final r = await _axfr(t, resolver, server: axfrServer.trim());
        return DigResult(command: cmd, records: r.$1, ms: sw.elapsedMilliseconds,
            note: r.$2, trace: r.$3, axfrVulnerableNs: r.$4);
      }
      if (trace && !reverse) {
        final r = await _trace(queryName, qType);
        return DigResult(command: cmd, records: r.$1, ms: sw.elapsedMilliseconds,
            note: r.$2.isEmpty ? '' : r.$2, trace: r.$3);
      }
      final client = DnsClient(InternetAddress(resolver));
      final records = await client.query(queryName, qType.code);
      return DigResult(
        command: cmd,
        records: records,
        ms: sw.elapsedMilliseconds,
        note: records.isEmpty ? 'No ${qType.code} records returned.' : '',
        trace: const [],
      );
    } on FormatException catch (e) {
      return DigResult(command: cmd, records: const [], ms: sw.elapsedMilliseconds, note: e.message, trace: const []);
    } catch (e) {
      return DigResult(command: cmd, records: const [], ms: sw.elapsedMilliseconds, note: 'Query failed: $e', trace: const []);
    }
  }

  static String _command(String target, DigType type,
      {required String resolver, required bool reverse, required bool trace, String axfrServer = ''}) {
    final at = (resolver.isNotEmpty && resolver != '1.1.1.1') ? '@$resolver ' : '';
    if (reverse) return 'dig $at-x $target${trace ? ' +trace' : ''}';
    if (type == DigType.axfr) {
      return 'dig axfr ${axfrServer.isNotEmpty ? '@$axfrServer ' : ''}$target'
          '${axfrServer.isEmpty ? '   # tries every NS' : ''}';
    }
    return 'dig $at$target ${type.code}${trace ? ' +trace' : ''}';
  }

  /// Attempt a DNS zone transfer (AXFR). Two approaches:
  ///   • [server] given  — transfer straight from that name server (IP, or a
  ///     hostname resolved via [resolver]). This is `dig axfr @server domain`;
  ///     use an IP when the server's name is not publicly resolvable.
  ///   • [server] blank  — discover the domain's NS set via [resolver] and try
  ///     each one in turn.
  /// A server that returns the whole zone is misconfigured — a High-severity
  /// leak of every host in the organization's DNS.
  /// Returns (records, note, perStepLines, vulnerableServerName?).
  static Future<(List<DnsRecord>, String, List<String>, String?)> _axfr(
      String domain, String resolver, {String server = ''}) async {
    final lines = <String>[];
    final client = DnsClient(InternetAddress(resolver));

    // One transfer attempt; returns a success tuple, or null to keep trying.
    Future<(List<DnsRecord>, String, String?)?> attempt(String label, String ip) async {
      try {
        final xfer = await DnsClient(InternetAddress(ip))
            .zoneTransfer(domain, timeout: const Duration(seconds: 8));
        if (xfer.length > 1) {
          lines.add('$label ($ip) → TRANSFER ALLOWED — ${xfer.length} records');
          return (
            xfer,
            'VULNERABLE: $label allowed a full zone transfer (${xfer.length} records). '
                'The entire DNS zone is exposed.',
            label,
          );
        }
        lines.add('$label ($ip) → refused (good)');
      } catch (_) {
        lines.add('$label ($ip) → refused / no transfer');
      }
      return null;
    }

    // Approach 1: a specific @server.
    if (server.isNotEmpty) {
      var ip = server;
      if (InternetAddress.tryParse(server) == null) {
        List<DnsRecord> a;
        try { a = await client.query(server, 'A'); }
        catch (e) { return (<DnsRecord>[], 'Could not resolve name server "$server": $e', lines, null); }
        if (a.isEmpty) {
          return (<DnsRecord>[], 'Could not resolve "$server". Enter the name server\'s IP address if its name does not resolve.', lines, null);
        }
        ip = a.first.value;
      }
      final res = await attempt(server, ip);
      if (res != null) return (res.$1, res.$2, lines, res.$3);
      return (<DnsRecord>[], '$server refused the zone transfer (or is not authoritative).', lines, null);
    }

    // Approach 2: discover every NS, try each.
    List<DnsRecord> ns;
    try { ns = await client.query(domain, 'NS'); }
    catch (e) { return (<DnsRecord>[], 'Could not look up name servers: $e', lines, null); }
    final nsNames = ns
        .where((r) => r.type == 'NS')
        .map((r) => r.value.replaceAll(RegExp(r'\.$'), '').split(' ').last)
        .toSet()
        .toList();
    if (nsNames.isEmpty) {
      return (<DnsRecord>[],
          'No NS records found via $resolver. Set a specific name server (its hostname or IP) '
              'to transfer from directly.', lines, null);
    }
    for (final nsName in nsNames) {
      List<DnsRecord> a;
      try { a = await client.query(nsName, 'A'); }
      catch (_) { lines.add('$nsName → could not resolve'); continue; }
      if (a.isEmpty) { lines.add('$nsName → could not resolve'); continue; }
      final res = await attempt(nsName, a.first.value);
      if (res != null) return (res.$1, res.$2, lines, res.$3);
    }
    return (<DnsRecord>[], 'No name server allowed a zone transfer (good).', lines, null);
  }

  static String? _reverseName(String ip) {
    final addr = InternetAddress.tryParse(ip);
    if (addr == null) return null;
    final bytes = addr.rawAddress;
    if (addr.type == InternetAddressType.IPv4) {
      return '${bytes.reversed.join('.')}.in-addr.arpa';
    }
    // IPv6: reverse the 32 nibbles, ip6.arpa.
    final nibbles = <String>[];
    for (final b in bytes) {
      nibbles.add((b & 0x0f).toRadixString(16));
      nibbles.add((b >> 4).toRadixString(16));
    }
    return '${nibbles.reversed.join('.')}.ip6.arpa';
  }

  /// Simplified iterative resolution from the root, following NS referrals.
  /// Returns (answers, note, hopLines). Best-effort: some mobile networks
  /// block UDP/53 to anything but their own resolver, in which case it stalls.
  static Future<(List<DnsRecord>, String, List<String>)> _trace(String name, DigType type) async {
    final hops = <String>[];
    var serverIp = _rootServer;
    var serverLabel = 'a.root-servers.net ($_rootServer)';
    for (var depth = 0; depth < 12; depth++) {
      final client = DnsClient(InternetAddress(serverIp));
      List<DnsRecord> resp;
      try {
        resp = await client.query(name, type.code, timeout: const Duration(seconds: 5));
      } catch (e) {
        hops.add('→ $serverLabel : query failed');
        return (<DnsRecord>[], 'Trace stopped at $serverLabel.', hops);
      }
      if (resp.isEmpty) {
        hops.add('→ $serverLabel : no response (network may block UDP/53 to non-resolver IPs)');
        return (<DnsRecord>[], 'Trace stalled — your network likely blocks direct DNS to $serverLabel.', hops);
      }
      // Did we get the answer we asked for (or a CNAME chain)?
      final answers = resp.where((r) => r.type == type.code || r.type == 'CNAME').toList();
      if (answers.isNotEmpty) {
        hops.add('→ $serverLabel : answer');
        return (answers, '', hops);
      }
      // Otherwise follow an NS referral.
      final nsNames = resp.where((r) => r.type == 'NS').map((r) => r.value).toList();
      if (nsNames.isEmpty) {
        hops.add('→ $serverLabel : no answer, no referral');
        return (resp, 'No delegation found.', hops);
      }
      hops.add('→ $serverLabel : referral to ${nsNames.first}');
      // Resolve the next NS to an IP using the public resolver.
      final pub = DnsClient(InternetAddress('1.1.1.1'));
      String? nextIp;
      for (final ns in nsNames) {
        final a = await pub.query(ns, 'A');
        if (a.isNotEmpty) { nextIp = a.first.value; serverLabel = '$ns ($nextIp)'; break; }
      }
      if (nextIp == null) {
        return (<DnsRecord>[], 'Could not resolve the next name server.', hops);
      }
      serverIp = nextIp;
    }
    return (<DnsRecord>[], 'Trace exceeded the hop limit.', hops);
  }
}
