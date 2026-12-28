import 'dart:convert';
import 'dart:io';

import 'models.dart';

/// One detection rule. A technology may have several rules; any match counts.
/// A rule inspects exactly one source (a response header value, a cookie name,
/// or the body) with a regex. If the regex has a capture group, group 1 is
/// taken as the version.
class FpRule {
  const FpRule(
    this.name,
    this.category, {
    this.header,
    this.pattern,
    this.cookie,
    this.body,
  });

  final String name;
  final String category; // WAF, CDN, Server, Language, CMS, Framework, Frontend
  final String? header;  // header name (lowercase) whose value is tested
  final String? pattern; // regex for the header value (group 1 = version)
  final String? cookie;  // cookie-name substring that signals this tech
  final String? body;    // regex tested against the page body (group 1 = version)
}

/// Curated signature set. Deliberately high-confidence markers only.
const fpRules = <FpRule>[
  // --- WAF / protection ---
  FpRule('Cloudflare', 'WAF', header: 'server', pattern: r'cloudflare'),
  FpRule('Cloudflare', 'WAF', header: 'cf-ray', pattern: r'.+'),
  FpRule('Cloudflare', 'WAF', cookie: '__cfduid'),
  FpRule('Cloudflare', 'WAF', cookie: 'cf_clearance'),
  FpRule('Akamai', 'WAF', header: 'server', pattern: r'AkamaiGHost'),
  FpRule('Akamai', 'WAF', header: 'x-akamai-transformed', pattern: r'.+'),
  FpRule('Sucuri', 'WAF', header: 'x-sucuri-id', pattern: r'.+'),
  FpRule('Sucuri', 'WAF', header: 'server', pattern: r'Sucuri'),
  FpRule('Imperva/Incapsula', 'WAF', header: 'x-iinfo', pattern: r'.+'),
  FpRule('Imperva/Incapsula', 'WAF', cookie: 'incap_ses'),
  FpRule('Imperva/Incapsula', 'WAF', cookie: 'visid_incap'),
  FpRule('AWS CloudFront', 'CDN', header: 'x-amz-cf-id', pattern: r'.+'),
  FpRule('AWS CloudFront', 'CDN', header: 'server', pattern: r'CloudFront'),
  FpRule('Fastly', 'CDN', header: 'x-served-by', pattern: r'cache-'),
  FpRule('Fastly', 'CDN', header: 'x-fastly-request-id', pattern: r'.+'),
  FpRule('F5 BIG-IP', 'WAF', cookie: 'BIGipServer'),
  FpRule('Barracuda', 'WAF', cookie: 'barra_counter_session'),
  FpRule('ModSecurity', 'WAF', header: 'server', pattern: r'mod_security|NOYB'),

  // --- Web server ---
  FpRule('nginx', 'Server', header: 'server', pattern: r'nginx(?:/([\d.]+))?'),
  FpRule('Apache', 'Server', header: 'server', pattern: r'Apache(?:/([\d.]+))?'),
  FpRule('Microsoft IIS', 'Server', header: 'server', pattern: r'Microsoft-IIS/([\d.]+)'),
  FpRule('LiteSpeed', 'Server', header: 'server', pattern: r'LiteSpeed'),
  FpRule('OpenResty', 'Server', header: 'server', pattern: r'openresty(?:/([\d.]+))?'),

  // --- Language / runtime ---
  FpRule('PHP', 'Language', header: 'x-powered-by', pattern: r'PHP/([\d.]+)'),
  FpRule('ASP.NET', 'Language', header: 'x-powered-by', pattern: r'ASP\.NET'),
  FpRule('ASP.NET', 'Language', header: 'x-aspnet-version', pattern: r'([\d.]+)'),
  FpRule('Express', 'Framework', header: 'x-powered-by', pattern: r'Express'),

  // --- CMS ---
  FpRule('WordPress', 'CMS', body: r'<meta name="generator" content="WordPress ?([\d.]+)?'),
  FpRule('WordPress', 'CMS', body: r'/wp-content/'),
  FpRule('WordPress', 'CMS', header: 'link', pattern: r'/wp-json/'),
  FpRule('Drupal', 'CMS', header: 'x-generator', pattern: r'Drupal ?([\d.]+)?'),
  FpRule('Drupal', 'CMS', body: r'Drupal.settings'),
  FpRule('Joomla', 'CMS', body: r'<meta name="generator" content="Joomla'),
  FpRule('Magento', 'CMS', body: r'Mage\.Cookies'),
  FpRule('Ghost', 'CMS', body: r'<meta name="generator" content="Ghost ?([\d.]+)?'),
  FpRule('Shopify', 'CMS', header: 'x-shopid', pattern: r'.+'),
  FpRule('Wix', 'CMS', header: 'x-wix-request-id', pattern: r'.+'),
  FpRule('Squarespace', 'CMS', header: 'server', pattern: r'Squarespace'),

  // --- App framework ---
  FpRule('Laravel', 'Framework', cookie: 'laravel_session'),
  FpRule('Laravel', 'Framework', cookie: 'XSRF-TOKEN'),
  FpRule('Django', 'Framework', cookie: 'csrftoken'),
  FpRule('Ruby on Rails', 'Framework', header: 'x-runtime', pattern: r'.+'),
  FpRule('Ruby on Rails', 'Framework', cookie: '_session_id'),
  FpRule('Next.js', 'Framework', header: 'x-powered-by', pattern: r'Next\.js'),
  FpRule('Next.js', 'Framework', body: r'/_next/static/'),
  FpRule('Nuxt.js', 'Framework', body: r'__NUXT__'),

  // --- Frontend ---
  FpRule('Angular', 'Frontend', body: r'ng-version="([\d.]+)"'),
  FpRule('Vue.js', 'Frontend', body: r'data-v-[0-9a-f]{8}'),
  FpRule('React', 'Frontend', body: r'data-reactroot'),
  FpRule('Bootstrap', 'Frontend', body: r'bootstrap(?:\.min)?\.css\??[^"]*?v?([\d.]+)?'),
  FpRule('jQuery', 'Frontend', body: r'jquery[.-]([\d.]+)(?:\.min)?\.js'),
];

class FpResult {
  FpResult(this.name, this.category, this.version, this.evidence);
  final String name;
  final String category;
  final String version; // '' when unknown
  final String evidence;
}

class _Page {
  _Page(this.status, this.headers, this.cookies, this.body);
  final int status;
  final Map<String, String> headers; // lowercase name -> joined value
  final List<String> cookies;        // cookie names
  final String body;
}

class TechFingerprint {
  /// Normalize a user-entered host/URL to an absolute http(s) URL.
  static String normalize(String input) {
    var s = input.trim();
    if (!s.startsWith('http://') && !s.startsWith('https://')) s = 'https://$s';
    return s;
  }

  static Future<_Page?> _get(String url) async {
    final client = HttpClient()
      ..connectionTimeout = const Duration(seconds: 10)
      ..badCertificateCallback = (_, _, _) => true;
    try {
      final req = await client.getUrl(Uri.parse(url)).timeout(const Duration(seconds: 12));
      req.headers.set(HttpHeaders.userAgentHeader, 'Mozilla/5.0 (Obsidian audit)');
      req.followRedirects = true;
      req.maxRedirects = 5;
      final resp = await req.close().timeout(const Duration(seconds: 15));
      final headers = <String, String>{};
      resp.headers.forEach((k, v) => headers[k.toLowerCase()] = v.join(', '));
      final cookies = resp.cookies.map((c) => c.name).toList();
      final bytes = <int>[];
      await for (final chunk in resp) {
        bytes.addAll(chunk);
        if (bytes.length > 400000) break; // cap body
      }
      return _Page(resp.statusCode, headers, cookies, utf8.decode(bytes, allowMalformed: true));
    } catch (_) {
      return null;
    } finally {
      client.close(force: true);
    }
  }

  /// Evaluate the rule set against a fetched page. Pure - unit-tested directly.
  static List<FpResult> evaluate({
    required Map<String, String> headers,
    required List<String> cookies,
    required String body,
  }) {
    // name -> best result (prefer one that carries a version).
    final best = <String, FpResult>{};
    void record(FpRule r, String version, String evidence) {
      final existing = best[r.name];
      if (existing == null || (existing.version.isEmpty && version.isNotEmpty)) {
        best[r.name] = FpResult(r.name, r.category, version, evidence);
      }
    }

    for (final r in fpRules) {
      if (r.cookie != null) {
        final low = r.cookie!.toLowerCase();
        final hit = cookies.where((c) => c.toLowerCase().contains(low)).firstOrNull;
        if (hit != null) record(r, '', 'cookie "$hit"');
        continue;
      }
      if (r.header != null && r.pattern != null) {
        final val = headers[r.header!];
        if (val == null) continue;
        final m = RegExp(r.pattern!, caseSensitive: false).firstMatch(val);
        if (m != null) {
          final ver = (m.groupCount >= 1 ? m.group(1) : null) ?? '';
          record(r, ver, '${r.header}: ${val.length > 60 ? '${val.substring(0, 60)}…' : val}');
        }
        continue;
      }
      if (r.body != null) {
        final m = RegExp(r.body!, caseSensitive: false, dotAll: true).firstMatch(body);
        if (m != null) {
          final ver = (m.groupCount >= 1 ? m.group(1) : null) ?? '';
          record(r, ver, 'body pattern');
        }
      }
    }

    final out = best.values.toList();
    // Group order: WAF/CDN first (most operationally relevant), then the stack.
    const order = ['WAF', 'CDN', 'Server', 'Language', 'CMS', 'Framework', 'Frontend'];
    out.sort((a, b) {
      final ai = order.indexOf(a.category), bi = order.indexOf(b.category);
      return ai != bi ? ai.compareTo(bi) : a.name.compareTo(b.name);
    });
    return out;
  }

  /// Fetch [input] and fingerprint it. Returns (results, statusNote).
  static Future<(List<FpResult>, String)> run(String input) async {
    final url = normalize(input);
    final page = await _get(url);
    if (page == null) {
      // Retry over http if https failed.
      final alt = url.startsWith('https://') ? 'http://${url.substring(8)}' : null;
      final p2 = alt == null ? null : await _get(alt);
      if (p2 == null) return (<FpResult>[], 'Could not connect to $input');
      return (evaluate(headers: p2.headers, cookies: p2.cookies, body: p2.body), 'HTTP ${p2.status} (http)');
    }
    return (
      evaluate(headers: page.headers, cookies: page.cookies, body: page.body),
      'HTTP ${page.status}',
    );
  }

  /// Full run: passive fingerprint + active WAF probe + security-header grade
  /// + leaked banners. This is what the UI uses.
  static Future<FpReport> runFull(String input, {void Function(String)? progress}) async {
    final url = normalize(input);
    final report = FpReport(
        url.replaceFirst(RegExp(r'^https?://'), '').split('/').first);

    progress?.call('Fetching $url…');
    var page = await _get(url);
    var base = url;
    if (page == null && url.startsWith('https://')) {
      base = 'http://${url.substring(8)}';
      progress?.call('HTTPS failed - trying $base…');
      page = await _get(base);
    }
    if (page == null) {
      report.note = 'Could not connect to $input';
      return report;
    }
    report
      ..reachable = true
      ..status = page.status
      ..results = evaluate(headers: page.headers, cookies: page.cookies, body: page.body)
      ..security = securityHeaders(page.headers)
      ..banners = banners(page.headers)
      ..note = 'HTTP ${page.status}';

    // Active WAF probe: a clearly malicious-looking request. A WAF blocks it
    // even when it strips its own identifying headers.
    progress?.call('Probing for a WAF…');
    final origin = Uri.parse(base);
    final probeUrl = '${origin.scheme}://${origin.host}'
        '/?__obx=%3Cscript%3Ealert(1)%3C%2Fscript%3E%20UNION%20SELECT%201,2,3--%20AND%201=1';
    final probe = await _get(probeUrl);
    if (probe != null) {
      report.wafActive = wafBlocked(page.status, probe.status, probe.body);
      report.wafNote = report.wafActive
          ? 'malicious probe blocked (HTTP ${probe.status})'
          : 'probe not blocked (HTTP ${probe.status})';
      // If headers never named a WAF but the probe was blocked, record a generic one.
      if (report.wafActive && report.wafCdn.where((r) => r.category == 'WAF').isEmpty) {
        report.results.insert(0, FpResult('WAF (unidentified)', 'WAF', '', 'active probe blocked'));
      }
    }
    return report;
  }

  /// Security response headers we grade for presence.
  static const _secHeaders = [
    ('strict-transport-security', 'HSTS'),
    ('content-security-policy', 'Content-Security-Policy'),
    ('x-frame-options', 'X-Frame-Options'),
    ('x-content-type-options', 'X-Content-Type-Options'),
    ('referrer-policy', 'Referrer-Policy'),
    ('permissions-policy', 'Permissions-Policy'),
  ];

  /// (friendly name, present, value) for each graded security header.
  static List<(String, bool, String)> securityHeaders(Map<String, String> headers) => [
        for (final (key, name) in _secHeaders)
          (name, headers.containsKey(key), headers[key] ?? ''),
      ];

  /// Interesting banner headers that leak server/stack identity.
  static Map<String, String> banners(Map<String, String> headers) {
    const keys = ['server', 'x-powered-by', 'via', 'x-cache', 'x-aspnet-version', 'x-generator', 'x-amz-cf-pop', 'x-served-by'];
    return {for (final k in keys) if (headers[k] != null && headers[k]!.isNotEmpty) k: headers[k]!};
  }

  static const _blockPhrases = [
    'access denied', 'request blocked', 'web application firewall', 'attention required',
    'blocked by', 'request rejected', 'not acceptable', 'malicious', 'threat detected',
    'mod_security', 'mod security', 'incident id', 'this request has been blocked',
    'your request was blocked', 'security policy', 'forbidden request',
  ];
  static const _blockStatuses = [403, 406, 418, 419, 429, 451, 501, 503];

  /// Decide if a suspicious probe was blocked by a WAF. Pure - unit-tested.
  /// A block = baseline was OK, but the probe got a WAF-ish status or a block
  /// page in its body. A plain 404 is NOT treated as a block.
  static bool wafBlocked(int baseStatus, int probeStatus, String probeBody) {
    if (baseStatus >= 400) return false; // baseline itself failed - inconclusive
    if (_blockStatuses.contains(probeStatus)) return true;
    final low = probeBody.toLowerCase();
    return _blockPhrases.any(low.contains);
  }

  /// Build an Info finding summarizing the detected stack.
  static Finding? finding(String target, List<FpResult> results) {
    if (results.isEmpty) return null;
    final waf = results.where((r) => r.category == 'WAF' || r.category == 'CDN').map((r) => r.name).toList();
    final stack = results
        .where((r) => r.category != 'WAF' && r.category != 'CDN')
        .map((r) => r.version.isEmpty ? r.name : '${r.name} ${r.version}')
        .toList();
    return Finding(
      id: 'fingerprint:$target',
      title: 'Technology fingerprint: $target',
      severity: Severity.info,
      fix: 'Suppress version banners (Server, X-Powered-By, generator meta) and keep every '
          'identified component patched. A clear fingerprint lets an attacker map known CVEs to this host.',
      detail: [
        if (waf.isNotEmpty) 'WAF/CDN: ${waf.join(', ')}',
        if (stack.isNotEmpty) 'Stack: ${stack.join(', ')}',
      ].join('\n'),
      source: target,
    );
  }
}

/// Full fingerprint report: detected stack + active-WAF verdict + a security
/// header grade + leaked banners.
class FpReport {
  FpReport(this.target);
  final String target;
  List<FpResult> results = [];
  bool reachable = false;
  int status = 0;
  bool wafActive = false;          // a suspicious probe was blocked
  String wafNote = '';             // e.g. 'probe → HTTP 403'
  List<(String, bool, String)> security = [];
  Map<String, String> banners = {};
  String note = '';

  List<FpResult> get wafCdn => results.where((r) => r.category == 'WAF' || r.category == 'CDN').toList();
  List<FpResult> get stack => results.where((r) => r.category != 'WAF' && r.category != 'CDN').toList();
  int get missingSecurity => security.where((s) => !s.$2).length;
}

extension<E> on Iterable<E> {
  E? get firstOrNull {
    final it = iterator;
    return it.moveNext() ? it.current : null;
  }
}
