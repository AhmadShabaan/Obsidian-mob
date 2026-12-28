import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'models.dart';
import 'rules.dart';

/// A product + version seen in a banner or header, e.g. "OpenSSH_7.4p1".
class VersionHit {
  const VersionHit(this.product, this.version, this.port, this.source);
  final String product, version, source;
  final int port;

  /// Numeric part only ("7.4p1" -> "7.4"), used for NVD matching.
  String get base => RegExp(r'^\d+(?:\.\d+)*').firstMatch(version)?.group(0) ?? version;
  String get key => '${product.toLowerCase()} ${version.toLowerCase()}';

  Map<String, dynamic> toJson() => {'product': product, 'version': version, 'port': port, 'source': source};
  static VersionHit fromJson(Map<String, dynamic> j) =>
      VersionHit(j['product'] as String, j['version'] as String, (j['port'] as num).toInt(), j['source'] as String? ?? '');
}

class CveInfo {
  CveInfo({
    required this.id,
    required this.score,
    required this.severity,
    required this.summary,
    required this.exploitRefs,
    required this.kev,
    this.kevAdded = '',
    this.epss,
    this.affected = '',
    this.fixedIn = '',
  });
  final String id, severity, summary, kevAdded;
  /// Versions NVD lists as affected by this CVE, and the first fixed one.
  final String affected, fixedIn;
  String get versionNote => [
    if (affected.isNotEmpty) 'Affects $affected',
    if (fixedIn.isNotEmpty) 'fixed in $fixedIn',
  ].join(' · ');
  final double score;
  final List<String> exploitRefs;
  final bool kev;
  double? epss;

  String get url => 'https://nvd.nist.gov/vuln/detail/$id';
  List<String> get exploitDbIds => [
    for (final u in exploitRefs)
      if (RegExp(r'exploit-db\.com/exploits/(\d+)').firstMatch(u) case final m?) 'EDB-${m.group(1)}',
  ];

  Map<String, dynamic> toJson() => {
    'id': id, 'score': score, 'severity': severity, 'summary': summary, 'exploitRefs': exploitRefs,
    'kev': kev, 'kevAdded': kevAdded, 'epss': epss, 'affected': affected, 'fixedIn': fixedIn,
  };
  static CveInfo fromJson(Map<String, dynamic> j) => CveInfo(
    id: j['id'] as String,
    score: (j['score'] as num?)?.toDouble() ?? 0,
    severity: j['severity'] as String? ?? '',
    summary: j['summary'] as String? ?? '',
    exploitRefs: [for (final e in (j['exploitRefs'] as List? ?? const [])) '$e'],
    kev: j['kev'] == true,
    kevAdded: j['kevAdded'] as String? ?? '',
    epss: (j['epss'] as num?)?.toDouble(),
    affected: j['affected'] as String? ?? '',
    fixedIn: j['fixedIn'] as String? ?? '',
  );
}

/// Live lookup result for one product/version. Stored with the scan record
/// as a dated snapshot; the intelligence itself is always fetched online.
class VulnReport {
  VulnReport({
    required this.hit,
    required this.cpe,
    required this.totalCves,
    required this.cves,
    required this.kevCount,
    required this.exploitCount,
    required this.maxScore,
    required this.fixedIn,
    required this.checkedAt,
    this.error,
  });
  final VersionHit hit;
  final String cpe, fixedIn;
  final int totalCves, kevCount, exploitCount;
  final double maxScore;
  final List<CveInfo> cves;
  final DateTime checkedAt;
  final String? error;

  Severity get severity => error != null || totalCves == 0
      ? Severity.info
      : kevCount > 0
          ? Severity.critical
          : (exploitCount > 0 || maxScore >= 9)
              ? Severity.high
              : maxScore >= 4
                  ? Severity.medium
                  : Severity.low;

  String get headline => error != null
      ? '${hit.product} ${hit.version}: lookup failed ($error)'
      : totalCves == 0
          ? '${hit.product} ${hit.version}: no known CVEs in NVD'
          : '${hit.product} ${hit.version}: $totalCves known CVEs'
              '${kevCount > 0 ? ', $kevCount exploited in the wild' : ''}'
              '${exploitCount > 0 ? ', $exploitCount with public exploits' : ''}';

  String get advice => fixedIn.isNotEmpty
      ? 'Update ${hit.product} to $fixedIn or later (the newest supported release is best).'
      : 'Update ${hit.product} to the newest supported release from the vendor.';

  Map<String, dynamic> toJson() => {
    'hit': hit.toJson(), 'cpe': cpe, 'totalCves': totalCves, 'cves': [for (final c in cves) c.toJson()],
    'kevCount': kevCount, 'exploitCount': exploitCount, 'maxScore': maxScore, 'fixedIn': fixedIn,
    'checkedAt': checkedAt.toIso8601String(), 'error': error,
  };
  static VulnReport fromJson(Map<String, dynamic> j) => VulnReport(
    hit: VersionHit.fromJson(Map<String, dynamic>.from(j['hit'] as Map)),
    cpe: j['cpe'] as String? ?? '',
    totalCves: (j['totalCves'] as num?)?.toInt() ?? 0,
    cves: [for (final c in (j['cves'] as List? ?? const [])) CveInfo.fromJson(Map<String, dynamic>.from(c as Map))],
    kevCount: (j['kevCount'] as num?)?.toInt() ?? 0,
    exploitCount: (j['exploitCount'] as num?)?.toInt() ?? 0,
    maxScore: (j['maxScore'] as num?)?.toDouble() ?? 0,
    fixedIn: j['fixedIn'] as String? ?? '',
    checkedAt: DateTime.tryParse('${j['checkedAt']}') ?? DateTime.now(),
    error: j['error'] as String?,
  );

  /// The alert shown in Findings: tells the user to update the service.
  Finding toFinding(String target) => Finding(
    id: 'vuln:$target:${hit.port}:${hit.key}',
    title: 'Update ${hit.product} ${hit.version}: '
        '${kevCount > 0 ? '$kevCount CVE(s) exploited in the wild' : '$totalCves known CVE(s)'} (${hit.port}/tcp)',
    severity: severity,
    fix: advice,
    detail: [
      headline,
      'Product match: cpe:2.3:a:$cpe (NVD) · checked ${shortTime(checkedAt.toLocal())}',
      for (final c in cves.take(8))
        '${c.id} · CVSS ${c.score.toStringAsFixed(1)}${c.kev ? ' · CISA KEV (exploited in the wild)' : ''}'
            '${c.epss != null ? ' · EPSS ${(c.epss! * 100).toStringAsFixed(1)}%' : ''}'
            '${c.exploitDbIds.isNotEmpty ? ' · ${c.exploitDbIds.join(', ')}' : c.exploitRefs.isNotEmpty ? ' · public exploit referenced' : ''}'
            '${c.versionNote.isNotEmpty ? '\n   ${c.versionNote}' : ''}',
      'Sources: NVD, CISA Known Exploited Vulnerabilities, FIRST EPSS. Version detection is from the banner; verify before acting.',
    ].join('\n'),
    source: '$target:${hit.port}',
  );
}

/// Finds product/version pairs anywhere in evidence text, with no product list:
/// "Name/1.2.3", "Name_1.2p1", "Name 1.2.3", "Name-1.2". Protocol words
/// (HTTP/1.1, SSH-2.0, ...) come from the rules' ignore list.
List<VersionHit> extractVersions(String text, int port, List<String> ignore, {String fallbackProduct = ''}) {
  final hits = <VersionHit>[];
  final seen = <String>{};
  void add(String product, String version) {
    if (product.length < 2 || ignore.contains(product.toLowerCase())) return;
    if (seen.add('${product.toLowerCase()} $version')) hits.add(VersionHit(product, version, port, text));
  }

  // "VMware Authentication Daemon Version 1.10", "Microsoft Mail Service, Version: 10.0"
  final worded = RegExp('((?:[A-Z][A-Za-z0-9+]*[ ,]+){1,4})(?:[Vv]ersion|[Vv]er\\.?)[ :]+$_versionPattern');
  for (final m in worded.allMatches(text)) {
    add(m.group(1)!.replaceAll(RegExp(r'[ ,]+'), ' ').trim(), m.group(2)!);
  }
  final re = RegExp('(?<![A-Za-z0-9.])([A-Za-z][A-Za-z0-9+]*(?:[-_][A-Za-z][A-Za-z0-9+]*)*)([/_ \\-(:])v?$_versionPattern');
  for (final m in re.allMatches(text)) {
    // "redis_version:6.0.9" -> "redis"; "Server-Version 2" style labels are dropped.
    final product = m.group(1)!.replaceFirst(RegExp(r'[-_]?(version|ver)$', caseSensitive: false), '');
    if (!'/_-'.contains(m.group(2)!) && _looksLikeIp(m.group(3)!)) continue;
    add(product, m.group(3)!);
  }
  // A bare version with no name (e.g. a MySQL greeting) is attributed to the
  // port's service name from the rules.
  if (hits.isEmpty && fallbackProduct.isNotEmpty && !fallbackProduct.startsWith('unknown')) {
    final v = RegExp(r'(?<![\d.])(\d+\.\d+(?:\.\d+)+)(?![\d.])').firstMatch(text);
    if (v != null && !_looksLikeIp(v.group(1)!)) hits.add(VersionHit(fallbackProduct, v.group(1)!, port, text));
  }
  return hits;
}

const _versionPattern = r'(\d+(?:\.\d+)+[a-z]{0,3}\d{0,3})(?!\.?\d)';

bool _looksLikeIp(String v) {
  final parts = v.split('.');
  return parts.length == 4 && parts.every((p) => (int.tryParse(p) ?? 999) <= 255);
}

/// Versions in one HTTP header. Handles "Apache/2.4 PHP/8.1", names with
/// spaces ("Intel(R) Active Management Technology 11.8.55") and bare versions
/// whose product is the header's own name ("X-AspNet-Version: 4.0.30319").
List<VersionHit> versionsInHeader(String name, String value, int port, List<String> ignore) {
  final text = '$name: $value';
  final bare = RegExp('^v?$_versionPattern').firstMatch(value.trim());
  if (bare != null) {
    final product = name.replaceAll(RegExp(r'^x-|-version$', caseSensitive: false), '');
    return ignore.contains(product.toLowerCase()) ? const [] : [VersionHit(product, bare.group(1)!, port, text)];
  }
  final plain = value.replaceAll(RegExp(r'\((R|TM|C)\)', caseSensitive: false), '');
  if (!plain.contains('/')) {
    final m = RegExp('^([A-Za-z][A-Za-z +_-]*?)[ ]+v?$_versionPattern').firstMatch(plain);
    if (m != null && !ignore.contains(m.group(1)!.toLowerCase())) {
      return [VersionHit(m.group(1)!, m.group(2)!, port, text)];
    }
  }
  return extractVersions(plain, port, ignore);
}

/// Reads back [PortResult.version], written as "nginx 1.18.0, PHP 7.4.3".
/// Older saved scans hold raw banner text instead, which is searched.
List<VersionHit> parseVersionText(String text, int port, List<String> ignore, {String fallbackProduct = ''}) {
  final parts = [for (final p in text.split(', ')) RegExp('^(.+) $_versionPattern\$').firstMatch(p)];
  if (text.isNotEmpty && parts.every((m) => m != null)) {
    return [for (final m in parts) VersionHit(m!.group(1)!, m.group(2)!, port, text)];
  }
  return extractVersions(text, port, ignore, fallbackProduct: fallbackProduct);
}

/// Compares versions exactly: dotted numbers first, then the suffix, so
/// 1.1.1 < 1.1.1k < 1.1.1l and 2.0rc1 < 2.0. OpenSSH's "p1" marks the portable
/// build of the same release, so it does not change the order.
int compareVersions(String a, String b) {
  (List<int>, String) split(String v) {
    final m = RegExp(r'^\s*v?(\d+(?:\.\d+)*)[-_.]?([a-z]*\d*)', caseSensitive: false).firstMatch(v);
    if (m == null) return (const [0], '');
    final suffix = m.group(2)!.toLowerCase();
    return ([for (final p in m.group(1)!.split('.')) int.tryParse(p) ?? 0],
        RegExp(r'^p\d+$').hasMatch(suffix) ? '' : suffix);
  }
  final (x, sx) = split(a);
  final (y, sy) = split(b);
  for (var i = 0; i < (x.length > y.length ? x.length : y.length); i++) {
    final d = (i < x.length ? x[i] : 0) - (i < y.length ? y[i] : 0);
    if (d != 0) return d.sign;
  }
  if (sx == sy) return 0;
  int rank(String s) => RegExp(r'^(a|b|alpha|beta|rc|dev|pre|m)\d+$|^(alpha|beta|rc|dev|pre)$').hasMatch(s) ? 0 : s.isEmpty ? 1 : 2;
  final d = rank(sx) - rank(sy);
  return d != 0 ? d.sign : sx.compareTo(sy).sign;
}

/// Live vulnerability intelligence: NVD (CVEs + exploit references), CISA KEV
/// (exploited in the wild) and FIRST EPSS (exploit probability). Nothing is
/// written to storage; results are cached in memory for this app session only.
class VulnIntel {
  VulnIntel(this.rules, {this.userAgent = 'Obsidian-Audit/2.6'});
  RuleSet rules;
  final String userAgent;

  static final Map<String, String?> _cpeCache = {};
  static final Map<String, VulnReport> _reportCache = {};
  static Map<String, String>? _kev; // CVE id -> dateAdded
  static DateTime _lastNvd = DateTime.fromMillisecondsSinceEpoch(0);

  /// NVD allows 5 requests per 30 s without an API key.
  Future<void> _nvdGate() async {
    final wait = const Duration(milliseconds: 6500) - DateTime.now().difference(_lastNvd);
    if (!wait.isNegative) await Future<void>.delayed(wait);
    _lastNvd = DateTime.now();
  }

  Future<Object?> _get(Uri uri, {bool nvd = false}) async {
    for (var attempt = 0; attempt < 2; attempt++) {
      if (nvd) await _nvdGate();
      final client = HttpClient()..connectionTimeout = const Duration(seconds: 8);
      try {
        final req = await client.getUrl(uri).timeout(const Duration(seconds: 10));
        req.headers.set(HttpHeaders.userAgentHeader, userAgent);
        final res = await req.close().timeout(const Duration(seconds: 20));
        final body = await res.transform(utf8.decoder).join().timeout(const Duration(seconds: 60));
        if (res.statusCode == 200) return jsonDecode(body);
        if (res.statusCode == 403 || res.statusCode == 429 || res.statusCode >= 500) {
          await Future<void>.delayed(const Duration(seconds: 7));
          continue;
        }
        throw HttpException('HTTP ${res.statusCode}');
      } on SocketException {
        if (attempt == 1) throw const HttpException('no internet connection');
        await Future<void>.delayed(const Duration(seconds: 2));
      } on TimeoutException {
        if (attempt == 1) throw const HttpException('timed out');
      } finally {
        client.close(force: true);
      }
    }
    throw const HttpException('service busy, retry later');
  }

  /// Asks NVD's CPE dictionary which product the banner name refers to. The
  /// product decides the match, not the version: new releases are often not
  /// in the dictionary yet.
  Future<String?> resolveCpe(VersionHit hit) async {
    final name = hit.product.toLowerCase();
    final alias = rules.intel.productAliases[name];
    if (alias != null) return alias;
    if (_cpeCache.containsKey(name)) return _cpeCache[name];
    var total = 0;
    Future<Map<String, int>> search(Map<String, String> query, {int start = 0}) async {
      final data = await _get(Uri.parse(rules.intel.cpeUrl).replace(queryParameters: {
        ...query, 'resultsPerPage': '100', 'startIndex': '$start',
      }), nvd: true) as Map<String, dynamic>;
      total = (data['totalResults'] as num?)?.toInt() ?? 0;
      final counts = <String, int>{};
      for (final p in (data['products'] as List? ?? const [])) {
        final cpe = (p as Map)['cpe'] as Map;
        if (cpe['deprecated'] == true) continue;
        final parts = '${cpe['cpeName']}'.split(':');
        if (parts.length < 6 || parts[2] != 'a') continue;
        final vp = '${parts[3]}:${parts[4]}';
        counts[vp] = (counts[vp] ?? 0) + 1;
      }
      return counts;
    }

    String? best;
    // "OpenSSH_for_Windows" is not a dictionary name, but "OpenSSH" is.
    final short = hit.product.split(RegExp(r'[-_]')).first;
    for (final n in {hit.product, if (short.length > 3) short}) {
      if (best != null) break;
      final q = {'cpeMatchString': 'cpe:2.3:a:*:${n.toLowerCase().replaceAll(RegExp(r'[^a-z0-9.+-]+'), '_')}'};
      final oldest = await search(q);
      // Entries are listed oldest first and vendors get renamed (redislabs ->
      // redis, mortbay -> eclipse), so the last page holds the current name.
      if (total > 100) best = bestProduct(await search(q, start: total - 100), n);
      best ??= bestProduct(oldest, n);
    }
    best ??= bestProduct(await search({'keywordSearch': '${hit.product} ${hit.base}'}), hit.product);
    best ??= bestProduct(await search({'keywordSearch': hit.product}), hit.product);
    _cpeCache[name] = best;
    return best;
  }

  /// The dictionary product whose name fits [product], or null. A product that
  /// only shares a word is refused: a wrong match would report wrong CVEs.
  static String? bestProduct(Map<String, int> counts, String product) {
    String norm(String s) => s.toLowerCase().replaceAll(RegExp(r'[^a-z0-9]'), '');
    final want = norm(product);
    String? best;
    var bestScore = 0;
    for (final e in counts.entries) {
      final vendor = norm(e.key.split(':')[0]), prod = norm(e.key.split(':')[1]);
      final fit = prod == want || '$vendor$prod' == want
          ? 100000
          : prod.startsWith(want) && prod.length <= want.length + 6
              ? 50000
              : want.startsWith(prod) && RegExp('^${RegExp.escape(e.key.split(':')[1])}[-_]', caseSensitive: false).hasMatch(product)
                  ? 20000
                  : 0;
      if (fit > 0 && fit + (vendor == want ? 5 : 0) + e.value > bestScore) {
        best = e.key;
        bestScore = fit + (vendor == want ? 5 : 0) + e.value;
      }
    }
    return best;
  }

  static final Map<String, List<Map>> _productCache = {};

  /// Every CVE recorded for a product. Asking NVD for one exact version misses
  /// CVEs whose affected range it has not expanded (for example CVE-2024-23897
  /// for Jenkins 2.440), so the version ranges are compared in [matches].
  Future<List<Map>> _productCves(String vp) async {
    final cached = _productCache[vp];
    if (cached != null) return cached;
    final out = <Map>[];
    for (var start = 0;;) {
      final data = await _get(Uri.parse(rules.intel.nvdUrl).replace(queryParameters: {
        'virtualMatchString': 'cpe:2.3:a:$vp',
        'resultsPerPage': '2000',
        'startIndex': '$start',
      }), nvd: true) as Map<String, dynamic>;
      final page = data['vulnerabilities'] as List? ?? const [];
      out.addAll([for (final v in page) (v as Map)['cve'] as Map]);
      start += page.length;
      if (page.isEmpty || start >= ((data['totalResults'] as num?)?.toInt() ?? 0)) break;
    }
    return _productCache[vp] = out;
  }

  Future<Map<String, String>> _kevIndex() async {
    if (_kev != null) return _kev!;
    final data = await _get(Uri.parse(rules.intel.kevUrl)) as Map<String, dynamic>;
    _kev = {
      for (final v in (data['vulnerabilities'] as List? ?? const []))
        '${(v as Map)['cveID']}': '${v['dateAdded'] ?? ''}',
    };
    return _kev!;
  }

  /// True when a NVD cpeMatch entry covers [version] of [vp] ("vendor:product").
  static (bool, String) matches(Map m, String vp, String version) {
    if (m['vulnerable'] != true) return (false, '');
    final parts = '${m['criteria']}'.split(':');
    if (parts.length < 6 || '${parts[3]}:${parts[4]}' != vp) return (false, '');
    final exact = parts[5];
    final ranged = m.keys.any((k) => '$k'.startsWith('version'));
    if (!ranged) {
      if (exact == '*' || exact == '-') return (false, ''); // unbounded: too vague to claim
      // NVD keeps "p1" / "rc1" in the separate update field.
      final update = parts.length > 6 ? parts[6].toLowerCase() : '*';
      final named = update != '*' && update != '-' && update.isNotEmpty;
      final ours = RegExp(r'^[\d.]+[-_.]?([a-z]+\d*)', caseSensitive: false).firstMatch(version)?.group(1)?.toLowerCase() ?? '';
      if (named && update != ours) return (false, '');
      return (compareVersions(named ? '$exact$update' : exact, version) == 0 &&
          exact.split('.').length >= version.split('.').length - 1, '');
    }
    final si = m['versionStartIncluding'], se = m['versionStartExcluding'];
    final ei = m['versionEndIncluding'], ee = m['versionEndExcluding'];
    if (si != null && compareVersions(version, '$si') < 0) return (false, '');
    if (se != null && compareVersions(version, '$se') <= 0) return (false, '');
    if (ei != null && compareVersions(version, '$ei') > 0) return (false, '');
    if (ee != null && compareVersions(version, '$ee') >= 0) return (false, '');
    return (true, ee != null ? '$ee' : '');
  }

  /// The affected versions of one NVD entry in words, e.g. "2.0 up to (not including) 2.442".
  static String rangeText(Map m) {
    final si = m['versionStartIncluding'], se = m['versionStartExcluding'];
    final ei = m['versionEndIncluding'], ee = m['versionEndExcluding'];
    final from = si != null ? '$si' : se != null ? 'after $se' : '';
    if (ee != null) return from.isEmpty ? 'versions before $ee' : '$from up to (not including) $ee';
    if (ei != null) return from.isEmpty ? '$ei and earlier' : '$from to $ei';
    if (from.isNotEmpty) return si != null ? '$from and later' : 'versions $from';
    final parts = '${m['criteria']}'.split(':');
    final update = parts.length > 6 && !const {'*', '-', ''}.contains(parts[6]) ? parts[6] : '';
    return 'exactly ${parts.length > 5 ? parts[5] : '?'}$update';
  }

  Future<VulnReport> lookup(VersionHit hit) async {
    final cached = _reportCache[hit.key];
    if (cached != null) {
      return VulnReport(hit: hit, cpe: cached.cpe, totalCves: cached.totalCves, cves: cached.cves,
          kevCount: cached.kevCount, exploitCount: cached.exploitCount, maxScore: cached.maxScore,
          fixedIn: cached.fixedIn, checkedAt: cached.checkedAt, error: cached.error);
    }
    VulnReport fail(String e, [String cpe = '']) => VulnReport(hit: hit, cpe: cpe, totalCves: 0, cves: const [],
        kevCount: 0, exploitCount: 0, maxScore: 0, fixedIn: '', checkedAt: DateTime.now(), error: e);
    try {
      final vp = await resolveCpe(hit);
      if (vp == null) return fail('product not found in NVD');
      final all = await _productCves(vp);
      final kev = await _kevIndex();
      final cves = <CveInfo>[];
      var fixed = '';
      for (final c in all) {
        var applies = false;
        var cveFix = '';
        final affected = <String>{};
        for (final cfg in (c['configurations'] as List? ?? const [])) {
          for (final n in ((cfg as Map)['nodes'] as List? ?? const [])) {
            for (final m in ((n as Map)['cpeMatch'] as List? ?? const [])) {
              final (ok, fix) = matches(m as Map, vp, hit.version);
              if (ok) {
                applies = true;
                affected.add(rangeText(m));
                if (fix.isNotEmpty && (cveFix.isEmpty || compareVersions(fix, cveFix) < 0)) cveFix = fix;
                if (fix.isNotEmpty && (fixed.isEmpty || compareVersions(fix, fixed) > 0)) fixed = fix;
              }
            }
          }
        }
        if (!applies) continue;
        final metrics = c['metrics'] as Map? ?? const {};
        double score = 0;
        var sev = '';
        for (final k in ['cvssMetricV40', 'cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2']) {
          final list = metrics[k] as List?;
          if (list != null && list.isNotEmpty) {
            final d = (list.first as Map)['cvssData'] as Map;
            score = (d['baseScore'] as num?)?.toDouble() ?? 0;
            sev = '${d['baseSeverity'] ?? (list.first as Map)['baseSeverity'] ?? ''}';
            break;
          }
        }
        final desc = ((c['descriptions'] as List? ?? const []).cast<Map>()
                .where((d) => d['lang'] == 'en').firstOrNull?['value'] as String?) ?? '';
        final id = '${c['id']}';
        cves.add(CveInfo(
          id: id,
          score: score,
          severity: sev,
          summary: desc.length > 240 ? '${desc.substring(0, 240)}…' : desc,
          exploitRefs: [
            for (final r in (c['references'] as List? ?? const []))
              if (((r as Map)['tags'] as List? ?? const []).contains('Exploit')) '${r['url']}',
          ],
          kev: kev.containsKey(id),
          kevAdded: kev[id] ?? '',
          affected: affected.take(3).join('; '),
          fixedIn: cveFix,
        ));
      }
      // Exploit-prediction scores for the CVEs that will be shown.
      cves.sort((a, b) => (b.kev ? 1 : 0) - (a.kev ? 1 : 0) != 0
          ? (b.kev ? 1 : 0) - (a.kev ? 1 : 0)
          : b.score.compareTo(a.score));
      final shown = cves.take(rules.intel.maxCves).toList();
      if (shown.isNotEmpty) {
        try {
          final e = await _get(Uri.parse(rules.intel.epssUrl).replace(queryParameters: {
            'cve': shown.map((c) => c.id).join(','),
          })) as Map<String, dynamic>;
          final scores = {
            for (final d in (e['data'] as List? ?? const [])) '${(d as Map)['cve']}': double.tryParse('${d['epss']}'),
          };
          for (final c in shown) {
            c.epss = scores[c.id];
          }
        } catch (_) {/* EPSS is optional context */}
        shown.sort((a, b) {
          if (a.kev != b.kev) return a.kev ? -1 : 1;
          final ea = a.epss ?? 0, eb = b.epss ?? 0;
          if ((ea - eb).abs() > 0.001) return eb.compareTo(ea);
          return b.score.compareTo(a.score);
        });
      }
      final report = VulnReport(
        hit: hit,
        cpe: vp,
        totalCves: cves.length,
        cves: shown,
        kevCount: cves.where((c) => c.kev).length,
        exploitCount: cves.where((c) => c.exploitRefs.isNotEmpty).length,
        maxScore: cves.fold<double>(0, (m, c) => c.score > m ? c.score : m),
        fixedIn: fixed,
        checkedAt: DateTime.now(),
      );
      _reportCache[hit.key] = report;
      return report;
    } on HttpException catch (e) {
      return fail(e.message);
    } catch (e) {
      return fail('unexpected response');
    }
  }
}
