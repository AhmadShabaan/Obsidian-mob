import 'dart:async';
import 'dart:convert';
import 'dart:io';

/// wafw00f-style Web Application Firewall fingerprinting, reproduced in Dart.
///
/// It sends a normal request and a malicious ("attack") request, then matches
/// both responses against a signature database of known WAFs (headers, cookies,
/// Server banner, body text and status codes). If a WAF can't be fingerprinted
/// by signature but the attack request is visibly blocked, it reports a generic
/// detection.
///
/// Authorized targets only.

class WafHit {
  WafHit(this.name, this.vendor, this.evidence);
  final String name;
  final String vendor;
  final String evidence; // what matched
}

class WafResult {
  WafResult({
    required this.url,
    required this.hits,
    required this.generic,
    required this.baselineStatus,
    required this.attackStatus,
    required this.serverBanner,
    required this.notes,
  });
  final String url;
  final List<WafHit> hits;
  final bool generic; // blocked but not fingerprinted
  final int baselineStatus, attackStatus;
  final String serverBanner;
  final List<String> notes;

  bool get detected => hits.isNotEmpty || generic;
}

/// One probed response, flattened for matching.
class _Probe {
  _Probe(this.status, this.headerBlock, this.server, this.body);
  final int status;
  final String headerBlock; // "name: value" lines incl. set-cookie, lowercased keys
  final String server; // server header value
  final String body;
}

/// A WAF signature. A WAF matches if ANY supplied pattern matches its field.
class _Sig {
  const _Sig(this.name, this.vendor, {this.server, this.headers, this.cookie, this.body});
  final String name;
  final String vendor;
  final String? server; // regex over Server banner
  final String? headers; // regex over the whole header block
  final String? cookie; // regex over Set-Cookie lines (subset of headers)
  final String? body; // regex over body
}

class WafException implements Exception {
  WafException(this.message);
  final String message;
  @override
  String toString() => message;
}

class Wafw00f {
  Wafw00f._();

  /// Number of WAF signatures in the database (shown in the UI).
  static int get signatureCount => _db.length;

  /// Attack payloads appended as query params — the kind that trip most WAFs.
  static const _attack = {
    'x': "<script>alert('obsidian')</script>",
    'y': "../../../../../../etc/passwd",
    'z': "1' OR '1'='1",
    'w': r"$(cat /etc/passwd)",
  };

  static final _genericBlockStatus = {403, 406, 419, 429, 494, 499, 501, 503, 999};
  static final _genericBlockBody = RegExp(
    r'(access denied|request (was )?(blocked|rejected|forbidden)|forbidden|not acceptable|'
    r'web application firewall|has been blocked|security (policy|violation)|incident id|support id|'
    r'malicious|unusual (traffic|activity)|attention required)',
    caseSensitive: false,
  );

  static Future<WafResult> detect(
    String target, {
    Duration timeout = const Duration(seconds: 10),
    void Function(String step)? onStep,
  }) async {
    var url = target.trim();
    if (url.isEmpty) throw WafException('Enter a target URL.');
    if (!url.contains('://')) url = 'https://$url';

    final client = HttpClient()
      ..connectionTimeout = timeout
      ..badCertificateCallback = ((_, _, _) => true);

    try {
      onStep?.call('Sending a normal request…');
      final base = await _get(client, url, timeout, {});
      if (base == null) {
        // Try http:// if https failed.
        if (url.startsWith('https://')) {
          final alt = url.replaceFirst('https://', 'http://');
          final b2 = await _get(client, alt, timeout, {});
          if (b2 != null) return _finish(alt, b2, await _get(client, alt, timeout, _attack, attack: true));
        }
        throw WafException('No response from $url — check the host is reachable.');
      }

      onStep?.call('Sending a malicious request…');
      final atk = await _get(client, url, timeout, _attack, attack: true);
      return _finish(url, base, atk);
    } finally {
      client.close(force: true);
    }
  }

  static WafResult _finish(String url, _Probe base, _Probe? atk) {
    final probe = atk ?? base;
    final hits = <WafHit>[];
    final seen = <String>{};
    for (final sig in _db) {
      final ev = _match(sig, probe) ?? _match(sig, base);
      if (ev != null && seen.add(sig.name)) hits.add(WafHit(sig.name, sig.vendor, ev));
    }

    // Generic detection: attack got blocked where the normal request did not.
    final notes = <String>[];
    var generic = false;
    final atkStatus = atk?.status ?? -1;
    if (atk != null) {
      final blockedByStatus = base.status < 400 && _genericBlockStatus.contains(atk.status);
      final blockedByBody = _genericBlockBody.hasMatch(atk.body) && !_genericBlockBody.hasMatch(base.body);
      final statusJumped = base.status < 400 && atk.status >= 400 && atk.status != base.status;
      if (blockedByStatus || blockedByBody || statusJumped) {
        generic = true;
        if (blockedByStatus || statusJumped) notes.add('Attack request returned HTTP ${atk.status} where the normal request returned HTTP ${base.status}.');
        if (blockedByBody) notes.add('Attack response body contains a block/deny message.');
      }
    } else {
      notes.add('The malicious request got no response (reset/timeout) — a WAF may have dropped it.');
      generic = base.status < 400; // only call it generic if the site itself was up
    }
    if (hits.isNotEmpty && generic) {
      notes.add('Fingerprint matched, and the attack request was actively blocked.');
    } else if (hits.isNotEmpty) {
      notes.add('Fingerprinted by response signature; the attack request was not clearly blocked.');
    } else if (!generic) {
      notes.add('No WAF signature matched and the attack request was not blocked.');
    }

    return WafResult(
      url: url,
      hits: hits,
      generic: generic,
      baselineStatus: base.status,
      attackStatus: atkStatus,
      serverBanner: base.server.isNotEmpty ? base.server : probe.server,
      notes: notes,
    );
  }

  static String? _match(_Sig s, _Probe p) {
    if (s.server != null && p.server.isNotEmpty && RegExp(s.server!, caseSensitive: false).hasMatch(p.server)) {
      return 'Server banner: "${p.server}"';
    }
    if (s.cookie != null) {
      for (final line in p.headerBlock.split('\n')) {
        if (line.startsWith('set-cookie:') && RegExp(s.cookie!, caseSensitive: false).hasMatch(line)) {
          return 'Cookie matched: ${_short(line)}';
        }
      }
    }
    if (s.headers != null && RegExp(s.headers!, caseSensitive: false).hasMatch(p.headerBlock)) {
      final m = RegExp(s.headers!, caseSensitive: false).firstMatch(p.headerBlock);
      return 'Header matched: "${m?.group(0) ?? s.headers}"';
    }
    if (s.body != null && p.body.isNotEmpty && RegExp(s.body!, caseSensitive: false).hasMatch(p.body)) {
      return 'Response body matched a known WAF phrase';
    }
    return null;
  }

  static String _short(String s) => s.length > 80 ? '${s.substring(0, 80)}…' : s;

  static Future<_Probe?> _get(HttpClient client, String url, Duration timeout, Map<String, String> query, {bool attack = false}) async {
    try {
      var uri = Uri.parse(url);
      if (query.isNotEmpty) uri = uri.replace(queryParameters: {...uri.queryParameters, ...query});
      final req = await client.getUrl(uri).timeout(timeout);
      req.followRedirects = true;
      req.maxRedirects = 4;
      req.headers.set(HttpHeaders.userAgentHeader,
          attack ? 'Mozilla/5.0 (compatible; Obsidian-wafprobe)' : 'Mozilla/5.0 (Obsidian-Audit)');
      req.headers.set(HttpHeaders.acceptHeader, '*/*');
      final resp = await req.close().timeout(timeout);
      final bytes = <int>[];
      await for (final c in resp.timeout(timeout)) {
        bytes.addAll(c);
        if (bytes.length > 200 * 1024) break;
      }
      final body = utf8.decode(bytes, allowMalformed: true);
      final sb = StringBuffer();
      resp.headers.forEach((k, v) => sb.writeln('${k.toLowerCase()}: ${v.join(', ')}'));
      final server = resp.headers.value(HttpHeaders.serverHeader) ?? '';
      return _Probe(resp.statusCode, sb.toString(), server, body);
    } catch (_) {
      return null;
    }
  }

  // ------------------------------------------------------- signature database
  // Curated from the public wafw00f signature set (headers/cookies/server/body).
  static const List<_Sig> _db = [
    _Sig('Cloudflare', 'Cloudflare Inc.',
        server: r'cloudflare', headers: r'cf-ray:|cf-cache-status:|__cf_bm',
        cookie: r'__cfduid|cf_clearance|__cf_bm',
        body: r'attention required!.{0,40}cloudflare|cloudflare ray id|error 1020'),
    _Sig('cloudfront', 'Amazon', server: r'cloudfront', headers: r'x-amz-cf-id:|x-amz-cf-pop:'),
    _Sig('AWS WAF / ELB', 'Amazon', server: r'awselb', headers: r'x-amzn-requestid:|x-amzn-waf-',
        body: r'<title>403 forbidden</title>'),
    _Sig('Akamai', 'Akamai Technologies', server: r'akamaighost|akamai',
        headers: r'akamai-grn:|x-akamai-',
        body: r'reference #\d+\.\w+|akamai'),
    _Sig('Incapsula / Imperva', 'Imperva Inc.',
        headers: r'x-iinfo:|x-cdn: *incapsula', cookie: r'incap_ses|visid_incap|nlbi_',
        body: r'incapsula incident id|_incapsula_resource|subject=waf'),
    _Sig('Imperva SecureSphere', 'Imperva Inc.',
        body: r'<title>error</title>.{0,200}the incident id'),
    _Sig('F5 BIG-IP ASM', 'F5 Networks',
        cookie: r'ts[0-9a-f]{8,}=|bigipserver|f5_', headers: r'x-wa-info:|x-cnection:',
        body: r'the requested url was rejected|support id is|please consult with your administrator'),
    _Sig('F5 BIG-IP (LTM)', 'F5 Networks', server: r'big-?ip', cookie: r'bigipserver'),
    _Sig('Citrix NetScaler', 'Citrix Systems',
        server: r'netscaler|ns-cache', cookie: r'ns_af|citrix_ns_id|nsc_',
        headers: r'via:.{0,40}ns-cache'),
    _Sig('Barracuda', 'Barracuda Networks',
        cookie: r'barra_counter_session|bni__barracuda|bnes_',
        body: r'\bbarracuda\b'),
    _Sig('Sucuri CloudProxy', 'Sucuri/GoDaddy',
        server: r'sucuri', headers: r'x-sucuri-id:|x-sucuri-cache:',
        body: r'access denied.{0,40}sucuri website firewall|sucuri\\/cloudproxy'),
    _Sig('ModSecurity', 'SpiderLabs/OWASP',
        server: r'mod_security|modsecurity|noyb',
        body: r'mod_security|this error was generated by mod_security|not acceptable.{0,60}mod_security'),
    _Sig('Fortinet FortiWeb', 'Fortinet Inc.',
        cookie: r'fortiwafsid', headers: r'fortiweb',
        body: r'\.fgd_icon|fortinet|blocked by fortiweb'),
    _Sig('DenyAll', 'DenyAll (Rohde & Schwarz)',
        cookie: r'sessioncookie', body: r'condition intercepted|denyall'),
    _Sig('dotDefender', 'Applicure Technologies',
        headers: r'x-dotdefender-denied:', body: r'dotdefender blocked your request'),
    _Sig('Wordfence', 'Defiant Inc.',
        body: r'generated by wordfence|your access to this site has been limited|this response was generated by wordfence'),
    _Sig('Reblaze', 'Reblaze Technologies',
        server: r'reblaze', cookie: r'rbzid|rbzsessionid', body: r'current session has been terminated'),
    _Sig('Wallarm', 'Wallarm Inc.', server: r'nginx-wallarm', headers: r'nginx-wallarm'),
    _Sig('Radware AppWall', 'Radware',
        headers: r'x-sl-compstate:', body: r'because we have detected unauthorized activity|radware'),
    _Sig('NSFOCUS', 'NSFOCUS', body: r'nsfocus', headers: r'nsfocus'),
    _Sig('Comodo', 'Comodo CWatch', server: r'protected by comodo', body: r'protected by comodo waf'),
    _Sig('SonicWall', 'Dell SonicWALL',
        server: r'sonicwall', body: r'this request is blocked by the sonicwall|web site blocked'),
    _Sig('Yundun', 'Yundun', server: r'yundun', headers: r'x-cache: *yundun|yundun'),
    _Sig('Safedog', 'SafeDog', server: r'safedog', headers: r'waf/2\.0|safedog', body: r'safedog'),
    _Sig('Anquanbao', 'Anquanbao', headers: r'x-powered-by-anquanbao:', body: r'/aqb_cc/error/'),
    _Sig('Jiasule', 'Jiasule', server: r'jiasule-waf', cookie: r'__jsluid|jsl_clearance', body: r'notice-jiasule'),
    _Sig('Yunjiasu (Baidu)', 'Baidu', server: r'yunjiasu-nginx'),
    _Sig('360 WangZhanBao', 'Qihoo 360', server: r'qianxin-waf|360wzb', body: r'wangzhanbao|/wzws-waf-cgi/'),
    _Sig('aeSecure', 'aeSecure', headers: r'aesecure-code:', body: r'aesecure_denied\.png'),
    _Sig('Approach', 'Approach', body: r'approach.{0,40}web application firewall'),
    _Sig('Varnish (Cache)', 'Varnish/OWASP', server: r'varnish', headers: r'x-varnish:', body: r'security by cachewall|request rejected'),
    _Sig('West263 CDN', 'West263', headers: r'x-cache:.{0,20}wt263cdn'),
    _Sig('Yunsuo', 'Yunsuo', cookie: r'yunsuo_session'),
    _Sig('BinarySec', 'BinarySec', headers: r'x-binarysec-|binarysec'),
    _Sig('Airlock', 'Phion/Ergon', cookie: r'al[_-]?sess|al[_-]?lb'),
    _Sig('Palo Alto Next-Gen', 'Palo Alto Networks', body: r'has been blocked in accordance with company policy'),
    _Sig('PerimeterX / HUMAN', 'HUMAN Security', cookie: r'_px|_pxhd|_pxvid', body: r'px-captcha|perimeterx'),
    _Sig('StackPath', 'StackPath', server: r'stackpath', body: r'stackpath'),
    _Sig('Azure Front Door', 'Microsoft', headers: r'x-azure-ref:|x-fd-'),
    _Sig('Google Cloud Armor', 'Google', body: r'<title>403 forbidden</title>.{0,200}that.?s an error'),
  ];
}
