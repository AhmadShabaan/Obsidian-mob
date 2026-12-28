import 'dart:io';

import 'models.dart';
import 'pentest_tools.dart';
import 'sqli_scan.dart';
import 'subdomain_takeover.dart';

/// Site-wide SQL-injection scanner. It enumerates hosts (subdomains), discovers
/// pages (a path wordlist + light same-site crawl), extracts every injection
/// point (GET links, GET/POST/PUT forms, plus header/cookie points), and runs
/// the confirmation battery on each. It also audits allowed HTTP methods per
/// host. Confirmation only - nothing is dumped or modified. Authorized use only.

/// A small, bundled path list for page discovery when crawling finds little.
const _commonPaths = [
  '', 'index.php', 'index.html', 'home', 'login', 'login.php', 'search', 'search.php',
  'products', 'product.php', 'products.php', 'listproducts.php', 'item', 'item.php',
  'news', 'news.php', 'article', 'article.php', 'view', 'view.php', 'page', 'page.php',
  'category', 'cat.php', 'details.php', 'profile', 'user.php', 'account', 'cart.php',
  'admin', 'admin/login.php', 'api', 'api/v1', 'blog', 'post.php', 'comment.php',
  'feedback.php', 'contact.php', 'show.php', 'read.php', 'id.php', 'get.php',
];

class SqliSiteOptions {
  const SqliSiteOptions({
    this.enumerateSubdomains = true,
    this.usePathWordlist = true,
    this.crawl = true,
    this.testHeaders = true,
    this.testCookies = true,
    this.includeTimeBased = true,
    this.bruteSubdomains = false,
    this.allMethods = true,
    this.subdomainWords = const [],
    this.pathWords = const [],
    this.maxHosts = 8,
    this.maxPagesPerHost = 25,
    this.maxPoints = 120,
    this.maxSubdomainBrute = 20000,
    this.crawlDepth = 1,
  });
  final bool enumerateSubdomains, usePathWordlist, crawl, testHeaders, testCookies, includeTimeBased;

  /// Brute-force subdomains from [subdomainWords] (e.g. the bundled 20k list).
  final bool bruteSubdomains;

  /// Also test every discovered parameterized URL via POST and PUT body, not
  /// just GET - so static sites exercise more than GET.
  final bool allMethods;

  /// Bundled wordlists supplied by the UI (keeps this engine Flutter-free).
  final List<String> subdomainWords; // names like 'www', 'dev' (brute)
  final List<String> pathWords;       // paths like 'admin/', 'login.php' (discovery)

  final int maxHosts, maxPagesPerHost, maxPoints, maxSubdomainBrute, crawlDepth;
}

class SqliSiteReport {
  SqliSiteReport(this.domain);
  final String domain;
  final List<String> hosts = [];
  final List<ParamResult> results = []; // every tested point (confirmed or not)
  final List<Finding> methodFindings = [];
  int pagesSeen = 0;
  int pointsTested = 0;
  String note = '';
  List<ParamResult> get confirmed => results.where((r) => r.confirmed).toList();
}

class SqliSiteScan {
  /// Make an absolute, same-site URL from an href found on [base]. Returns null
  /// for off-site, mailto/js/anchor, or unparseable links. Pure (no network).
  static String? resolveLink(Uri base, String href) {
    final h = href.trim();
    if (h.isEmpty || h.startsWith('#') ||
        h.startsWith('mailto:') || h.startsWith('tel:') ||
        h.startsWith('javascript:') || h.startsWith('data:')) {
      return null;
    }
    Uri u;
    try {
      u = base.resolve(h);
    } catch (_) {
      return null;
    }
    if (u.scheme != 'http' && u.scheme != 'https') return null;
    if (u.host != base.host) return null; // same-site only
    return u.removeFragment().toString();
  }

  /// Extract injection points and crawl links from an HTML page. Pure.
  /// When [allMethods] is set, every GET-query point also gets POST and PUT
  /// body variants of the same parameters - so a parameterized endpoint is
  /// exercised across methods even if the page only linked it via GET.
  /// Returns (injection points, same-site links to follow).
  static (List<InjectionPoint>, List<String>) extractPoints(String pageUrl, String html, {bool allMethods = false}) {
    final base = Uri.parse(pageUrl);
    final points = <InjectionPoint>[];
    final links = <String>{};

    // (1) INFORMATION PAGES - anchors / resources with a query string.
    // A linked parameter is a read endpoint, so test it with the read methods:
    // GET, and (allMethods) OPTIONS and HEAD, all delivering the payload in the
    // query string.
    for (final m in RegExp(r'''(?:href|src|action)\s*=\s*["']([^"']+)["']''', caseSensitive: false).allMatches(html)) {
      final abs = resolveLink(base, m.group(1)!);
      if (abs == null) continue;
      links.add(abs);
      final q = Uri.parse(abs).queryParameters;
      for (final name in q.keys) {
        final methods = allMethods ? [HttpVerb.get, HttpVerb.options, HttpVerb.head] : [HttpVerb.get];
        for (final verb in methods) {
          points.add(InjectionPoint(method: verb, url: abs, location: InjLocation.query, name: name));
        }
      }
    }

    // (2) FORMS - search fields and any other named input. A form is a write
    // surface, so test every field with POST and PUT (payload in the body); the
    // form's own method is included, and (allMethods) OPTIONS and HEAD are also
    // sent against the field on the action URL.
    for (final fm in RegExp(r'<form\b[^>]*>(.*?)</form>', caseSensitive: false, dotAll: true).allMatches(html)) {
      final tag = fm.group(0)!;
      final inner = fm.group(1)!;
      final action = RegExp(r'''action\s*=\s*["']([^"']*)["']''', caseSensitive: false).firstMatch(tag)?.group(1) ?? pageUrl;
      final methodStr = (RegExp(r'''method\s*=\s*["']?(\w+)''', caseSensitive: false).firstMatch(tag)?.group(1) ?? 'get').toUpperCase();
      final actionUrl = resolveLink(base, action) ?? pageUrl;
      final fields = <String, String>{};
      for (final fieldM in RegExp(r'''<(?:input|textarea|select)\b[^>]*name\s*=\s*["']([^"']+)["'][^>]*>''', caseSensitive: false).allMatches(inner)) {
        final name = fieldM.group(1)!;
        final value = RegExp(r'''value\s*=\s*["']([^"']*)["']''', caseSensitive: false).firstMatch(fieldM.group(0)!)?.group(1) ?? '1';
        fields[name] = value.isEmpty ? '1' : value;
      }
      if (fields.isEmpty) continue;
      final nativeVerb = switch (methodStr) { 'POST' => HttpVerb.post, 'PUT' => HttpVerb.put, _ => HttpVerb.get };
      // The query string that mirrors the form, for the native-GET and read tests.
      var queryUrl = actionUrl;
      for (final e in fields.entries) { queryUrl = SqliScan.withParam(queryUrl, e.key, e.value); }

      for (final name in fields.keys) {
        // Body (write) methods: the form's own method plus POST and PUT.
        final bodyVerbs = <HttpVerb>{nativeVerb, if (allMethods) ...[HttpVerb.post, HttpVerb.put]}
            .where((v) => v.carriesBody);
        for (final verb in bodyVerbs) {
          points.add(InjectionPoint(method: verb, url: actionUrl, location: InjLocation.body, name: name, body: fields));
        }
        // GET query point when the form itself is GET (e.g. a search box).
        if (nativeVerb == HttpVerb.get) {
          points.add(InjectionPoint(method: HttpVerb.get, url: queryUrl, location: InjLocation.query, name: name));
        }
        // Read methods on the field: OPTIONS and HEAD against the query form.
        if (allMethods) {
          for (final verb in [HttpVerb.options, HttpVerb.head]) {
            points.add(InjectionPoint(method: verb, url: queryUrl, location: InjLocation.query, name: name));
          }
        }
      }
    }
    return (points, links.toList());
  }

  /// Header / cookie injection points for a URL (common sqlmap locations).
  static List<InjectionPoint> headerPoints(String url, {bool headers = true, bool cookies = true}) => [
        if (headers) ...[
          InjectionPoint(method: HttpVerb.get, url: url, location: InjLocation.header, name: 'User-Agent', headers: {'User-Agent': 'Mozilla/5.0'}),
          InjectionPoint(method: HttpVerb.get, url: url, location: InjLocation.header, name: 'Referer', headers: {'Referer': url}),
          InjectionPoint(method: HttpVerb.get, url: url, location: InjLocation.header, name: 'X-Forwarded-For', headers: {'X-Forwarded-For': '127.0.0.1'}),
        ],
        if (cookies)
          InjectionPoint(method: HttpVerb.get, url: url, location: InjLocation.cookie, name: 'id', cookies: {'id': '1'}),
      ];

  /// Brute-force subdomains: resolve `word.domain` for each word, keep those
  /// that answer with an A record. Concurrent and cancellable.
  static Future<List<String>> bruteSubdomains(
    String domain,
    List<String> words, {
    InternetAddress? resolver,
    int max = 20000,
    int concurrency = 64,
    bool Function()? isCancelled,
    void Function(String)? progress,
  }) async {
    final dns = DnsClient(resolver ?? InternetAddress('1.1.1.1'));
    bool cancelled() => isCancelled?.call() ?? false;
    final list = words.where((w) => w.trim().isNotEmpty && !w.startsWith('#')).take(max).toList();
    final found = <String>[];
    var next = 0;
    var done = 0;
    Future<void> worker() async {
      while (true) {
        if (cancelled()) return;
        final i = next++;
        if (i >= list.length) return;
        final host = '${list[i].trim()}.$domain';
        if (++done % 250 == 0) progress?.call('Brute-forcing subdomains ($done/${list.length})…');
        try {
          final a = await dns.query(host, 'A');
          if (a.any((r) => r.type == 'A')) found.add(host);
        } catch (_) {}
      }
    }
    await Future.wait([for (var w = 0; w < concurrency; w++) worker()]);
    return found;
  }

  static Future<SqliSiteReport> run(
    String domain, {
    SqliSiteOptions options = const SqliSiteOptions(),
    InternetAddress? resolver,
    bool Function()? isCancelled,
    void Function(String)? progress,
  }) async {
    bool cancelled() => isCancelled?.call() ?? false;
    final report = SqliSiteReport(domain);

    // 1. Hosts: apex + www, passive subdomains, and (if asked) a wordlist brute.
    final hosts = <String>{domain, 'www.$domain'};
    if (options.enumerateSubdomains && !cancelled()) {
      progress?.call('Enumerating subdomains (passive)…');
      try {
        final disc = await SubdomainTakeover.discover(domain, resolver: resolver, isCancelled: isCancelled,
            progress: (p) => progress?.call(p));
        for (final e in disc.entries.where((e) => e.resolves)) {
          hosts.add(e.subdomain);
        }
      } catch (_) {}
    }
    if (options.bruteSubdomains && options.subdomainWords.isNotEmpty && !cancelled()) {
      final brute = await bruteSubdomains(domain, options.subdomainWords,
          resolver: resolver, max: options.maxSubdomainBrute, isCancelled: isCancelled, progress: progress);
      hosts.addAll(brute);
    }
    // apex and www first, then the rest, capped.
    final ordered = <String>[domain, 'www.$domain', ...hosts.where((h) => h != domain && h != 'www.$domain')];
    report.hosts.addAll(ordered.take(options.maxHosts));

    // 2. Per host: discover pages, extract points, crawl a little.
    final points = <String, InjectionPoint>{}; // signature -> point (dedup)
    for (final host in report.hosts) {
      if (cancelled() || points.length >= options.maxPoints) break;

      // Method audit (OPTIONS) for this host.
      final root = 'https://$host/';
      progress?.call('Auditing HTTP methods on $host…');
      try {
        final (allowed, risky, _) = await HttpMethodAudit.run(root);
        final f = HttpMethodAudit.finding(root, allowed, risky);
        if (f != null) report.methodFindings.add(f);
      } catch (_) {}

      // Seed URLs: root + directory wordlist. Prefer the supplied big list
      // (e.g. the bundled 4,751-path file); otherwise the built-in short list.
      final paths = options.pathWords.isNotEmpty ? options.pathWords : _commonPaths;
      final seeds = <String>{root};
      if (options.usePathWordlist) {
        progress?.call('Discovering directories on $host (${paths.length} paths)…');
        try {
          await for (final f in ContentScanner.scan(root, paths, isCancelled: isCancelled)) {
            if (f.status < 400) seeds.add('$root${f.path.startsWith('/') ? f.path.substring(1) : f.path}');
            if (seeds.length >= options.maxPagesPerHost) break;
          }
        } catch (_) {}
      }

      // Crawl (BFS, bounded).
      final visited = <String>{};
      final queue = <String>[...seeds];
      var depth = 0;
      while (queue.isNotEmpty && depth <= options.crawlDepth && !cancelled()) {
        final batch = List<String>.from(queue);
        queue.clear();
        for (final url in batch) {
          if (cancelled() || visited.length >= options.maxPagesPerHost || points.length >= options.maxPoints) break;
          if (!visited.add(url)) continue;
          progress?.call('Crawling $url (${visited.length}/${options.maxPagesPerHost})…');
          final resp = await SqliScan.send(HttpVerb.get, url, timeout: const Duration(seconds: 8));
          report.pagesSeen++;
          if (resp == null || resp.status >= 400) continue;
          final (pts, links) = extractPoints(url, resp.body, allMethods: options.allMethods);
          for (final pt in pts) {
            points.putIfAbsent(pt.signature, () => pt);
            if (points.length >= options.maxPoints) break;
          }
          // Header/cookie points on EVERY live page, not just the root - so
          // header/cookie injection is exercised across the whole site.
          for (final hp in headerPoints(url, headers: options.testHeaders, cookies: options.testCookies)) {
            points.putIfAbsent(hp.signature, () => hp);
          }
          if (options.crawl) queue.addAll(links);
        }
        depth++;
      }
    }

    // 3. Confirm each injection point.
    final list = points.values.take(options.maxPoints).toList();
    report.pointsTested = list.length;
    if (list.isEmpty) {
      report.note = 'No injection points (parameters, forms, etc.) were discovered on the target.';
    }
    var i = 0;
    for (final pt in list) {
      if (cancelled()) break;
      i++;
      progress?.call('[$i/${list.length}] ${pt.method.name} ${pt.location.label}:${pt.name} on ${Uri.parse(pt.url).host}…');
      final r = await SqliScan.confirmPoint(pt, isCancelled: isCancelled, includeTimeBased: options.includeTimeBased);
      report.results.add(r);
    }
    report.results.sort((a, b) => (b.confirmed ? 1 : 0).compareTo(a.confirmed ? 1 : 0));
    return report;
  }

  /// All findings from a site scan (confirmed injections + method audits).
  static List<Finding> findings(SqliSiteReport report) => [
        for (final p in report.results.where((p) => p.confirmed))
          Finding(
            id: 'sqli:${p.url}:${p.method}:${p.location}:${p.param}',
            title: 'SQL injection confirmed: ${p.method} ${p.location} "${p.param}"${p.dbms.isEmpty ? '' : ' (${p.dbms})'}',
            severity: Severity.high,
            fix: 'Use parameterized queries / prepared statements for this input; never concatenate it into SQL. '
                'Add least-privilege DB accounts and a WAF as defence in depth.',
            detail: 'Entry point: ${p.entryPoint}\nEndpoint: ${p.url}\n'
                'Injectable via ${p.technique.label} (confidence ${p.confidence}%).\n'
                '${p.evidence}\n${SqliScan.reproSteps(p)}\n'
                'Confirmed non-destructively - no data was extracted.',
            source: Uri.parse(p.url).host,
          ),
        ...report.methodFindings,
      ];
}
