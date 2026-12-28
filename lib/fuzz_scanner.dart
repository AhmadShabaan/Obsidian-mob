import 'dart:async';
import 'dart:convert';
import 'dart:io';

/// A native-Dart web fuzzing engine that reproduces the *scanning behaviour* of
/// gobuster, ffuf and feroxbuster (not the binaries). One engine, driven by
/// [FuzzOptions]; the UI picks a tool preset that sets sensible defaults and
/// exposes that tool's flags. Two modes: content/path discovery and virtual-host
/// (Host-header) discovery.
///
/// Authorized targets only.

enum FuzzTool {
  gobuster('gobuster', 'Simple, fast dir & vhost brute-forcer'),
  ffuf('ffuf', 'Flexible fuzzer — FUZZ keyword, rich match/filter'),
  feroxbuster('feroxbuster', 'Recursive content discovery, link extraction');

  const FuzzTool(this.cli, this.blurb);
  final String cli;
  final String blurb;
}

enum FuzzMode { content, vhost }

/// All scan-behaviour options. Each maps to real flags of the three tools; the
/// UI labels them with the matching flag names.
class FuzzOptions {
  FuzzOptions({
    required this.tool,
    required this.mode,
    required this.target,
    required this.words,
    this.extensions = const [''],
    this.matchCodes = const {},
    this.filterCodes = const {},
    this.matchSizes = const {},
    this.filterSizes = const {},
    this.matchWords = const {},
    this.filterWords = const {},
    this.matchLines = const {},
    this.filterLines = const {},
    this.matchRegex = '',
    this.filterRegex = '',
    this.autoCalibrate = false,
    this.recursion = false,
    this.recursionDepth = 2,
    this.extractLinks = false,
    this.addSlash = false,
    this.followRedirects = false,
    this.threads = 16,
    this.delayMs = 0,
    this.rateLimit = 0, // requests/sec across the whole scan; 0 = unlimited
    this.timeoutSec = 8,
    this.method = 'GET',
    this.data = '',
    this.userAgent = 'Obsidian-Audit',
    this.headers = const [],
    this.cookies = '',
    this.basicAuth = '',
    this.vhostDomain = '',
    this.ignoreTlsErrors = true,
    this.maxRequests = 60000, // hard safety cap
  });

  final FuzzTool tool;
  final FuzzMode mode;
  final String target; // base URL (content) or URL/IP (vhost)
  final List<String> words;
  final List<String> extensions;

  final Set<int> matchCodes, filterCodes;
  final Set<int> matchSizes, filterSizes;
  final Set<int> matchWords, filterWords;
  final Set<int> matchLines, filterLines;
  final String matchRegex, filterRegex;
  final bool autoCalibrate;

  final bool recursion;
  final int recursionDepth;
  final bool extractLinks;
  final bool addSlash;
  final bool followRedirects;

  final int threads;
  final int delayMs;
  final double rateLimit;
  final int timeoutSec;

  final String method;
  final String data;
  final String userAgent;
  final List<(String, String)> headers;
  final String cookies;
  final String basicAuth;

  final String vhostDomain;
  final bool ignoreTlsErrors;
  final int maxRequests;

  /// The default "treat as a hit" status set when the user matches none, per
  /// each tool's real default.
  Set<int> get defaultMatch => switch (tool) {
        FuzzTool.gobuster => {200, 204, 301, 302, 307, 401, 403, 405},
        FuzzTool.ffuf => {200, 204, 301, 302, 307, 401, 403, 405, 500},
        FuzzTool.feroxbuster => {200, 204, 301, 302, 307, 308, 401, 403, 405},
      };
}

class FuzzHit {
  FuzzHit({
    required this.value,
    required this.status,
    required this.size,
    required this.words,
    required this.lines,
    required this.location,
    required this.depth,
    required this.isVhost,
  });
  final String value; // path (content) or vhost name (vhost)
  final int status, size, words, lines, depth;
  final String location;
  final bool isVhost;
}

/// A single HTTP probe's measured response.
class _Resp {
  _Resp(this.status, this.size, this.words, this.lines, this.location, this.body);
  final int status, size, words, lines;
  final String location;
  final String body;
}

class FuzzScanner {
  FuzzScanner._();

  static Stream<FuzzHit> scan(
    FuzzOptions o, {
    void Function(int done, int total, int found)? onProgress,
    bool Function()? isCancelled,
  }) {
    final out = StreamController<FuzzHit>();
    () async {
      try {
        if (o.mode == FuzzMode.vhost) {
          await _vhost(o, out, onProgress, isCancelled);
        } else {
          await _content(o, out, onProgress, isCancelled);
        }
      } catch (e) {
        out.addError(e);
      } finally {
        await out.close();
      }
    }();
    return out.stream;
  }

  // -------------------------------------------------------------- HTTP core
  static HttpClient _client(FuzzOptions o) => HttpClient()
    ..connectionTimeout = Duration(seconds: o.timeoutSec)
    ..badCertificateCallback = ((_, _, _) => o.ignoreTlsErrors);

  static void _applyHeaders(HttpClientRequest req, FuzzOptions o, {String? hostOverride}) {
    req.headers.set(HttpHeaders.userAgentHeader, o.userAgent);
    for (final (k, v) in o.headers) {
      if (k.trim().isNotEmpty) req.headers.set(k.trim(), v);
    }
    if (o.cookies.trim().isNotEmpty) req.headers.set(HttpHeaders.cookieHeader, o.cookies.trim());
    if (o.basicAuth.contains(':')) {
      req.headers.set(HttpHeaders.authorizationHeader,
          'Basic ${base64.encode(utf8.encode(o.basicAuth))}');
    }
    if (hostOverride != null) req.headers.set(HttpHeaders.hostHeader, hostOverride);
  }

  static Future<_Resp?> _probe(HttpClient client, FuzzOptions o, String url,
      {String? hostOverride}) async {
    try {
      final req = await client.openUrl(o.method, Uri.parse(url)).timeout(Duration(seconds: o.timeoutSec));
      req.followRedirects = o.followRedirects;
      _applyHeaders(req, o, hostOverride: hostOverride);
      if (o.data.isNotEmpty && o.method != 'GET' && o.method != 'HEAD') {
        req.write(o.data);
      }
      final resp = await req.close().timeout(Duration(seconds: o.timeoutSec));
      final bytes = <int>[];
      await for (final c in resp.timeout(Duration(seconds: o.timeoutSec))) {
        bytes.addAll(c);
        if (bytes.length > 400 * 1024) break;
      }
      final body = utf8.decode(bytes, allowMalformed: true);
      final words = body.trim().isEmpty ? 0 : body.trim().split(RegExp(r'\s+')).length;
      final lines = '\n'.allMatches(body).length + (body.isEmpty ? 0 : 1);
      final loc = resp.headers.value(HttpHeaders.locationHeader) ?? '';
      return _Resp(resp.statusCode, bytes.length, words, lines, loc, body);
    } catch (_) {
      return null;
    }
  }

  /// Does this response count as a hit under the match/filter rules?
  static bool _isHit(FuzzOptions o, _Resp r, _Resp? baseline) {
    // Status: match set (default per tool if user gave none), minus filtered.
    final matchCodes = o.matchCodes.isEmpty ? o.defaultMatch : o.matchCodes;
    if (!matchCodes.contains(r.status)) return false;
    if (o.filterCodes.contains(r.status)) return false;
    // Size / words / lines match sets (if given, must be in them).
    if (o.matchSizes.isNotEmpty && !o.matchSizes.contains(r.size)) return false;
    if (o.matchWords.isNotEmpty && !o.matchWords.contains(r.words)) return false;
    if (o.matchLines.isNotEmpty && !o.matchLines.contains(r.lines)) return false;
    // Filter sets (if matched, drop).
    if (o.filterSizes.contains(r.size)) return false;
    if (o.filterWords.contains(r.words)) return false;
    if (o.filterLines.contains(r.lines)) return false;
    // Regex match/filter against the body.
    if (o.matchRegex.isNotEmpty) {
      try { if (!RegExp(o.matchRegex).hasMatch(r.body)) return false; } catch (_) {}
    }
    if (o.filterRegex.isNotEmpty) {
      try { if (RegExp(o.filterRegex).hasMatch(r.body)) return false; } catch (_) {}
    }
    // Auto-calibrate: drop responses that look like the wildcard/soft-404 baseline.
    if (o.autoCalibrate && baseline != null && r.status == baseline.status) {
      if (r.size == baseline.size && r.words == baseline.words && r.lines == baseline.lines) {
        return false;
      }
    }
    return true;
  }

  // ----------------------------------------------------------- content mode
  static Future<void> _content(
    FuzzOptions o,
    StreamController<FuzzHit> out,
    void Function(int, int, int)? onProgress,
    bool Function()? cancelled,
  ) async {
    final client = _client(o);
    final root = o.target.endsWith('/') ? o.target.substring(0, o.target.length - 1) : o.target;
    final exts = o.extensions.isEmpty ? [''] : o.extensions;

    // Auto-calibrate baseline: a path that should not exist.
    _Resp? baseline;
    if (o.autoCalibrate) {
      baseline = await _probe(client, o, '$root/obsidian_${DateTime.now().millisecondsSinceEpoch}_zz');
    }

    final visited = <String>{};
    final queue = <(String base, int depth)>[(root, 0)]; // directories to scan under
    var done = 0, found = 0, requests = 0;
    final rl = _RateLimiter(o.rateLimit);

    // Build the candidate paths for a given base dir.
    List<String> candidates(String base) {
      final list = <String>[];
      for (final w in o.words) {
        final word = w.trim();
        if (word.isEmpty || word.startsWith('#')) continue;
        for (final ext in exts) {
          var seg = word + ext;
          if (o.addSlash && ext.isEmpty && !seg.endsWith('/')) seg = '$seg/';
          list.add('$base/${seg.startsWith('/') ? seg.substring(1) : seg}');
        }
      }
      return list;
    }

    final total0 = candidates(root).length;
    while (queue.isNotEmpty) {
      if (cancelled?.call() ?? false) break;
      final (base, depth) = queue.removeAt(0);
      if (!visited.add(base)) continue;
      final cands = candidates(base);
      var idx = 0;
      final newDirs = <(String, int)>[];

      Future<void> worker() async {
        while (idx < cands.length) {
          if ((cancelled?.call() ?? false) || requests >= o.maxRequests) return;
          final url = cands[idx++];
          await rl.wait();
          if (o.delayMs > 0) await Future.delayed(Duration(milliseconds: o.delayMs));
          requests++;
          final r = await _probe(client, o, url);
          done++;
          onProgress?.call(done, total0, found);
          if (r == null) continue;
          if (_isHit(o, r, baseline)) {
            found++;
            final isDir = url.endsWith('/') ||
                (r.status >= 300 && r.status < 400 && r.location.endsWith('/'));
            out.add(FuzzHit(
              value: url.substring(root.length).isEmpty ? '/' : url.substring(root.length),
              status: r.status, size: r.size, words: r.words, lines: r.lines,
              location: r.location, depth: depth, isVhost: false,
            ));
            // Recursion: queue directories for a deeper pass.
            if (o.recursion && depth < o.recursionDepth && isDir) {
              final dir = url.endsWith('/') ? url.substring(0, url.length - 1) : url;
              newDirs.add((dir, depth + 1));
            }
            // Link extraction (feroxbuster-style): pull same-host paths from body.
            if (o.extractLinks && r.body.isNotEmpty) {
              for (final link in _extractPaths(r.body, root)) {
                final full = '$root$link';
                if (!visited.contains(full) && depth < o.recursionDepth) {
                  final r2 = await _probe(client, o, full);
                  done++;
                  if (r2 != null && _isHit(o, r2, baseline)) {
                    found++;
                    out.add(FuzzHit(value: link, status: r2.status, size: r2.size,
                        words: r2.words, lines: r2.lines, location: r2.location,
                        depth: depth + 1, isVhost: false));
                  }
                }
              }
            }
          }
        }
      }

      await Future.wait([for (var i = 0; i < o.threads; i++) worker()]);
      queue.addAll(newDirs);
    }
    client.close(force: true);
  }

  // ------------------------------------------------------------- vhost mode
  static Future<void> _vhost(
    FuzzOptions o,
    StreamController<FuzzHit> out,
    void Function(int, int, int)? onProgress,
    bool Function()? cancelled,
  ) async {
    final client = _client(o);
    final root = o.target.endsWith('/') ? o.target.substring(0, o.target.length - 1) : o.target;
    final domain = o.vhostDomain.trim().replaceFirst(RegExp(r'^\.'), '');
    if (domain.isEmpty) {
      out.addError(const FormatException('Enter the base domain for vhost discovery (e.g. example.com).'));
      client.close(force: true);
      return;
    }

    // Baseline: the default vhost (random sub) so we only report hosts that differ.
    final baseHost = 'obsidianrandom${DateTime.now().millisecondsSinceEpoch}.$domain';
    final baseline = await _probe(client, o, '$root/', hostOverride: baseHost);

    final names = o.words
        .map((w) => w.trim())
        .where((w) => w.isNotEmpty && !w.startsWith('#'))
        .toList();
    var next = 0, done = 0, found = 0, requests = 0;
    final rl = _RateLimiter(o.rateLimit);

    Future<void> worker() async {
      while (next < names.length) {
        if ((cancelled?.call() ?? false) || requests >= o.maxRequests) return;
        final name = names[next++];
        final host = name.contains('.') ? name : '$name.$domain';
        await rl.wait();
        if (o.delayMs > 0) await Future.delayed(Duration(milliseconds: o.delayMs));
        requests++;
        final r = await _probe(client, o, '$root/', hostOverride: host);
        done++;
        onProgress?.call(done, names.length, found);
        if (r == null) continue;
        // A vhost is "found" when its response differs from the baseline default
        // vhost (status or size/words), and it passes the status match set.
        final matchCodes = o.matchCodes.isEmpty ? o.defaultMatch : o.matchCodes;
        if (!matchCodes.contains(r.status) && !(r.status >= 200 && r.status < 400)) continue;
        if (o.filterCodes.contains(r.status)) continue;
        final differs = baseline == null ||
            r.status != baseline.status ||
            (r.size - baseline.size).abs() > 2 ||
            r.words != baseline.words;
        if (!differs) continue;
        if (o.filterSizes.contains(r.size) || o.filterWords.contains(r.words)) continue;
        found++;
        out.add(FuzzHit(value: host, status: r.status, size: r.size, words: r.words,
            lines: r.lines, location: r.location, depth: 0, isVhost: true));
      }
    }

    await Future.wait([for (var i = 0; i < o.threads; i++) worker()]);
    client.close(force: true);
  }

  // ----------------------------------------------------------------- utils
  static final _hrefRe = RegExp(r'''(?:href|src)\s*=\s*["']([^"'#?]+)''', caseSensitive: false);

  static Iterable<String> _extractPaths(String body, String root) sync* {
    final rootUri = Uri.tryParse(root);
    final seen = <String>{};
    for (final m in _hrefRe.allMatches(body)) {
      final raw = m.group(1)!.trim();
      if (raw.isEmpty || raw.startsWith('mailto:') || raw.startsWith('tel:') ||
          raw.startsWith('javascript:') || raw.startsWith('data:')) {
        continue;
      }
      String path;
      if (raw.startsWith('/')) {
        path = raw;
      } else if (raw.startsWith('http://') || raw.startsWith('https://')) {
        final u = Uri.tryParse(raw);
        if (u == null || rootUri == null || u.host != rootUri.host) continue;
        path = u.path;
      } else {
        path = '/$raw';
      }
      if (path.isEmpty || path == '/') continue;
      if (seen.add(path)) yield path;
      if (seen.length > 200) return;
    }
  }
}

/// Simple global rate limiter: at most [perSec] requests per second.
class _RateLimiter {
  _RateLimiter(this.perSec);
  final double perSec;
  DateTime _last = DateTime.fromMillisecondsSinceEpoch(0);

  Future<void> wait() async {
    if (perSec <= 0) return;
    final gap = Duration(microseconds: (1000000 / perSec).round());
    final now = DateTime.now();
    final earliest = _last.add(gap);
    if (earliest.isAfter(now)) {
      await Future.delayed(earliest.difference(now));
    }
    _last = DateTime.now();
  }
}

/// Parse a comma/space separated list of ints (e.g. "200,301,403" or "0 4242").
Set<int> parseIntSet(String s) => s
    .split(RegExp(r'[\s,]+'))
    .map((e) => int.tryParse(e.trim()))
    .whereType<int>()
    .toSet();
