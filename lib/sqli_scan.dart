import 'dart:convert';
import 'dart:io';

import 'models.dart';

/// Non-destructive SQL-injection *confirmation* across HTTP methods and
/// injection locations. It PROVES an injection point alters the query with a
/// reproducible differential - it never dumps data, reads files, runs commands
/// or evades WAFs. Confirmation is the ceiling.
///
/// Methods and what each can honestly test:
///   GET/POST/PUT - parameters (query or body): full battery (error, boolean,
///                  arithmetic, time) over every boundary.
///   HEAD         - no body, so only time-blind + Content-Length/status
///                  differential apply.
///   OPTIONS      - not a query endpoint: audited for dangerous allowed methods
///                  (see [HttpMethodAudit]).

// ---------------------------------------------------------------------------
// Technique / boundary / signature library (data-driven and extensible).
// ---------------------------------------------------------------------------

class DbErrorSig {
  const DbErrorSig(this.dbms, this.pattern);
  final String dbms;
  final String pattern;
}

const dbErrorSignatures = <DbErrorSig>[
  DbErrorSig('MySQL', r'you have an error in your sql syntax'),
  DbErrorSig('MySQL', r'warning:\s+mysql_'),
  DbErrorSig('MySQL', r'mysqli?_(fetch|num_rows|result)'),
  DbErrorSig('MySQL', r'mysqlsyntaxerrorexception'),
  DbErrorSig('MySQL', r'valid mysql result'),
  DbErrorSig('MySQL', r"check the manual that corresponds to your (mysql|mariadb) server version"),
  DbErrorSig('MariaDB', r'mariadb server version for the right syntax'),
  DbErrorSig('PostgreSQL', r'postgresql.{0,20}error'),
  DbErrorSig('PostgreSQL', r'pg_(query|exec)\(\)'),
  DbErrorSig('PostgreSQL', r'unterminated quoted string at or near'),
  DbErrorSig('PostgreSQL', r'syntax error at or near'),
  DbErrorSig('MSSQL', r'microsoft sql server'),
  DbErrorSig('MSSQL', r'unclosed quotation mark after the character string'),
  DbErrorSig('MSSQL', r'microsoft ole db provider for sql server'),
  DbErrorSig('MSSQL', r'incorrect syntax near'),
  DbErrorSig('MSSQL', r'system\.data\.sqlclient\.sqlexception'),
  DbErrorSig('Oracle', r'ora-[0-9]{5}'),
  DbErrorSig('Oracle', r'oracle.{0,20}(error|driver)'),
  DbErrorSig('Oracle', r'quoted string not properly terminated'),
  DbErrorSig('SQLite', r'sqlite_error'),
  DbErrorSig('SQLite', r'sqlite3?::'),
  DbErrorSig('SQLite', r'unrecognized token:'),
  DbErrorSig('SQLite', r'sqlite\.exception'),
  DbErrorSig('Generic SQL', r'sql syntax.{0,30}error'),
  DbErrorSig('Generic SQL', r'odbc.{0,20}(driver|error)'),
  DbErrorSig('Generic SQL', r'jdbc.{0,20}(sqlexception|error)'),
];

/// An injection boundary: how the value is escaped out of its literal and the
/// trailing syntax that neutralises the rest of the query.
class Boundary {
  const Boundary(this.name, this.prefix, this.suffix);
  final String name;
  final String prefix; // breaks out of the literal ("'", '"', ')', or '')
  final String suffix; // comments out the tail ('-- -', '#', or "'")
}

const sqlBoundaries = <Boundary>[
  Boundary('single-quote', "'", '-- -'),
  Boundary('single-quote-paren', "')", '-- -'),
  Boundary('double-quote', '"', '-- -'),
  Boundary('numeric', '', '-- -'),
  Boundary('numeric-paren', ')', '-- -'),
  Boundary('single-quote-hash', "'", '#'),
];

/// TRUE/FALSE condition pairs (numeric, so they work after any boundary closes
/// the literal). Distinct constants defeat naive caches / equality shortcuts.
const boolPairs = <(String, String)>[
  (' AND 1=1', ' AND 1=2'),
  (' AND 7=7', ' AND 7=8'),
];

/// Time-blind families. `SEC` is replaced with the requested delay so the same
/// family can be fired at two durations to prove the delay scales.
class TimeFamily {
  const TimeFamily(this.dbms, this.template);
  final String dbms;
  final String template;
}

const timeFamilies = <TimeFamily>[
  TimeFamily('MySQL', "' AND SLEEP(SEC)-- -"),
  TimeFamily('MySQL', ' AND SLEEP(SEC)'),
  TimeFamily('MySQL (stacked)', "'; SELECT SLEEP(SEC)-- -"),
  TimeFamily('PostgreSQL', "' AND pg_sleep(SEC)-- -"),
  TimeFamily('PostgreSQL (stacked)', "'; SELECT pg_sleep(SEC)-- -"),
  TimeFamily('MSSQL', "'; WAITFOR DELAY '0:0:SEC'-- -"),
  TimeFamily('Oracle', "' AND 1=DBMS_PIPE.RECEIVE_MESSAGE('a',SEC)-- -"),
];

enum SqliTechnique { none, error, boolean, arithmetic, time }

extension SqliTechniqueLabel on SqliTechnique {
  String get label => switch (this) {
        SqliTechnique.error => 'error-based',
        SqliTechnique.boolean => 'boolean-blind',
        SqliTechnique.arithmetic => 'arithmetic-inline',
        SqliTechnique.time => 'time-blind',
        SqliTechnique.none => 'not injectable',
      };
}

// ---------------------------------------------------------------------------
// Injection-point model.
// ---------------------------------------------------------------------------

enum HttpVerb { get, post, put, head, options }

extension HttpVerbName on HttpVerb {
  String get name => switch (this) {
        HttpVerb.get => 'GET',
        HttpVerb.post => 'POST',
        HttpVerb.put => 'PUT',
        HttpVerb.head => 'HEAD',
        HttpVerb.options => 'OPTIONS',
      };
  bool get carriesBody => this == HttpVerb.post || this == HttpVerb.put;
}

enum InjLocation { query, body, header, cookie }

extension InjLocationName on InjLocation {
  String get label => switch (this) {
        InjLocation.query => 'query',
        InjLocation.body => 'body',
        InjLocation.header => 'header',
        InjLocation.cookie => 'cookie',
      };
}

/// One place a value can be injected: a method + where the parameter lives.
class InjectionPoint {
  InjectionPoint({
    required this.method,
    required this.url,
    required this.location,
    required this.name,
    Map<String, String> body = const {},
    Map<String, String> headers = const {},
    Map<String, String> cookies = const {},
  })  : body = Map.of(body),
        headers = Map.of(headers),
        cookies = Map.of(cookies);

  final HttpVerb method;
  final String url;
  final InjLocation location;
  final String name;
  final Map<String, String> body;
  final Map<String, String> headers;
  final Map<String, String> cookies;

  String get baseValue => switch (location) {
        InjLocation.query => Uri.parse(url).queryParameters[name] ?? '1',
        InjLocation.body => body[name] ?? '1',
        InjLocation.header => headers[name] ?? '',
        InjLocation.cookie => cookies[name] ?? '',
      };

  String get signature {
    final u = Uri.parse(url);
    return '${method.name} ${location.label} ${u.host}${u.path} $name';
  }
}

/// One executed test: the exact request that was sent and how the server
/// answered. This is the audit trail - what ran, where, and with what payload.
class SqliTest {
  SqliTest({
    required this.technique,
    required this.payload,
    required this.request,
    required this.status,
    required this.len,
    required this.ms,
  });
  final String technique; // e.g. 'boolean (single-quote)', 'time (MySQL)'
  final String payload;   // the injected value
  final String request;   // rendered request line: METHOD url [+ body/header/cookie]
  final int status;       // HTTP status (-1 = no response)
  final int len;          // response size compared (-1 = none)
  final int ms;           // round-trip time
  String get signalLine =>
      status < 0 ? 'no response' : 'HTTP $status · ${len}B · ${ms}ms';
}

class ParamResult {
  ParamResult(this.param, {this.method = 'GET', this.location = 'query', this.url = ''});
  final String param;
  final String method;
  final String location;
  final String url;
  bool confirmed = false;
  int confidence = 0;
  SqliTechnique technique = SqliTechnique.none;
  String dbms = '';
  final List<String> proof = [];
  final List<SqliTest> trace = []; // every test executed, in order
  bool get injectable => confirmed;
  String get evidence => proof.join('\n');
  String get entryPoint => '$method $location:$param';
}

class SqliReport {
  SqliReport(this.url);
  final String url;
  final List<ParamResult> params = [];
  String note = '';
  bool get anyInjectable => params.any((p) => p.confirmed);
}

/// A response reduced to what the proofs compare.
class Probe {
  const Probe(this.status, this.bodyLen, this.elapsedMs, this.body, this.contentLen, this.allow);
  final int status;
  final int bodyLen;
  final int elapsedMs;
  final String body;
  final int contentLen; // from Content-Length header, else bodyLen
  final String allow;   // Allow header (for OPTIONS)
}

class SqliScan {
  // ------------------------------------------------------------------ pure
  static (String, String)? matchDbError(String body) {
    final low = body.toLowerCase();
    for (final sig in dbErrorSignatures) {
      if (RegExp(sig.pattern, caseSensitive: false).hasMatch(low)) return (sig.dbms, sig.pattern);
    }
    return null;
  }

  static bool samePage(int aStatus, int aLen, int bStatus, int bLen) {
    if (aStatus != bStatus) return false;
    final denom = aLen == 0 ? 1 : aLen;
    return (aLen - bLen).abs() <= denom * 0.02;
  }

  static bool differs(int aStatus, int aLen, int bStatus, int bLen) {
    if (aStatus != bStatus) return true;
    final denom = aLen == 0 ? 1 : aLen;
    return (aLen - bLen).abs() > denom * 0.05;
  }

  static bool confirmError({
    required String baselineBody,
    required String quoteBody,
    required String repairedBody,
    required int baselineStatus, required int baselineLen,
    required int repairedStatus, required int repairedLen,
  }) {
    if (matchDbError(baselineBody) != null) return false;
    if (matchDbError(quoteBody) == null) return false;
    if (matchDbError(repairedBody) != null) return false;
    return samePage(baselineStatus, baselineLen, repairedStatus, repairedLen);
  }

  static bool confirmBoolean({
    required int baseStatus, required int baseLen,
    required List<(int, int)> trues,
    required List<(int, int)> falses,
  }) {
    if (trues.length < 2 || falses.length < 2) return false;
    final allTrueMatch = trues.every((t) => samePage(baseStatus, baseLen, t.$1, t.$2));
    final allFalseDiffer = falses.every((f) => differs(baseStatus, baseLen, f.$1, f.$2));
    return allTrueMatch && allFalseDiffer;
  }

  static bool confirmArithmetic({
    required int baseStatus, required int baseLen,
    required int sameStatus, required int sameLen,
    required int diffStatus, required int diffLen,
  }) =>
      samePage(baseStatus, baseLen, sameStatus, sameLen) &&
      differs(baseStatus, baseLen, diffStatus, diffLen);

  static bool confirmTime({
    required int baselineMs,
    required int shortMs, required int shortSec,
    required int longMs, required int longSec,
  }) {
    if (baselineMs > 3000) return false;
    final longGap = (longSec - shortSec) * 1000;
    return longMs - baselineMs >= (longSec * 1000 * 0.7).round() &&
        longMs - shortMs >= (longGap * 0.6).round();
  }

  static bool isNumeric(String s) => RegExp(r'^-?\d+$').hasMatch(s.trim());

  static List<String> paramsOf(String url) {
    try {
      return Uri.parse(url).queryParameters.keys.toList();
    } catch (_) {
      return [];
    }
  }

  static String withParam(String url, String param, String value) {
    final u = Uri.parse(url);
    final qp = Map<String, String>.from(u.queryParameters);
    qp[param] = value;
    return u.replace(queryParameters: qp).toString();
  }

  // --------------------------------------------------------------- network
  static Future<Probe?> send(
    HttpVerb method,
    String url, {
    Map<String, String> body = const {},
    Map<String, String> headers = const {},
    Map<String, String> cookies = const {},
    Duration timeout = const Duration(seconds: 12),
  }) async {
    final client = HttpClient()
      ..connectionTimeout = const Duration(seconds: 10)
      ..badCertificateCallback = (_, _, _) => true;
    final sw = Stopwatch()..start();
    try {
      final req = await client.openUrl(method.name, Uri.parse(url)).timeout(timeout);
      req.headers.set(HttpHeaders.userAgentHeader, 'Mozilla/5.0 (Obsidian audit)');
      headers.forEach(req.headers.set);
      if (cookies.isNotEmpty) {
        req.headers.set(HttpHeaders.cookieHeader, cookies.entries.map((e) => '${e.key}=${e.value}').join('; '));
      }
      req.followRedirects = true;
      req.maxRedirects = 5;
      if (method.carriesBody && body.isNotEmpty) {
        final enc = body.entries
            .map((e) => '${Uri.encodeQueryComponent(e.key)}=${Uri.encodeQueryComponent(e.value)}')
            .join('&');
        req.headers.contentType = ContentType('application', 'x-www-form-urlencoded');
        req.add(utf8.encode(enc));
      }
      final resp = await req.close().timeout(timeout);
      final cl = int.tryParse(resp.headers.value(HttpHeaders.contentLengthHeader) ?? '') ?? -1;
      final allow = resp.headers.value(HttpHeaders.allowHeader) ?? '';
      final bytes = <int>[];
      if (method != HttpVerb.head) {
        await for (final chunk in resp) {
          bytes.addAll(chunk);
          if (bytes.length > 400000) break;
        }
      } else {
        try { await resp.drain(); } catch (_) {}
      }
      sw.stop();
      final text = utf8.decode(bytes, allowMalformed: true);
      return Probe(resp.statusCode, text.length, sw.elapsedMilliseconds, text, cl >= 0 ? cl : text.length, allow);
    } catch (_) {
      sw.stop();
      return null;
    } finally {
      client.close(force: true);
    }
  }

  /// Build the request for [point] with its tested value replaced by [value].
  static ({HttpVerb method, String url, Map<String, String> body, Map<String, String> headers, Map<String, String> cookies})
      mutate(InjectionPoint p, String value) {
    var url = p.url;
    final body = Map.of(p.body), headers = Map.of(p.headers), cookies = Map.of(p.cookies);
    switch (p.location) {
      case InjLocation.query:
        url = withParam(url, p.name, value);
      case InjLocation.body:
        body[p.name] = value;
      case InjLocation.header:
        headers[p.name] = value;
      case InjLocation.cookie:
        cookies[p.name] = value;
    }
    return (method: p.method, url: url, body: body, headers: headers, cookies: cookies);
  }

  static Future<Probe?> _sendMutated(InjectionPoint p, String value, {Duration timeout = const Duration(seconds: 12)}) {
    final m = mutate(p, value);
    return send(m.method, m.url, body: m.body, headers: m.headers, cookies: m.cookies, timeout: timeout);
  }

  static String _encBody(Map<String, String> body) =>
      body.entries.map((e) => '${e.key}=${e.value}').join('&');

  /// A readable "command" for the request that tests [point] with [value] -
  /// shows the verb, endpoint, and where the payload is delivered.
  static String renderRequest(InjectionPoint point, String value) {
    final m = mutate(point, value);
    final verb = m.method.name.toUpperCase();
    switch (point.location) {
      case InjLocation.query:
        return '$verb ${m.url}';
      case InjLocation.body:
        return '$verb ${m.url}\n    [body] ${_encBody(m.body)}';
      case InjLocation.header:
        return '$verb ${m.url}\n    [header] ${point.name}: $value';
      case InjLocation.cookie:
        return '$verb ${m.url}\n    [cookie] ${point.name}=$value';
    }
  }

  // ------------------------------------------------------------- confirm
  /// Confirm one injection point with the method-appropriate techniques.
  static Future<ParamResult> confirmPoint(
    InjectionPoint point, {
    bool Function()? isCancelled,
    void Function(String)? progress,
    bool includeTimeBased = true,
  }) async {
    bool cancelled() => isCancelled?.call() ?? false;
    final pr = ParamResult(point.name, method: point.method.name, location: point.location.label, url: point.url);
    final base = point.baseValue;
    // HEAD and OPTIONS return no meaningful body, so diff on status +
    // Content-Length and rely on time-blind rather than body techniques.
    final hasBody = point.method != HttpVerb.head && point.method != HttpVerb.options;

    int lenOf(Probe p) => hasBody ? p.bodyLen : p.contentLen;

    // Every probe goes through here so the request, endpoint, payload and the
    // server's response are recorded in pr.trace - the full audit trail.
    Future<Probe?> probe(String value, String technique, {Duration timeout = const Duration(seconds: 12)}) async {
      final r = await _sendMutated(point, value, timeout: timeout);
      pr.trace.add(SqliTest(
        technique: technique,
        payload: value,
        request: renderRequest(point, value),
        status: r?.status ?? -1,
        len: r == null ? -1 : lenOf(r),
        ms: r?.elapsedMs ?? -1,
      ));
      return r;
    }

    // Baseline for THIS exact request shape.
    final baseline = await probe(base, 'baseline');
    if (baseline == null) return pr;

    final where = '${point.method.name} ${point.location.label}:${point.name}';

    // 1. Error-based (needs a body to read the DB error).
    if (hasBody && !cancelled()) {
      progress?.call('Confirming $where (error-based)…');
      for (final b in sqlBoundaries.where((b) => b.prefix.isNotEmpty)) {
        if (cancelled()) break;
        final broken = await probe('$base${b.prefix}', 'error (${b.name})');
        if (broken == null || matchDbError(broken.body) == null) continue;
        final repaired = await probe('$base${b.prefix}${b.suffix}', 'error-repair (${b.name})');
        if (repaired != null &&
            confirmError(
              baselineBody: baseline.body, quoteBody: broken.body, repairedBody: repaired.body,
              baselineStatus: baseline.status, baselineLen: lenOf(baseline),
              repairedStatus: repaired.status, repairedLen: lenOf(repaired),
            )) {
          final hit = matchDbError(broken.body)!;
          pr
            ..confirmed = true
            ..technique = SqliTechnique.error
            ..dbms = hit.$1
            ..confidence = 98;
          pr.proof
            ..add('Boundary "${b.name}": payload "$base${b.prefix}" raised a ${hit.$1} error.')
            ..add('Payload "$base${b.prefix}${b.suffix}" removed the error and restored the page.');
          return pr;
        }
      }
    }

    // 2. Boolean-blind over each boundary.
    if (!cancelled()) {
      for (final b in sqlBoundaries) {
        if (cancelled()) break;
        progress?.call('Confirming $where (boolean ${b.name})…');
        final trues = <(int, int)>[];
        final falses = <(int, int)>[];
        for (final (t, f) in boolPairs) {
          final tr = await probe('$base${b.prefix}$t${b.suffix}', 'boolean-true (${b.name})');
          final fr = await probe('$base${b.prefix}$f${b.suffix}', 'boolean-false (${b.name})');
          if (tr != null) trues.add((tr.status, lenOf(tr)));
          if (fr != null) falses.add((fr.status, lenOf(fr)));
        }
        if (confirmBoolean(baseStatus: baseline.status, baseLen: lenOf(baseline), trues: trues, falses: falses)) {
          pr
            ..confirmed = true
            ..technique = SqliTechnique.boolean
            ..confidence = 92;
          pr.proof
            ..add('Boundary "${b.name}": TRUE conditions (1=1, 7=7) matched the baseline.')
            ..add('FALSE conditions (1=2, 7=8) diverged consistently.');
          return pr;
        }
      }
    }

    // 3. Arithmetic-inline (numeric base only).
    if (isNumeric(base) && !cancelled()) {
      progress?.call('Confirming $where (arithmetic)…');
      final n = int.parse(base.trim());
      final same = await probe('${n + 1}-1', 'arithmetic (${n + 1}-1)');
      final diff = await probe('${n + 1}', 'arithmetic (${n + 1})');
      if (same != null && diff != null &&
          confirmArithmetic(
            baseStatus: baseline.status, baseLen: lenOf(baseline),
            sameStatus: same.status, sameLen: lenOf(same),
            diffStatus: diff.status, diffLen: lenOf(diff),
          )) {
        pr
          ..confirmed = true
          ..technique = SqliTechnique.arithmetic
          ..confidence = 90;
        pr.proof
          ..add('"${n + 1}-1" rendered like "$n" (arithmetic evaluated in SQL).')
          ..add('"${n + 1}" rendered differently.');
        return pr;
      }
    }

    // 4. Time-blind (works for every method, HEAD included).
    if (includeTimeBased && !cancelled()) {
      for (final fam in timeFamilies) {
        if (cancelled()) break;
        progress?.call('Confirming $where (time ${fam.dbms})…');
        final short = await probe(base + fam.template.replaceAll('SEC', '2'), 'time-2s (${fam.dbms})', timeout: const Duration(seconds: 10));
        final long = await probe(base + fam.template.replaceAll('SEC', '6'), 'time-6s (${fam.dbms})', timeout: const Duration(seconds: 14));
        if (short != null && long != null &&
            confirmTime(baselineMs: baseline.elapsedMs, shortMs: short.elapsedMs, shortSec: 2, longMs: long.elapsedMs, longSec: 6)) {
          pr
            ..confirmed = true
            ..technique = SqliTechnique.time
            ..dbms = fam.dbms
            ..confidence = 88;
          pr.proof
            ..add('${fam.dbms}: SLEEP(2)≈${(short.elapsedMs / 1000).toStringAsFixed(1)}s, SLEEP(6)≈${(long.elapsedMs / 1000).toStringAsFixed(1)}s (baseline ${(baseline.elapsedMs / 1000).toStringAsFixed(1)}s).')
            ..add('The delay scaled with the requested sleep.');
          return pr;
        }
      }
    }
    return pr;
  }

  /// Convenience: confirm every GET query parameter of a single URL.
  static Future<SqliReport> scan(
    String url, {
    bool Function()? isCancelled,
    void Function(String)? progress,
    bool includeTimeBased = true,
  }) async {
    final report = SqliReport(url);
    final params = paramsOf(url);
    if (params.isEmpty) {
      report.note = 'No query parameters in the URL - add e.g. ?id=1 to test.';
      return report;
    }
    for (final param in params) {
      if (isCancelled?.call() ?? false) break;
      final point = InjectionPoint(method: HttpVerb.get, url: url, location: InjLocation.query, name: param);
      report.params.add(await confirmPoint(point, isCancelled: isCancelled, progress: progress, includeTimeBased: includeTimeBased));
    }
    return report;
  }

  /// The requests whose technique matches the confirmed technique - the ones
  /// a defender can replay to reproduce the finding.
  static String reproSteps(ParamResult p) {
    final key = switch (p.technique) {
      SqliTechnique.error => 'error',
      SqliTechnique.boolean => 'boolean',
      SqliTechnique.arithmetic => 'arithmetic',
      SqliTechnique.time => 'time',
      SqliTechnique.none => '',
    };
    final hits = p.trace.where((t) => key.isNotEmpty && t.technique.startsWith(key));
    if (hits.isEmpty) return '';
    return 'Requests sent:\n${hits.map((t) => '• ${t.request}\n    → ${t.signalLine}').join('\n')}';
  }

  static List<Finding> findings(SqliReport report) => [
        for (final p in report.params.where((p) => p.confirmed))
          Finding(
            id: 'sqli:${report.url}:${p.param}',
            title: 'SQL injection confirmed: "${p.param}"${p.dbms.isEmpty ? '' : ' (${p.dbms})'}',
            severity: Severity.high,
            fix: 'Use parameterized queries / prepared statements for this parameter; never build SQL by string '
                'concatenation. Add least-privilege DB accounts and a WAF as defence in depth.',
            detail: 'Entry point: ${p.entryPoint}\nEndpoint: ${report.url}\n'
                'Injectable via ${p.technique.label} (confidence ${p.confidence}%).\n'
                '${p.evidence}\n${reproSteps(p)}\n'
                'Confirmed non-destructively - no data was extracted.',
            source: Uri.parse(report.url).host,
          ),
      ];
}

/// OPTIONS / allowed-method audit - the test that actually applies to OPTIONS.
class HttpMethodAudit {
  static const risky = ['PUT', 'DELETE', 'TRACE', 'CONNECT', 'PATCH'];

  /// Parse an Allow header into upper-case method names. Pure.
  static List<String> parseAllow(String allow) => allow
      .split(RegExp(r'[,\s]+'))
      .map((s) => s.trim().toUpperCase())
      .where((s) => s.isNotEmpty)
      .toList();

  static List<String> riskyIn(List<String> allowed) => allowed.where(risky.contains).toList();

  static Future<(List<String> allowed, List<String> risky, int status)> run(String url) async {
    final p = await SqliScan.send(HttpVerb.options, url);
    final allowed = parseAllow(p?.allow ?? '');
    return (allowed, riskyIn(allowed), p?.status ?? 0);
  }

  static Finding? finding(String url, List<String> allowed, List<String> riskyEnabled) {
    if (riskyEnabled.isEmpty) return null;
    return Finding(
      id: 'http-methods:$url',
      title: 'Dangerous HTTP methods enabled: ${riskyEnabled.join(', ')}',
      severity: riskyEnabled.contains('TRACE') || riskyEnabled.contains('PUT') ? Severity.medium : Severity.low,
      fix: 'Disable unused HTTP methods at the web server / framework. PUT/DELETE allow writing or removing '
          'resources; TRACE enables Cross-Site Tracing; restrict to the methods the app actually needs.',
      detail: 'An OPTIONS request to $url advertised: ${allowed.join(', ')}. '
          'Risky methods enabled: ${riskyEnabled.join(', ')}.',
      source: Uri.parse(url).host,
    );
  }
}
