import 'package:flutter_test/flutter_test.dart';
import 'package:obsidian_audit/sqli_scan.dart';
import 'package:obsidian_audit/sqli_site_scan.dart';

void main() {
  group('DB error signatures', () {
    test('identifies the DBMS from a known error string', () {
      expect(SqliScan.matchDbError("You have an error in your SQL syntax near '''")?.$1, 'MySQL');
      expect(SqliScan.matchDbError('Unclosed quotation mark after the character string')?.$1, 'MSSQL');
      expect(SqliScan.matchDbError('Warning: pg_query(): ERROR')?.$1, 'PostgreSQL');
      expect(SqliScan.matchDbError('ORA-01756: quoted string not properly terminated')?.$1, 'Oracle');
      expect(SqliScan.matchDbError('SQLITE_ERROR: unrecognized token:')?.$1, 'SQLite');
    });

    test('a normal page is not flagged', () {
      expect(SqliScan.matchDbError('<html><body>Welcome to the shop</body></html>'), isNull);
    });
  });

  group('samePage / differs', () {
    test('samePage tolerates <=2% length jitter, same status', () {
      expect(SqliScan.samePage(200, 10000, 200, 10150), isTrue);
      expect(SqliScan.samePage(200, 10000, 200, 10300), isFalse);
      expect(SqliScan.samePage(200, 10000, 500, 10000), isFalse);
    });
    test('differs on status change or >5% length', () {
      expect(SqliScan.differs(200, 10000, 500, 10000), isTrue);
      expect(SqliScan.differs(200, 10000, 200, 2000), isTrue);
      expect(SqliScan.differs(200, 10000, 200, 10100), isFalse);
    });
  });

  group('error-based proof (break then repair)', () {
    test('confirms when quote errors and repair restores the baseline', () {
      expect(
        SqliScan.confirmError(
          baselineBody: '<html>product 5</html>',
          quoteBody: "You have an error in your SQL syntax near ''' at line 1",
          repairedBody: '<html>product 5</html>',
          baselineStatus: 200, baselineLen: 23,
          repairedStatus: 200, repairedLen: 23,
        ),
        isTrue,
      );
    });

    test('does not confirm if the app already prints SQL errors', () {
      expect(
        SqliScan.confirmError(
          baselineBody: 'SQLITE_ERROR shown on every page',
          quoteBody: 'SQLITE_ERROR: unrecognized token',
          repairedBody: 'SQLITE_ERROR shown on every page',
          baselineStatus: 200, baselineLen: 30, repairedStatus: 200, repairedLen: 30,
        ),
        isFalse,
      );
    });

    test('does not confirm if the quote raised no error', () {
      expect(
        SqliScan.confirmError(
          baselineBody: 'ok', quoteBody: 'still ok', repairedBody: 'ok',
          baselineStatus: 200, baselineLen: 2, repairedStatus: 200, repairedLen: 2,
        ),
        isFalse,
      );
    });

    test('does not confirm if repair did not restore the page', () {
      expect(
        SqliScan.confirmError(
          baselineBody: 'ok',
          quoteBody: 'You have an error in your SQL syntax',
          repairedBody: 'You have an error in your SQL syntax',
          baselineStatus: 200, baselineLen: 2, repairedStatus: 500, repairedLen: 40,
        ),
        isFalse,
      );
    });
  });

  group('boolean-blind proof', () {
    test('confirms when all TRUE match baseline and all FALSE differ', () {
      expect(
        SqliScan.confirmBoolean(
          baseStatus: 200, baseLen: 10000,
          trues: [(200, 10050), (200, 9980)],
          falses: [(200, 2000), (404, 300)],
        ),
        isTrue,
      );
    });

    test('needs at least two of each', () {
      expect(
        SqliScan.confirmBoolean(baseStatus: 200, baseLen: 10000, trues: [(200, 10000)], falses: [(200, 2000)]),
        isFalse,
      );
    });

    test('not confirmed if a TRUE diverges or a FALSE matches', () {
      expect(
        SqliScan.confirmBoolean(
          baseStatus: 200, baseLen: 10000,
          trues: [(200, 10000), (200, 3000)], // second TRUE diverges
          falses: [(200, 2000), (200, 2100)],
        ),
        isFalse,
      );
      expect(
        SqliScan.confirmBoolean(
          baseStatus: 200, baseLen: 10000,
          trues: [(200, 10000), (200, 10050)],
          falses: [(200, 2000), (200, 10000)], // second FALSE matches baseline
        ),
        isFalse,
      );
    });
  });

  group('arithmetic-inline proof', () {
    test('confirms when n-1+1 matches baseline and n+1 differs', () {
      expect(
        SqliScan.confirmArithmetic(
          baseStatus: 200, baseLen: 8000,
          sameStatus: 200, sameLen: 8010,
          diffStatus: 200, diffLen: 1200,
        ),
        isTrue,
      );
    });
    test('not confirmed if the off-by-one page is identical', () {
      expect(
        SqliScan.confirmArithmetic(
          baseStatus: 200, baseLen: 8000, sameStatus: 200, sameLen: 8010, diffStatus: 200, diffLen: 8010,
        ),
        isFalse,
      );
    });
    test('isNumeric', () {
      expect(SqliScan.isNumeric('42'), isTrue);
      expect(SqliScan.isNumeric('-7'), isTrue);
      expect(SqliScan.isNumeric('4a'), isFalse);
      expect(SqliScan.isNumeric('books'), isFalse);
    });
  });

  group('time-blind proof (scales with sleep)', () {
    test('confirms when the long sleep is slower than both baseline and the short sleep', () {
      expect(
        SqliScan.confirmTime(baselineMs: 300, shortMs: 2300, shortSec: 2, longMs: 6200, longSec: 6),
        isTrue,
      );
    });
    test('rejects a constant slow endpoint (long not slower than short)', () {
      expect(
        SqliScan.confirmTime(baselineMs: 300, shortMs: 6000, shortSec: 2, longMs: 6100, longSec: 6),
        isFalse,
      );
    });
    test('rejects when baseline itself is slow', () {
      expect(
        SqliScan.confirmTime(baselineMs: 4000, shortMs: 6000, shortSec: 2, longMs: 10000, longSec: 6),
        isFalse,
      );
    });
  });

  group('URL parameter handling', () {
    test('lists query parameters', () {
      expect(SqliScan.paramsOf('https://site/p?id=1&cat=books'), ['id', 'cat']);
      expect(SqliScan.paramsOf('https://site/p'), isEmpty);
    });
    test('replaces one parameter and keeps the rest', () {
      final q = Uri.parse(SqliScan.withParam('https://site/p?id=1&cat=books', 'id', "1'")).queryParameters;
      expect(q['id'], "1'");
      expect(q['cat'], 'books');
    });
  });

  group('injection-point mutation across methods/locations', () {
    test('query mutation changes only the URL', () {
      final p = InjectionPoint(method: HttpVerb.get, url: 'https://s/p?id=1&c=2', location: InjLocation.query, name: 'id');
      final m = SqliScan.mutate(p, "1'");
      expect(Uri.parse(m.url).queryParameters['id'], "1'");
      expect(Uri.parse(m.url).queryParameters['c'], '2');
      expect(m.body, isEmpty);
    });
    test('POST body mutation changes only the field', () {
      final p = InjectionPoint(method: HttpVerb.post, url: 'https://s/login', location: InjLocation.body,
          name: 'user', body: {'user': 'a', 'pass': 'b'});
      final m = SqliScan.mutate(p, "a'");
      expect(m.method, HttpVerb.post);
      expect(m.body['user'], "a'");
      expect(m.body['pass'], 'b');
    });
    test('header and cookie mutation', () {
      final hp = InjectionPoint(method: HttpVerb.get, url: 'https://s/', location: InjLocation.header,
          name: 'User-Agent', headers: {'User-Agent': 'x'});
      expect(SqliScan.mutate(hp, 'x\'').headers['User-Agent'], "x'");
      final cp = InjectionPoint(method: HttpVerb.get, url: 'https://s/', location: InjLocation.cookie,
          name: 'id', cookies: {'id': '1'});
      expect(SqliScan.mutate(cp, "1'").cookies['id'], "1'");
    });
    test('baseValue reads from the right place', () {
      expect(InjectionPoint(method: HttpVerb.get, url: 'https://s/p?id=9', location: InjLocation.query, name: 'id').baseValue, '9');
      expect(InjectionPoint(method: HttpVerb.post, url: 'https://s/', location: InjLocation.body, name: 'q', body: {'q': 'hi'}).baseValue, 'hi');
    });
  });

  group('HTTP method audit (OPTIONS)', () {
    test('parses an Allow header', () {
      expect(HttpMethodAudit.parseAllow('GET, POST, OPTIONS, PUT'), ['GET', 'POST', 'OPTIONS', 'PUT']);
      expect(HttpMethodAudit.parseAllow(''), isEmpty);
    });
    test('flags risky methods only', () {
      expect(HttpMethodAudit.riskyIn(['GET', 'POST', 'OPTIONS']), isEmpty);
      expect(HttpMethodAudit.riskyIn(['GET', 'PUT', 'DELETE', 'TRACE']), ['PUT', 'DELETE', 'TRACE']);
    });
    test('finding only when something risky is enabled', () {
      expect(HttpMethodAudit.finding('https://s/', ['GET', 'POST'], []), isNull);
      final f = HttpMethodAudit.finding('https://s/', ['GET', 'PUT'], ['PUT'])!;
      expect(f.severity.label, 'Medium');
      expect(f.title, contains('PUT'));
    });
  });

  group('site crawl extraction', () {
    test('resolveLink keeps same-site http(s), drops the rest', () {
      final base = Uri.parse('https://site.com/dir/page');
      expect(SqliScan2.resolve(base, '/a?x=1'), 'https://site.com/a?x=1');
      expect(SqliScan2.resolve(base, 'https://other.com/x'), isNull);
      expect(SqliScan2.resolve(base, 'mailto:a@b.com'), isNull);
      expect(SqliScan2.resolve(base, '#frag'), isNull);
      expect(SqliScan2.resolve(base, 'javascript:void(0)'), isNull);
    });

    test('extractPoints finds GET-link params and a POST form field', () {
      const html = '''
        <a href="/list.php?id=5&cat=2">x</a>
        <a href="https://evil.com/?q=1">off</a>
        <form action="/login" method="POST">
          <input name="user" value="admin">
          <input name="pass" type="password">
        </form>
      ''';
      final (points, links) = SqliScan2.extract('https://site.com/home', html);
      // GET query points from the link
      final getQ = points.where((p) => p.method == HttpVerb.get && p.location == InjLocation.query).map((p) => p.name).toSet();
      expect(getQ.containsAll({'id', 'cat'}), isTrue);
      // POST body points from the form
      final postB = points.where((p) => p.method == HttpVerb.post && p.location == InjLocation.body).map((p) => p.name).toSet();
      expect(postB.containsAll({'user', 'pass'}), isTrue);
      // same-site links only
      expect(links.any((l) => l.contains('evil.com')), isFalse);
      expect(links.any((l) => l.contains('site.com/list.php')), isTrue);
    });

    test('information-page link: GET only by default, GET+OPTIONS+HEAD with allMethods', () {
      const html = '<a href="/list.php?id=5">x</a>';
      final (plain, _) = SqliSiteScan.extractPoints('https://site.com/', html);
      expect(plain.map((p) => p.method).toSet(), {HttpVerb.get});
      final (all, _) = SqliSiteScan.extractPoints('https://site.com/', html, allMethods: true);
      final idMethods = all.where((p) => p.name == 'id').map((p) => p.method).toSet();
      expect(idMethods, {HttpVerb.get, HttpVerb.options, HttpVerb.head});
      // all delivered in the query string
      expect(all.where((p) => p.name == 'id').every((p) => p.location == InjLocation.query), isTrue);
    });

    test('form fields: POST+PUT body plus OPTIONS/HEAD read tests with allMethods', () {
      const html = '''
        <form action="/search" method="GET"><input name="q" value="a"></form>
      ''';
      final (all, _) = SqliSiteScan.extractPoints('https://site.com/', html, allMethods: true);
      final q = all.where((p) => p.name == 'q').toList();
      // write methods carry the field in the body
      final body = q.where((p) => p.location == InjLocation.body);
      expect(body.map((p) => p.method).toSet().containsAll({HttpVerb.post, HttpVerb.put}), isTrue);
      // read methods (OPTIONS/HEAD) + native GET query
      final query = q.where((p) => p.location == InjLocation.query).map((p) => p.method).toSet();
      expect(query.containsAll({HttpVerb.get, HttpVerb.options, HttpVerb.head}), isTrue);
    });

    test('renderRequest shows endpoint and payload per location', () {
      final q = InjectionPoint(method: HttpVerb.get, url: 'https://s/p?id=1&c=2', location: InjLocation.query, name: 'id');
      expect(SqliScan.renderRequest(q, "1'"), 'GET https://s/p?id=1%27&c=2');
      final b = InjectionPoint(method: HttpVerb.post, url: 'https://s/login', location: InjLocation.body,
          name: 'user', body: {'user': 'a', 'pass': 'b'});
      final br = SqliScan.renderRequest(b, "a'");
      expect(br, startsWith('POST https://s/login'));
      expect(br, contains("[body] user=a'&pass=b"));
      final h = InjectionPoint(method: HttpVerb.get, url: 'https://s/', location: InjLocation.header,
          name: 'User-Agent', headers: {'User-Agent': 'x'});
      expect(SqliScan.renderRequest(h, "x'"), contains("[header] User-Agent: x'"));
      final c = InjectionPoint(method: HttpVerb.get, url: 'https://s/', location: InjLocation.cookie,
          name: 'id', cookies: {'id': '1'});
      expect(SqliScan.renderRequest(c, "1'"), contains("[cookie] id=1'"));
    });

    test('entryPoint reads method/location/param', () {
      final pr = ParamResult('id', method: 'POST', location: 'body', url: 'https://s/');
      expect(pr.entryPoint, 'POST body:id');
      expect(pr.trace, isEmpty);
    });

    test('headerPoints seeds header and cookie locations', () {
      final hp = SqliSiteScan.headerPoints('https://site.com/p');
      expect(hp.where((p) => p.location == InjLocation.header).map((p) => p.name).toSet(),
          {'User-Agent', 'Referer', 'X-Forwarded-For'});
      expect(hp.any((p) => p.location == InjLocation.cookie), isTrue);
    });
  });
}

/// Thin aliases so the test reads cleanly (the crawl helpers live in sqli_site_scan).
class SqliScan2 {
  static String? resolve(Uri base, String href) => SqliSiteScan.resolveLink(base, href);
  static (List<InjectionPoint>, List<String>) extract(String url, String html) => SqliSiteScan.extractPoints(url, html);
}
