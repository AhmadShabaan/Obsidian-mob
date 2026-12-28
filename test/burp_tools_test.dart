import 'package:flutter_test/flutter_test.dart';
import 'package:obsidian_audit/burp_tools.dart';

void main() {
  group('Codecs — reversible transforms round-trip', () {
    const sample = "Hello, <World> & 'friends' 123!";

    test('URL encode/decode', () {
      final enc = Codecs.apply(CodecOp.urlEncode, sample);
      expect(Codecs.apply(CodecOp.urlDecode, enc), sample);
    });

    test('Base64 encode/decode', () {
      final enc = Codecs.apply(CodecOp.base64Encode, sample);
      expect(Codecs.apply(CodecOp.base64Decode, enc), sample);
    });

    test('Base64URL decode handles - and _ and missing padding', () {
      // {"a":1} => eyJhIjoxfQ
      expect(Codecs.apply(CodecOp.base64UrlDecode, 'eyJhIjoxfQ'), '{"a":1}');
    });

    test('ASCII hex encode/decode', () {
      final enc = Codecs.apply(CodecOp.hexEncode, sample);
      expect(RegExp(r'^[0-9a-f]+$').hasMatch(enc), isTrue);
      expect(Codecs.apply(CodecOp.hexDecode, enc), sample);
    });

    test('Octal encode/decode', () {
      final enc = Codecs.apply(CodecOp.octalEncode, 'AB');
      expect(enc, '101 102');
      expect(Codecs.apply(CodecOp.octalDecode, enc), 'AB');
    });

    test('Binary encode/decode', () {
      final enc = Codecs.apply(CodecOp.binaryEncode, 'A');
      expect(enc, '01000001');
      expect(Codecs.apply(CodecOp.binaryDecode, enc), 'A');
      // tolerant of no spaces
      expect(Codecs.apply(CodecOp.binaryDecode, '0100000101000010'), 'AB');
    });

    test('HTML encode/decode', () {
      final enc = Codecs.apply(CodecOp.htmlEncode, '<a href="x">&');
      expect(enc.contains('&lt;'), isTrue);
      expect(Codecs.apply(CodecOp.htmlDecode, enc), '<a href="x">&');
      expect(Codecs.apply(CodecOp.htmlDecode, '&#65;&#x42;'), 'AB');
    });

    test('GZIP compress/decompress', () {
      final enc = Codecs.apply(CodecOp.gzipCompress, sample);
      expect(Codecs.apply(CodecOp.gzipDecompress, enc), sample);
    });

    test('Deflate/Inflate', () {
      final enc = Codecs.apply(CodecOp.deflateCompress, sample);
      expect(Codecs.apply(CodecOp.deflateInflate, enc), sample);
    });
  });

  group('Codecs — hashes', () {
    test('known digests', () {
      expect(Codecs.apply(CodecOp.md5, 'abc'), '900150983cd24fb0d6963f7d28e17f72');
      expect(Codecs.apply(CodecOp.sha1, 'abc'), 'a9993e364706816aba3e25717850c26c9cd0d89d');
      expect(Codecs.apply(CodecOp.sha256, 'abc'),
          'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
    });
    test('sha384/sha512 produce the right length', () {
      expect(Codecs.apply(CodecOp.sha384, 'abc').length, 96);
      expect(Codecs.apply(CodecOp.sha512, 'abc').length, 128);
    });
  });

  group('Codecs — JWT and smart decode', () {
    const jwt = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjMiLCJuYW1lIjoiQSJ9.sig';

    test('JWT decode shows header and payload', () {
      final out = Codecs.apply(CodecOp.jwtDecode, jwt);
      expect(out.contains('HS256'), isTrue);
      expect(out.contains('"sub"'), isTrue);
      expect(out.contains('Signature'), isTrue);
    });

    test('smart decode detects percent, html, base64 and jwt', () {
      expect(Codecs.apply(CodecOp.smartDecode, 'a%20b'), 'a b');
      expect(Codecs.apply(CodecOp.smartDecode, 'x&lt;y'), 'x<y');
      expect(Codecs.apply(CodecOp.smartDecode, 'aGVsbG8='), 'hello');
      expect(Codecs.apply(CodecOp.smartDecode, jwt).contains('HS256'), isTrue);
    });

    test('smart decode throws when nothing matches', () {
      expect(() => Codecs.apply(CodecOp.smartDecode, '~~plain text~~'), throwsFormatException);
    });
  });

  group('Intruder — positions & attack generation', () {
    IntruderConfig cfg(AttackType a, {String url = 'https://h/', String body = ''}) =>
        IntruderConfig(attack: a, method: 'POST', url: url, body: body);

    test('positions read base values in order across url, headers, body', () {
      final c = IntruderConfig(attack: AttackType.sniper, method: 'POST',
          url: 'https://h/?a=§1§', headersRaw: 'X: §h§', body: 'u=§admin§&p=§pw§');
      expect(Intruder.positions(c), ['1', 'h', 'admin', 'pw']);
    });

    test('resolve substitutes payloads and keeps base for nulls', () {
      final c = cfg(AttackType.sniper, url: 'https://h/?u=§admin§&p=§x§');
      final (url, _, _) = Intruder.resolve(c, ['root', null]);
      expect(url, 'https://h/?u=root&p=x'); // second position kept its base
    });

    test('sniper: one position at a time, others base', () {
      final a = Intruder.assignments(AttackType.sniper, 2, [['A', 'B']]);
      expect(a.length, 4); // 2 positions × 2 payloads
      expect(a[0], ['A', null]);
      expect(a[1], ['B', null]);
      expect(a[2], [null, 'A']);
    });

    test('battering ram: same payload in all positions', () {
      final a = Intruder.assignments(AttackType.batteringRam, 2, [['A', 'B']]);
      expect(a, [['A', 'A'], ['B', 'B']]);
    });

    test('pitchfork: lockstep over per-position sets', () {
      final a = Intruder.assignments(AttackType.pitchfork, 2, [['u1', 'u2'], ['p1', 'p2', 'p3']]);
      expect(a, [['u1', 'p1'], ['u2', 'p2']]); // min length 2
    });

    test('cluster bomb: cartesian product (user × password)', () {
      final a = Intruder.assignments(AttackType.clusterBomb, 2, [['u1', 'u2'], ['p1', 'p2']]);
      expect(a.length, 4);
      expect(a, containsAll([['u1', 'p1'], ['u1', 'p2'], ['u2', 'p1'], ['u2', 'p2']]));
    });

    test('empty sets produce no requests', () {
      expect(Intruder.assignments(AttackType.clusterBomb, 2, [['u'], <String>[]]), isEmpty);
      expect(Intruder.assignments(AttackType.sniper, 0, [['x']]), isEmpty);
    });

    test('cap bounds a huge cluster bomb', () {
      final big = List.generate(200, (i) => 'p$i');
      final a = Intruder.assignments(AttackType.clusterBomb, 2, [big, big], cap: 100);
      expect(a.length, lessThanOrEqualTo(100));
    });

    test('parseList drops blank lines', () {
      expect(Intruder.parseList('a\n\n b \n'), ['a', ' b']);
    });
  });

  group('Comparer', () {
    test('line diff marks added and removed', () {
      final d = Comparer.diffLines('a\nb\nc', 'a\nx\nc');
      final s = Comparer.stats(d);
      expect(s.same, 2);      // a and c
      expect(s.added, 1);     // x
      expect(s.removed, 1);   // b
    });
    test('identical inputs are all same', () {
      final d = Comparer.diffLines('one\ntwo', 'one\ntwo');
      expect(Comparer.stats(d).same, 2);
      expect(d.every((l) => l.op == DiffOp.same), isTrue);
    });
  });

  group('Repeater request rendering', () {
    test('parseHeaderBlock builds an ordered map', () {
      final h = Repeater.parseHeaderBlock('Content-Type: text/html\nX-A: 1\n\nbogus');
      expect(h['Content-Type'], 'text/html');
      expect(h['X-A'], '1');
      expect(h.length, 2);
    });
    test('rawRequest includes method, path, host and headers', () {
      final ex = HttpExchange(
        method: 'POST', url: 'https://host.example/p?q=1',
        reqHeaders: {'Content-Type': 'application/json'}, reqBody: '{}', at: DateTime(2026),
      );
      final raw = ex.rawRequest;
      expect(raw.contains('POST /p?q=1 HTTP/1.1'), isTrue);
      expect(raw.contains('Host: host.example'), isTrue);
      expect(raw.contains('Content-Type: application/json'), isTrue);
    });
  });
}
