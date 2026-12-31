import 'package:flutter_test/flutter_test.dart';
import 'package:obsidian_audit/protocol_decode.dart';

/// Flatten the dissection tree to "label || detail" strings for easy assertions.
List<String> _flat(List<DissectNode> roots) {
  final out = <String>[];
  void walk(DissectNode n) {
    out.add('${n.label} || ${n.detail}');
    for (final c in n.children) {
      walk(c);
    }
  }

  for (final r in roots) {
    walk(r);
  }
  return out;
}

bool _any(List<String> rows, String needle) => rows.any((r) => r.contains(needle));

void main() {
  group('decodePayload', () {
    test('hex with separators', () {
      expect(decodePayload('de ad:be-ef', PayloadEncoding.hex), [0xde, 0xad, 0xbe, 0xef]);
    });
    test('base64', () {
      expect(decodePayload('AAAA', PayloadEncoding.base64), [0, 0, 0]);
    });
    test('auto picks hex', () {
      expect(decodePayload('deadbeef', PayloadEncoding.auto), [0xde, 0xad, 0xbe, 0xef]);
    });
    test('odd hex throws', () {
      expect(() => decodePayload('abc', PayloadEncoding.hex), throwsFormatException);
    });
  });

  test('IPv4 + TCP SYN', () {
    const hex =
        '450000280000400040060000c0a80001c0a800021f90005000000001000000005002ffff00000000';
    final rows = _flat(Dissector.dissect(decodePayload(hex, PayloadEncoding.hex)));
    expect(_any(rows, 'Internet Protocol v4'), isTrue);
    expect(_any(rows, 'Source || 192.168.0.1'), isTrue);
    expect(_any(rows, 'Destination || 192.168.0.2'), isTrue);
    expect(_any(rows, 'Transmission Control Protocol'), isTrue);
    expect(_any(rows, 'Source port || 8080'), isTrue);
    expect(_any(rows, '(HTTP)'), isTrue); // dst port 80
    expect(_any(rows, 'SYN'), isTrue);
  });

  test('DNS query for example.com A', () {
    const hex = '123401000001000000000000076578616d706c6503636f6d0000010001';
    final rows = _flat(Dissector.dissect(decodePayload(hex, PayloadEncoding.hex), hint: TopLayer.dns));
    expect(_any(rows, 'Domain Name System'), isTrue);
    expect(_any(rows, 'query'), isTrue);
    expect(_any(rows, 'Query: example.com'), isTrue);
    expect(_any(rows, ' || A'), isTrue);
  });

  test('HTTP request auto-detected from raw text', () {
    final rows = _flat(Dissector.dissect(
      decodePayload('GET /login HTTP/1.1\r\nHost: example.com\r\n\r\n', PayloadEncoding.rawLatin1),
    ));
    expect(_any(rows, 'Hypertext Transfer Protocol'), isTrue);
    expect(_any(rows, 'GET /login HTTP/1.1'), isTrue);
    expect(_any(rows, 'Host || example.com'), isTrue);
  });

  test('TLS application-data record is flagged opaque', () {
    const hex = '1703030005aabbccddee';
    final rows = _flat(Dissector.dissect(decodePayload(hex, PayloadEncoding.hex)));
    expect(_any(rows, 'Application Data'), isTrue);
    expect(_any(rows, 'opaque'), isTrue);
  });
}
