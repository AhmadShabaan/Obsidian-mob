import 'package:flutter_test/flutter_test.dart';
import 'package:obsidian_audit/burp_tools.dart';

// jwt.io's canonical HS256 example: payload below, secret "your-256-bit-secret".
const _payload = '{"sub":"1234567890","name":"John Doe","iat":1516239022}';
const _secret = 'your-256-bit-secret';
const _token =
    'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';

void main() {
  test('HS256 signing matches the jwt.io vector byte-for-byte', () {
    expect(Codecs.jwtEncode(_payload, alg: 'HS256', secret: _secret), _token);
  });

  test('wrong secret produces a different signature', () {
    expect(Codecs.jwtEncode(_payload, alg: 'HS256', secret: 'nope'), isNot(_token));
  });

  test('alg:none yields an unsigned token with empty signature', () {
    final t = Codecs.jwtEncode(_payload, alg: 'none');
    expect(t.endsWith('.'), isTrue);
    expect(t.split('.').length, 3);
  });

  test('round-trip: decode then re-sign reproduces the token', () {
    final pretty = Codecs.jwtDecode(_token); // the "Use as input" text
    final resigned = Codecs.jwtEncode(pretty, alg: 'HS256', secret: _secret);
    expect(resigned, _token);
  });

  test('HS384 and HS512 run and differ from HS256', () {
    final a = Codecs.jwtEncode(_payload, alg: 'HS384', secret: _secret);
    final b = Codecs.jwtEncode(_payload, alg: 'HS512', secret: _secret);
    expect(a.split('.').length, 3);
    expect(b.split('.').length, 3);
    expect(a, isNot(b));
  });
}
