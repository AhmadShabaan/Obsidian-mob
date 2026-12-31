import 'package:flutter_test/flutter_test.dart';
import 'package:obsidian_audit/burp_tools.dart';

void main() {
  group('hex decode', () {
    test('continuous', () {
      expect(Codecs.apply(CodecOp.hexDecode, '48656c6c6f'), 'Hello');
    });
    test('space-separated', () {
      expect(Codecs.apply(CodecOp.hexDecode, '48 65 6c 6c 6f'), 'Hello');
    });
    test('0x-prefixed and comma-separated', () {
      expect(Codecs.apply(CodecOp.hexDecode, '0x48,0x65,0x6c,0x6c,0x6f'), 'Hello');
    });
  });

  group('decimal', () {
    test('decode', () {
      expect(Codecs.apply(CodecOp.decimalDecode, '72 101 108 108 111'), 'Hello');
    });
    test('encode', () {
      expect(Codecs.apply(CodecOp.decimalEncode, 'Hi'), '72 105');
    });
    test('rejects out-of-range byte', () {
      expect(() => Codecs.apply(CodecOp.decimalDecode, '300'), throwsFormatException);
    });
  });

  group('octal / binary still work', () {
    test('octal', () {
      expect(Codecs.apply(CodecOp.octalDecode, '110 145 154 154 157'), 'Hello');
    });
    test('binary', () {
      expect(Codecs.apply(CodecOp.binaryDecode, '01001000 01101001'), 'Hi');
    });
  });

  test('decimal appears in the Decode dropdown (isEncode == false)', () {
    final decodeOps = CodecOp.values.where((o) => !o.isEncode).toList();
    expect(decodeOps.contains(CodecOp.decimalDecode), isTrue);
    expect(decodeOps.contains(CodecOp.hexDecode), isTrue);
  });
}
