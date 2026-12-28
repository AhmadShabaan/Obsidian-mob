import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as c;
import 'package:pointycastle/api.dart';
import 'package:pointycastle/block/desede_engine.dart';
import 'package:pointycastle/digests/md4.dart';
import 'package:pointycastle/digests/ripemd160.dart';
import 'package:pointycastle/digests/sha3.dart';
import 'package:pointycastle/digests/whirlpool.dart';

/// Obsidian's offline dictionary cracker - a pure-Dart, hashcat/john-style
/// "straight" (-a 0) attack. It takes a hash, runs a wordlist through the right
/// algorithm, and reports the plaintext when a digest matches. Everything runs
/// on the device; no hash or candidate ever leaves it.
///
/// Real hashcat is a GPU/OpenCL binary and cannot run inside an Android app, so
/// this covers the CPU-feasible modes (the great majority of real-world hashes).
/// Slow KDFs (bcrypt, scrypt, argon2, PBKDF2-heavy) and binary-format hashes
/// (WPA, Office, PDF, Kerberos…) are recognised where possible but flagged as
/// impractical to crack on a phone rather than pretended to be supported.

enum HashKind {
  // --- raw / unsalted (hex) ---
  md4, md5, sha1, sha224, sha256, sha384, sha512, sha3_256, sha3_512,
  ripemd160, whirlpool, ntlm,
  // --- chained ---
  md5md5, sha1sha1,
  // --- vendor ---
  mysql323, mysql41,
  // --- salted fast (hash:salt) ---
  md5SaltPass, md5PassSalt, sha1SaltPass, sha1PassSalt,
  sha256SaltPass, sha256PassSalt, sha512SaltPass, sha512PassSalt,
  // --- HMAC (key = salt) ---
  hmacMd5, hmacSha1, hmacSha256, hmacSha512,
  // --- unix crypt() (salt + rounds embedded in the hash string) ---
  md5crypt, sha256crypt, sha512crypt, phpass,
  // --- Active Directory auth captures (whole-line, keyed-MAC verify) ---
  krb5asrep, krb5tgs, netNtlmv2, netNtlmv1,
}

extension HashKindInfo on HashKind {
  String get label => switch (this) {
        HashKind.md4 => 'MD4',
        HashKind.md5 => 'MD5',
        HashKind.sha1 => 'SHA-1',
        HashKind.sha224 => 'SHA-224',
        HashKind.sha256 => 'SHA-256',
        HashKind.sha384 => 'SHA-384',
        HashKind.sha512 => 'SHA-512',
        HashKind.sha3_256 => 'SHA3-256',
        HashKind.sha3_512 => 'SHA3-512',
        HashKind.ripemd160 => 'RIPEMD-160',
        HashKind.whirlpool => 'Whirlpool',
        HashKind.ntlm => 'NTLM',
        HashKind.md5md5 => 'md5(md5(\$pass))',
        HashKind.sha1sha1 => 'sha1(sha1(\$pass))',
        HashKind.mysql323 => 'MySQL323 (old)',
        HashKind.mysql41 => 'MySQL 4.1+ / 5.x',
        HashKind.md5SaltPass => 'md5(\$salt.\$pass)',
        HashKind.md5PassSalt => 'md5(\$pass.\$salt)',
        HashKind.sha1SaltPass => 'sha1(\$salt.\$pass)',
        HashKind.sha1PassSalt => 'sha1(\$pass.\$salt)',
        HashKind.sha256SaltPass => 'sha256(\$salt.\$pass)',
        HashKind.sha256PassSalt => 'sha256(\$pass.\$salt)',
        HashKind.sha512SaltPass => 'sha512(\$salt.\$pass)',
        HashKind.sha512PassSalt => 'sha512(\$pass.\$salt)',
        HashKind.hmacMd5 => 'HMAC-MD5 (key=salt)',
        HashKind.hmacSha1 => 'HMAC-SHA1 (key=salt)',
        HashKind.hmacSha256 => 'HMAC-SHA256 (key=salt)',
        HashKind.hmacSha512 => 'HMAC-SHA512 (key=salt)',
        HashKind.md5crypt => 'md5crypt (\$1\$)',
        HashKind.sha256crypt => 'sha256crypt (\$5\$)',
        HashKind.sha512crypt => 'sha512crypt (\$6\$)',
        HashKind.phpass => 'phpass / WordPress (\$P\$)',
        HashKind.krb5asrep => 'Kerberos AS-REP (RC4)',
        HashKind.krb5tgs => 'Kerberoast TGS-REP (RC4)',
        HashKind.netNtlmv2 => 'NetNTLMv2',
        HashKind.netNtlmv1 => 'NetNTLMv1',
      };

  /// The equivalent hashcat `-m` mode, for the operator who wants to run it on a
  /// desktop GPU. Null where hashcat has no direct match.
  int? get hashcatMode => switch (this) {
        HashKind.md4 => 900,
        HashKind.md5 => 0,
        HashKind.sha1 => 100,
        HashKind.sha224 => 1300,
        HashKind.sha256 => 1400,
        HashKind.sha384 => 10800,
        HashKind.sha512 => 1700,
        HashKind.sha3_256 => 17400,
        HashKind.sha3_512 => 17600,
        HashKind.ripemd160 => 6000,
        HashKind.whirlpool => 6100,
        HashKind.ntlm => 1000,
        HashKind.md5md5 => 2600,
        HashKind.sha1sha1 => 4500,
        HashKind.mysql323 => 200,
        HashKind.mysql41 => 300,
        HashKind.md5PassSalt => 10,
        HashKind.md5SaltPass => 20,
        HashKind.sha1PassSalt => 110,
        HashKind.sha1SaltPass => 120,
        HashKind.sha256PassSalt => 1410,
        HashKind.sha256SaltPass => 1420,
        HashKind.sha512PassSalt => 1710,
        HashKind.sha512SaltPass => 1720,
        HashKind.hmacMd5 => 50,
        HashKind.hmacSha1 => 150,
        HashKind.hmacSha256 => 1450,
        HashKind.hmacSha512 => 1750,
        HashKind.md5crypt => 500,
        HashKind.sha256crypt => 7400,
        HashKind.sha512crypt => 1800,
        HashKind.phpass => 400,
        HashKind.krb5asrep => 18200,
        HashKind.krb5tgs => 13100,
        HashKind.netNtlmv2 => 5600,
        HashKind.netNtlmv1 => 5500,
      };

  /// The john-the-ripper format name, for the equivalent-command preview.
  String get johnFormat => switch (this) {
        HashKind.md4 => 'raw-md4',
        HashKind.md5 => 'raw-md5',
        HashKind.sha1 => 'raw-sha1',
        HashKind.sha224 => 'raw-sha224',
        HashKind.sha256 => 'raw-sha256',
        HashKind.sha384 => 'raw-sha384',
        HashKind.sha512 => 'raw-sha512',
        HashKind.sha3_256 => 'raw-sha3',
        HashKind.sha3_512 => 'raw-keccak',
        HashKind.ripemd160 => 'ripemd-160',
        HashKind.whirlpool => 'whirlpool',
        HashKind.ntlm => 'nt',
        HashKind.md5md5 => 'md5(md5(\$p))',
        HashKind.sha1sha1 => 'dynamic_24',
        HashKind.mysql323 => 'mysql',
        HashKind.mysql41 => 'mysql-sha1',
        HashKind.md5SaltPass || HashKind.md5PassSalt => 'dynamic_4',
        HashKind.sha1SaltPass || HashKind.sha1PassSalt => 'dynamic_6',
        HashKind.sha256SaltPass || HashKind.sha256PassSalt => 'dynamic_62',
        HashKind.sha512SaltPass || HashKind.sha512PassSalt => 'dynamic_82',
        HashKind.hmacMd5 => 'hmac-md5',
        HashKind.hmacSha1 => 'hmac-sha1',
        HashKind.hmacSha256 => 'hmac-sha256',
        HashKind.hmacSha512 => 'hmac-sha512',
        HashKind.md5crypt => 'md5crypt',
        HashKind.sha256crypt => 'sha256crypt',
        HashKind.sha512crypt => 'sha512crypt',
        HashKind.phpass => 'phpass',
        HashKind.krb5asrep => 'krb5asrep',
        HashKind.krb5tgs => 'krb5tgs',
        HashKind.netNtlmv2 => 'netntlmv2',
        HashKind.netNtlmv1 => 'netntlm',
      };

  /// True when the mode needs a salt the user supplies separately (hashcat
  /// `hash:salt`). Crypt-style modes carry their salt inside the hash string, so
  /// they are false here.
  bool get needsSalt => switch (this) {
        HashKind.md5SaltPass || HashKind.md5PassSalt ||
        HashKind.sha1SaltPass || HashKind.sha1PassSalt ||
        HashKind.sha256SaltPass || HashKind.sha256PassSalt ||
        HashKind.sha512SaltPass || HashKind.sha512PassSalt ||
        HashKind.hmacMd5 || HashKind.hmacSha1 ||
        HashKind.hmacSha256 || HashKind.hmacSha512 =>
          true,
        _ => false,
      };

  /// True when the whole hash string (not just a hex digest) must match - the
  /// crypt() family, which re-encodes salt+rounds into the output.
  bool get encoded => switch (this) {
        HashKind.md5crypt || HashKind.sha256crypt ||
        HashKind.sha512crypt || HashKind.phpass =>
          true,
        _ => false,
      };

  /// True for the Active Directory capture formats, which paste in as a whole
  /// line and are checked by recomputing a keyed MAC (Kerberos RC4-HMAC) or a
  /// DES/HMAC response (NetNTLM), not by matching a plain hex digest.
  bool get isAuth => switch (this) {
        HashKind.krb5asrep || HashKind.krb5tgs ||
        HashKind.netNtlmv2 || HashKind.netNtlmv1 =>
          true,
        _ => false,
      };
}

/// What a raw hash string was recognised as.
class HashGuess {
  HashGuess(this.kinds, {this.note = ''});
  final List<HashKind> kinds; // most likely first; empty = unknown
  final String note; // e.g. a warning for recognised-but-unsupported formats
  HashKind? get best => kinds.isEmpty ? null : kinds.first;
}

class CrackHit {
  CrackHit(this.plaintext, this.triedAt);
  final String plaintext;
  final int triedAt; // candidate index where it was found
}

class HashCracker {
  // ---- digest helpers (lowercase hex) -------------------------------------
  static Uint8List _md4(List<int> b) => MD4Digest().process(Uint8List.fromList(b));
  static Uint8List _ripemd160(List<int> b) => RIPEMD160Digest().process(Uint8List.fromList(b));
  static Uint8List _sha3(List<int> b, int bits) => SHA3Digest(bits).process(Uint8List.fromList(b));
  static Uint8List _whirlpool(List<int> b) => WhirlpoolDigest().process(Uint8List.fromList(b));

  static String _hex(List<int> b) {
    final sb = StringBuffer();
    for (final x in b) {
      sb.write(x.toRadixString(16).padLeft(2, '0'));
    }
    return sb.toString();
  }

  static List<int> _utf16le(String s) {
    final out = <int>[];
    for (final u in s.codeUnits) {
      out..add(u & 0xff)..add((u >> 8) & 0xff);
    }
    return out;
  }

  /// Compute the comparable representation of [candidate] under [kind]. For
  /// hex modes this is the lowercase hex digest; for encoded modes it is the
  /// full crypt string; both are compared to the parsed target.
  static String compute(HashKind kind, String candidate, {String salt = '', CryptParams? crypt}) {
    final p = utf8.encode(candidate);
    final s = utf8.encode(salt);
    switch (kind) {
      case HashKind.md4:
        return _hex(_md4(p));
      case HashKind.md5:
        return _hex(c.md5.convert(p).bytes);
      case HashKind.sha1:
        return _hex(c.sha1.convert(p).bytes);
      case HashKind.sha224:
        return _hex(c.sha224.convert(p).bytes);
      case HashKind.sha256:
        return _hex(c.sha256.convert(p).bytes);
      case HashKind.sha384:
        return _hex(c.sha384.convert(p).bytes);
      case HashKind.sha512:
        return _hex(c.sha512.convert(p).bytes);
      case HashKind.sha3_256:
        return _hex(_sha3(p, 256));
      case HashKind.sha3_512:
        return _hex(_sha3(p, 512));
      case HashKind.ripemd160:
        return _hex(_ripemd160(p));
      case HashKind.whirlpool:
        return _hex(_whirlpool(p));
      case HashKind.ntlm:
        return _hex(_md4(_utf16le(candidate)));
      case HashKind.md5md5:
        return _hex(c.md5.convert(utf8.encode(_hex(c.md5.convert(p).bytes))).bytes);
      case HashKind.sha1sha1:
        return _hex(c.sha1.convert(utf8.encode(_hex(c.sha1.convert(p).bytes))).bytes);
      case HashKind.mysql323:
        return _mysql323(candidate);
      case HashKind.mysql41:
        return _hex(c.sha1.convert(c.sha1.convert(p).bytes).bytes);
      case HashKind.md5SaltPass:
        return _hex(c.md5.convert([...s, ...p]).bytes);
      case HashKind.md5PassSalt:
        return _hex(c.md5.convert([...p, ...s]).bytes);
      case HashKind.sha1SaltPass:
        return _hex(c.sha1.convert([...s, ...p]).bytes);
      case HashKind.sha1PassSalt:
        return _hex(c.sha1.convert([...p, ...s]).bytes);
      case HashKind.sha256SaltPass:
        return _hex(c.sha256.convert([...s, ...p]).bytes);
      case HashKind.sha256PassSalt:
        return _hex(c.sha256.convert([...p, ...s]).bytes);
      case HashKind.sha512SaltPass:
        return _hex(c.sha512.convert([...s, ...p]).bytes);
      case HashKind.sha512PassSalt:
        return _hex(c.sha512.convert([...p, ...s]).bytes);
      case HashKind.hmacMd5:
        return _hex(c.Hmac(c.md5, s).convert(p).bytes);
      case HashKind.hmacSha1:
        return _hex(c.Hmac(c.sha1, s).convert(p).bytes);
      case HashKind.hmacSha256:
        return _hex(c.Hmac(c.sha256, s).convert(p).bytes);
      case HashKind.hmacSha512:
        return _hex(c.Hmac(c.sha512, s).convert(p).bytes);
      case HashKind.md5crypt:
        return _md5cryptString(candidate, crypt ?? const CryptParams(''));
      case HashKind.sha256crypt:
        return _shaCryptString(candidate, crypt ?? const CryptParams(''), bits: 256);
      case HashKind.sha512crypt:
        return _shaCryptString(candidate, crypt ?? const CryptParams(''), bits: 512);
      case HashKind.phpass:
        return _phpassString(candidate, crypt ?? const CryptParams(''));
      case HashKind.krb5asrep:
      case HashKind.krb5tgs:
      case HashKind.netNtlmv2:
      case HashKind.netNtlmv1:
        throw StateError('${kind.label}: verify through AuthTarget, not compute()');
    }
  }

  // ---- MySQL323 (old pre-4.1 hash) ----------------------------------------
  static String _mysql323(String password) {
    var nr = 1345345333, add = 7, nr2 = 0x12345671;
    for (final ch in password.codeUnits) {
      if (ch == 0x20 || ch == 0x09) continue; // skip spaces and tabs
      nr ^= ((((nr & 63) + add) * ch) + ((nr << 8) & 0xffffffff)) & 0xffffffff;
      nr &= 0xffffffff;
      nr2 = (nr2 + (((nr2 << 8) & 0xffffffff) ^ nr)) & 0xffffffff;
      add = (add + ch) & 0xffffffff;
    }
    final a = nr & 0x7fffffff;
    final b = nr2 & 0x7fffffff;
    return a.toRadixString(16).padLeft(8, '0') + b.toRadixString(16).padLeft(8, '0');
  }

  // ---- crypt() base64 ------------------------------------------------------
  static const _itoa64 = './0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';

  static String _to64(int v, int n) {
    final sb = StringBuffer();
    var value = v;
    for (var i = 0; i < n; i++) {
      sb.write(_itoa64[value & 0x3f]);
      value >>= 6;
    }
    return sb.toString();
  }

  // ---- md5crypt ($1$) ------------------------------------------------------
  static String _md5cryptString(String password, CryptParams cp) {
    final pw = utf8.encode(password);
    final salt = utf8.encode(cp.salt);
    final magic = utf8.encode(cp.magic.isEmpty ? r'$1$' : cp.magic);

    var finalb = c.md5.convert([...pw, ...salt, ...pw]).bytes;
    final d = <int>[...pw, ...magic, ...salt];
    for (var i = pw.length; i > 0; i -= 16) {
      d.addAll(finalb.sublist(0, i > 16 ? 16 : i));
    }
    for (var i = pw.length; i != 0; i >>= 1) {
      d.add((i & 1) != 0 ? 0 : (pw.isEmpty ? 0 : pw[0]));
    }
    var cur = c.md5.convert(d).bytes;
    for (var i = 0; i < 1000; i++) {
      final t = <int>[];
      if ((i & 1) != 0) { t.addAll(pw); } else { t.addAll(cur); }
      if (i % 3 != 0) { t.addAll(salt); }
      if (i % 7 != 0) { t.addAll(pw); }
      if ((i & 1) != 0) { t.addAll(cur); } else { t.addAll(pw); }
      cur = c.md5.convert(t).bytes;
    }
    finalb = cur;
    // crypt base64, md5crypt permutation
    final sb = StringBuffer();
    void g(int a, int b2, int cc) => sb.write(_to64((finalb[a] << 16) | (finalb[b2] << 8) | finalb[cc], 4));
    g(0, 6, 12); g(1, 7, 13); g(2, 8, 14); g(3, 9, 15); g(4, 10, 5);
    sb.write(_to64(finalb[11], 2));
    return '${cp.magic.isEmpty ? r'$1$' : cp.magic}${cp.salt}\$${sb.toString()}';
  }

  // ---- sha256crypt ($5$) / sha512crypt ($6$) ------------------------------
  static String _shaCryptString(String password, CryptParams cp, {required int bits}) {
    List<int> digest(List<int> b) => bits == 512 ? c.sha512.convert(b).bytes : c.sha256.convert(b).bytes;
    final len = bits == 512 ? 64 : 32;
    final pw = utf8.encode(password);
    final salt = utf8.encode(cp.salt);
    final rounds = cp.rounds ?? 5000;

    final b = digest([...pw, ...salt, ...pw]);
    final a = <int>[...pw, ...salt];
    for (var i = pw.length; i > 0; i -= len) {
      a.addAll(b.sublist(0, i > len ? len : i));
    }
    for (var i = pw.length; i != 0; i >>= 1) {
      if ((i & 1) != 0) {
        a.addAll(b);
      } else {
        a.addAll(pw);
      }
    }
    var ac = digest(a);

    final dp = <int>[];
    for (var i = 0; i < pw.length; i++) {
      dp.addAll(pw);
    }
    final p = digest(dp);
    final pSeq = _seq(p, pw.length, len);

    final ds = <int>[];
    final n = 16 + ac[0];
    for (var i = 0; i < n; i++) {
      ds.addAll(salt);
    }
    final sDig = digest(ds);
    final sSeq = _seq(sDig, salt.length, len);

    for (var i = 0; i < rounds; i++) {
      final cbuf = <int>[];
      if ((i & 1) != 0) { cbuf.addAll(pSeq); } else { cbuf.addAll(ac); }
      if (i % 3 != 0) { cbuf.addAll(sSeq); }
      if (i % 7 != 0) { cbuf.addAll(pSeq); }
      if ((i & 1) != 0) { cbuf.addAll(ac); } else { cbuf.addAll(pSeq); }
      ac = digest(cbuf);
    }

    // Final base64 with the sha-crypt byte permutation (glibc order).
    final groups = bits == 512 ? _sha512Groups : _sha256Groups;
    final sb = StringBuffer();
    int bv(int idx) => idx < 0 ? 0 : ac[idx];
    for (final g in groups) {
      final v = (bv(g[0]) << 16) | (bv(g[1]) << 8) | bv(g[2]);
      sb.write(_to64(v, g[3]));
    }
    final prefix = bits == 512 ? r'$6$' : r'$5$';
    final rp = cp.rounds == null ? '' : 'rounds=${cp.rounds}\$';
    return '$prefix$rp${cp.salt}\$${sb.toString()}';
  }

  /// Build the "sequence" buffer: repeat [src] to length [n] bytes.
  static List<int> _seq(List<int> src, int n, int blockLen) {
    final out = <int>[];
    for (var i = n; i > 0; i -= blockLen) {
      out.addAll(src.sublist(0, i > blockLen ? blockLen : i));
    }
    return out;
  }

  // Byte-interleave groups [b2, b1, b0, charCount] for the final base64 of
  // sha256-crypt / sha512-crypt, taken verbatim from glibc's sha*-crypt.c.
  // -1 means a literal zero byte for a short trailing group.
  static const List<List<int>> _sha256Groups = [
    [0, 10, 20, 4], [21, 1, 11, 4], [12, 22, 2, 4], [3, 13, 23, 4], [24, 4, 14, 4],
    [15, 25, 5, 4], [6, 16, 26, 4], [27, 7, 17, 4], [18, 28, 8, 4], [9, 19, 29, 4],
    [-1, 31, 30, 3],
  ];
  static const List<List<int>> _sha512Groups = [
    [0, 21, 42, 4], [22, 43, 1, 4], [44, 2, 23, 4], [3, 24, 45, 4], [25, 46, 4, 4],
    [47, 5, 26, 4], [6, 27, 48, 4], [28, 49, 7, 4], [50, 8, 29, 4], [9, 30, 51, 4],
    [31, 52, 10, 4], [53, 11, 32, 4], [12, 33, 54, 4], [34, 55, 13, 4], [56, 14, 35, 4],
    [15, 36, 57, 4], [37, 58, 16, 4], [59, 17, 38, 4], [18, 39, 60, 4], [40, 61, 19, 4],
    [62, 20, 41, 4], [-1, -1, 63, 2],
  ];

  // ---- phpass ($P$ / $H$) --------------------------------------------------
  static String _phpassString(String password, CryptParams cp) {
    final id = cp.magic.isEmpty ? r'$P$' : cp.magic;
    final countChar = cp.countChar;
    final countLog2 = _itoa64.indexOf(countChar);
    final count = 1 << countLog2;
    final salt = cp.salt;
    final pw = utf8.encode(password);
    var h = c.md5.convert([...utf8.encode(salt), ...pw]).bytes;
    for (var i = 0; i < count; i++) {
      h = c.md5.convert([...h, ...pw]).bytes;
    }
    return '$id$countChar$salt${_phpass64(h, 16)}';
  }

  static String _phpass64(List<int> input, int count) {
    final sb = StringBuffer();
    var i = 0;
    while (i < count) {
      var value = input[i++];
      sb.write(_itoa64[value & 0x3f]);
      if (i < count) value |= input[i] << 8;
      sb.write(_itoa64[(value >> 6) & 0x3f]);
      if (i++ >= count) break;
      if (i < count) value |= input[i] << 16;
      sb.write(_itoa64[(value >> 12) & 0x3f]);
      if (i++ >= count) break;
      sb.write(_itoa64[(value >> 18) & 0x3f]);
    }
    return sb.toString();
  }

  // ---- auto-detect ---------------------------------------------------------
  static HashGuess identify(String raw) {
    final h = raw.trim();
    if (h.isEmpty) return HashGuess(const []);
    // Encoded crypt formats.
    if (h.startsWith(r'$1$') || h.startsWith(r'$apr1$')) return HashGuess([HashKind.md5crypt]);
    if (h.startsWith(r'$5$')) return HashGuess([HashKind.sha256crypt]);
    if (h.startsWith(r'$6$')) return HashGuess([HashKind.sha512crypt]);
    if (h.startsWith(r'$P$') || h.startsWith(r'$H$')) return HashGuess([HashKind.phpass]);
    if (RegExp(r'^\$2[aby]\$').hasMatch(h)) {
      return HashGuess(const [], note: 'bcrypt recognised - deliberately slow, not practical to crack on a phone.');
    }
    if (h.startsWith(r'$argon2')) {
      return HashGuess(const [], note: 'argon2 recognised - memory-hard, not supported on-device.');
    }
    if (h.startsWith(r'$y$') || h.startsWith(r'$7$') || h.startsWith(r'$gy$')) {
      return HashGuess(const [], note: 'yescrypt/scrypt recognised - memory-hard, not supported on-device.');
    }
    // Active Directory captures.
    if (h.startsWith(r'$krb5asrep$')) return HashGuess([HashKind.krb5asrep]);
    if (h.startsWith(r'$krb5tgs$')) return HashGuess([HashKind.krb5tgs]);
    // NetNTLM:  user::domain:field:field:field  (six colon-fields, 2nd empty).
    final nf = h.split(':');
    if (nf.length == 6 && nf[1].isEmpty) {
      // v2 ends with a long blob; v1 ends with an 8-byte (16-hex) challenge.
      return HashGuess([nf[5].length > 48 ? HashKind.netNtlmv2 : HashKind.netNtlmv1]);
    }
    // MySQL.
    if (RegExp(r'^\*[0-9A-Fa-f]{40}$').hasMatch(h)) return HashGuess([HashKind.mysql41]);
    if (RegExp(r'^[0-9a-fA-F]{16}$').hasMatch(h)) return HashGuess([HashKind.mysql323]);
    // Raw hex, grouped by digest length (most common first).
    final hex = RegExp(r'^[0-9a-fA-F]+$').hasMatch(h);
    if (hex) {
      switch (h.length) {
        case 32:
          return HashGuess([HashKind.md5, HashKind.ntlm, HashKind.md4]);
        case 40:
          return HashGuess([HashKind.sha1, HashKind.ripemd160]);
        case 56:
          return HashGuess([HashKind.sha224]);
        case 64:
          return HashGuess([HashKind.sha256, HashKind.sha3_256]);
        case 96:
          return HashGuess([HashKind.sha384]);
        case 128:
          return HashGuess([HashKind.sha512, HashKind.sha3_512, HashKind.whirlpool]);
      }
    }
    return HashGuess(const [], note: 'Unrecognised format - pick a mode manually.');
  }

  /// Parse the embedded salt/rounds/magic from an encoded crypt hash.
  static CryptParams parseCrypt(HashKind kind, String raw) {
    final h = raw.trim();
    if (kind == HashKind.phpass) {
      // $P$ C SSSSSSSS hash
      final id = h.substring(0, 3);
      final countChar = h[3];
      final salt = h.substring(4, 12);
      return CryptParams(salt, magic: id, countChar: countChar);
    }
    // $1$ / $5$ / $6$ [rounds=N$] salt $ hash
    final parts = h.split(r'$'); // ['', '1', (rounds=..)?, salt, hash]
    final magic = '\$${parts[1]}\$';
    int? rounds;
    var idx = 2;
    if (parts.length > idx && parts[idx].startsWith('rounds=')) {
      rounds = int.tryParse(parts[idx].substring(7));
      idx++;
    }
    final salt = parts.length > idx ? parts[idx] : '';
    return CryptParams(salt, magic: magic, rounds: rounds);
  }

  /// The comparable target string for a given hash + mode (lowercased hex for
  /// raw/salted modes; the full string for crypt modes).
  static String targetFor(HashKind kind, String raw) {
    if (kind.encoded) return raw.trim();
    // hash:salt forms - take the hash part (before the last ':') lowercased.
    var h = raw.trim();
    if (kind.needsSalt && h.contains(':')) h = h.substring(0, h.lastIndexOf(':'));
    if (kind == HashKind.mysql41 && h.startsWith('*')) h = h.substring(1);
    return h.toLowerCase();
  }

  static String saltFor(HashKind kind, String raw) {
    if (!kind.needsSalt) return '';
    final h = raw.trim();
    final i = h.lastIndexOf(':');
    return i < 0 ? '' : h.substring(i + 1);
  }

  // ---- shared primitives for the AD auth modes ----------------------------
  static List<int> hexToBytes(String s) {
    final t = s.trim();
    final out = <int>[];
    for (var i = 0; i + 1 < t.length; i += 2) {
      out.add(int.parse(t.substring(i, i + 2), radix: 16));
    }
    return out;
  }

  static List<int> _hmacMd5(List<int> key, List<int> msg) =>
      c.Hmac(c.md5, key).convert(msg).bytes;

  static List<int> md5Bytes(List<int> b) => c.md5.convert(b).bytes;

  static bool _eq(List<int> a, List<int> b) {
    if (a.length != b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i++) {
      diff |= a[i] ^ b[i];
    }
    return diff == 0;
  }

  /// RC4 keystream cipher (symmetric, so this both encrypts and decrypts).
  static Uint8List _rc4(List<int> key, List<int> data) {
    final s = List<int>.generate(256, (i) => i);
    var j = 0;
    for (var i = 0; i < 256; i++) {
      j = (j + s[i] + key[i % key.length]) & 0xff;
      final t = s[i];
      s[i] = s[j];
      s[j] = t;
    }
    final out = Uint8List(data.length);
    var a = 0, b = 0;
    for (var k = 0; k < data.length; k++) {
      a = (a + 1) & 0xff;
      b = (b + s[a]) & 0xff;
      final t = s[a];
      s[a] = s[b];
      s[b] = t;
      out[k] = data[k] ^ s[(s[a] + s[b]) & 0xff];
    }
    return out;
  }

  /// Verify a Kerberos RC4-HMAC (etype 23) blob. [usage] is the key-usage byte
  /// exported into the first HMAC: 8 for AS-REP (18200), 2 for a service ticket
  /// (Kerberoast, 13100). Follows RFC 4757: decrypt with a key derived from the
  /// checksum, then confirm the HMAC over the plaintext equals the checksum.
  static bool krbRc4Verify(String password, int usage, List<int> checksum, List<int> edata) {
    final k = _md4(_utf16le(password)); // NT hash
    final k1 = _hmacMd5(k, [usage, 0, 0, 0]);
    final k3 = _hmacMd5(k1, checksum);
    final data = _rc4(k3, edata);
    return _eq(_hmacMd5(k1, data), checksum);
  }

  /// Verify a NetNTLMv2 response: NTProofStr = HMAC-MD5(v2key, challenge|blob),
  /// where v2key = HMAC-MD5(NT hash, unicode(UPPER(user) + domain)).
  static bool netNtlmv2Verify(String password, String user, String domain,
      List<int> challenge, List<int> proof, List<int> blob) {
    final nt = _md4(_utf16le(password));
    final v2 = _hmacMd5(nt, _utf16le(user.toUpperCase() + domain));
    return _eq(_hmacMd5(v2, [...challenge, ...blob]), proof);
  }

  /// Verify a NetNTLMv1 response: three DES encryptions of the 8-byte server
  /// challenge, keyed by the NT hash padded to 21 bytes and split into 7-byte
  /// DES keys. (Plain NTLMv1; ESS session-security is not handled.)
  static bool netNtlmv1Verify(String password, List<int> challenge, List<int> ntResp) {
    final key21 = [..._md4(_utf16le(password)), 0, 0, 0, 0, 0];
    final out = <int>[];
    for (var i = 0; i < 3; i++) {
      out.addAll(_desEncrypt(_desKey(key21.sublist(i * 7, i * 7 + 7)), challenge));
    }
    return _eq(out, ntResp);
  }

  /// Expand a 7-byte chunk into an 8-byte DES key (7 bits per byte, shifted up
  /// into the high bits; the low parity bit is ignored by the engine).
  static List<int> _desKey(List<int> s) {
    final k = List<int>.filled(8, 0);
    k[0] = s[0] >> 1;
    k[1] = ((s[0] & 0x01) << 6) | (s[1] >> 2);
    k[2] = ((s[1] & 0x03) << 5) | (s[2] >> 3);
    k[3] = ((s[2] & 0x07) << 4) | (s[3] >> 4);
    k[4] = ((s[3] & 0x0f) << 3) | (s[4] >> 5);
    k[5] = ((s[4] & 0x1f) << 2) | (s[5] >> 6);
    k[6] = ((s[5] & 0x3f) << 1) | (s[6] >> 7);
    k[7] = s[6] & 0x7f;
    for (var i = 0; i < 8; i++) {
      k[i] = (k[i] << 1) & 0xff;
    }
    return k;
  }

  // Single DES via 3DES with K1=K2=K3 (this pointycastle build ships only the
  // triple-DES engine; EDE with one key reduces to plain DES).
  static Uint8List _desEncrypt(List<int> key8, List<int> block8) {
    final key24 = Uint8List.fromList([...key8, ...key8, ...key8]);
    final eng = DESedeEngine()..init(true, KeyParameter(key24));
    final out = Uint8List(8);
    eng.processBlock(Uint8List.fromList(block8), 0, out, 0);
    return out;
  }

  /// Run a straight dictionary attack. [candidates] is a line stream (e.g. the
  /// rockyou file); the first plaintext whose digest equals the target is
  /// returned. Reports progress every [reportEvery] candidates and yields to the
  /// event loop so the UI stays responsive and cancellation is honoured.
  static Future<CrackHit?> crack({
    required HashKind kind,
    required String rawHash,
    required Stream<String> candidates,
    void Function(int tried)? onProgress,
    bool Function()? isCancelled,
    int reportEvery = 2000,
  }) async {
    final auth = kind.isAuth ? AuthTarget.parse(kind, rawHash) : null;
    final target = auth == null ? targetFor(kind, rawHash) : '';
    final salt = auth == null ? saltFor(kind, rawHash) : '';
    final crypt = kind.encoded ? parseCrypt(kind, rawHash) : null;
    var tried = 0;
    await for (final line in candidates) {
      if (isCancelled?.call() ?? false) return null;
      final cand = line.trimRight();
      if (cand.isEmpty) continue;
      tried++;
      final bool match;
      if (auth != null) {
        match = auth.matches(cand);
      } else {
        final digest = compute(kind, cand, salt: salt, crypt: crypt);
        match = kind.encoded ? digest == target : digest.toLowerCase() == target;
      }
      if (match) {
        onProgress?.call(tried);
        return CrackHit(cand, tried);
      }
      if (tried % reportEvery == 0) {
        onProgress?.call(tried);
        await Future<void>.delayed(Duration.zero);
      }
    }
    onProgress?.call(tried);
    return null;
  }
}

/// A parsed Active Directory auth capture plus the per-candidate check. These
/// formats carry everything needed to verify inside the pasted line, so parsing
/// happens once and each password is tested by recomputing the response.
class AuthTarget {
  AuthTarget._(this.kind, this._check, {this.display = ''});
  final HashKind kind;
  final bool Function(String candidate) _check;
  final String display; // e.g. user@realm, for show
  bool matches(String candidate) => _check(candidate);

  static AuthTarget parse(HashKind kind, String raw) {
    final h = raw.trim();
    switch (kind) {
      case HashKind.krb5asrep:
        final (cks, edata, who) = _krbParts(h);
        return AuthTarget._(kind, (p) => HashCracker.krbRc4Verify(p, 8, cks, edata), display: who);
      case HashKind.krb5tgs:
        final (cks, edata, who) = _krbParts(h);
        return AuthTarget._(kind, (p) => HashCracker.krbRc4Verify(p, 2, cks, edata), display: who);
      case HashKind.netNtlmv2:
        final f = h.split(':');
        final user = f[0], domain = f.length > 2 ? f[2] : '';
        final chal = HashCracker.hexToBytes(f[3]);
        final proof = HashCracker.hexToBytes(f[4]);
        final blob = HashCracker.hexToBytes(f[5]);
        return AuthTarget._(kind,
            (p) => HashCracker.netNtlmv2Verify(p, user, domain, chal, proof, blob),
            display: domain.isEmpty ? user : '$domain\\$user');
      case HashKind.netNtlmv1:
        final f = h.split(':');
        final lm = HashCracker.hexToBytes(f[3]);
        final nt = HashCracker.hexToBytes(f[4]);
        var chal = HashCracker.hexToBytes(f[5]);
        // NTLM2 session security (ESS): the LM field is an 8-byte client
        // challenge padded with zeros, and the DES input becomes
        // MD5(serverChallenge + clientChallenge) truncated to 8 bytes.
        if (lm.length >= 24 &&
            lm.take(8).any((b) => b != 0) &&
            lm.skip(8).every((b) => b == 0)) {
          chal = HashCracker.md5Bytes([...chal, ...lm.sublist(0, 8)]).sublist(0, 8);
        }
        final user = f[0], domain = f.length > 2 ? f[2] : '';
        return AuthTarget._(kind, (p) => HashCracker.netNtlmv1Verify(p, chal, nt),
            display: domain.isEmpty ? user : '$domain\\$user');
      default:
        throw StateError('${kind.label} is not an auth format');
    }
  }

  /// Split a `$krb5asrep$`/`$krb5tgs$` line into (checksum, edata, principal).
  /// Layouts handled:
  ///   `$krb5asrep$23$user@REALM:checksum$edata`
  ///   `$krb5tgs$23$*user*REALM*spn*$checksum$edata`
  static (List<int>, List<int>, String) _krbParts(String h) {
    final parts = h.split(r'$');
    final edata = HashCracker.hexToBytes(parts.last);
    var chkField = parts[parts.length - 2];
    var who = '';
    if (chkField.contains(':')) {
      final i = chkField.lastIndexOf(':');
      who = chkField.substring(0, i);
      chkField = chkField.substring(i + 1);
    }
    return (HashCracker.hexToBytes(chkField), edata, who);
  }
}

/// Salt / rounds / magic pulled out of an encoded crypt hash.
class CryptParams {
  const CryptParams(this.salt, {this.magic = '', this.rounds, this.countChar = 'B'});
  final String salt;
  final String magic;
  final int? rounds;
  final String countChar; // phpass iteration char
}
