import 'package:flutter_test/flutter_test.dart';
import 'package:obsidian_audit/hashcracker.dart';

/// Correctness vectors. The raw digests use well-known "password" hashes; the
/// crypt() family and vendor hashes use hashcat's canonical example hashes,
/// whose plaintext is the word "hashcat".
void main() {
  group('raw digests (password = "password")', () {
    final cases = <HashKind, String>{
      HashKind.md5: '5f4dcc3b5aa765d61d8327deb882cf99',
      HashKind.sha1: '5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8',
      HashKind.sha224: 'd63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01',
      HashKind.sha256: '5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8',
      HashKind.sha384: 'a8b64babd0aca91a59bdbb7761b421d4f2bb38280d3a75ba0f21f2bebc45583d446c598660c94ce680c47d19c30783a7',
      HashKind.sha512: 'b109f3bbbc244eb82441917ed06d618b9008dd09b3befd1b5e07394c706a8bb980b1d7785e5976ec049b46df5f1326af5a2ea6d103fd07c95385ffab0cacbc86',
      HashKind.ripemd160: '2c08e8f5884750a7b99f6f2f342fc638db25ff31',
    };
    cases.forEach((kind, expected) {
      test(kind.label, () => expect(HashCracker.compute(kind, 'password'), expected));
    });
  });

  test('NTLM (password)', () {
    expect(HashCracker.compute(HashKind.ntlm, 'password'), '8846f7eaee8fb117ad06bdd830b7586c');
  });

  test('MD4 (abc)', () {
    expect(HashCracker.compute(HashKind.md4, 'abc'), 'a448017aaf21d8525fc10ae87aa6729d');
  });

  group('raw digests (hashcat example, password = "hashcat")', () {
    final cases = <HashKind, String>{
      HashKind.md5: '8743b52063cd84097a65d1633f5c74f5',
      HashKind.sha1: 'b89eaac7e61417341b710b727768294d0e6a277b',
      HashKind.sha256: '127e6fbfe24a750e72930c220a8e138275656b8e5d8f48a98c3c92df2caba935',
      HashKind.sha512:
          '82a9dda829eb7f8ffe9fbe49e45d47d2dad9664fbb7adf72492e3c81ebd3e29134d9bc12212bf83c6840f10e8246b9db54a4859b7ccd0123d86e5872c1e5082f',
      HashKind.ntlm: 'b4b9b02e6f09a9bd760f388b67351e2b',
    };
    cases.forEach((kind, expected) {
      test(kind.label, () => expect(HashCracker.compute(kind, 'hashcat'), expected));
    });
  });

  group('vendor', () {
    test('mysql323', () {
      expect(HashCracker.compute(HashKind.mysql323, 'hashcat'), '7196759210defdc0');
    });
    test('mysql41 (sha1 of sha1)', () {
      expect(HashCracker.compute(HashKind.mysql41, 'hashcat'),
          'fcf7c1b8749cf99d88e5f34271d636178fb5d130');
    });
  });

  group('crypt() family — hashcat example hashes, plaintext "hashcat"', () {
    final vectors = <HashKind, String>{
      HashKind.md5crypt: r'$1$28772684$iEwNOgGugqO9.bIz5sk8k/',
      HashKind.sha512crypt:
          r'$6$52450745$k5ka2p8bFuSmoVT1tzOyyuaREkkKBcCNqoDKzYiJL9RaE8yMnPgh2XzzF0NDrUhgrcLwg78xs1w5pJiypEdFX/',
      HashKind.sha256crypt:
          r'$5$rounds=5000$GX7BopJZJxPc/KEK$le16UF8I2Anb.rOrn22AUPWvzUETDGefUmAV8AZkGcD',
      HashKind.phpass: r'$P$984478476IagS59wHZvyQMArzfx58u.',
    };
    vectors.forEach((kind, hash) {
      test('${kind.label} cracks', () async {
        final hit = await HashCracker.crack(
          kind: kind,
          rawHash: hash,
          candidates: Stream.fromIterable(['wrong', 'nope', 'hashcat', 'extra']),
        );
        expect(hit?.plaintext, 'hashcat');
      });
      test('${kind.label} rejects wrong candidates', () async {
        final hit = await HashCracker.crack(
          kind: kind,
          rawHash: hash,
          candidates: Stream.fromIterable(['wrong', 'nope']),
        );
        expect(hit, isNull);
      });
    });
  });

  group('salted + HMAC round-trip through crack()', () {
    // Self-consistency: hash a known pair, then prove crack() recovers it via
    // the hash:salt plumbing (confirms concat order + salt parsing).
    final pairs = <HashKind>[
      HashKind.md5PassSalt, HashKind.md5SaltPass,
      HashKind.sha256PassSalt, HashKind.sha256SaltPass,
      HashKind.sha512PassSalt, HashKind.sha512SaltPass,
      HashKind.hmacSha256, HashKind.hmacMd5,
    ];
    for (final kind in pairs) {
      test('${kind.label}', () async {
        const pass = 'letmein', salt = 'S4lt';
        final digest = HashCracker.compute(kind, pass, salt: salt);
        final hit = await HashCracker.crack(
          kind: kind,
          rawHash: '$digest:$salt',
          candidates: Stream.fromIterable(['x', pass, 'y']),
        );
        expect(hit?.plaintext, pass);
      });
    }
  });

  group('auto-detect', () {
    test('md5crypt prefix', () => expect(HashCracker.identify(r'$1$ab$cd').best, HashKind.md5crypt));
    test('sha512crypt prefix', () => expect(HashCracker.identify(r'$6$ab$cd').best, HashKind.sha512crypt));
    test('phpass prefix', () => expect(HashCracker.identify(r'$P$abc').best, HashKind.phpass));
    test('32-hex ⇒ md5 first', () => expect(HashCracker.identify('5f4dcc3b5aa765d61d8327deb882cf99').best, HashKind.md5));
    test('40-hex ⇒ sha1 first', () => expect(HashCracker.identify('5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8').best, HashKind.sha1));
    test('mysql41 star', () => expect(HashCracker.identify('*ABCDEF0123456789ABCDEF0123456789ABCDEF01').best, HashKind.mysql41));
    test('bcrypt flagged unsupported', () {
      final g = HashCracker.identify(r'$2b$12$abcdefghijklmnopqrstuv');
      expect(g.best, isNull);
      expect(g.note.toLowerCase(), contains('bcrypt'));
    });
  });

  group('Active Directory auth captures', () {
    // Real AS-REP (hashcat -m 18200) captured for anni@eagle.local; the
    // password is "shadow". This is the exact hash the user verified.
    const asrep =
        r'$krb5asrep$23$anni@eagle.local:61504ce18d0caa36b06fe3e13fd69879$95119c48c992d9ac3e9275ec0290c8ec5ebc2648475968ed64efc6907f6162ed503ca78fbc7d5b72ec87e78b139932d83142d90c97890604c5babb54bccc1bbedc272bee8a83a5c4dba91e50a9768256c9f2126de5752308a99e287a1573b9876ae596201e82f751006301eb416208259536b4b0f3527487a0d5fd966950269c7431e8190300a758cae7d4ba89a5a59e6edee17c1aa70e7274017802d2e4b1c402c88dfcc1eb307c548c17733ddca924f7e4b88085ee100583518618f8dcd421d41bceff5e906af6a4101b886d99530dc7b960a9ab54e5426c129db9a493ea1657119bfe86212bd83f71';

    test('AS-REP (18200) cracks anni to "shadow"', () async {
      final hit = await HashCracker.crack(
        kind: HashKind.krb5asrep,
        rawHash: asrep,
        candidates: Stream.fromIterable(['Password1', 'eagle', 'shadow', 'summer']),
      );
      expect(hit?.plaintext, 'shadow');
    });
    test('AS-REP rejects a wrong password', () async {
      final hit = await HashCracker.crack(
        kind: HashKind.krb5asrep,
        rawHash: asrep,
        candidates: Stream.fromIterable(['Password1', 'eagle']),
      );
      expect(hit, isNull);
    });
    test('AS-REP auto-detects', () => expect(HashCracker.identify(asrep).best, HashKind.krb5asrep));

    // hashcat's own example hash for -m 5600 (NetNTLMv2), password "hashcat".
    const netv2 =
        'admin::N46iSNekpT:08ca45b7d7ea58ee:88dcbe4446168966a153a0064958dac6:'
        '5c7830315c7830310000000000000b45c67103d07d7b95acd12ffa11230e0000000052920b85f78d013c31cdb3b92f5d765c783030';
    test('NetNTLMv2 (5600) cracks to "hashcat"', () async {
      final hit = await HashCracker.crack(
        kind: HashKind.netNtlmv2,
        rawHash: netv2,
        candidates: Stream.fromIterable(['nope', 'hashcat']),
      );
      expect(hit?.plaintext, 'hashcat');
    });
    test('NetNTLMv2 auto-detects', () => expect(HashCracker.identify(netv2).best, HashKind.netNtlmv2));

    // hashcat's own example hash for -m 5500 (NetNTLMv1), password "hashcat".
    const netv1 =
        'u4-netntlm::kNS:338d08f8e26de93300000000000000000000000000000000:'
        '9526fb8c23a90751cdd619b6cea564742e1e4bf33006ba41:cb8086049ec4736c';
    test('NetNTLMv1 (5500) cracks to "hashcat"', () async {
      final hit = await HashCracker.crack(
        kind: HashKind.netNtlmv1,
        rawHash: netv1,
        candidates: Stream.fromIterable(['nope', 'hashcat']),
      );
      expect(hit?.plaintext, 'hashcat');
    });
    test('NetNTLMv1 auto-detects', () => expect(HashCracker.identify(netv1).best, HashKind.netNtlmv1));

    test('Kerberoast prefix auto-detects', () =>
        expect(HashCracker.identify(r'$krb5tgs$23$*u$R$cifs/h*$ab$cd').best, HashKind.krb5tgs));
  });

  test('crack reports progress and cancels', () async {
    var last = 0;
    final hit = await HashCracker.crack(
      kind: HashKind.md5,
      rawHash: '0000000000000000000000000000dead', // never matches
      candidates: Stream.fromIterable(List.generate(100, (i) => 'w$i')),
      onProgress: (n) => last = n,
      reportEvery: 10,
    );
    expect(hit, isNull);
    expect(last, 100);
  });
}
