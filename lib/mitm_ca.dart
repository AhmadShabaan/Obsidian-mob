import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:asn1lib/asn1lib.dart';
import 'package:basic_utils/basic_utils.dart';

/// On-device Certificate Authority for HTTPS interception (MITM), the way Burp
/// Suite's CA works: a root CA is generated once and installed by the user in
/// the Android trust store; the proxy then mints a per-host leaf certificate
/// signed by that CA so it can terminate TLS and show decrypted traffic.
///
/// The X.509 is hand-built so the root carries BasicConstraints CA:TRUE +
/// keyCertSign (Android refuses a "CA" without them) and each leaf carries a
/// dNSName SAN + extendedKeyUsage serverAuth (required by modern clients).
///
/// Authorized testing only - a MITM CA decrypts traffic on devices that trust
/// it, so it must only ever be installed on devices the tester controls.

// Object identifiers.
const _oidRsaEncryption = '1.2.840.113549.1.1.1';
const _oidSha256Rsa = '1.2.840.113549.1.1.11';
const _oidCn = '2.5.4.3';
const _oidOrg = '2.5.4.10';
const _oidBasicConstraints = '2.5.29.19';
const _oidKeyUsage = '2.5.29.15';
const _oidExtKeyUsage = '2.5.29.37';
const _oidSubjectAltName = '2.5.29.17';
const _oidServerAuth = '1.3.6.1.5.5.7.3.1';

const caCommonName = 'Obsidian Audit Root CA';
const caOrg = 'Obsidian Audit';

class MitmCa {
  MitmCa._(this.caPrivate, this.caCertPem, this._leafKp)
      : leafKeyPem = CryptoUtils.encodeRSAPrivateKeyToPem(_leafKp.privateKey as RSAPrivateKey);

  final RSAPrivateKey caPrivate;
  final String caCertPem;
  final AsymmetricKeyPair _leafKp;

  /// One leaf key pair is reused for every host; only the certificate changes.
  final String leafKeyPem;

  final Map<String, String> _issuer = const {_oidCn: caCommonName, _oidOrg: caOrg};
  final Map<String, Uint8List> _chainCache = {};

  /// The CA certificate in PEM - this is what the user installs on the device.
  String get certificatePem => caCertPem;
  String get privateKeyPem => CryptoUtils.encodeRSAPrivateKeyToPem(caPrivate);

  // ---- lifecycle ---------------------------------------------------------

  /// Generate a brand-new root CA (RSA-2048) and a reusable leaf key pair.
  static MitmCa generate() {
    final caKp = CryptoUtils.generateRSAKeyPair();
    final caPriv = caKp.privateKey as RSAPrivateKey;
    final caPub = caKp.publicKey as RSAPublicKey;
    final subject = {_oidCn: caCommonName, _oidOrg: caOrg};
    final caCert = _buildCertificatePem(
      subject: subject,
      issuer: subject, // self-signed
      subjectPublicKey: caPub,
      signingKey: caPriv,
      serial: _randomSerial(),
      days: 3650,
      isCa: true,
      sans: const [],
    );
    final leafKp = CryptoUtils.generateRSAKeyPair();
    return MitmCa._(caPriv, caCert, leafKp);
  }

  /// Restore a previously persisted CA (its cert + key) and a leaf key.
  static MitmCa restore({required String caCertPem, required String caKeyPem, required String leafKeyPem}) {
    final caPriv = CryptoUtils.rsaPrivateKeyFromPem(caKeyPem);
    final leafPriv = CryptoUtils.rsaPrivateKeyFromPem(leafKeyPem);
    // Keys are generated with the standard public exponent 65537.
    final leafPub = RSAPublicKey(leafPriv.modulus!, BigInt.from(65537));
    final kp = AsymmetricKeyPair<PublicKey, PrivateKey>(leafPub, leafPriv);
    return MitmCa._(caPriv, caCertPem, kp);
  }

  // ---- leaf minting ------------------------------------------------------

  /// A full chain PEM (leaf + CA) for [host], signed by this CA. Cached.
  String mintChainPem(String host) {
    final leafPub = _leafKp.publicKey as RSAPublicKey;
    final leaf = _buildCertificatePem(
      subject: {_oidCn: host, _oidOrg: caOrg},
      issuer: _issuer,
      subjectPublicKey: leafPub,
      signingKey: caPrivate,
      serial: _randomSerial(),
      days: 825,
      isCa: false,
      sans: [host],
    );
    return '$leaf\n$caCertPem';
  }

  /// Cached chain bytes (UTF-8 PEM), keyed by host - ready for SecurityContext.
  Uint8List chainBytes(String host) =>
      _chainCache.putIfAbsent(host, () => Uint8List.fromList(mintChainPem(host).codeUnits));

  // ---- X.509 construction ------------------------------------------------

  static BigInt _randomSerial() {
    final r = Random.secure();
    var v = BigInt.zero;
    for (var i = 0; i < 16; i++) {
      v = (v << 8) | BigInt.from(r.nextInt(256));
    }
    // Ensure positive and non-zero.
    return (v.isNegative ? -v : v) | BigInt.one;
  }

  static ASN1Object _bitString(List<int> content) =>
      ASN1Object.preEncoded(0x03, Uint8List.fromList([0x00, ...content]));

  static ASN1Object _octetString(List<int> content) =>
      ASN1Object.preEncoded(0x04, Uint8List.fromList(content));

  static ASN1Object _explicit(int tag, List<int> content) =>
      ASN1Object.preEncoded(tag, Uint8List.fromList(content));

  static ASN1Sequence _algId() {
    final s = ASN1Sequence();
    s.add(ASN1ObjectIdentifier.fromComponentString(_oidSha256Rsa));
    s.add(ASN1Null());
    return s;
  }

  static ASN1Sequence _name(Map<String, String> dn) {
    final seq = ASN1Sequence();
    dn.forEach((oid, value) {
      final atv = ASN1Sequence()
        ..add(ASN1ObjectIdentifier.fromComponentString(oid))
        ..add(ASN1UTF8String(value));
      final set = ASN1Set()..add(atv);
      seq.add(set);
    });
    return seq;
  }

  static ASN1Sequence _spki(RSAPublicKey key) {
    final rsaKey = ASN1Sequence()
      ..add(ASN1Integer(key.modulus!))
      ..add(ASN1Integer(key.exponent!));
    final algo = ASN1Sequence()
      ..add(ASN1ObjectIdentifier.fromComponentString(_oidRsaEncryption))
      ..add(ASN1Null());
    return ASN1Sequence()
      ..add(algo)
      ..add(_bitString(rsaKey.encodedBytes));
  }

  /// One X.509 v3 extension: SEQ { OID, [critical BOOLEAN], OCTETSTRING value }.
  static ASN1Sequence _extension(String oid, List<int> der, {bool critical = false}) {
    final e = ASN1Sequence()..add(ASN1ObjectIdentifier.fromComponentString(oid));
    if (critical) e.add(ASN1Boolean(true));
    e.add(_octetString(der));
    return e;
  }

  static ASN1Object _extensions({required bool isCa, required List<String> sans}) {
    final top = ASN1Sequence();

    // basicConstraints
    final bc = ASN1Sequence();
    if (isCa) bc.add(ASN1Boolean(true));
    top.add(_extension(_oidBasicConstraints, bc.encodedBytes, critical: true));

    // keyUsage (named bits, DER with explicit unused-bit count)
    // CA:  digitalSignature + keyCertSign + cRLSign  -> 0x86, unused 1
    // leaf: digitalSignature + keyEncipherment        -> 0xA0, unused 5
    final kuBits = isCa ? [0x01, 0x86] : [0x05, 0xA0];
    top.add(_extension(_oidKeyUsage, ASN1Object.preEncoded(0x03, Uint8List.fromList(kuBits)).encodedBytes, critical: true));

    if (!isCa) {
      // extendedKeyUsage: serverAuth
      final eku = ASN1Sequence()..add(ASN1ObjectIdentifier.fromComponentString(_oidServerAuth));
      top.add(_extension(_oidExtKeyUsage, eku.encodedBytes));

      // subjectAltName: dNSName(s) - GeneralName dNSName is IMPLICIT [2] => 0x82
      final sanSeq = ASN1Sequence();
      for (final h in sans) {
        sanSeq.add(_explicit(0x82, h.codeUnits));
      }
      top.add(_extension(_oidSubjectAltName, sanSeq.encodedBytes));
    }

    // Wrap in the explicit [3] tag of TBSCertificate.
    return _explicit(0xA3, top.encodedBytes);
  }

  static String _buildCertificatePem({
    required Map<String, String> subject,
    required Map<String, String> issuer,
    required RSAPublicKey subjectPublicKey,
    required RSAPrivateKey signingKey,
    required BigInt serial,
    required int days,
    required bool isCa,
    required List<String> sans,
  }) {
    final from = DateTime.now().toUtc().subtract(const Duration(minutes: 5));
    final to = from.add(Duration(days: days));

    final tbs = ASN1Sequence()
      ..add(_explicit(0xA0, ASN1Integer(BigInt.from(2)).encodedBytes)) // version v3
      ..add(ASN1Integer(serial))
      ..add(_algId())
      ..add(_name(issuer))
      ..add(ASN1Sequence()..add(ASN1UtcTime(from))..add(ASN1UtcTime(to)))
      ..add(_name(subject))
      ..add(_spki(subjectPublicKey))
      ..add(_extensions(isCa: isCa, sans: sans));

    final signature = CryptoUtils.rsaSign(signingKey, tbs.encodedBytes, algorithmName: 'SHA-256/RSA');

    final cert = ASN1Sequence()
      ..add(tbs)
      ..add(_algId())
      ..add(_bitString(signature));

    final b64 = base64.encode(cert.encodedBytes);
    final lines = <String>[];
    for (var i = 0; i < b64.length; i += 64) {
      lines.add(b64.substring(i, i + 64 > b64.length ? b64.length : i + 64));
    }
    return '-----BEGIN CERTIFICATE-----\n${lines.join('\n')}\n-----END CERTIFICATE-----';
  }
}
