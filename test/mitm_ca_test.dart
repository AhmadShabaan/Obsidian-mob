
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:obsidian_audit/mitm_ca.dart';

/// Proves the MITM CA is real: a server using a minted leaf for "localhost"
/// and a client that trusts ONLY the generated CA complete a STRICT TLS
/// handshake (no bad-cert override). If the chain or extensions were wrong,
/// the handshake would fail — so a pass means Android will trust it too once
/// the CA is installed.
void main() {
  test('CA + leaf PEMs load into a SecurityContext', () {
    final ca = MitmCa.generate();
    final ctx = SecurityContext(withTrustedRoots: false);
    final chain = ca.mintChainPem('localhost');
    // These throw if the PEM/DER is malformed.
    ctx.useCertificateChainBytes(chain.codeUnits);
    ctx.usePrivateKeyBytes(ca.leafKeyPem.codeUnits);
    expect(ca.certificatePem.contains('BEGIN CERTIFICATE'), isTrue);
  });

  test('strict loopback TLS handshake validates the minted chain', () async {
    final ca = MitmCa.generate();

    final serverCtx = SecurityContext(withTrustedRoots: false)
      ..useCertificateChainBytes(ca.mintChainPem('localhost').codeUnits)
      ..usePrivateKeyBytes(ca.leafKeyPem.codeUnits);

    final server = await SecureServerSocket.bind(InternetAddress.loopbackIPv4, 0, serverCtx);
    server.listen((socket) {
      socket.add('pong'.codeUnits);
      socket.listen((_) {}, onError: (_) {});
      Future.delayed(const Duration(milliseconds: 100), () => socket.destroy());
    });

    // Client trusts ONLY our CA, and verifies strictly.
    final clientCtx = SecurityContext(withTrustedRoots: false)
      ..setTrustedCertificatesBytes(ca.certificatePem.codeUnits);

    // Connect by the SAN hostname ("localhost"), which resolves to loopback.
    final socket = await SecureSocket.connect(
      'localhost', server.port,
      context: clientCtx,
      onBadCertificate: (cert) => false, // STRICT — must validate on its own
    );
    final data = await socket.first;
    expect(String.fromCharCodes(data), 'pong');
    expect(socket.peerCertificate, isNotNull);
    await socket.close();
    await server.close();
  });

  test('restore reproduces the same CA certificate and a working leaf', () async {
    final ca = MitmCa.generate();
    final restored = MitmCa.restore(
      caCertPem: ca.certificatePem,
      caKeyPem: ca.privateKeyPem,
      leafKeyPem: ca.leafKeyPem,
    );
    expect(restored.certificatePem, ca.certificatePem);
    // The restored CA can still mint a chain that loads.
    final ctx = SecurityContext(withTrustedRoots: false);
    ctx.useCertificateChainBytes(restored.mintChainPem('example.com').codeUnits);
    ctx.usePrivateKeyBytes(restored.leafKeyPem.codeUnits);
  });
}
