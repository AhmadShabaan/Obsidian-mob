
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:obsidian_audit/mitm_ca.dart';
import 'package:obsidian_audit/mitm_proxy.dart';

/// End-to-end proof the proxy works: real traffic is routed through it via
/// HttpClient's findProxy, both plain HTTP and MITM-decrypted HTTPS, with a
/// client that trusts ONLY the generated CA (strict validation).
void main() {
  late MitmCa ca;
  setUp(() => ca = MitmCa.generate());

  test('relays a plain HTTP request and captures the exchange', () async {
    final origin = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    origin.listen((r) {
      r.response
        ..statusCode = 200
        ..write('hello-http');
      r.response.close();
    });

    final captured = <ProxyExchange>[];
    final proxy = MitmProxy(ca: ca)..onExchange = captured.add;
    await proxy.start(port: 0);

    final hc = HttpClient();
    hc.findProxy = (_) => 'PROXY localhost:${proxy.port}';
    final req = await hc.getUrl(Uri.parse('http://localhost:${origin.port}/'));
    final resp = await req.close();
    final body = await resp.transform(utf8.decoder).join();

    expect(resp.statusCode, 200);
    expect(body, 'hello-http');
    await Future.delayed(const Duration(milliseconds: 50));
    expect(captured.where((e) => e.status == 200 && e.scheme == 'http'), isNotEmpty);

    hc.close(force: true);
    await proxy.stop();
    await origin.close(force: true);
  });

  test('MITM-decrypts an HTTPS request through CONNECT and captures it', () async {
    // Origin TLS server — the proxy forwards to it ignoring its cert.
    final originCtx = SecurityContext(withTrustedRoots: false)
      ..useCertificateChainBytes(ca.mintChainPem('localhost').codeUnits)
      ..usePrivateKeyBytes(ca.leafKeyPem.codeUnits);
    final origin = await HttpServer.bindSecure(InternetAddress.loopbackIPv4, 0, originCtx);
    origin.listen((r) {
      r.response
        ..statusCode = 200
        ..write('hello-https');
      r.response.close();
    });

    final captured = <ProxyExchange>[];
    final proxy = MitmProxy(ca: ca)..onExchange = captured.add;
    await proxy.start(port: 0);

    // Client trusts ONLY our CA and routes through the proxy, so a successful
    // handshake means the proxy minted a leaf that validates to the CA.
    final clientCtx = SecurityContext(withTrustedRoots: false)
      ..setTrustedCertificatesBytes(ca.certificatePem.codeUnits);
    final hc = HttpClient(context: clientCtx);
    hc.findProxy = (_) => 'PROXY localhost:${proxy.port}';

    final req = await hc.getUrl(Uri.parse('https://localhost:${origin.port}/'));
    final resp = await req.close();
    final body = await resp.transform(utf8.decoder).join();

    expect(resp.statusCode, 200);
    expect(body, 'hello-https');
    await Future.delayed(const Duration(milliseconds: 50));
    final https = captured.where((e) => e.scheme == 'https');
    expect(https, isNotEmpty);
    expect(https.first.respBody, contains('hello-https'));

    hc.close(force: true);
    await proxy.stop();
    await origin.close(force: true);
  });

  test('intercept can drop a request', () async {
    final origin = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    origin.listen((r) => r.response.close());

    var intercept = true;
    final proxy = MitmProxy(ca: ca)
      ..interceptEnabled = (() => intercept)
      ..onIntercept = ((req) async => InterceptResult.drop());
    await proxy.start(port: 0);

    final hc = HttpClient();
    hc.findProxy = (_) => 'PROXY localhost:${proxy.port}';
    final req = await hc.getUrl(Uri.parse('http://localhost:${origin.port}/'));
    final resp = await req.close();
    await resp.drain();
    expect(resp.statusCode, 502); // dropped

    intercept = false;
    hc.close(force: true);
    await proxy.stop();
    await origin.close(force: true);
  });

  test('request can be edited before forwarding', () {
    final req = ProxyRequest(
      method: 'GET', scheme: 'https', host: 'example.com', port: 443,
      path: '/a', headers: [const MapEntry('X-Test', '1')], body: const [],
    );
    expect(req.url, 'https://example.com/a');
    final edited = req.parseRawEdit('POST /b HTTP/1.1\r\nHost: example.com\r\nX-Test: 2\r\n\r\nbody=1');
    expect(edited.method, 'POST');
    expect(edited.path, '/b');
    expect(edited.scheme, 'https'); // target preserved
    expect(utf8.decode(edited.body), 'body=1');
  });
}
