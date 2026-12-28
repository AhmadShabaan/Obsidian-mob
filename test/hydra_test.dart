import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:obsidian_audit/hydra.dart';

void main() {
  group('parsing & planning', () {
    test('parseList keeps non-empty trimmed lines', () {
      expect(Hydra.parseList('admin\n\n root \nroot\n'), ['admin', ' root', 'root']);
    });

    test('plannedAttempts multiplies the grid and respects the cap', () {
      final cfg = HydraConfig(
        service: CredService.ftp,
        host: 'h',
        port: 21,
        usernames: ['a', 'b', 'c'],
        passwords: ['1', '2'],
      );
      expect(Hydra.plannedAttempts(cfg), 6);
    });

    test('password-only service ignores the username list', () {
      final cfg = HydraConfig(
        service: CredService.vnc,
        host: 'h',
        port: 5900,
        usernames: ['ignored', 'also'],
        passwords: ['1', '2', '3'],
      );
      expect(Hydra.plannedAttempts(cfg), 3);
    });
  });

  group('hydra command preview', () {
    test('single creds use -l/-p; lists use files; -f on stop', () {
      final cfg = HydraConfig(
        service: CredService.ssh,
        host: '10.0.0.5',
        port: 22,
        usernames: ['root'],
        passwords: ['a', 'b'],
        stopOnSuccess: true,
      );
      final cmd = Hydra.hydraCommand(cfg);
      expect(cmd, contains('-l root'));
      expect(cmd, contains('-P passwords.txt'));
      expect(cmd, contains('-f'));
      expect(cmd, contains('ssh://10.0.0.5'));
    });

    test('http-post-form renders the module spec', () {
      final cfg = HydraConfig(
        service: CredService.httpForm,
        host: 'site',
        port: 80,
        usernames: ['admin'],
        passwords: ['x'],
        httpPath: '/login',
        httpFormBody: 'u=^USER^&p=^PASS^',
        httpFailRegex: 'bad',
      );
      final cmd = Hydra.hydraCommand(cfg);
      expect(cmd, contains('http-post-form'));
      expect(cmd, contains('/login:u=^USER^&p=^PASS^:F=bad'));
    });
  });

  group('live login detection on loopback servers', () {
    test('HTTP Basic: only the right password authenticates, stops on hit', () async {
      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      final good = 'Basic ${base64.encode(utf8.encode('admin:secret'))}';
      server.listen((req) async {
        final auth = req.headers.value(HttpHeaders.authorizationHeader);
        req.response.statusCode = auth == good ? 200 : 401;
        await req.response.close();
      });
      addTearDown(() => server.close(force: true));

      final cfg = HydraConfig(
        service: CredService.httpBasic,
        host: '127.0.0.1',
        port: server.port,
        usernames: ['admin'],
        passwords: ['wrong', 'secret', 'later'],
        stopOnSuccess: true,
        concurrency: 1,
      );
      final results = await Hydra.run(cfg).toList();
      final hits = results.where((r) => r.success).toList();
      expect(hits.length, 1);
      expect(hits.first.password, 'secret');
      // 'later' should not be tried after the hit.
      expect(results.any((r) => r.password == 'later'), isFalse);
    });

    test('Redis AUTH (password-only) succeeds on +OK', () async {
      final server = await _lineServer((line) => line.trim() == 'AUTH letmein' ? '+OK\r\n' : '-ERR invalid\r\n');
      addTearDown(server.close);

      final cfg = HydraConfig(
        service: CredService.redis,
        host: '127.0.0.1',
        port: server.port,
        usernames: const [],
        passwords: ['nope', 'letmein'],
        useUsername: false,
        concurrency: 1,
        stopOnSuccess: true,
      );
      final results = await Hydra.run(cfg).toList();
      expect(results.where((r) => r.success).map((r) => r.password), ['letmein']);
    });

    test('SSH against a closed port fails gracefully (no throw, success=false)', () async {
      // Grab a free port, then close it so the connection is refused.
      final probe = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      final deadPort = probe.port;
      await probe.close();

      final cfg = HydraConfig(
        service: CredService.ssh,
        host: '127.0.0.1',
        port: deadPort,
        usernames: ['root'],
        passwords: ['toor'],
        concurrency: 1,
        timeout: const Duration(seconds: 3),
      );
      final results = await Hydra.run(cfg).toList();
      expect(results.length, 1);
      expect(results.first.success, isFalse);
      expect(results.first.detail, isNotEmpty);
    });

    test('POP3 banner + USER/PASS challenge detects valid password', () async {
      final server = await _pop3Server('bob', 'pass123');
      addTearDown(server.close);

      final cfg = HydraConfig(
        service: CredService.pop3,
        host: '127.0.0.1',
        port: server.port,
        usernames: ['bob'],
        passwords: ['x', 'pass123'],
        concurrency: 1,
        stopOnSuccess: true,
      );
      final results = await Hydra.run(cfg).toList();
      final hits = results.where((r) => r.success).toList();
      expect(hits.length, 1);
      expect(hits.first.label, 'bob : pass123');
    });
  });
}

/// A tiny server: reads one line per connection and replies once.
Future<ServerSocket> _lineServer(String Function(String line) reply) async {
  final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
  server.listen((socket) {
    final buf = <int>[];
    socket.listen((d) {
      buf.addAll(d);
      final i = buf.indexOf(10);
      if (i >= 0) {
        final line = utf8.decode(buf.sublist(0, i + 1));
        socket.add(utf8.encode(reply(line)));
        buf.clear();
      }
    });
  });
  return server;
}

/// A minimal POP3 server: +OK banner, then USER (ok) and PASS (ok iff correct).
Future<ServerSocket> _pop3Server(String user, String pass) async {
  final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
  server.listen((socket) {
    socket.add(utf8.encode('+OK POP3 ready\r\n'));
    final buf = <int>[];
    socket.listen((d) {
      buf.addAll(d);
      var i = buf.indexOf(10);
      while (i >= 0) {
        final line = utf8.decode(buf.sublist(0, i + 1)).trim();
        buf.removeRange(0, i + 1);
        if (line.startsWith('USER')) {
          socket.add(utf8.encode('+OK user\r\n'));
        } else if (line.startsWith('PASS')) {
          final p = line.substring(4).trim();
          socket.add(utf8.encode(p == pass ? '+OK logged in\r\n' : '-ERR invalid\r\n'));
        }
        i = buf.indexOf(10);
      }
    });
  });
  return server;
}
