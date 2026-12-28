import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:dartssh2/dartssh2.dart';
import 'package:pointycastle/api.dart' show KeyParameter;
import 'package:pointycastle/block/desede_engine.dart';

import 'pentest_tools.dart';

/// Obsidian's credential auditor - an on-device, Hydra-style online login
/// tester. It actually performs authentication against a service and reports
/// which username/password pairs succeed, across the protocols a phone can
/// speak natively. Authorized targets only: online password guessing is
/// intrusive and may lock accounts - run it only against systems you own or
/// have written permission to test. No stealth or evasion features by design.

/// How a service treats the username field.
enum UserMode { required, optional, none }

enum CredService {
  ssh,
  ftp,
  telnet,
  smtp,
  pop3,
  imap,
  httpBasic,
  httpForm,
  mysql,
  postgres,
  ldap,
  mqtt,
  redis,
  vnc,
  snmp,
}

extension CredServiceInfo on CredService {
  String get label => switch (this) {
        CredService.ssh => 'SSH',
        CredService.ftp => 'FTP',
        CredService.telnet => 'Telnet',
        CredService.smtp => 'SMTP (AUTH LOGIN)',
        CredService.pop3 => 'POP3',
        CredService.imap => 'IMAP',
        CredService.httpBasic => 'HTTP Basic auth',
        CredService.httpForm => 'HTTP form (POST)',
        CredService.mysql => 'MySQL',
        CredService.postgres => 'PostgreSQL',
        CredService.ldap => 'LDAP (simple bind)',
        CredService.mqtt => 'MQTT',
        CredService.redis => 'Redis',
        CredService.vnc => 'VNC (RFB)',
        CredService.snmp => 'SNMP (community)',
      };

  /// The THC-Hydra module name, for the equivalent-command preview.
  String get hydraModule => switch (this) {
        CredService.ssh => 'ssh',
        CredService.ftp => 'ftp',
        CredService.telnet => 'telnet',
        CredService.smtp => 'smtp',
        CredService.pop3 => 'pop3',
        CredService.imap => 'imap',
        CredService.httpBasic => 'http-get',
        CredService.httpForm => 'http-post-form',
        CredService.mysql => 'mysql',
        CredService.postgres => 'postgres',
        CredService.ldap => 'ldap2',
        CredService.mqtt => 'mqtt',
        CredService.redis => 'redis',
        CredService.vnc => 'vnc',
        CredService.snmp => 'snmp',
      };

  int get defaultPort => switch (this) {
        CredService.ssh => 22,
        CredService.ftp => 21,
        CredService.telnet => 23,
        CredService.smtp => 25,
        CredService.pop3 => 110,
        CredService.imap => 143,
        CredService.httpBasic => 80,
        CredService.httpForm => 80,
        CredService.mysql => 3306,
        CredService.postgres => 5432,
        CredService.ldap => 389,
        CredService.mqtt => 1883,
        CredService.redis => 6379,
        CredService.vnc => 5900,
        CredService.snmp => 161,
      };

  UserMode get userMode => switch (this) {
        CredService.vnc => UserMode.none,
        CredService.snmp => UserMode.none,
        CredService.redis => UserMode.optional,
        CredService.httpBasic => UserMode.optional,
        _ => UserMode.required,
      };

  bool get isHttp => this == CredService.httpBasic || this == CredService.httpForm;
}

class HydraConfig {
  HydraConfig({
    required this.service,
    required this.host,
    required this.port,
    required this.usernames,
    required this.passwords,
    this.useUsername = true,
    this.concurrency = 8,
    this.stopOnSuccess = true,
    this.timeout = const Duration(seconds: 8),
    this.maxAttempts = 50000,
    this.tls = false,
    this.httpPath = '/',
    this.httpFormBody = 'username=^USER^&password=^PASS^',
    this.httpFailRegex = 'invalid|incorrect|failed|denied',
  });

  final CredService service;
  final String host;
  final int port;
  final List<String> usernames;
  final List<String> passwords;

  /// When false (or the service's userMode is none), logins are attempted with
  /// an empty username - for password-only services, or password spraying.
  final bool useUsername;
  final int concurrency;
  final bool stopOnSuccess;
  final Duration timeout;
  final int maxAttempts;
  final bool tls;

  // HTTP-specific
  final String httpPath;
  final String httpFormBody; // ^USER^ / ^PASS^ placeholders
  final String httpFailRegex;
}

class HydraAttempt {
  HydraAttempt({required this.username, required this.password, required this.success, required this.detail, required this.ms});
  final String username;
  final String password;
  final bool success;
  final String detail;
  final int ms;
  String get label => username.isEmpty ? password : '$username : $password';
}

class Hydra {
  /// Stream login results as each attempt completes. A worker pool drives the
  /// username×password grid (capped at [HydraConfig.maxAttempts]); when
  /// stopOnSuccess is set the run ends after the first valid pair, and a
  /// username that is found is not tried with further passwords.
  static Stream<HydraAttempt> run(HydraConfig cfg, {bool Function()? isCancelled}) {
    final controller = StreamController<HydraAttempt>();
    final withUser = cfg.useUsername && cfg.service.userMode != UserMode.none;
    final users = withUser && cfg.usernames.isNotEmpty ? cfg.usernames : [''];
    final combos = <(String, String)>[];
    outer:
    for (final u in users) {
      for (final p in cfg.passwords) {
        combos.add((u, p));
        if (combos.length >= cfg.maxAttempts) break outer;
      }
    }

    var idx = 0;
    var stop = false;
    final found = <String>{};

    Future<void> worker() async {
      while (true) {
        if (stop || (isCancelled?.call() ?? false)) return;
        final i = idx++;
        if (i >= combos.length) return;
        final (u, p) = combos[i];
        if (found.contains(u)) continue;
        final sw = Stopwatch()..start();
        bool ok;
        String detail;
        try {
          (ok, detail) = await _attempt(cfg, u, p).timeout(cfg.timeout + const Duration(seconds: 2));
        } on TimeoutException {
          ok = false;
          detail = 'timeout';
        } catch (e) {
          ok = false;
          detail = _short(e);
        }
        sw.stop();
        if (stop || (isCancelled?.call() ?? false)) return;
        controller.add(HydraAttempt(username: u, password: p, success: ok, detail: detail, ms: sw.elapsedMilliseconds));
        if (ok) {
          found.add(u);
          if (cfg.stopOnSuccess) stop = true;
        }
      }
    }

    () async {
      try {
        await Future.wait([for (var w = 0; w < cfg.concurrency.clamp(1, 32); w++) worker()]);
      } finally {
        await controller.close();
      }
    }();
    return controller.stream;
  }

  static int plannedAttempts(HydraConfig cfg) {
    final withUser = cfg.useUsername && cfg.service.userMode != UserMode.none;
    final u = withUser && cfg.usernames.isNotEmpty ? cfg.usernames.length : 1;
    return (u * cfg.passwords.length).clamp(0, cfg.maxAttempts);
  }

  static String _short(Object e) {
    var s = e.toString();
    if (s.length > 120) s = '${s.substring(0, 117)}…';
    return s.replaceAll('\n', ' ');
  }

  /// The equivalent THC-Hydra command, for operators who want to run it on a
  /// full Kali/Termux host. Uses file placeholders when lists have >1 entry.
  static String hydraCommand(HydraConfig cfg) {
    final b = StringBuffer('hydra');
    final mode = cfg.service.userMode;
    if (mode != UserMode.none && cfg.useUsername) {
      b.write(cfg.usernames.length > 1 ? ' -L users.txt' : ' -l ${_q(cfg.usernames.isEmpty ? '' : cfg.usernames.first)}');
    }
    b.write(cfg.passwords.length > 1 ? ' -P passwords.txt' : ' -p ${_q(cfg.passwords.isEmpty ? '' : cfg.passwords.first)}');
    if (cfg.stopOnSuccess) b.write(' -f');
    b.write(' -t ${cfg.concurrency}');
    if (cfg.port != cfg.service.defaultPort) b.write(' -s ${cfg.port}');
    if (cfg.service == CredService.httpForm) {
      final body = cfg.httpFormBody.replaceAll('^USER^', '^USER^').replaceAll('^PASS^', '^PASS^');
      b.write(' ${_q(cfg.host)} http-post-form ${_q('${cfg.httpPath}:$body:F=${cfg.httpFailRegex}')}');
    } else if (cfg.service == CredService.httpBasic) {
      b.write(' ${_q(cfg.host)} http-get ${_q(cfg.httpPath)}');
    } else if (cfg.service == CredService.snmp) {
      b.write(' -p passwords.txt ${_q(cfg.host)} snmp');
    } else {
      b.write(' ${cfg.service.hydraModule}://${cfg.host}');
    }
    return b.toString();
  }

  static String _q(String s) => s.contains(' ') || s.contains('"') ? '"${s.replaceAll('"', '\\"')}"' : s;

  static List<String> parseList(String text) => const LineSplitter()
      .convert(text)
      .map((l) => l.trimRight())
      .where((l) => l.isNotEmpty)
      .toList();

  // ---- per-service attempts -----------------------------------------------
  // Each returns (success, detail). Exceptions bubble up to run() as failures.

  static Future<(bool, String)> _attempt(HydraConfig c, String u, String p) {
    return switch (c.service) {
      CredService.ssh => _ssh(c, u, p),
      CredService.ftp => _ftp(c, u, p),
      CredService.telnet => _telnet(c, u, p),
      CredService.smtp => _smtp(c, u, p),
      CredService.pop3 => _pop3(c, u, p),
      CredService.imap => _imap(c, u, p),
      CredService.httpBasic => _httpBasic(c, u, p),
      CredService.httpForm => _httpForm(c, u, p),
      CredService.mysql => _mysql(c, u, p),
      CredService.postgres => _postgres(c, u, p),
      CredService.ldap => _ldap(c, u, p),
      CredService.mqtt => _mqtt(c, u, p),
      CredService.redis => _redis(c, u, p),
      CredService.vnc => _vnc(c, u, p),
      CredService.snmp => _snmp(c, u, p),
    };
  }

  static Future<(bool, String)> _ssh(HydraConfig c, String u, String p) async {
    SSHClient? client;
    try {
      final socket = await SSHSocket.connect(c.host, c.port, timeout: c.timeout);
      client = SSHClient(socket, username: u, onPasswordRequest: () => p);
      await client.authenticated.timeout(c.timeout);
      return (true, 'authenticated');
    } catch (e) {
      return (false, _short(e));
    } finally {
      client?.close();
    }
  }

  static Future<(bool, String)> _ftp(HydraConfig c, String u, String p) async {
    final conn = await _Conn.open(c.host, c.port, c.timeout);
    try {
      await conn.recv(c.timeout); // 220 banner
      conn.send('USER $u\r\n');
      await conn.recv(c.timeout); // 331
      conn.send('PASS $p\r\n');
      final r = (await conn.recv(c.timeout)).trim();
      return (r.startsWith('230'), r.isEmpty ? 'no reply' : r);
    } finally {
      await conn.close();
    }
  }

  static Future<(bool, String)> _telnet(HydraConfig c, String u, String p) async {
    final conn = await _Conn.open(c.host, c.port, c.timeout);
    try {
      await conn.recv(c.timeout); // login prompt (best effort)
      conn.send('$u\r\n');
      await conn.recv(c.timeout); // password prompt
      conn.send('$p\r\n');
      final r = (await conn.recv(c.timeout)).toLowerCase();
      // Heuristic: a re-prompt or an "incorrect" message means failure.
      final failed = r.contains('incorrect') || r.contains('login:') || r.contains('failed') || r.contains('denied');
      return (r.isNotEmpty && !failed, 'telnet is prompt-based; verify manually');
    } finally {
      await conn.close();
    }
  }

  static Future<(bool, String)> _smtp(HydraConfig c, String u, String p) async {
    final conn = await _Conn.open(c.host, c.port, c.timeout);
    try {
      await conn.recv(c.timeout); // 220
      conn.send('EHLO obsidian.local\r\n');
      await conn.recv(c.timeout);
      conn.send('AUTH LOGIN\r\n');
      await conn.recv(c.timeout); // 334
      conn.send('${base64.encode(utf8.encode(u))}\r\n');
      await conn.recv(c.timeout); // 334
      conn.send('${base64.encode(utf8.encode(p))}\r\n');
      final r = (await conn.recv(c.timeout)).trim();
      return (r.startsWith('235'), r.isEmpty ? 'no reply' : r);
    } finally {
      await conn.close();
    }
  }

  static Future<(bool, String)> _pop3(HydraConfig c, String u, String p) async {
    final conn = await _Conn.open(c.host, c.port, c.timeout);
    try {
      await conn.recv(c.timeout); // +OK banner
      conn.send('USER $u\r\n');
      await conn.recv(c.timeout);
      conn.send('PASS $p\r\n');
      final r = (await conn.recv(c.timeout)).trim();
      return (r.startsWith('+OK'), r.isEmpty ? 'no reply' : r);
    } finally {
      await conn.close();
    }
  }

  static Future<(bool, String)> _imap(HydraConfig c, String u, String p) async {
    final conn = await _Conn.open(c.host, c.port, c.timeout);
    try {
      await conn.recv(c.timeout); // * OK banner
      final user = u.replaceAll('"', r'\"');
      final pass = p.replaceAll('"', r'\"');
      conn.send('a1 LOGIN "$user" "$pass"\r\n');
      final r = (await conn.recv(c.timeout)).trim();
      return (r.contains('a1 OK'), r.isEmpty ? 'no reply' : r.split('\n').last.trim());
    } finally {
      await conn.close();
    }
  }

  static Future<(bool, String)> _httpBasic(HydraConfig c, String u, String p) async {
    final client = HttpClient()
      ..connectionTimeout = c.timeout
      ..badCertificateCallback = (_, _, _) => true;
    try {
      final uri = Uri.parse('${c.tls ? 'https' : 'http'}://${c.host}:${c.port}${c.httpPath}');
      final req = await client.getUrl(uri);
      req.followRedirects = false;
      req.headers.set(HttpHeaders.authorizationHeader, 'Basic ${base64.encode(utf8.encode('$u:$p'))}');
      final resp = await req.close().timeout(c.timeout);
      await resp.drain<void>();
      final ok = resp.statusCode != 401 && resp.statusCode != 403;
      return (ok, 'HTTP ${resp.statusCode}');
    } finally {
      client.close(force: true);
    }
  }

  static Future<(bool, String)> _httpForm(HydraConfig c, String u, String p) async {
    final client = HttpClient()
      ..connectionTimeout = c.timeout
      ..badCertificateCallback = (_, _, _) => true;
    try {
      final uri = Uri.parse('${c.tls ? 'https' : 'http'}://${c.host}:${c.port}${c.httpPath}');
      final req = await client.postUrl(uri);
      req.followRedirects = false;
      req.headers.contentType = ContentType('application', 'x-www-form-urlencoded');
      final body = c.httpFormBody
          .replaceAll('^USER^', Uri.encodeQueryComponent(u))
          .replaceAll('^PASS^', Uri.encodeQueryComponent(p));
      req.add(utf8.encode(body));
      final resp = await req.close().timeout(c.timeout);
      final text = await resp.transform(utf8.decoder).join();
      final fail = c.httpFailRegex.trim().isEmpty
          ? false
          : RegExp(c.httpFailRegex, caseSensitive: false).hasMatch(text);
      // A missing fail-marker (optionally with a redirect) signals success.
      final ok = !fail;
      return (ok, 'HTTP ${resp.statusCode}${fail ? ' · fail-marker matched' : ''}');
    } finally {
      client.close(force: true);
    }
  }

  static Future<(bool, String)> _redis(HydraConfig c, String u, String p) async {
    final conn = await _Conn.open(c.host, c.port, c.timeout);
    try {
      // Redis 6+ supports ACL users: AUTH <user> <pass>; older is AUTH <pass>.
      conn.send(u.isEmpty ? 'AUTH $p\r\n' : 'AUTH $u $p\r\n');
      final r = (await conn.recv(c.timeout)).trim();
      return (r.startsWith('+OK'), r.isEmpty ? 'no reply' : r);
    } finally {
      await conn.close();
    }
  }

  static Future<(bool, String)> _ldap(HydraConfig c, String u, String p) async {
    final socket = await Socket.connect(c.host, c.port, timeout: c.timeout);
    try {
      // BindRequest (simple auth): LDAPMessage { messageID 1, [APPLICATION 0] { version 3, name, [0] password } }
      final name = utf8.encode(u);
      final pass = utf8.encode(p);
      final bindReq = <int>[
        0x02, 0x01, 0x03, // version INTEGER 3
        ..._berStr(0x04, name), // name OCTET STRING
        ..._berStr(0x80, pass), // [0] simple password
      ];
      final bindApp = _berWrap(0x60, bindReq); // [APPLICATION 0] constructed
      final msg = _berWrap(0x30, [0x02, 0x01, 0x01, ...bindApp]); // SEQUENCE { msgID 1, bind }
      socket.add(msg);
      await socket.flush();
      final data = await _firstChunk(socket, c.timeout);
      // Find BindResponse [APPLICATION 1] = 0x61, then its first element ENUMERATED resultCode.
      final i = data.indexOf(0x61);
      if (i < 0 || i + 4 >= data.length) return (false, 'no bind response');
      // skip length byte(s)
      var j = i + 1;
      if (data[j] & 0x80 != 0) j += (data[j] & 0x7f);
      j += 1;
      if (j + 2 < data.length && data[j] == 0x0a) {
        final code = data[j + 2];
        return (code == 0, code == 0 ? 'bind OK' : 'LDAP result $code');
      }
      return (false, 'unparsed bind response');
    } finally {
      socket.destroy();
    }
  }

  static Future<(bool, String)> _mqtt(HydraConfig c, String u, String p) async {
    final socket = await Socket.connect(c.host, c.port, timeout: c.timeout);
    try {
      final clientId = utf8.encode('obsidian');
      var flags = 0x02; // clean session
      final payload = <int>[..._mqttStr(clientId)];
      if (u.isNotEmpty) {
        flags |= 0x80;
        payload.addAll(_mqttStr(utf8.encode(u)));
      }
      flags |= 0x40; // password
      payload.addAll(_mqttStr(utf8.encode(p)));
      final variable = <int>[
        0x00, 0x04, 0x4d, 0x51, 0x54, 0x54, // "MQTT"
        0x04, // level 4 (3.1.1)
        flags,
        0x00, 0x3c, // keepalive 60
      ];
      final rem = variable.length + payload.length;
      socket.add([0x10, ..._mqttLen(rem), ...variable, ...payload]);
      await socket.flush();
      final data = await _firstChunk(socket, c.timeout);
      if (data.length >= 4 && data[0] == 0x20) {
        final code = data[3];
        return (code == 0, code == 0 ? 'CONNACK accepted' : 'CONNACK code $code');
      }
      return (false, 'no CONNACK');
    } finally {
      socket.destroy();
    }
  }

  static Future<(bool, String)> _vnc(HydraConfig c, String u, String p) async {
    final socket = await Socket.connect(c.host, c.port, timeout: c.timeout);
    final sub = _ByteReader(socket);
    try {
      final version = await sub.read(12, c.timeout); // "RFB 003.00x\n"
      if (version.length < 12) return (false, 'no RFB handshake');
      socket.add(utf8.encode('RFB 003.008\n'));
      await socket.flush();
      // 3.7/3.8: 1-byte count + security types
      final countByte = await sub.read(1, c.timeout);
      if (countByte.isEmpty) return (false, 'no security types');
      final n = countByte[0];
      if (n == 0) return (false, 'server refused (no security types)');
      final types = await sub.read(n, c.timeout);
      if (!types.contains(2)) return (false, 'VNC auth (type 2) not offered');
      socket.add([0x02]); // choose VNC auth
      await socket.flush();
      final challenge = await sub.read(16, c.timeout);
      if (challenge.length < 16) return (false, 'no challenge');
      final response = _vncEncrypt(challenge, p);
      socket.add(response);
      await socket.flush();
      final result = await sub.read(4, c.timeout);
      if (result.length < 4) return (false, 'no SecurityResult');
      final ok = result[0] == 0 && result[1] == 0 && result[2] == 0 && result[3] == 0;
      return (ok, ok ? 'auth OK' : 'auth failed');
    } finally {
      socket.destroy();
    }
  }

  static Uint8List _vncEncrypt(List<int> challenge, String password) {
    final key = Uint8List(8);
    final pw = utf8.encode(password);
    for (var i = 0; i < 8; i++) {
      key[i] = i < pw.length ? _reverseBits(pw[i]) : 0;
    }
    // pointycastle ships only 3DES; with K1=K2=K3 the EDE cipher collapses to
    // single DES, which is what VNC (RFB) authentication uses.
    final key3 = Uint8List.fromList([...key, ...key, ...key]);
    final des = DESedeEngine()..init(true, KeyParameter(key3));
    final out = Uint8List(16);
    des.processBlock(Uint8List.fromList(challenge.sublist(0, 8)), 0, out, 0);
    des.processBlock(Uint8List.fromList(challenge.sublist(8, 16)), 0, out, 8);
    return out;
  }

  static int _reverseBits(int b) {
    var r = 0;
    for (var i = 0; i < 8; i++) {
      r |= ((b >> i) & 1) << (7 - i);
    }
    return r;
  }

  static Future<(bool, String)> _snmp(HydraConfig c, String u, String p) async {
    // The "password" is the SNMP community string. A reply means it is valid.
    final sock = await RawDatagramSocket.bind(InternetAddress.anyIPv4, 0);
    try {
      final reply = Completer<bool>();
      sock.listen((e) {
        if (e == RawSocketEvent.read) {
          final d = sock.receive();
          if (d != null && !reply.isCompleted) reply.complete(true);
        }
      });
      final target = (await InternetAddress.lookup(c.host)).first;
      sock.send(Snmp.getNext(p, '1.3.6.1.2.1.1.1'), target, c.port);
      final ok = await reply.future.timeout(c.timeout, onTimeout: () => false);
      return (ok, ok ? 'community valid (reply received)' : 'no reply');
    } finally {
      sock.close();
    }
  }

  // ---- MySQL (mysql_native_password) --------------------------------------
  static Future<(bool, String)> _mysql(HydraConfig c, String u, String p) async {
    final socket = await Socket.connect(c.host, c.port, timeout: c.timeout);
    final reader = _ByteReader(socket);
    try {
      final hs = await _mysqlPacket(reader, c.timeout);
      if (hs == null) return (false, 'no handshake');
      // Parse salt from the initial handshake (protocol 10).
      var i = 1; // skip protocol version
      while (i < hs.length && hs[i] != 0) {
        i++;
      }
      i++; // null terminator of server version
      i += 4; // thread id
      final salt1 = hs.sublist(i, i + 8);
      i += 8 + 1; // salt1 + filler
      i += 2 + 1 + 2; // caps-lower + charset + status
      i += 2; // caps-upper
      final authLen = i < hs.length ? hs[i] : 0;
      i += 1;
      i += 10; // reserved
      final salt2Len = (authLen - 8 - 1).clamp(0, 12);
      final salt2 = hs.sublist(i, (i + salt2Len).clamp(0, hs.length));
      final salt = Uint8List.fromList([...salt1, ...salt2]);

      final token = _mysqlScramble(p, salt);
      final caps = 0x00000200 | 0x00008000 | 0x00080000 | 0x00000001 | 0x00000008; // PROTO41|SECURE|PLUGIN_AUTH|LONG_PASS|CONNECT_DB off
      final body = <int>[
        caps & 0xff, (caps >> 8) & 0xff, (caps >> 16) & 0xff, (caps >> 24) & 0xff,
        0, 0, 0, 1, // max packet
        33, // charset utf8
        ...List.filled(23, 0),
        ...utf8.encode(u), 0,
        token.length, ...token,
        ...utf8.encode('mysql_native_password'), 0,
      ];
      socket.add(_mysqlFrame(body, 1));
      await socket.flush();
      final resp = await _mysqlPacket(reader, c.timeout);
      if (resp == null) return (false, 'no auth reply');
      if (resp.isNotEmpty && resp[0] == 0x00) return (true, 'OK');
      if (resp.isNotEmpty && resp[0] == 0xff) {
        final msg = resp.length > 3 ? utf8.decode(resp.sublist(3), allowMalformed: true) : 'denied';
        return (false, msg);
      }
      if (resp.isNotEmpty && resp[0] == 0xfe) {
        return (false, 'auth-switch requested (server not using mysql_native_password)');
      }
      return (false, 'unexpected reply 0x${resp[0].toRadixString(16)}');
    } finally {
      socket.destroy();
    }
  }

  static Uint8List _mysqlScramble(String password, Uint8List salt) {
    if (password.isEmpty) return Uint8List(0);
    final pw = utf8.encode(password);
    final h1 = sha1.convert(pw).bytes;
    final h2 = sha1.convert(h1).bytes;
    final concat = sha1.convert([...salt, ...h2]).bytes;
    return Uint8List.fromList([for (var i = 0; i < 20; i++) h1[i] ^ concat[i]]);
  }

  static List<int> _mysqlFrame(List<int> body, int seq) =>
      [body.length & 0xff, (body.length >> 8) & 0xff, (body.length >> 16) & 0xff, seq, ...body];

  static Future<Uint8List?> _mysqlPacket(_ByteReader r, Duration t) async {
    final header = await r.read(4, t);
    if (header.length < 4) return null;
    final len = header[0] | (header[1] << 8) | (header[2] << 16);
    return r.read(len, t);
  }

  // ---- PostgreSQL ---------------------------------------------------------
  static Future<(bool, String)> _postgres(HydraConfig c, String u, String p) async {
    final socket = await Socket.connect(c.host, c.port, timeout: c.timeout);
    final reader = _ByteReader(socket);
    try {
      final params = <int>[...utf8.encode('user'), 0, ...utf8.encode(u), 0, ...utf8.encode('database'), 0, ...utf8.encode(u), 0, 0];
      final startup = <int>[0, 3, 0, 0, ...params]; // protocol 3.0
      socket.add([..._int32(startup.length + 4), ...startup]);
      await socket.flush();
      for (var step = 0; step < 4; step++) {
        final msg = await _pgMessage(reader, c.timeout);
        if (msg == null) return (false, 'no reply');
        final (type, payload) = msg;
        if (type == 0x45) {
          // ErrorResponse
          return (false, _pgError(payload));
        }
        if (type == 0x52) {
          final code = payload[0] << 24 | payload[1] << 16 | payload[2] << 8 | payload[3];
          if (code == 0) return (true, 'authentication OK');
          if (code == 3) {
            // cleartext
            socket.add([0x70, ..._int32(p.length + 5), ...utf8.encode(p), 0]);
            await socket.flush();
          } else if (code == 5) {
            // md5: salt is payload[4..8]
            final salt = payload.sublist(4, 8);
            final inner = md5.convert([...utf8.encode(p), ...utf8.encode(u)]).toString();
            final token = 'md5${md5.convert([...utf8.encode(inner), ...salt]).toString()}';
            socket.add([0x70, ..._int32(token.length + 5), ...utf8.encode(token), 0]);
            await socket.flush();
          } else {
            return (false, 'auth method $code unsupported (e.g. SCRAM)');
          }
        }
      }
      return (false, 'no auth result');
    } finally {
      socket.destroy();
    }
  }

  static String _pgError(Uint8List payload) {
    // Fields are type-byte + null-terminated string; 'M' is the message.
    var i = 0;
    while (i < payload.length && payload[i] != 0) {
      final field = payload[i];
      i++;
      final start = i;
      while (i < payload.length && payload[i] != 0) {
        i++;
      }
      final text = utf8.decode(payload.sublist(start, i), allowMalformed: true);
      i++;
      if (field == 0x4d) return text;
    }
    return 'authentication failed';
  }

  static Future<(int, Uint8List)?> _pgMessage(_ByteReader r, Duration t) async {
    final header = await r.read(5, t);
    if (header.length < 5) return null;
    final type = header[0];
    final len = (header[1] << 24 | header[2] << 16 | header[3] << 8 | header[4]) - 4;
    final body = len > 0 ? await r.read(len, t) : Uint8List(0);
    return (type, body);
  }

  static List<int> _int32(int v) => [(v >> 24) & 0xff, (v >> 16) & 0xff, (v >> 8) & 0xff, v & 0xff];

  // ---- small encoders ------------------------------------------------------
  static List<int> _berStr(int tag, List<int> bytes) => [tag, ..._berLen(bytes.length), ...bytes];
  static List<int> _berWrap(int tag, List<int> content) => [tag, ..._berLen(content.length), ...content];
  static List<int> _berLen(int n) => n < 0x80 ? [n] : [0x81, n & 0xff];
  static List<int> _mqttStr(List<int> b) => [(b.length >> 8) & 0xff, b.length & 0xff, ...b];
  static List<int> _mqttLen(int n) {
    final out = <int>[];
    var x = n;
    do {
      var d = x & 0x7f;
      x >>= 7;
      if (x > 0) d |= 0x80;
      out.add(d);
    } while (x > 0);
    return out;
  }

  static Future<Uint8List> _firstChunk(Socket s, Duration t) async {
    final r = _ByteReader(s);
    return r.readAvailable(t);
  }
}

/// Line/ text protocol helper: accumulates bytes and hands back the buffer once
/// a newline arrives or the timeout elapses.
class _Conn {
  _Conn(this.socket) {
    _sub = socket.listen((d) {
      _buf.addAll(d);
      _wake();
    }, onDone: () {
      _done = true;
      _wake();
    }, onError: (_) {
      _done = true;
      _wake();
    });
  }

  final Socket socket;
  late final StreamSubscription<Uint8List> _sub;
  final List<int> _buf = [];
  final List<Completer<void>> _waiters = [];
  bool _done = false;

  static Future<_Conn> open(String host, int port, Duration timeout) async {
    final s = await Socket.connect(host, port, timeout: timeout);
    return _Conn(s);
  }

  void _wake() {
    for (final c in _waiters) {
      if (!c.isCompleted) c.complete();
    }
    _waiters.clear();
  }

  void send(String s) => socket.add(utf8.encode(s));

  Future<String> recv(Duration timeout) async {
    final deadline = DateTime.now().add(timeout);
    while (!_buf.contains(10) && !_done) {
      final remain = deadline.difference(DateTime.now());
      if (remain <= Duration.zero) break;
      final c = Completer<void>();
      _waiters.add(c);
      await c.future.timeout(remain, onTimeout: () {});
    }
    final text = utf8.decode(_buf, allowMalformed: true);
    _buf.clear();
    return text;
  }

  Future<void> close() async {
    await _sub.cancel();
    socket.destroy();
  }
}

/// Reads an exact number of bytes (or whatever is available) from a raw socket.
class _ByteReader {
  _ByteReader(Socket socket) {
    _sub = socket.listen((d) {
      _buf.addAll(d);
      _wake();
    }, onDone: () {
      _done = true;
      _wake();
    }, onError: (_) {
      _done = true;
      _wake();
    });
  }

  late final StreamSubscription<Uint8List> _sub;
  final List<int> _buf = [];
  final List<Completer<void>> _waiters = [];
  bool _done = false;

  void _wake() {
    for (final c in _waiters) {
      if (!c.isCompleted) c.complete();
    }
    _waiters.clear();
  }

  Future<Uint8List> read(int n, Duration timeout) async {
    final deadline = DateTime.now().add(timeout);
    while (_buf.length < n && !_done) {
      final remain = deadline.difference(DateTime.now());
      if (remain <= Duration.zero) break;
      final c = Completer<void>();
      _waiters.add(c);
      await c.future.timeout(remain, onTimeout: () {});
    }
    final take = n < _buf.length ? n : _buf.length;
    final out = Uint8List.fromList(_buf.sublist(0, take));
    _buf.removeRange(0, take);
    return out;
  }

  Future<Uint8List> readAvailable(Duration timeout) async {
    final deadline = DateTime.now().add(timeout);
    while (_buf.isEmpty && !_done) {
      final remain = deadline.difference(DateTime.now());
      if (remain <= Duration.zero) break;
      final c = Completer<void>();
      _waiters.add(c);
      await c.future.timeout(remain, onTimeout: () {});
    }
    final out = Uint8List.fromList(_buf);
    _buf.clear();
    return out;
  }

  Future<void> cancel() => _sub.cancel();
}
