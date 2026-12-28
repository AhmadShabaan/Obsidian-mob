import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'dart:math' as math;

import 'rules.dart';
import 'vuln_intel.dart';

/// Eight scanner agents. Their ports and probes come from the rule set.
enum ScanProfile {
  vision('Vision', 'Reachability', 'Is the host up? ICMP ping plus common gateway ports'),
  edith('EDITH', 'Banner grab', 'Listens for service greetings and sends nothing'),
  jarvis('JARVIS', 'Quick TCP', 'Port states only on the common ports. The fastest scan'),
  friday('FRIDAY', 'HTTP inspect', 'Web servers: status, page title, Server and technology headers'),
  ultron('Ultron', 'Aggressive scan', 'Every check of every other agent together, plus OS guess and safe scripts'),
  dume('Dume', 'Broad TCP + UDP', 'Port states for 1-1024 and all rule ports, plus UDP services'),
  u('U', 'Service version', 'Identifies the software and version on each open port, then looks up known exploits'),
  scribe('Scribe', 'TLS inspect', 'Certificate trust, owner, issuer and expiry');

  const ScanProfile(this.agent, this.title, this.description);
  final String agent;
  final String title;
  final String description;
}

class PortResult {
  const PortResult({
    required this.port,
    required this.status,
    required this.latencyMs,
    required this.service,
    this.evidence = '',
    this.version = '',
    this.proto = 'tcp',
  });
  final int port;
  final String proto; // 'tcp' | 'udp'
  final String status;
  final int latencyMs;
  final String service;
  final String evidence;
  final String version;

  Map<String, dynamic> toJson() => {
    'port': port, 'status': status, 'latencyMs': latencyMs,
    'service': service, 'evidence': evidence, 'version': version, 'proto': proto,
  };

  static PortResult fromJson(Map<String, dynamic> j) => PortResult(
    port: (j['port'] as num).toInt(),
    status: j['status'] as String? ?? 'open',
    latencyMs: (j['latencyMs'] as num?)?.toInt() ?? 0,
    service: j['service'] as String? ?? 'unknown',
    evidence: j['evidence'] as String? ?? '',
    version: j['version'] as String? ?? '',
    proto: j['proto'] as String? ?? 'tcp',
  );
}

/// Speed presets: parallel connections and the *ceiling* for the per-port
/// timeout. The real timeout adapts during the scan (see [AdaptiveTimeout]).
enum ScanSpeed {
  polite('Polite', 32, 2500),
  normal('Normal', 128, 1800),
  fast('Fast', 256, 1500),
  insane('Insane', 450, 1200);

  const ScanSpeed(this.label, this.concurrency, this.timeoutMs);
  final String label;
  final int concurrency;
  final int timeoutMs;
}

/// Retransmission-timeout estimator (Jacobson/Karels, RFC 6298 - the same
/// idea nmap uses). Every answered probe (open *or* refused) is a sample, so
/// queueing delay from hundreds of parallel connects is measured, not guessed.
class AdaptiveTimeout {
  AdaptiveTimeout({required this.ceilingMs, this.floorMs = 120});
  final int ceilingMs, floorMs;
  double? _srtt;
  double _rttvar = 0;
  int samples = 0;

  void add(int ms) {
    samples++;
    if (_srtt == null) {
      _srtt = ms.toDouble();
      _rttvar = ms / 2;
    } else {
      _rttvar = 0.75 * _rttvar + 0.25 * (_srtt! - ms).abs();
      _srtt = 0.875 * _srtt! + 0.125 * ms;
    }
  }

  /// Ceiling until enough samples exist, then SRTT + 4·RTTVAR with margin.
  Duration get current {
    if (samples < 8 || _srtt == null) return Duration(milliseconds: ceilingMs);
    final rto = (_srtt! + 4 * _rttvar) * 1.5 + 80;
    return Duration(milliseconds: rto.round().clamp(floorMs, ceilingMs));
  }
}

class NetworkScanner {
  /// Default ports for an agent come from the active rule set.
  static List<int> portsFor(ScanProfile profile, List<int> custom, RuleSet rules) {
    if (custom.isNotEmpty) return custom;
    final agent = rules.agents[profile.name];
    if (agent == null) {
      throw FormatException('No rule defines ports for agent ${profile.agent}');
    }
    final ports = rules.resolvePorts(agent.ports);
    if (ports.isEmpty) {
      throw FormatException('Agent ${profile.agent} has no ports - check its rule or service tags');
    }
    return ports;
  }

  static List<int> parsePorts(String input) {
    final ports = <int>{};
    if (input.trim().isEmpty) return [];
    for (final part in input.split(',')) {
      final item = part.trim();
      if (item.isEmpty) throw const FormatException('Empty port list item');
      if (item.contains('-')) {
        final ends = item.split('-');
        if (ends.length != 2) throw const FormatException('Invalid range');
        final start = int.tryParse(ends[0].trim());
        final end = int.tryParse(ends[1].trim());
        if (start == null || end == null || start < 1 || end > 65535 || end < start) {
          throw const FormatException('Ports must be between 1 and 65535');
        }
        for (var i = start; i <= end; i++) { ports.add(i); }
      } else {
        final port = int.tryParse(item);
        if (port == null || port < 1 || port > 65535) {
          throw const FormatException('Ports must be between 1 and 65535');
        }
        ports.add(port);
      }
    }
    return ports.toList()..sort();
  }

  static Future<InternetAddress> resolveSingleHost(String input) async {
    final host = input.trim();
    if (host.isEmpty || host.length > 253 || host.contains(RegExp(r'[/\\\s:@]')) ||
        !RegExp(r'^[a-zA-Z0-9.\-]+$').hasMatch(host) || host.startsWith('-')) {
      throw const FormatException('Enter one IPv4 address or DNS hostname (no URL/CIDR)');
    }
    final addresses = await InternetAddress.lookup(host, type: InternetAddressType.IPv4)
        .timeout(const Duration(seconds: 5));
    if (addresses.isEmpty) throw const SocketException('No IPv4 address found');
    return addresses.first;
  }

  /// Bounded TCP-connect scanning using a worker pool: as soon as one probe
  /// finishes the next port starts, so slow ports never stall a whole batch.
  /// No SYN/raw packet scans and no invented fingerprint data.
  /// Measures round-trip time with a few TCP connects (open or refused both
  /// answer). Like nmap's initial RTT estimate. Returns null when nothing replies.
  static Future<int?> measureRtt(InternetAddress address, List<int> ports) async {
    final samples = <int>[];
    await Future.wait(ports.take(8).map((port) async {
      final w = Stopwatch()..start();
      Socket? s;
      try {
        s = await Socket.connect(address, port, timeout: const Duration(milliseconds: 1500));
        samples.add(w.elapsedMilliseconds);
      } on SocketException catch (e) {
        if (_refused(e)) samples.add(w.elapsedMilliseconds);
      } catch (_) {
      } finally {
        s?.destroy();
      }
    }));
    if (samples.isEmpty) return null;
    samples.sort();
    return samples[samples.length ~/ 2];
  }

  static bool _refused(SocketException e) => {111, 61, 10061}.contains(e.osError?.errorCode);

  static bool _timedOut(SocketException e) =>
      {110, 60, 10060}.contains(e.osError?.errorCode) || e.message.toLowerCase().contains('timed out');

  /// Multi-core scan: ports are split across background isolates (one per
  /// CPU core, up to 6), each running its own worker pool and adaptive
  /// timeout. Results stream back in small batches. Falls back to the
  /// single-isolate [scan] for small port lists.
  static Stream<PortResult> scanParallel(
    InternetAddress address, String hostname, List<int> ports, RuleSet rules, {
    required int concurrency,
    required int ceilingMs,
    bool Function()? isCancelled,
    void Function(int timeoutMs)? onTimeout,
    void Function()? onTested,
    int? isolates,
  }) {
    final n = isolates ?? math.min(6, math.max(1, Platform.numberOfProcessors - 1));
    if (n <= 1 || ports.length < 2000) {
      final rto = AdaptiveTimeout(ceilingMs: ceilingMs);
      return scan(address, hostname, ports, rules,
          concurrency: concurrency, rto: rto, isCancelled: isCancelled, onTested: onTested)
          .map((r) {
        onTimeout?.call(rto.current.inMilliseconds);
        return r;
      });
    }
    final controller = StreamController<PortResult>();
    final rulesJson = rules.encode();
    final controls = <SendPort>[];
    var stopSent = false;
    final timeouts = List<int>.filled(n, ceilingMs);

    Future<void> runShard(int i) async {
      final shard = [for (var k = i; k < ports.length; k += n) ports[k]];
      final inbox = ReceivePort();
      final done = Completer<void>();
      final iso = await Isolate.spawn(_shardMain, [
        inbox.sendPort, address.address, hostname, shard, rulesJson,
        (concurrency / n).ceil(), ceilingMs,
      ]);
      inbox.listen((msg) {
        if (msg is SendPort) {
          controls.add(msg);
          if (stopSent) msg.send('stop');
        } else if (msg is List) {
          for (final j in msg) {
            controller.add(PortResult.fromJson(Map<String, dynamic>.from(j as Map)));
          }
        } else if (msg is int) {
          timeouts[i] = msg;
          onTimeout?.call(timeouts.reduce(math.max));
        } else if (msg is Map) {
          final d = msg['tested'];
          if (d is int) {
            for (var k = 0; k < d; k++) {
              onTested?.call();
            }
          }
        } else if (msg == 'done') {
          inbox.close();
          iso.kill();
          if (!done.isCompleted) done.complete();
        }
      });
      await done.future;
    }

    final poll = Timer.periodic(const Duration(milliseconds: 100), (_) {
      if (!stopSent && (isCancelled?.call() ?? false)) {
        stopSent = true;
        for (final c in controls) {
          c.send('stop');
        }
      }
    });
    Future.wait([for (var i = 0; i < n; i++) runShard(i)]).whenComplete(() {
      poll.cancel();
      controller.close();
    });
    return controller.stream;
  }

  static Future<void> _shardMain(List<Object?> a) async {
    final out = a[0] as SendPort;
    final control = ReceivePort();
    var stop = false;
    control.listen((m) => stop = m == 'stop' ? true : stop);
    out.send(control.sendPort);
    final rules = RuleSet.decode(a[4] as String);
    final rto = AdaptiveTimeout(ceilingMs: a[6] as int);
    final batch = <Map<String, dynamic>>[];
    final flushWatch = Stopwatch()..start();
    var tested = 0, lastTested = 0;
    void flush() {
      if (batch.isNotEmpty) {
        out.send(List<Map<String, dynamic>>.of(batch));
        batch.clear();
      }
      if (tested > lastTested) {
        out.send({'tested': tested - lastTested});
        lastTested = tested;
      }
      out.send(rto.current.inMilliseconds);
      flushWatch.reset();
    }
    await for (final r in scan(InternetAddress(a[1] as String), a[2] as String,
        (a[3] as List).cast<int>(), rules,
        concurrency: a[5] as int, rto: rto, isCancelled: () => stop,
        // Flush periodically on tested ports too, so progress keeps moving even
        // when results are being held back (filtered host = few emissions).
        onTested: () { tested++; if (flushWatch.elapsedMilliseconds > 120) flush(); })) {
      batch.add(r.toJson());
      if (batch.length >= 400 || flushWatch.elapsedMilliseconds > 120) flush();
    }
    flush();
    control.close();
    out.send('done');
  }

  /// TCP-connect scan with a worker pool (up to 512 parallel sockets) and an
  /// adaptive timeout. Timed-out ports are retried once with a longer timeout
  /// so a busy link never hides an open port. The retry is skipped when nearly
  /// every port times out (the host silently drops traffic).
  static Stream<PortResult> scan(
    InternetAddress address, String hostname, List<int> ports, RuleSet rules, {
    Duration timeout = const Duration(milliseconds: 1500),
    int concurrency = 12,
    bool retryTimeouts = true,
    bool Function()? isCancelled,
    AdaptiveTimeout? rto,
    // Fired once for every port actually probed (open, closed OR timed-out),
    // so progress reflects ports SCANNED - not just the results emitted so far
    // (timeout/filtered results are held back for a retry decision).
    void Function()? onTested,
  }) {
    final controller = StreamController<PortResult>();
    final est = rto ?? AdaptiveTimeout(ceilingMs: timeout.inMilliseconds);
    bool cancelled() => isCancelled?.call() ?? false;

    Future<List<PortResult>> pass(List<int> list, Duration Function() t, bool holdTimeouts, int workersMax,
        {bool countTested = false}) async {
      final held = <PortResult>[];
      var next = 0;
      Future<void> worker() async {
        while (next < list.length && !cancelled()) {
          final port = list[next++];
          final r = await _inspect(address, port, rules, t());
          if (countTested) onTested?.call(); // count each port once (first pass only)
          if (r.status == 'open' || r.status == 'closed') est.add(r.latencyMs);
          if (holdTimeouts && r.status == 'timeout/filtered') {
            held.add(r);
          } else if (!controller.isClosed) {
            controller.add(r);
          }
        }
      }
      final workers = workersMax.clamp(1, 512).clamp(1, list.isEmpty ? 1 : list.length);
      await Future.wait([for (var i = 0; i < workers; i++) worker()]);
      return held;
    }

    () async {
      try {
        final held = await pass(ports, () => est.current, retryTimeouts, concurrency, countTested: true);
        if (held.isNotEmpty) {
          final dropping = held.length > ports.length * 0.9 && held.length > 200;
          if (dropping || cancelled()) {
            for (final r in held) {
              controller.add(r);
            }
          } else {
            // Retry with fewer parallel sockets and a generous timeout.
            await pass(held.map((r) => r.port).toList(),
                () => Duration(milliseconds: (est.current.inMilliseconds * 2).clamp(600, 4000)),
                false, (concurrency ~/ 4).clamp(8, 64));
          }
        }
      } finally {
        await controller.close();
      }
    }();
    return controller.stream;
  }

  /// Connects, retrying briefly on local resource errors (too many open
  /// files, no buffers, ephemeral ports exhausted) so they are never
  /// misreported as filtered ports.
  static Future<Socket> _connect(InternetAddress address, int port, Duration timeout) async {
    for (var attempt = 0;; attempt++) {
      try {
        return await Socket.connect(address, port, timeout: timeout);
      } on SocketException catch (e) {
        final code = e.osError?.errorCode;
        if (attempt < 6 && {24, 23, 105, 99, 10055, 10024}.contains(code)) {
          await Future<void>.delayed(Duration(milliseconds: 40 * (attempt + 1)));
          continue;
        }
        rethrow;
      }
    }
  }

  static Future<PortResult> _inspect(InternetAddress address, int port, RuleSet rules, Duration timeout) async {
    final watch = Stopwatch()..start();
    final known = rules.serviceName(port);
    try {
      final socket = await _connect(address, port, timeout);
      final latency = watch.elapsedMilliseconds;
      socket.destroy();
      return PortResult(port: port, status: 'open', latencyMs: latency,
          service: known == 'unknown' ? 'unknown (no rule)' : known);
    } on SocketException catch (e) {
      return PortResult(port: port,
          status: _refused(e) ? 'closed' : _timedOut(e) ? 'timeout/filtered' : 'filtered/unreachable',
          latencyMs: watch.elapsedMilliseconds, service: known);
    } on TimeoutException {
      return PortResult(port: port, status: 'timeout/filtered',
          latencyMs: watch.elapsedMilliseconds, service: known);
    } catch (_) {
      return PortResult(port: port, status: 'error',
          latencyMs: watch.elapsedMilliseconds, service: known);
    }
  }

  static const _detectConnect = Duration(seconds: 3);

  /// Second phase, like nmap: once the sweep has found the open ports, each
  /// one is examined with patient timeouts, away from the sweep's load.
  static Stream<PortResult> examine(InternetAddress address, String hostname, List<PortResult> open,
      RuleSet rules, List<String> probes, {bool Function()? isCancelled, Set<String>? scriptCategories}) {
    final out = StreamController<PortResult>();
    var next = 0;
    Future<void> worker() async {
      while (next < open.length && !(isCancelled?.call() ?? false)) {
        final r = open[next++];
        try {
          out.add(await _examineOne(address, hostname, r, rules, probes.toSet(), scriptCategories));
        } catch (_) {
          out.add(r);
        }
      }
    }
    Future.wait([for (var i = 0; i < math.min(16, open.length); i++) worker()]).whenComplete(out.close);
    return out.stream;
  }

  static Future<PortResult> _examineOne(InternetAddress address, String hostname, PortResult r,
      RuleSet rules, Set<String> probes, [Set<String>? scriptCategories]) async {
    final port = r.port;
    final noRule = rules.service(port) == null;
    var service = r.service;
    final evidence = <String>[];
    final versions = <String, VersionHit>{};
    void addVersions(Iterable<VersionHit> hits) {
      for (final h in hits) {
        versions.putIfAbsent('${h.product.toLowerCase()} ${h.version}', () => h);
      }
    }

    if (probes.contains('detect')) {
      final d = await detect(address, hostname, port, rules);
      if (d.evidence.isNotEmpty) evidence.add(d.evidence);
      if (d.service.isNotEmpty) service = d.service;
      addVersions(d.versions);
    } else if (probes.contains('banner')) {
      final raw = await _greeting(address, port, rules);
      if (raw.isNotEmpty) {
        evidence.add('[banner] ${_safeText(latin1.encode(raw))}');
        service = rules.identify(raw)?.$1 ?? service;
        addVersions(versionsFrom(raw, port, rules));
      }
    }
    if (probes.contains('web') && (rules.hasTag(port, 'web') || noRule || service.startsWith('HTTP'))) {
      final (raw, tls) = await _httpGet(address, hostname, port, rules.hasTag(port, 'tls') || service == 'HTTPS');
      if (raw.isNotEmpty) {
        service = tls ? 'HTTPS' : 'HTTP';
        final text = '[http] ${describe(raw, rules)}';
        // Detection may already have recorded the same page.
        if (!evidence.any((e) => e.endsWith(text.substring(7)))) evidence.add(text);
        addVersions(versionsFrom(raw, port, rules));
      }
    }
    if (probes.contains('tls') &&
        (rules.hasTag(port, 'tls') || noRule || service == 'HTTPS' || service.startsWith('TLS'))) {
      final tls = await _tlsInfo(address, hostname, port);
      if (tls.isNotEmpty) {
        evidence.add('[tls-info] $tls');
        if (service.startsWith('unknown')) service = 'TLS';
      }
    }
    if (probes.contains('scripts')) {
      final done = evidence.join(' ');
      for (final line in await runScripts(address, hostname, port, rules, categories: scriptCategories, skip: {
        for (final m in RegExp(r'\[([\w-]+)\]').allMatches(done)) m.group(1)!,
        if (done.contains('[http]') || done.contains('title:')) 'http-title',
      })) {
        if (!evidence.contains(line)) evidence.add(line);
      }
    }
    return PortResult(port: port, status: r.status, latencyMs: r.latencyMs, proto: r.proto, service: service,
        evidence: evidence.join(' | '),
        version: [for (final v in versions.values) '${v.product} ${v.version}'].join(', '));
  }

  /// Reads whatever a socket sends within [wait] (up to 16 KB).
  static Future<List<int>> _readSome(Stream<List<int>> stream, Duration wait) async {
    final out = <int>[];
    final done = Completer<void>();
    late StreamSubscription<List<int>> sub;
    Timer? idle;
    void finish() {
      if (!done.isCompleted) done.complete();
    }
    final deadline = Timer(wait, finish);
    sub = stream.listen((chunk) {
      out.addAll(chunk);
      idle?.cancel();
      idle = Timer(const Duration(milliseconds: 250), finish); // stop shortly after data stops
      if (out.length > 16384) finish();
    }, onError: (_) => finish(), onDone: finish, cancelOnError: true);
    await done.future;
    deadline.cancel();
    idle?.cancel();
    await sub.cancel();
    return out;
  }

  static Future<String> _exchange(InternetAddress address, int port, List<int> send, Duration wait) async {
    Socket? s;
    try {
      s = await _connect(address, port, _detectConnect);
      if (send.isNotEmpty) {
        s.add(send);
        await s.flush();
      }
      return latin1.decode(await _readSome(s, wait));
    } catch (_) {
      return '';
    } finally {
      s?.destroy();
    }
  }

  /// Waits for the service to speak first. Mail/FTP/SSH servers can take a few
  /// seconds (reverse DNS), web servers never do.
  static Future<String> _greeting(InternetAddress address, int port, RuleSet rules) => _exchange(address, port, const [],
      Duration(milliseconds: rules.hasTag(port, 'banner') ? 5000
          : rules.hasTag(port, 'web') || rules.hasTag(port, 'tls') ? 400 : 1800));

  /// Service/version detection in the style of `nmap -sV`: listen for a
  /// greeting, then send the rules' probes until a version is found. Once the
  /// protocol is known, only probes for that protocol are still sent.
  static Future<Detection> detect(InternetAddress address, String hostname, int port, RuleSet rules) async {
    var best = '', via = '', service = '';
    var versions = <VersionHit>[];
    void consider(String raw, String id, {bool tls = false}) {
      if (raw.isEmpty) return;
      final name = rules.identify(raw)?.$1 ?? '';
      final hits = versionsFrom(raw, port, rules);
      if (best.isEmpty || hits.isNotEmpty || (service.isEmpty && name.isNotEmpty) || tls) {
        best = raw;
        via = id;
        versions = hits;
      }
      if (name.isNotEmpty) service = tls ? (name == 'HTTP' ? 'HTTPS' : 'TLS · $name') : name;
      if (tls && name.isEmpty) service = 'TLS';
    }

    consider(await _greeting(address, port, rules), 'banner');
    if (best.isEmpty) {
      final tlsFirst = rules.hasTag(port, 'tls');
      int rank(ServiceProbe p) => p.tls && tlsFirst ? 0 : p.ports.trim() != 'any' ? 1 : 2;
      final list = rules.probesFor(port);
      final ordered = [for (var r = 0; r < 3; r++) ...list.where((p) => rank(p) == r)];
      for (final probe in ordered) {
        if (versions.isNotEmpty) break;
        if (service.isNotEmpty && probe.service != service) continue;
        final wait = Duration(milliseconds: probe.waitMs);
        if (probe.tls) {
          final (ok, raw) = await _tlsExchange(address, hostname, port, probe.bytesFor(hostname), wait);
          if (ok) {
            consider(raw.isEmpty ? 'TLS established, no application reply' : raw, probe.id, tls: true);
          }
        } else {
          consider(await _exchange(address, port, probe.bytesFor(hostname), wait), probe.id);
        }
      }
    }
    if (best.isEmpty) return const Detection('', '', []);
    if (service == 'TLS' && best.startsWith('HTTP/')) service = 'HTTPS';
    return Detection('[$via] ${describe(best, rules)}', service, versions);
  }

  /// Product/version pairs in a raw reply: fingerprint rules that capture a
  /// version first, then version-bearing headers, then the plain greeting.
  static List<VersionHit> versionsFrom(String raw, int port, RuleSet rules) {
    for (final f in rules.fingerprints.where((f) => f.product.isNotEmpty)) {
      final m = f.regex.firstMatch(raw);
      if (m == null || f.versionGroup > m.groupCount) continue;
      final v = m.group(f.versionGroup);
      if (v != null && v.isNotEmpty) return [VersionHit(f.product, v, port, _safeText(latin1.encode(raw)))];
    }
    final ignore = rules.intel.ignoreProducts;
    if (!RegExp(r'^(HTTP|RTSP)/\d').hasMatch(raw)) return extractVersions(_tidy(raw), port, ignore);
    final hits = <VersionHit>[];
    for (final (name, value) in _headers(raw, rules)) {
      hits.addAll(versionsInHeader(name, value, port, ignore));
    }
    final gen = RegExp(r'''<meta[^>]+name=["']generator["'][^>]+content=["']([^"']{1,100})''', caseSensitive: false).firstMatch(raw);
    if (gen != null) hits.addAll(versionsInHeader('generator', gen.group(1)!, port, ignore));
    return hits;
  }

  static List<(String, String)> _headers(String raw, RuleSet rules) {
    final head = raw.split(RegExp(r'\r?\n\r?\n')).first;
    return [
      for (final line in head.split(RegExp(r'\r?\n')).skip(1))
        if (line.contains(':') && rules.intel.versionHeaders.contains(line.split(':').first.trim().toLowerCase()))
          (line.split(':').first.trim(), _clean(line.substring(line.indexOf(':') + 1))),
    ];
  }

  /// Short readable evidence: for HTTP the status, technology headers and title.
  static String describe(String raw, RuleSet rules) {
    if (!RegExp(r'^(HTTP|RTSP)/\d').hasMatch(raw)) return _clean(raw);
    final t = RegExp(r'<title[^>]*>([^<]{0,120})', caseSensitive: false).firstMatch(raw);
    return [
      _clean(raw.split(RegExp(r'\r?\n')).first),
      for (final (name, value) in _headers(raw, rules)) '$name: $value',
      if (t != null && t.group(1)!.trim().isNotEmpty) 'title: ${_clean(t.group(1)!)}',
    ].join(' | ');
  }

  static Future<SecureSocket> _tlsConnect(InternetAddress address, String host, int port, Duration wait,
      {required bool acceptAny}) async {
    final plain = await _connect(address, port, wait);
    try {
      // Passing the name sends SNI, so virtual hosts answer with the right site.
      return await SecureSocket.secure(plain, host: host, onBadCertificate: (_) => acceptAny).timeout(wait);
    } catch (_) {
      plain.destroy();
      rethrow;
    }
  }

  /// Accepts any certificate, because the goal is only to identify the service.
  static Future<(bool, String)> _tlsExchange(
      InternetAddress address, String host, int port, List<int> send, Duration wait) async {
    SecureSocket? s;
    try {
      s = await _tlsConnect(address, host, port, _detectConnect, acceptAny: true);
      s.add(send);
      await s.flush();
      return (true, latin1.decode(await _readSome(s, wait)));
    } catch (_) {
      return (s != null, '');
    } finally {
      s?.destroy();
    }
  }

  static Future<(String, bool)> _httpGet(InternetAddress address, String host, int port, bool tlsFirst) async {
    final req = ascii.encode('GET / HTTP/1.1\r\nHost: $host\r\nUser-Agent: Obsidian-Audit\r\n'
        'Accept: */*\r\nConnection: close\r\n\r\n');
    for (final tls in [tlsFirst, !tlsFirst]) {
      final raw = tls
          ? (await _tlsExchange(address, host, port, req, const Duration(seconds: 4))).$2
          : await _exchange(address, port, req, const Duration(seconds: 4));
      if (raw.startsWith('HTTP/') && !(!tls && _plainOnTls(raw))) return (raw, tls);
    }
    return ('', false);
  }

  /// A web server's "you spoke plain HTTP to my HTTPS port" page.
  static bool _plainOnTls(String raw) => raw.startsWith(RegExp(r'HTTP/\S+ 400')) && raw.contains(RegExp('HTTPS port|HTTPS server|SSL-enabled'));

  /// Safe, read-only checks (like nmap's "safe" NSE category). Each output is
  /// tagged with its script id so evidence rules can turn it into findings.
  static Future<List<String>> runScripts(InternetAddress address, String host, int port, RuleSet rules,
      {Set<String> skip = const {}, Set<String>? categories}) async {
    final out = <String>[];
    for (final sc in rules.scriptsFor(port, categories: categories).where((x) => !skip.contains(x.type) && !skip.contains(x.id))) {
      try {
        final tls = rules.hasTag(port, 'tls');
        final text = switch (sc.type) {
          'http-title' => describe((await _httpGet(address, host, port, tls)).$1, rules),
          'http-methods' => await _httpMethods(address, host, port, tls),
          'http-robots' => await _httpRobots(address, host, port, tls),
          'http-paths' => await _httpPaths(address, host, port, tls),
          'cors-check' => await _corsCheck(address, host, port, tls),
          'tls-info' => await _tlsInfo(address, host, port),
          'redis-info' => await _ask(address, port, 'INFO server\r\n'),
          'memcached-version' => await _ask(address, port, 'version\r\n'),
          'ftp-anon' => await _ftpAnon(address, port),
          'smtp-open-relay' => await _smtpRelay(address, port, host),
          'default-creds' => await _defaultCredsHttp(address, host, port, tls),
          'custom' => await _customScript(address, host, port, sc, sc.tls || tls),
          _ => '',
        };
        if (text.isNotEmpty) out.add('[${sc.id}] $text');
      } catch (_) {}
    }
    return out;
  }

  /// Sends one request on [port] and returns the raw reply, over TLS or plain.
  static Future<String> _httpRequest(InternetAddress address, String host, int port, bool tls, List<int> req) async =>
      tls
          ? (await _tlsExchange(address, host, port, req, const Duration(seconds: 4))).$2
          : await _exchange(address, port, req, const Duration(seconds: 4));

  static List<int> _httpReq(String method, String path, String host, {String extra = ''}) => ascii.encode(
      '$method $path HTTP/1.1\r\nHost: $host\r\nUser-Agent: Obsidian-Audit\r\nAccept: */*\r\n${extra}Connection: close\r\n\r\n');

  static String? _status(String raw) =>
      raw.startsWith('HTTP/') ? (raw.split(' ').elementAtOrNull(1)) : null;

  static String? _header(String raw, String name) =>
      RegExp('(?:^|\\n)${RegExp.escape(name)}:\\s*([^\\r\\n]+)', caseSensitive: false).firstMatch(raw)?.group(1)?.trim();

  /// nmap http-methods: which HTTP verbs the server admits to allowing.
  static Future<String> _httpMethods(InternetAddress address, String host, int port, bool tls) async {
    final raw = await _httpRequest(address, host, port, tls, _httpReq('OPTIONS', '/', host));
    if (_status(raw) == null) return '';
    final allow = _header(raw, 'Allow') ?? _header(raw, 'Access-Control-Allow-Methods');
    if (allow == null || allow.isEmpty) return 'server did not list its methods';
    final risky = RegExp(r'\b(PUT|DELETE|TRACE|CONNECT|PATCH)\b', caseSensitive: false)
        .allMatches(allow).map((m) => m.group(0)!.toUpperCase()).toSet();
    return 'Allow: ${_clean(allow)}${risky.isEmpty ? '' : ' | writable methods: ${risky.join(', ')}'}';
  }

  /// Reads robots.txt - recon only, it just lists what the site points at.
  static Future<String> _httpRobots(InternetAddress address, String host, int port, bool tls) async {
    final raw = await _httpRequest(address, host, port, tls, _httpReq('GET', '/robots.txt', host));
    if (_status(raw) != '200') return '';
    final body = raw.split(RegExp(r'\r?\n\r?\n')).skip(1).join('\n');
    final dis = RegExp(r'(?:Disallow|Allow):\s*(\S+)', caseSensitive: false)
        .allMatches(body).map((m) => m.group(1)!).take(8).toList();
    return dis.isEmpty ? 'robots.txt present' : 'robots.txt lists: ${dis.join(', ')}';
  }

  /// Checks for a handful of well-known sensitive paths left exposed. Each is a
  /// plain GET; nothing is written or deleted.
  static const _sensitivePaths = ['/.git/HEAD', '/.env', '/server-status', '/.htaccess', '/config.php.bak', '/.well-known/security.txt'];
  static Future<String> _httpPaths(InternetAddress address, String host, int port, bool tls) async {
    final exposed = <String>[];
    for (final p in _sensitivePaths) {
      final raw = await _httpRequest(address, host, port, tls, _httpReq('GET', p, host));
      final code = _status(raw);
      // 200 with a non-empty body means the file is actually served.
      if (code == '200' && raw.split(RegExp(r'\r?\n\r?\n')).skip(1).join().trim().isNotEmpty) exposed.add(p);
    }
    return exposed.isEmpty
        ? 'none of ${_sensitivePaths.length} sensitive paths exposed'
        : 'exposed: ${exposed.join(', ')}';
  }

  /// CORS misconfiguration: does the server reflect an arbitrary Origin and
  /// allow credentials? Read-only - it only inspects response headers.
  static Future<String> _corsCheck(InternetAddress address, String host, int port, bool tls) async {
    const origin = 'https://obsidian-cors-probe.invalid';
    final raw = await _httpRequest(address, host, port, tls, _httpReq('GET', '/', host, extra: 'Origin: $origin\r\n'));
    if (_status(raw) == null) return '';
    final acao = _header(raw, 'Access-Control-Allow-Origin');
    if (acao == null) return 'no CORS headers';
    final creds = (_header(raw, 'Access-Control-Allow-Credentials') ?? '').toLowerCase() == 'true';
    if (acao == origin) return 'reflects arbitrary Origin${creds ? ' with credentials (serious)' : ''}';
    if (acao == '*') return 'allows any origin (*)${creds ? ' with credentials' : ''}';
    return 'restricts CORS to $acao';
  }

  /// Open-relay test: asks whether the server would accept mail for an external
  /// recipient. It stops at RCPT and never sends DATA, so no mail is relayed.
  static Future<String> _smtpRelay(InternetAddress address, int port, String host) async {
    final s = await Socket.connect(address, port, timeout: const Duration(seconds: 3));
    final lines = StreamController<String>();
    final sub = s.listen((d) => lines.add(latin1.decode(d, allowInvalid: true)),
        onDone: lines.close, onError: (_) => lines.close());
    final queue = StreamIterator(lines.stream);
    Future<String> reply() async =>
        (await queue.moveNext().timeout(const Duration(seconds: 3), onTimeout: () => false)) ? queue.current : '';
    try {
      if (!(await reply()).startsWith('220')) return '';
      s.write('EHLO obsidian-audit.invalid\r\n');
      await reply();
      s.write('MAIL FROM:<audit@obsidian-audit.invalid>\r\n');
      final from = await reply();
      if (!from.startsWith('250')) {
        s.write('QUIT\r\n');
        return 'server refused the sender (${_clean(from).split(' ').first})';
      }
      s.write('RCPT TO:<relay-test@obsidian-external.invalid>\r\n');
      final rcpt = await reply();
      s.write('QUIT\r\n');
      final code = _clean(rcpt).split(' ').first;
      return rcpt.startsWith('250') || rcpt.startsWith('251')
          ? 'accepted relay to an external domain (possible open relay, code $code)'
          : 'relay to external domain refused (code $code)';
    } finally {
      await sub.cancel();
      s.destroy();
    }
  }

  /// Default-credential check: tries a short, fixed list of vendor-documented
  /// default logins over HTTP Basic auth, stopping at the first that works.
  /// This is a defaults check, not a password guesser - it never uses a wordlist.
  static const _documentedDefaults = ['admin:admin', 'admin:password', 'root:root', 'admin:', 'tomcat:tomcat', 'user:user'];
  static Future<String> _defaultCredsHttp(InternetAddress address, String host, int port, bool tls) async {
    final (probe, usedTls) = await _httpGet(address, host, port, tls);
    if (!probe.startsWith('HTTP/')) return '';
    final auth = _header(probe, 'WWW-Authenticate') ?? '';
    if (_status(probe) != '401' || !auth.toLowerCase().contains('basic')) {
      return 'no HTTP Basic login to test';
    }
    for (final cred in _documentedDefaults) {
      final token = base64.encode(ascii.encode(cred));
      final raw = await _httpRequest(address, host, port, usedTls, _httpReq('GET', '/', host, extra: 'Authorization: Basic $token\r\n'));
      final code = _status(raw);
      if (code != null && code != '401' && code != '403') {
        final shown = cred.endsWith(':') ? '$cred<blank>' : cred;
        return 'accepted default credentials "$shown" (HTTP $code)';
      }
    }
    return 'default credentials refused (${_documentedDefaults.length} documented defaults tried)';
  }

  /// Prefix a finding spec carries in script evidence. The payload is base64 so
  /// braces, quotes and separators in titles never confuse the parser.
  static const findingMarker = 'OBSFIND:';

  /// Evidence with the internal finding markers removed, for display in
  /// reports, history and the AI snapshot (the marker drives findings only).
  static String cleanEvidence(String evidence) =>
      evidence.replaceAll(RegExp('\\s*$findingMarker[A-Za-z0-9+/=]+'), '').trim();

  /// Runs a user-defined custom script: send the payload, read the reply, and
  /// if it matches the script's regex, report the service/version and (when the
  /// script defines one) emit a finding marker that RiskEngine turns into a
  /// finding. Read-only: it only sends the bytes the user specified.
  static Future<String> _customScript(InternetAddress address, String host, int port, ScriptRule sc, bool tls) async {
    final wait = Duration(milliseconds: sc.waitMs);
    final req = sc.sendBytes(host);
    final raw = tls
        ? (await _tlsExchange(address, host, port, req, wait)).$2
        : await _exchange(address, port, req, wait);
    if (raw.isEmpty) return 'no reply';
    if (sc.matchRegex == null) return _clean(raw); // a plain banner grab
    final m = sc.matchRegex!.firstMatch(raw);
    if (m == null) return 'ran, condition not met';
    final version = sc.versionGroup <= m.groupCount ? (m.group(sc.versionGroup) ?? '') : '';
    final label = [if (sc.service.isNotEmpty) sc.service, if (version.isNotEmpty) version].join(' ');
    var head = 'matched${label.isEmpty ? '' : ' $label'} · ${_clean(m.group(0)!)}';
    if (sc.hasFinding) {
      final spec = base64.encode(utf8.encode(jsonEncode({
        'id': sc.id,
        'severity': sc.findingSeverity!.label,
        'title': sc.findingTitle,
        'fix': sc.findingFix,
        'detail': 'Custom script "${sc.id}" matched /${sc.match}/ on $port/tcp: ${_clean(m.group(0)!)}',
      })));
      head = '$head $findingMarker$spec';
    }
    return head;
  }

  static Future<String> _ask(InternetAddress address, int port, String line) async {
    final s = await Socket.connect(address, port, timeout: const Duration(seconds: 2));
    try {
      s.write(line);
      await s.flush();
      final got = _safeText(await _readSome(s, const Duration(milliseconds: 1500)));
      return got.length > 200 ? got.substring(0, 200) : got;
    } finally {
      s.destroy();
    }
  }

  /// Certificate facts. Tries a normal validated handshake first so an
  /// untrusted certificate is reported, then reads it anyway.
  static Future<String> _tlsInfo(InternetAddress address, String host, int port) async {
    for (final acceptAny in [false, true]) {
      SecureSocket? s;
      try {
        s = await _tlsConnect(address, host, port, const Duration(seconds: 4), acceptAny: acceptAny);
        final c = s.peerCertificate;
        if (c == null) return 'no certificate';
        final days = c.endValidity.difference(DateTime.now()).inDays;
        return 'certificate ${days < 0 ? 'EXPIRED ${-days} days ago' : 'valid $days days'} | '
            '${acceptAny ? 'certificate validation failed' : 'trusted'} | '
            'subject ${_clean(c.subject)} | issuer ${_clean(c.issuer)}';
      } on HandshakeException {
        continue;
      } catch (_) {
        return '';
      } finally {
        s?.destroy();
      }
    }
    return '';
  }

  /// nmap ftp-anon equivalent: tries the public "anonymous" login only.
  static Future<String> _ftpAnon(InternetAddress address, int port) async {
    final s = await Socket.connect(address, port, timeout: const Duration(seconds: 3));
    final lines = StreamController<String>();
    final sub = s.listen((d) => lines.add(latin1.decode(d, allowInvalid: true)), onDone: lines.close, onError: (_) => lines.close());
    final queue = StreamIterator(lines.stream);
    Future<String> reply() async {
      final ok = await queue.moveNext().timeout(const Duration(seconds: 3), onTimeout: () => false);
      return ok ? queue.current : '';
    }
    try {
      final greet = await reply();
      if (!greet.startsWith('220')) return '';
      s.write('USER anonymous\r\n');
      final u = await reply();
      if (u.startsWith('230')) return '230 anonymous login allowed (no password)';
      if (!u.startsWith('331')) return 'anonymous user rejected';
      s.write('PASS obsidian@example.invalid\r\n');
      final p = await reply();
      s.write('QUIT\r\n');
      return p.startsWith('230') ? '230 anonymous login allowed' : 'anonymous login refused (${_clean(p).split(' ').first})';
    } finally {
      await sub.cancel();
      s.destroy();
    }
  }

  /// UDP service probes (DNS, NTP, NetBIOS, SSDP, mDNS by default). A reply
  /// proves "open"; silence means "open|filtered" (without root, ICMP
  /// port-unreachable cannot be read, exactly as for nmap -sU without privileges).
  static Future<List<PortResult>> scanUdp(InternetAddress address, RuleSet rules,
      {Duration wait = const Duration(milliseconds: 1800)}) async {
    final results = <PortResult>[];
    await Future.wait(rules.udpProbes.map((probe) async {
      final watch = Stopwatch()..start();
      RawDatagramSocket? sock;
      try {
        sock = await RawDatagramSocket.bind(InternetAddress.anyIPv4, 0);
        final reply = Completer<List<int>?>();
        sock.listen((e) {
          if (e == RawSocketEvent.read) {
            final d = sock!.receive();
            if (d != null && d.address == address && !reply.isCompleted) reply.complete(d.data);
          }
        });
        sock.send(probe.payload, address, probe.port);
        final data = await reply.future.timeout(wait, onTimeout: () => null);
        results.add(PortResult(
          port: probe.port,
          proto: 'udp',
          status: data == null ? 'open|filtered' : 'open',
          latencyMs: watch.elapsedMilliseconds,
          service: probe.name,
          evidence: data == null ? '' : '[udp] ${data.length}-byte reply: ${_safeText(data)}',
          version: data == null ? '' : _safeText(data),
        ));
      } catch (_) {
        results.add(PortResult(port: probe.port, proto: 'udp', status: 'error', latencyMs: watch.elapsedMilliseconds,
            service: probe.name));
      } finally {
        sock?.close();
      }
    }));
    results.sort((a, b) => a.port.compareTo(b.port));
    return results;
  }

  static String _safeText(List<int> bytes) => _clean(latin1.decode(bytes, allowInvalid: true));
  static String _tidy(String value) => value.replaceAll(RegExp(r'[\x00-\x1f\x7f-\x9f]+'), ' ').trim();

  /// For display only. Versions are always read from the full reply.
  static String _clean(String value) {
    final cleaned = _tidy(value);
    return cleaned.length <= 200 ? cleaned : '${cleaned.substring(0, 200)}…';
  }
}

/// What version detection learned about one open port.
class Detection {
  const Detection(this.evidence, this.service, this.versions);
  final String evidence, service;
  final List<VersionHit> versions;
}
