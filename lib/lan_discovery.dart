import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'rules.dart';

/// Lightweight sweep tracing. Flip to true to print stage markers to logcat
/// (tag "flutter") for diagnosing stalls on a device.
const bool _lanTrace = false;
void _t(String msg) {
  if (_lanTrace) {
    // ignore: avoid_print
    print('[lan] $msg');
  }
}

class LanHost {
  LanHost(this.ip, this.latencyMs, this.openPorts, this.kind, {Set<String>? methods})
      : methods = methods ?? <String>{};
  final String ip;
  final int latencyMs;
  final List<int> openPorts;
  final String kind;
  /// How the host proved it is alive: tcp, refused, icmp, mdns, ssdp.
  final Set<String> methods;
  String? hostname;
  String? announce; // what the device said over SSDP/mDNS

  int get lastOctet => int.tryParse(ip.split('.').last) ?? 0;
}

class LocalInterface {
  const LocalInterface(this.name, this.address);
  final String name;
  final String address;
  String get subnetBase => address.substring(0, address.lastIndexOf('.'));
}

/// Finds live hosts on a /24 subnet by combining methods, so a device that
/// ignores one method is still found by another:
///  * TCP connect probes (an open OR refused port proves the host is up)
///  * ICMP echo via the system `ping` tool (needs no root on Android)
///  * multicast SSDP/UPnP and mDNS queries (TVs, phones, printers, Apple devices)
/// A host that answers none of these may still exist behind a firewall; no
/// unprivileged method can prove a host is down.
class LanDiscovery {
  static Future<List<LocalInterface>> interfaces() async {
    final list = await NetworkInterface.list(type: InternetAddressType.IPv4, includeLoopback: false);
    final out = <LocalInterface>[
      for (final iface in list)
        for (final a in iface.addresses)
          if (!a.isLoopback && !a.isLinkLocal) LocalInterface(iface.name, a.address),
    ];
    out.sort((a, b) => (b.name.startsWith('wlan') ? 1 : 0) - (a.name.startsWith('wlan') ? 1 : 0));
    return out;
  }

  static bool validBase(String base) {
    final parts = base.trim().split('.');
    if (parts.length != 3) return false;
    return parts.every((p) {
      final v = int.tryParse(p);
      return v != null && v >= 0 && v <= 255;
    });
  }

  static Stream<LanHost> sweep(
    String base,
    RuleSet rules, {
    bool Function()? isCancelled,
    void Function(int done)? onProgress,
  }) {
    final timeout = Duration(milliseconds: rules.discoveryTimeoutMs);
    final controller = StreamController<LanHost>();
    final found = <String, LanHost>{};
    var next = 1, done = 0, lastEmitted = 0;

    // Worst case for one address: the TCP connects (they run in parallel, so
    // one timeout window) + an ICMP ping + a reverse lookup. An overall
    // deadline guarantees the sweep always ends, even if the platform wedges
    // a socket or a ping process (reported as "hangs" on some devices).
    final perIp = rules.discoveryTimeoutMs + 4500;
    final overallMs = ((254 / rules.discoveryConcurrency).ceil() * perIp * 130 ~/ 100 + 10000).clamp(60000, 300000);
    final deadline = DateTime.now().add(Duration(milliseconds: overallMs));
    bool timeUp() => DateTime.now().isAfter(deadline);
    bool stop() => (isCancelled?.call() ?? false) || timeUp();

    // Multicast listeners run alongside the sweep.
    final multicast = rules.multicastDiscovery ? multicastDiscover(base) : Future.value(<String, (String, String)>{});

    _t('sweep start base=$base conc=${rules.discoveryConcurrency} timeoutMs=${rules.discoveryTimeoutMs} icmp=${rules.icmpDiscovery} multicast=${rules.multicastDiscovery} android=${Platform.isAndroid}');

    Future<void> worker() async {
      while (next <= 254 && !stop()) {
        final ip = '$base.${next++}';
        final host = await probeHost(ip, rules, timeout).timeout(
            Duration(milliseconds: perIp + 2000),
            onTimeout: () {
              _t('probe $ip TIMED OUT at worker level');
              return null;
            }); // one wedged probe must not stall a worker
        done++;
        if (done <= 3 || done % 32 == 0) _t('done=$done (last ip=$ip)');
        // Batch progress ticks: one per IP is far too many UI rebuilds on a
        // phone (the app stopped responding mid-sweep). Always emit the last.
        if (done - lastEmitted >= 10 || done >= 254) {
          lastEmitted = done;
          onProgress?.call(done);
        }
        if (host != null && !controller.isClosed) {
          found[ip] = host;
          controller.add(host);
        }
      }
      // Make sure the final count is always reported.
      if (done > lastEmitted) {
        lastEmitted = done;
        onProgress?.call(done);
      }
    }

    () async {
      try {
        await Future.wait([for (var i = 0; i < rules.discoveryConcurrency; i++) worker()]);
        final extra = await multicast;
        for (final e in extra.entries) {
          if (stop()) break;
          final known = found[e.key];
          if (known != null) {
            known.methods.add(e.value.$1);
            known.announce ??= e.value.$2;
            continue;
          }
          final h = LanHost(e.key, 0, const [], rules.deviceKind(const []), methods: {e.value.$1})
            ..announce = e.value.$2;
          try {
            final r = await InternetAddress(e.key).reverse().timeout(const Duration(milliseconds: 900));
            if (r.host != e.key) h.hostname = r.host;
          } catch (_) {}
          if (!controller.isClosed) controller.add(h);
        }
      } catch (e) {
        // Surface sweep failures to the consumer (the UI shows
        // "Sweep failed: …") instead of dying as an unhandled zone error.
        if (!controller.isClosed) controller.addError(e);
      } finally {
        await controller.close();
      }
    }();
    return controller.stream;
  }

  /// One ICMP echo through the system ping tool. Returns RTT in ms or null.
  /// Runs ping with a killable handle: a timed-out ping is killed, not
  /// abandoned (254 orphaned ping processes made Android unstable).
  static Future<int?> icmpPing(String ip, {int timeoutSec = 1}) async {
    Process? p;
    Timer? killer;
    try {
      final args = Platform.isWindows ? ['-n', '1', '-w', '${timeoutSec * 1000}', ip] : ['-c', '1', '-W', '$timeoutSec', ip];
      final w = Stopwatch()..start();
      p = await Process.start('ping', args);
      killer = Timer(Duration(seconds: timeoutSec + 2), () {
        try {
          p?.kill();
        } catch (_) {}
      });
      final out = await p.stdout.transform(systemEncoding.decoder).join().timeout(
            Duration(seconds: timeoutSec + 3),
            onTimeout: () => '',
          );
      await p.stderr.drain<void>().timeout(const Duration(seconds: 1), onTimeout: () {});
      final code = await p.exitCode.timeout(const Duration(seconds: 1), onTimeout: () => -1);
      if (code != 0) return null;
      if (Platform.isWindows && !out.contains('TTL=')) return null; // "unreachable" can exit 0 on Windows
      final t = RegExp(r'time[=<]\s*([\d.]+)').firstMatch(out);
      return t == null ? w.elapsedMilliseconds : double.parse(t.group(1)!).round();
    } catch (_) {
      return null;
    } finally {
      killer?.cancel();
      try {
        p?.kill();
      } catch (_) {}
    }
  }

  static Future<LanHost?> probeHost(String ip, RuleSet rules, Duration timeout) async {
    final watch = Stopwatch()..start();
    final methods = <String>{};
    int? firstLatency;
    final open = <int>[];
    // ICMP uses the external `ping` tool, which forks a process. On Android
    // forking the app heap blocks the Dart isolate's main thread; doing it
    // from every worker froze the whole sweep (progress stuck at 0). TCP
    // connect probes already prove a host is alive — an open OR a refused
    // port — and SSDP/mDNS covers devices that ignore TCP, so on Android we
    // rely on those and skip the process-spawning ping. Desktop keeps ICMP.
    final useIcmp = rules.icmpDiscovery && !Platform.isAndroid;
    await Future.wait([
      ...rules.probePorts.map((port) async {
        Socket? s;
        try {
          s = await Socket.connect(ip, port, timeout: timeout);
          open.add(port);
          methods.add('tcp');
          firstLatency ??= watch.elapsedMilliseconds;
        } on SocketException catch (e) {
          // ECONNREFUSED (Linux/Android 111, Windows 10061) => host exists.
          if ({111, 61, 10061}.contains(e.osError?.errorCode)) {
            methods.add('refused');
            firstLatency ??= watch.elapsedMilliseconds;
          }
        } catch (_) {
        } finally {
          s?.destroy();
        }
      }),
      if (useIcmp)
        () async {
          final rtt = await icmpPing(ip);
          if (rtt != null) {
            methods.add('icmp');
            firstLatency ??= rtt;
          }
        }(),
    ]);
    if (methods.isEmpty) return null;
    open.sort();
    final host = LanHost(ip, firstLatency ?? watch.elapsedMilliseconds, open, rules.deviceKind(open), methods: methods);
    try {
      final r = await InternetAddress(ip).reverse().timeout(const Duration(milliseconds: 900));
      if (r.host != ip) host.hostname = r.host;
    } catch (_) {}
    return host;
  }

  /// Sends SSDP M-SEARCH and an mDNS service query to the local multicast
  /// groups and collects responders in [base].0/24 for a few seconds.
  /// Returns ip -> (method, short announcement).
  static Future<Map<String, (String, String)>> multicastDiscover(String base,
      {Duration listen = const Duration(seconds: 4)}) async {
    final out = <String, (String, String)>{};
    final sockets = <RawDatagramSocket>[];
    try {
      Future<void> send(String group, int port, List<int> payload, String method) async {
        // Bind is bounded: on some devices this primitive can stall, and the
        // sweep must never wait on it forever.
        final s = await RawDatagramSocket.bind(InternetAddress.anyIPv4, 0)
            .timeout(const Duration(seconds: 2), onTimeout: () => throw TimeoutException('multicast bind timed out'));
        sockets.add(s);
        s.multicastHops = 2;
        s.listen((e) {
          if (e != RawSocketEvent.read) return;
          final d = s.receive();
          if (d == null || !d.address.address.startsWith('$base.')) return;
          final text = latin1.decode(d.data, allowInvalid: true);
          final server = RegExp(r'SERVER:\s*([^\r\n]+)', caseSensitive: false).firstMatch(text)?.group(1);
          out.putIfAbsent(d.address.address, () => (method, (server ?? '$method reply').trim()));
        });
        s.send(payload, InternetAddress(group), port);
      }

      await send('239.255.255.250', 1900,
          utf8.encode('M-SEARCH * HTTP/1.1\r\nHOST:239.255.255.250:1900\r\nMAN:"ssdp:discover"\r\nMX:2\r\nST:ssdp:all\r\n\r\n'),
          'ssdp');
      // mDNS PTR query for _services._dns-sd._udp.local
      final name = [
        for (final label in ['_services', '_dns-sd', '_udp', 'local']) ...[label.length, ...utf8.encode(label)],
        0,
      ];
      // Class 0x8001 = IN with the "unicast response" bit, so replies come straight back.
      await send('224.0.0.251', 5353, [0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, ...name, 0, 12, 0x80, 1], 'mdns');
      await Future<void>.delayed(listen);
    } catch (_) {
      // Multicast may be blocked on some networks; other methods still run.
    } finally {
      for (final s in sockets) {
        s.close();
      }
    }
    return out;
  }
}
