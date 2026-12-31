import 'dart:async';
import 'dart:convert';
import 'dart:io' show Platform;

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import 'protocol_decode.dart';

/// The TUN client address the VpnService assigns this device; the other IP in a
/// captured packet is always the remote peer.
const String kCaptureClientIp = '10.111.0.2';

/// One packet captured off the TUN by the VpnService, newest first in the list.
class CapturedPacket {
  CapturedPacket(this.bytes, this.app) : at = DateTime.now();
  final Uint8List bytes;
  final DateTime at;

  /// The owning app's label (e.g. "Chrome"), or null if it couldn't be resolved.
  final String? app;

  String? _summary;
  String get summary => _summary ??= Dissector.summarize(bytes);

  /// Hex form, for seeding the Dissector.
  String get hex => bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();

  /// The remote peer's IPv4 (the non-client side), or '' if not IPv4.
  String get remoteIp {
    if (bytes.length < 20 || (bytes[0] >> 4) != 4) return '';
    final src = '${bytes[12]}.${bytes[13]}.${bytes[14]}.${bytes[15]}';
    final dst = '${bytes[16]}.${bytes[17]}.${bytes[18]}.${bytes[19]}';
    return src == kCaptureClientIp ? dst : src;
  }
}

/// Drives the no-root packet capture: starts/stops the VpnService over a method
/// channel and collects the streamed packets for a live list and the Dissector.
/// Android only — on other platforms [supported] is false and controls no-op.
class CaptureController extends ChangeNotifier {
  CaptureController();

  static const _method = MethodChannel('obsidian/capture');
  static const _packets = EventChannel('obsidian/capture/packets');
  static const int cap = 1000;

  final List<CapturedPacket> packets = [];
  /// IP → hostname, learned from captured DNS answers and TLS SNI.
  final Map<String, String> ipToHost = {};
  bool _running = false;
  bool _starting = false;
  String? error;
  StreamSubscription<dynamic>? _sub;

  bool get supported => !kIsWeb && Platform.isAndroid;
  bool get running => _running;
  bool get starting => _starting;

  // Coalesce high-rate inserts into ~10 UI updates/sec.
  bool _notifyScheduled = false;
  void _scheduleNotify() {
    if (_notifyScheduled) return;
    _notifyScheduled = true;
    Future<void>.delayed(const Duration(milliseconds: 100), () {
      _notifyScheduled = false;
      notifyListeners();
    });
  }

  Future<bool> start() async {
    if (!supported) {
      error = 'Packet capture needs Android (VpnService).';
      notifyListeners();
      return false;
    }
    if (_running || _starting) return _running;
    _starting = true;
    error = null;
    notifyListeners();
    try {
      final ok = await _method.invokeMethod<bool>('startCapture') ?? false;
      if (ok) {
        _sub = _packets.receiveBroadcastStream().listen(_onPacket, onError: (e) {
          error = '$e';
          notifyListeners();
        });
        _running = true;
      } else {
        error = 'VPN permission was declined.';
      }
      return ok;
    } catch (e) {
      error = e is PlatformException ? (e.message ?? e.code) : '$e';
      return false;
    } finally {
      _starting = false;
      notifyListeners();
    }
  }

  Future<void> stop() async {
    if (!supported) return;
    try {
      await _method.invokeMethod('stopCapture');
    } catch (_) {}
    await _sub?.cancel();
    _sub = null;
    _running = false;
    notifyListeners();
  }

  void clear() {
    packets.clear();
    notifyListeners();
  }

  /// Hostname known for [ip] from captured DNS/SNI, or null.
  String? hostFor(String ip) => ipToHost[ip];

  void _onPacket(dynamic event) {
    if (event is! Map) return;
    try {
      final b64 = event['p'];
      if (b64 is! String) return;
      final app = event['app'] as String?;
      final bytes = base64.decode(b64);
      // Learn domains from DNS answers / TLS SNI.
      for (final e in Dissector.hostHints(bytes)) {
        ipToHost[e.key] = e.value;
      }
      packets.insert(0, CapturedPacket(bytes, app));
      if (packets.length > cap) packets.removeRange(cap, packets.length);
      _scheduleNotify();
    } catch (_) {}
  }

  @override
  void dispose() {
    _sub?.cancel();
    super.dispose();
  }
}
