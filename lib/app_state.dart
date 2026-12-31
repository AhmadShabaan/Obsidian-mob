import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math' as math;

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:path_provider/path_provider.dart';

import 'cloud_sync.dart';
import 'lan_discovery.dart';
import 'mitm_ca.dart';
import 'mitm_proxy.dart';
import 'models.dart';
import 'network_scanner.dart';
import 'risk.dart';
import 'rules.dart';
import 'vuln_intel.dart';

/// Single source of truth for the app. Survives tab switches, so a scan or
/// LAN sweep keeps running while the user looks at other screens.
class AppState extends ChangeNotifier {
  final findings = <Finding>[];
  final history = <ScanRecord>[];
  final toolRuns = <ToolRun>[];
  final activity = <String>[];
  bool loaded = false;
  String? storageError;

  // ---- Rules (all detection knowledge) ----
  static const defaultRulesAsset = 'assets/rules/default_rules.json';
  late RuleSet rules;
  bool customRules = false;
  RiskEngine get risk => RiskEngine(rules);

  // ---- Firebase cloud sync ----
  final cloud = CloudSync();
  bool autoSync = true;
  bool cloudBusy = false;
  String cloudStatus = 'Not connected';

  // ---- Session gate (login) ----
  /// False on every cold start, so the user passes the login screen each time
  /// they open the app. Set true once they sign in or continue as a guest.
  bool enteredSession = false;
  /// Set when the user chose "continue as guest" without a Firebase account
  /// (Firebase not configured, so there is no anonymous Firebase session).
  bool localGuest = false;

  /// Full access = signed in with a real (email) account. Firebase anonymous
  /// users and local guests are restricted (no Tools / Subdomain pages).
  bool get fullAccess => cloud.signedIn && !cloud.anonymous;

  /// In a session but without a real account: a guest / anonymous user.
  bool get isGuest => enteredSession && !fullAccess;

  /// Continue into the app as an anonymous guest. Uses Firebase anonymous
  /// sign-in when configured; otherwise a purely local guest session.
  Future<void> continueAsGuest() async {
    if (cloud.configured && !cloud.signedIn) {
      try {
        await cloud.signInAnonymously();
        localGuest = false;
      } catch (_) {
        localGuest = true; // anonymous sign-in disabled / offline: stay local
      }
    } else {
      localGuest = !fullAccess;
    }
    enteredSession = true;
    notifyListeners();
  }

  /// Mark the session as entered after a successful real sign-in.
  void enterSession() {
    localGuest = false;
    enteredSession = true;
    notifyListeners();
  }

  /// Return to the login screen (and drop any guest session).
  void lockSession() {
    enteredSession = false;
    localGuest = false;
    notifyListeners();
  }

  // ---- Scan state ----
  final targetController = TextEditingController();
  final portsController = TextEditingController();
  final scanResults = <PortResult>[];
  final openResults = <PortResult>[];
  String scanRate = '';
  final console = <String>[];
  ScanProfile profile = ScanProfile.jarvis;
  ScanSpeed speed = ScanSpeed.normal;
  bool scanning = false, cancelScan = false, authorized = false;
  int completed = 0, total = 0;
  String scanStatus = 'Not started';
  String resolvedHost = '';
  ScanRecord? lastRecord;
  int lastNewFindings = 0;
  /// The checks the selected agent performs, from the rules.
  List<String> get agentProbes => rules.agents[profile.name]?.probes ?? const [];

  /// Probe UDP services (DNS, NTP, NetBIOS, SSDP, mDNS) when the agent has the udp check.
  bool includeUdp = true;
  /// Look up detected versions online (NVD + CISA KEV + EPSS) after each scan.
  bool checkVulns = true;
  bool vulnChecking = false;
  String vulnStatus = '';
  /// Set after a scan when a detected version has known exploited CVEs.
  String? vulnAlert;

  /// Script categories that run during a scan. Offensive scripts (default-
  /// credential and open-relay tests) are left off until the user turns them on.
  Set<String> scriptCategories = {'scanning', 'assessment'};
  bool isScriptCategoryOn(String c) => scriptCategories.contains(c);
  void setScriptCategory(String c, bool on) {
    if (on) {
      scriptCategories.add(c);
    } else {
      scriptCategories.remove(c);
    }
    notifyListeners();
  }

  /// Script types the active agent would run, grouped by category - for the UI.
  Map<String, List<ScriptRule>> get agentScriptsByCategory {
    final out = <String, List<ScriptRule>>{};
    if (!agentProbes.contains('scripts')) return out;
    for (final s in rules.scripts.where((s) => s.enabled)) {
      out.putIfAbsent(s.category, () => []).add(s);
    }
    return out;
  }

  void setIncludeUdp(bool v) {
    includeUdp = v;
    notifyListeners();
  }

  /// Imports one or more scripts from JSON text (a single object or an array).
  /// Each is validated; a script whose id already exists is replaced. Returns
  /// the number imported. Throws FormatException on invalid input.
  Future<int> importScripts(String text) async {
    final Object? data;
    try {
      data = jsonDecode(text);
    } catch (_) {
      throw const FormatException('That is not valid JSON.');
    }
    final list = data is List ? data : [data];
    if (list.isEmpty) throw const FormatException('No scripts found in the file.');
    final parsed = [for (final e in list) ScriptRule.fromMap(Map<String, dynamic>.from(e as Map))];
    final copy = RuleSet.decode(rules.encode());
    for (final r in parsed) {
      copy.scripts.removeWhere((s) => s.id == r.id);
      copy.scripts.add(r);
    }
    await applyRules(copy); // re-validates the whole rule set before applying
    return parsed.length;
  }

  /// Script files a user has placed in a `scripts/` folder under the app's
  /// external-files or documents directory (e.g. pushed with adb or a file app).
  Future<List<File>> scriptFiles() async => _filesIn('scripts', ['.json']);

  /// `.txt`/`.lst` wordlist files the user has dropped in the app's files area,
  /// for use by the content-discovery tool.
  Future<List<File>> wordlistFiles() async => _filesIn('wordlists', ['.txt', '.lst', '.dic']);

  Future<List<File>> _filesIn(String folder, List<String> extensions) async {
    final out = <File>[];
    for (final base in [
      if (Platform.isAndroid) await getExternalStorageDirectory(),
      await getApplicationDocumentsDirectory(),
    ]) {
      if (base == null) continue;
      final dir = Directory('${base.path}/$folder');
      if (!await dir.exists()) continue;
      // A folder adb-pushed as the "shell" user can be un-listable by the app
      // (errno 13). Skip it rather than throwing, so the picker still opens.
      try {
        await for (final f in dir.list()) {
          if (f is File && extensions.any((e) => f.path.toLowerCase().endsWith(e))) out.add(f);
        }
      } on FileSystemException {
        continue;
      }
    }
    return out;
  }

  void setCheckVulns(bool v) {
    checkVulns = v;
    notifyListeners();
  }

  void dismissVulnAlert() {
    vulnAlert = null;
    notifyListeners();
  }

  /// Every product/version identified on the open ports of [record].
  List<VersionHit> versionsIn(ScanRecord record) {
    final hits = <String, VersionHit>{};
    for (final p in record.open) {
      if (p.version.isEmpty) continue;
      for (final h in parseVersionText(p.version, p.port, rules.intel.ignoreProducts,
          fallbackProduct: rules.service(p.port)?.name ?? '')) {
        hits.putIfAbsent('${h.key}:${h.port}', () => h);
      }
    }
    return hits.values.toList();
  }

  /// Queries live vulnerability intelligence for each identified version,
  /// stores the dated results on the record and raises update alerts.
  Future<void> checkVersions(ScanRecord record) async {
    if (vulnChecking) return;
    final hits = versionsIn(record);
    if (hits.isEmpty) {
      log('Version check: no product versions identified on open ports');
      return;
    }
    vulnChecking = true;
    final intel = VulnIntel(rules);
    record.vulns.clear();
    log('Version check: ${hits.length} product version(s) → NVD, CISA KEV, EPSS (live)');
    notifyListeners();
    try {
      for (final (i, h) in hits.indexed) {
        vulnStatus = 'Checking ${h.product} ${h.version} (${i + 1}/${hits.length})…';
        notifyListeners();
        final r = await intel.lookup(h);
        record.vulns.add(r);
        log(r.error != null ? 'ERROR ${r.headline}' : 'VULN ${r.headline}');
        notifyListeners();
      }
      final found = [for (final r in record.vulns) if (r.error == null && r.totalCves > 0) r.toFinding(record.target)];
      final added = mergeFindings(found);
      lastNewFindings += added;
      final exploited = record.vulns.where((r) => r.kevCount > 0).toList();
      if (exploited.isNotEmpty) {
        vulnAlert = 'Update now: ${exploited.map((r) => '${r.hit.product} ${r.hit.version}').join(', ')} '
            'has vulnerabilities exploited in the wild (CISA KEV).';
      } else if (found.isNotEmpty) {
        vulnAlert = 'Updates recommended: ${found.length} detected version(s) have known CVEs.';
      }
      vulnStatus = 'Checked ${hits.length} version(s): ${found.length} with known CVEs, '
          '${exploited.length} exploited in the wild';
      await saveHistory();
      await saveFindings();
    } finally {
      vulnChecking = false;
      notifyListeners();
    }
  }

  // ---- LAN discovery state ----
  final lanHosts = <LanHost>[];
  List<LocalInterface> interfaces = [];
  final subnetController = TextEditingController();
  bool sweeping = false, cancelSweep = false;
  int sweepDone = 0;
  String sweepStatus = 'Not started';

  void refresh() => notifyListeners();

  // ------------------------------------------------------------------ storage
  Future<File> _file(String name) async {
    final dir = await getApplicationDocumentsDirectory();
    return File('${dir.path}/$name');
  }

  Future<void> _write(String name, Object data) async {
    try {
      final f = await _file(name);
      final tmp = File('${f.path}.tmp');
      await tmp.writeAsString(jsonEncode(data), flush: true);
      await tmp.rename(f.path);
    } catch (_) {
      storageError = 'Could not save $name';
      notifyListeners();
    }
  }

  Future<RuleSet> defaultRules() async =>
      RuleSet.decode(await rootBundle.loadString(defaultRulesAsset));

  Future<void>? _loading;

  /// Loads saved data once, however many times it is called.
  Future<void> load() => _loading ??= _load();

  Future<void> _load() async {
    try {
      rules = await defaultRules();
      final rf = await _file('rules.json');
      if (await rf.exists()) {
        try {
          rules = RuleSet.decode(await rf.readAsString());
          customRules = true;
        } on FormatException catch (e) {
          storageError = 'Your edited rules are invalid (${e.message}); using defaults.';
        }
      }
    } catch (e) {
      storageError = 'Rules could not be loaded: $e';
      rethrow;
    }
    try {
      final ff = await _file('findings.json');
      if (await ff.exists()) {
        for (final j in jsonDecode(await ff.readAsString()) as List) {
          final f = Finding.fromJson(Map<String, dynamic>.from(j as Map));
          // Earlier versions shipped demo findings; they were not real observations.
          if (!f.id.startsWith('sample:') && !findings.any((e) => e.id == f.id)) findings.add(f);
        }
      }
      final hf = await _file('history.json');
      if (await hf.exists()) {
        for (final j in jsonDecode(await hf.readAsString()) as List) {
          final r = ScanRecord.fromJson(Map<String, dynamic>.from(j as Map));
          if (!history.any((h) => h.id == r.id)) history.add(r);
        }
      }
      final tf = await _file('tool_runs.json');
      if (await tf.exists()) {
        for (final j in jsonDecode(await tf.readAsString()) as List) {
          final r = ToolRun.fromJson(Map<String, dynamic>.from(j as Map));
          if (!toolRuns.any((t) => t.id == r.id)) toolRuns.add(r);
        }
        toolRuns.sort((a, b) => b.started.compareTo(a.started));
      }
    } catch (_) {
      storageError = 'Saved data could not be fully loaded.';
    }
    try {
      interfaces = await LanDiscovery.interfaces();
      if (interfaces.isNotEmpty && subnetController.text.isEmpty) {
        subnetController.text = interfaces.first.subnetBase;
      }
    } catch (_) {}
    try {
      final cf = await _file('cloud.json');
      if (await cf.exists()) {
        final j = jsonDecode(await cf.readAsString()) as Map<String, dynamic>;
        cloud.restore(j);
        autoSync = j['autoSync'] != false;
        cloudStatus = cloud.signedIn ? 'Signed in as ${cloud.email ?? 'anonymous analyst'}' : 'Configured, not signed in';
      }
    } catch (_) {}
    loaded = true;
    notifyListeners();
  }

  /// Validates and activates a new rule set, then persists it.
  Future<void> applyRules(RuleSet next) async {
    final text = next.encode();
    rules = RuleSet.decode(text); // round-trip proves it re-loads cleanly
    customRules = true;
    notifyListeners();
    await _write('rules.json', jsonDecode(text) as Object);
  }

  Future<void> resetRules() async {
    rules = await defaultRules();
    customRules = false;
    try {
      final f = await _file('rules.json');
      if (await f.exists()) await f.delete();
    } catch (_) {}
    notifyListeners();
  }

  Future<void> saveFindings() => _write('findings.json', [for (final f in findings) f.toJson()]);
  Future<void> saveHistory() => _write('history.json', [for (final h in history) h.toJson()]);
  Future<void> saveToolRuns() => _write('tool_runs.json', [for (final t in toolRuns) t.toJson()]);

  // --------------------------------------------------------------- tool runs
  /// Record that a Tools-section test was started against [target]. Returns the
  /// record so the caller can fill in a summary when the run finishes.
  ToolRun logToolRun(String tool, String target) {
    final run = ToolRun(
      id: DateTime.now().microsecondsSinceEpoch.toString(),
      tool: tool,
      target: target.trim(),
      started: DateTime.now(),
    );
    toolRuns.insert(0, run);
    if (toolRuns.length > 300) toolRuns.removeLast();
    notifyListeners();
    unawaited(saveToolRuns());
    return run;
  }

  /// Update a tool run with its outcome once it completes. [details] is the
  /// full result text shown when the run is opened from history.
  void finishToolRun(ToolRun run, String summary, {int findingsAdded = 0, String details = ''}) {
    run.summary = summary;
    run.findingsAdded = findingsAdded;
    if (details.isNotEmpty) run.details = details;
    notifyListeners();
    unawaited(saveToolRuns());
  }

  Future<void> deleteToolRun(ToolRun r) async {
    toolRuns.remove(r);
    notifyListeners();
    await saveToolRuns();
  }

  Future<void> clearToolRuns() async {
    toolRuns.clear();
    notifyListeners();
    await saveToolRuns();
  }

  // --------------------------------------------------- intercepting proxy (MITM)
  MitmCa? _ca;
  MitmProxy? _proxy;
  ToolRun? _proxyRun;
  bool proxyRunning = false;
  int proxyPort = 8080;
  String? proxyAddress;
  String proxyStatus = 'Stopped';
  bool interceptOn = false;
  final proxyLog = <String>[];
  final proxyHistory = <ProxyExchange>[];
  final proxyPortController = TextEditingController(text: '8080');

  /// The request currently held by interception, awaiting forward/drop/edit.
  ProxyRequest? heldRequest;
  Completer<InterceptResult>? _heldCompleter;

  MitmCa? get ca => _ca;

  /// The persistent root CA - generated once, reused across runs so the user
  /// only installs it on the device a single time.
  Future<MitmCa> ensureCa() async {
    if (_ca != null) return _ca!;
    try {
      final f = await _file('mitm_ca.json');
      if (await f.exists()) {
        final j = jsonDecode(await f.readAsString()) as Map<String, dynamic>;
        _ca = MitmCa.restore(
          caCertPem: j['cert'] as String,
          caKeyPem: j['key'] as String,
          leafKeyPem: j['leaf'] as String,
        );
        return _ca!;
      }
    } catch (_) {/* regenerate below */}
    final made = MitmCa.generate();
    _ca = made;
    await _write('mitm_ca.json', {
      'cert': made.certificatePem,
      'key': made.privateKeyPem,
      'leaf': made.leafKeyPem,
    });
    return made;
  }

  Future<String?> startProxy() async {
    if (proxyRunning) return null;
    final port = int.tryParse(proxyPortController.text.trim()) ?? 8080;
    final certAuthority = await ensureCa();
    final proxy = MitmProxy(ca: certAuthority)
      ..interceptEnabled = (() => interceptOn)
      ..onExchange = _onProxyExchange
      ..onLog = _proxyLogLine
      ..onIntercept = _onIntercept;
    try {
      await proxy.start(port: port);
    } catch (e) {
      proxyStatus = 'Could not start on port $port: $e';
      notifyListeners();
      return '$e';
    }
    _proxy = proxy;
    proxyRunning = true;
    proxyPort = proxy.port;
    proxyAddress = await MitmProxy.lanAddress();
    proxyStatus = 'Listening on ${proxyAddress ?? '0.0.0.0'}:${proxy.port}';
    _proxyRun = logToolRun('Intercepting proxy', '${proxyAddress ?? '0.0.0.0'}:${proxy.port}');
    // Keep the app process alive while the proxy runs: a foreground service stops
    // Android/MIUI from killing the app (and the listener) when it is backgrounded.
    await _setProxyService(true);
    notifyListeners();
    return null;
  }

  /// Toggle the native keep-alive foreground service (Android only).
  Future<void> _setProxyService(bool on) async {
    if (!Platform.isAndroid) return;
    try {
      await _mediaStore.invokeMethod(on ? 'startProxyService' : 'stopProxyService');
    } catch (_) {
      // Service control is best-effort; the proxy still runs while in foreground.
    }
  }

  Future<void> stopProxy() async {
    await _proxy?.stop();
    _proxy = null;
    proxyRunning = false;
    proxyStatus = 'Stopped';
    await _setProxyService(false);
    _releaseHeld(drop: true);
    if (_proxyRun != null) {
      finishToolRun(_proxyRun!, '${proxyHistory.length} request(s) proxied',
          details: [
            '${proxyHistory.length} request(s) proxied',
            '',
            for (final ex in proxyHistory.take(300))
              '${ex.method} ${ex.url} → '
                  '${ex.dropped ? 'DROPPED' : (ex.error ?? '${ex.status} ${ex.reason}')}'
                  '${ex.edited ? '  (edited)' : ''}  ${ex.respBytes}B ${ex.elapsedMs}ms',
            if (proxyHistory.length > 300) '…(${proxyHistory.length - 300} more)',
          ].join('\n'));
      _proxyRun = null;
    }
    notifyListeners();
  }

  void setIntercept(bool v) {
    interceptOn = v;
    if (!v) _releaseHeld(drop: false); // let any held request through
    notifyListeners();
  }

  Future<InterceptResult> _onIntercept(ProxyRequest req) {
    // Hold one request at a time; forward the rest untouched while one waits.
    if (heldRequest != null) return Future.value(InterceptResult.forward(req));
    heldRequest = req;
    final c = Completer<InterceptResult>();
    _heldCompleter = c;
    notifyListeners();
    return c.future;
  }

  /// Forward the held request, applying [editedRaw] if the tester changed it.
  void forwardHeld(String? editedRaw) {
    final c = _heldCompleter;
    final req = heldRequest;
    if (c == null || req == null) return;
    final out = (editedRaw != null && editedRaw != req.rawText) ? req.parseRawEdit(editedRaw) : req;
    heldRequest = null;
    _heldCompleter = null;
    c.complete(InterceptResult.forward(out));
    notifyListeners();
  }

  void dropHeld() => _releaseHeld(drop: true);

  void _releaseHeld({required bool drop}) {
    final c = _heldCompleter;
    final req = heldRequest;
    heldRequest = null;
    _heldCompleter = null;
    if (c != null && !c.isCompleted) {
      c.complete(drop ? InterceptResult.drop() : InterceptResult.forward(req!));
    }
  }

  void _onProxyExchange(ProxyExchange ex) {
    proxyHistory.insert(0, ex);
    if (proxyHistory.length > 500) proxyHistory.removeLast();
    notifyListeners();
  }

  void _proxyLogLine(String m) {
    proxyLog.insert(0, '${shortTime(DateTime.now())}  $m');
    if (proxyLog.length > 200) proxyLog.removeLast();
    notifyListeners();
  }

  void clearProxyHistory() {
    proxyHistory.clear();
    notifyListeners();
  }

  static const _mediaStore = MethodChannel('obsidian/mediastore');

  /// Save the CA certificate so the user can install it on the device. First
  /// choice is the public Downloads folder (via MediaStore) so Android's
  /// certificate installer and file pickers can see it on any device with no
  /// file-manager step; if that is unavailable it falls back to app storage.
  Future<String> exportCaCertificate() async {
    final certAuthority = await ensureCa();
    final pem = certAuthority.certificatePem;
    if (Platform.isAndroid) {
      try {
        final saved = await _mediaStore.invokeMethod<String>('saveToDownloads', {
          'filename': 'obsidian-ca.crt',
          'content': pem,
          'mime': 'application/x-x509-ca-cert',
        });
        if (saved != null && saved.isNotEmpty) return saved;
      } catch (_) {/* fall back to app-private storage below */}
    }
    final dir = (Platform.isAndroid ? await getExternalStorageDirectory() : null) ??
        await getApplicationDocumentsDirectory();
    final file = File('${dir.path}/obsidian-ca.crt');
    await file.writeAsString(pem);
    return file.path;
  }

  /// Open the system file picker and return a chosen text file as
  /// (name, content), or null if cancelled/unavailable. Used by Intruder to
  /// load username/password payload lists from anywhere (Downloads included).
  Future<({String name, String content})?> pickTextFile() async {
    if (!Platform.isAndroid) return null;
    try {
      final r = await _mediaStore.invokeMethod<Map<dynamic, dynamic>>('pickTextFile');
      if (r == null) return null;
      return (name: '${r['name'] ?? 'file'}', content: '${r['content'] ?? ''}');
    } catch (_) {
      return null;
    }
  }

  // ----------------------------------------------------------------- findings
  Future<void> updateFinding(Finding f, String status, String note) async {
    f.status = status;
    f.note = note;
    notifyListeners();
    await saveFindings();
  }

  Future<void> addFinding(Finding f) async {
    findings.insert(0, f);
    notifyListeners();
    await saveFindings();
  }

  Future<void> deleteFinding(Finding f) async {
    findings.remove(f);
    notifyListeners();
    await saveFindings();
  }

  /// Adds new findings, de-duplicated by id. A previously resolved finding
  /// that is observed again is reopened.
  int mergeFindings(List<Finding> incoming) {
    var added = 0;
    for (final f in incoming) {
      final existing = findings.where((e) => e.id == f.id).firstOrNull;
      if (existing == null) {
        findings.insert(0, f);
        added++;
      } else if (existing.status == 'Resolved') {
        existing.status = 'Open';
        existing.note = '${existing.note}\nReopened: observed again ${shortTime(DateTime.now())}'.trim();
        added++;
      }
    }
    return added;
  }

  int get openFindings => findings.where((f) => f.isOpen).length;
  int countOpen(Severity s) => findings.where((f) => f.isOpen && f.severity == s).length;

  int get overallRisk {
    final total = findings.where((f) => f.isOpen).fold<int>(0, (s, f) => s + rules.weight(f.severity));
    return total.clamp(0, 100);
  }

  // --------------------------------------------------------------------- scan
  void log(String line) {
    final t = DateTime.now();
    String two(int v) => v.toString().padLeft(2, '0');
    console.add('[${two(t.hour)}:${two(t.minute)}:${two(t.second)}] $line');
    if (console.length > 400) console.removeRange(0, console.length - 400);
  }

  void selectProfile(ScanProfile p) {
    if (scanning) return;
    profile = p;
    notifyListeners();
  }

  void setSpeed(ScanSpeed s) {
    speed = s;
    notifyListeners();
  }

  void setAuthorized(bool v) {
    authorized = v;
    notifyListeners();
  }

  void stopScan() {
    cancelScan = true;
    scanStatus = 'Stopping…';
    log('Stop requested');
    notifyListeners();
  }

  /// Returns an error message, or null when the scan ran.
  Future<String?> startScan() async {
    if (scanning) return null;
    if (!authorized) return 'Confirm that you own or have permission to scan the target.';
    List<int> ports;
    try {
      ports = NetworkScanner.portsFor(profile, NetworkScanner.parsePorts(portsController.text), rules);
    } on FormatException catch (e) {
      return e.message;
    }
    final name = targetController.text.trim();
    scanning = true;
    cancelScan = false;
    completed = 0;
    total = ports.length;
    scanResults.clear();
    openResults.clear();
    scanRate = '';
    console.clear();
    lastNewFindings = 0;
    resolvedHost = '';
    scanStatus = 'Resolving $name…';
    log('obsidian scan --agent ${profile.agent.toLowerCase()} --speed ${speed.name} $name');
    notifyListeners();
    final probes = agentProbes;
    final started = DateTime.now();
    final watch = Stopwatch()..start();
    try {
      final address = await NetworkScanner.resolveSingleHost(name);
      resolvedHost = address.address;
      log('Resolved $name → $resolvedHost');
      if (probes.contains('ping')) {
        final ms = await LanDiscovery.icmpPing(resolvedHost, timeoutSec: 2);
        log(ms == null ? 'ICMP ping: no reply (host down or ping blocked)' : 'ICMP ping: host is up, ${ms}ms');
      }
      final rtt = await NetworkScanner.measureRtt(address, [...rules.probePorts, ...ports.take(4)]);
      log(rtt == null
          ? 'Idle RTT: no reply to probes (host may drop traffic)'
          : 'Idle RTT ~${rtt}ms · timeout adapts live (ceiling ${speed.timeoutMs}ms)');
      log('Probing ${ports.length} TCP ports with ${speed.concurrency} parallel connections'
          '${ports.length >= 2000 ? ' across ${math.min(6, math.max(1, Platform.numberOfProcessors - 1))} CPU cores' : ''}');
      final lastPaint = Stopwatch()..start();
      scanStatus = '${profile.agent} · ${profile.title} on $resolvedHost';
      notifyListeners();
      var liveTimeout = speed.timeoutMs;
      // Repaint at most ~6 times a second; a full 65,535-port scan would
      // otherwise rebuild the UI tens of thousands of times.
      void repaint({bool force = false}) {
        if (!force && lastPaint.elapsedMilliseconds <= 160) return;
        final secs = watch.elapsedMilliseconds / 1000;
        final rate = secs == 0 ? 0 : completed / secs;
        final left = rate == 0 ? 0 : ((total - completed) / rate).round();
        scanRate = '${rate.toStringAsFixed(0)} ports/s · timeout ${liveTimeout}ms · '
            '~${left ~/ 60}m ${left % 60}s left';
        lastPaint.reset();
        notifyListeners();
      }
      await for (final r in NetworkScanner.scanParallel(address, name, ports, rules,
          concurrency: speed.concurrency,
          ceilingMs: speed.timeoutMs,
          onTimeout: (ms) => liveTimeout = ms,
          // Progress tracks ports SCANNED (tested), not results emitted - so
          // the bar reflects real coverage even when a firewalled host makes
          // most ports time out and their results are held back until the end.
          onTested: () { completed++; repaint(); },
          isCancelled: () => cancelScan)) {
        scanResults.add(r);
        if (r.status == 'open') {
          openResults.add(r);
          log('OPEN  ${r.port}/tcp  ${r.service}  ${r.latencyMs}ms');
          repaint(force: true);
        }
      }
      repaint(force: true);
      final examines = probes.any(const {'banner', 'web', 'tls', 'detect', 'scripts'}.contains);
      if (examines && openResults.isNotEmpty && !cancelScan) {
        final n = openResults.length;
        var done = 0;
        scanStatus = 'Examining $n open port(s)…';
        log('Examining $n open port(s): ${probes.where((p) => !const {'ping', 'udp', 'os'}.contains(p)).join(', ')}'
            '${probes.contains('scripts') ? ' · scripts: ${scriptCategories.map(ScriptRule.categoryLabel).join(', ')}' : ''}');
        notifyListeners();
        await for (final r in NetworkScanner.examine(address, name, [...openResults], rules, probes,
            isCancelled: () => cancelScan, scriptCategories: scriptCategories)) {
          openResults[openResults.indexWhere((o) => o.port == r.port)] = r;
          scanStatus = 'Examined ${++done}/$n open port(s)…';
          log('INFO  ${r.port}/tcp  ${r.service}'
              '${r.version.isNotEmpty ? '  ${r.version}' : probes.contains('detect') ? '  version not disclosed' : ''}');
          notifyListeners();
        }
      }
      final open = [...openResults]..sort((a, b) => a.port.compareTo(b.port));
      var udp = <PortResult>[];
      if (probes.contains('udp') && includeUdp && !cancelScan && rules.udpProbes.isNotEmpty) {
        scanStatus = 'UDP probes: ${rules.udpProbes.map((u) => u.port).join(', ')}…';
        notifyListeners();
        udp = await NetworkScanner.scanUdp(address, rules);
        for (final u in udp.where((u) => u.status == 'open')) {
          log('OPEN  ${u.port}/udp  ${u.service}  ${u.latencyMs}ms');
        }
        log('UDP: ${udp.where((u) => u.status == 'open').length} open, '
            '${udp.where((u) => u.status == 'open|filtered').length} open|filtered (no reply)');
      }
      final os = !probes.contains('os') ? null : rules.guessOs([for (final p in open) '${p.version} ${p.evidence}', for (final u in udp) u.evidence],
          {for (final p in open) p.port});
      if (os != null) log('OS guess: ${os.$1} (from ${os.$2})');
      final record = ScanRecord(
        id: started.microsecondsSinceEpoch.toString(),
        target: name,
        ip: resolvedHost,
        profile: '${profile.agent} · ${profile.title}',
        started: started,
        durationMs: watch.elapsedMilliseconds,
        tested: completed,
        stopped: cancelScan,
        open: open,
        riskScore: risk.score(name, open),
        os: os?.$1 ?? '',
        osBasis: os?.$2 ?? '',
        udp: udp,
      );
      lastRecord = record;
      vulnAlert = null;
      history.insert(0, record);
      if (history.length > 100) history.removeLast();
      lastNewFindings = mergeFindings(risk.assess(name, open));
      scanStatus = cancelScan
          ? 'Stopped: $completed ports tested'
          : 'Completed: ${open.length} open / $completed tested in ${(watch.elapsedMilliseconds / 1000).toStringAsFixed(1)}s';
      log('Done. ${open.length} open, risk ${record.riskScore}/100 (${risk.grade(record.riskScore)}), '
          '$lastNewFindings new findings');
      await saveHistory();
      await saveFindings();
      if (checkVulns && probes.contains('detect') && !cancelScan) {
        scanning = false; // results are ready; the lookup continues in the background
        notifyListeners();
        await checkVersions(record);
      }
      if (autoSync && cloud.signedIn) {
        log('Syncing report to Firebase evidence vault…');
        unawaited(_syncRecord(record).then((ok) {
          log(ok ? 'Cloud sync OK (SHA-256 sealed)' : 'ERROR cloud sync failed: $cloudStatus');
          notifyListeners();
        }));
      }
    } catch (e) {
      scanStatus = 'Scan failed: $e';
      log('ERROR $e');
    } finally {
      scanning = false;
      notifyListeners();
    }
    return null;
  }

  // ---------------------------------------------------------------- history
  Future<void> deleteRecord(ScanRecord r) async {
    history.remove(r);
    notifyListeners();
    await saveHistory();
  }

  Future<void> clearHistory() async {
    history.clear();
    notifyListeners();
    await saveHistory();
  }

  ScanRecord? previousOf(ScanRecord r) => history
      .where((h) => h.target == r.target && h.started.isBefore(r.started))
      .firstOrNull;

  String reportFor(ScanRecord r) {
    final findingsFor = risk.assess(r.target, r.open);
    return [
      '# Obsidian scan report',
      '',
      '- Target: ${r.target} (${r.ip})',
      '- Agent: ${r.profile}',
      '- Started: ${shortTime(r.started)} · ${(r.durationMs / 1000).toStringAsFixed(1)} s',
      '- Ports tested: ${r.tested}${r.stopped ? ' (stopped early)' : ''}',
      '- Risk score: ${r.riskScore}/100 (${risk.grade(r.riskScore)})',
      '',
      '## Open ports (${r.open.length})',
      for (final p in r.open)
        '- ${p.port}/tcp ${p.service}${p.version.isEmpty ? '' : ' - ${p.version}'}'
            '${NetworkScanner.cleanEvidence(p.evidence).isEmpty ? '' : ' - ${NetworkScanner.cleanEvidence(p.evidence)}'}',
      '',
      if (r.os.isNotEmpty) '- OS guess: ${r.os} (from ${r.osBasis})',
      if (r.udp.isNotEmpty) ...[
        '',
        '## UDP (${r.udp.where((u) => u.status == 'open').length} open)',
        for (final u in r.udp) '- ${u.port}/udp ${u.service}: ${u.status}',
      ],
      if (r.vulns.isNotEmpty) ...[
        '',
        '## Detected versions: live vulnerability check',
        for (final v in r.vulns) ...[
          '- **${v.headline}** · ${v.advice}',
          for (final c in v.cves)
            '  - [${c.id}](${c.url}) CVSS ${c.score.toStringAsFixed(1)}${c.kev ? ' · exploited in the wild (CISA KEV)' : ''}'
                '${c.epss != null ? ' · EPSS ${(c.epss! * 100).toStringAsFixed(1)}%' : ''}'
                '${c.exploitDbIds.isNotEmpty ? ' · ${c.exploitDbIds.join(', ')}' : ''}'
                '${c.versionNote.isNotEmpty ? ' · ${c.versionNote}' : ''}',
        ],
        '_Sources: NVD, CISA KEV, FIRST EPSS, queried ${shortTime(r.vulns.first.checkedAt.toLocal())}._',
      ],
      '',
      '## Findings (${findingsFor.length})',
      for (final f in findingsFor) '- [${f.severity.label}] ${f.title}: ${f.fix}',
      '',
      '_TCP-connect scan. Open ports indicate exposure, not confirmed vulnerabilities._',
    ].join('\n');
  }

  Future<String> saveReportFile(ScanRecord r) async {
    final dir = (Platform.isAndroid ? await getExternalStorageDirectory() : null) ??
        await getApplicationDocumentsDirectory();
    final safe = r.target.replaceAll(RegExp(r'[^A-Za-z0-9.\-]'), '_');
    final file = File('${dir.path}/obsidian_${safe}_${r.id}.md');
    await file.writeAsString(reportFor(r));
    return file.path;
  }

  // ------------------------------------------------------------ LAN sweep
  void stopSweep() {
    cancelSweep = true;
    sweepStatus = 'Stopping…';
    notifyListeners();
  }

  Future<String?> startSweep() async {
    if (sweeping) return null;
    final base = subnetController.text.trim();
    if (!LanDiscovery.validBase(base)) return 'Enter the first three octets, e.g. 192.168.1';
    sweeping = true;
    cancelSweep = false;
    sweepDone = 0;
    lanHosts.clear();
    sweepStatus = 'Sweeping $base.1-254…';
    notifyListeners();
    // Record the sweep in history like every other tool.
    final run = logToolRun('LAN discovery', '$base.0/24');
    final watch = Stopwatch()..start();
    try {
      await for (final host in LanDiscovery.sweep(base, rules,
          isCancelled: () => cancelSweep,
          onProgress: (d) {
            sweepDone = d;
            notifyListeners();
          })) {
        lanHosts.add(host);
        lanHosts.sort((a, b) => a.lastOctet.compareTo(b.lastOctet));
        notifyListeners();
      }
      final secs = (watch.elapsedMilliseconds / 1000).toStringAsFixed(1);
      sweepStatus = '${cancelSweep ? 'Stopped' : 'Done'}: ${lanHosts.length} live hosts in ${secs}s';
      finishToolRun(
        run,
        '${cancelSweep ? 'Stopped — ' : ''}${lanHosts.length} live host(s) in ${secs}s',
        details: [
          'Subnet $base.0/24 · ${cancelSweep ? 'stopped at' : 'swept'} $sweepDone/254 in ${secs}s',
          '',
          if (lanHosts.isEmpty)
            'No live hosts found.'
          else
            for (final h in lanHosts)
              '${h.hostname == null ? h.ip : '${h.hostname} (${h.ip})'} · ${h.kind}'
                  '${h.latencyMs > 0 ? ' · ${h.latencyMs} ms' : ''} · found by ${h.methods.join(', ')}'
                  '${h.openPorts.isEmpty ? '' : ' · open ${h.openPorts.join(', ')}'}'
                  '${h.announce == null ? '' : ' · announces ${h.announce}'}',
        ].join('\n'),
      );
    } catch (e) {
      sweepStatus = 'Sweep failed: $e';
      finishToolRun(run, 'Failed: $e');
    } finally {
      sweeping = false;
      notifyListeners();
    }
    return null;
  }

  Future<void> refreshInterfaces() async {
    try {
      interfaces = await LanDiscovery.interfaces();
      if (interfaces.isNotEmpty) subnetController.text = interfaces.first.subnetBase;
    } catch (_) {}
    notifyListeners();
  }

  // ------------------------------------------------------------ Firebase
  Future<void> saveCloud() => _write('cloud.json', {...cloud.toJson(), 'autoSync': autoSync});

  void setAutoSync(bool v) {
    autoSync = v;
    notifyListeners();
    saveCloud();
  }

  /// Runs a cloud action with busy/status handling. Returns an error or null.
  Future<String?> cloudAction(String label, Future<String> Function() action) async {
    if (cloudBusy) return 'Another cloud action is running.';
    cloudBusy = true;
    cloudStatus = '$label…';
    notifyListeners();
    try {
      cloudStatus = await action();
      await saveCloud();
      return null;
    } catch (e) {
      cloudStatus = '$label failed: $e';
      return '$e';
    } finally {
      cloudBusy = false;
      notifyListeners();
    }
  }

  Future<void> _audit(String action, String detail) async {
    if (!cloud.signedIn) return;
    try {
      await cloud.audit(action, detail);
    } catch (_) {}
  }

  Future<bool> _syncRecord(ScanRecord r) async {
    try {
      await _uploadRecord(r);
      for (final f in findings.where((f) => f.source.startsWith('${r.target}:'))) {
        await _uploadFinding(f);
      }
      await _audit('scan', '${r.profile} on ${r.target}: ${r.open.length} open, risk ${r.riskScore}');
      return true;
    } catch (e) {
      cloudStatus = 'Auto-sync failed: $e';
      return false;
    }
  }

  Future<void> _uploadRecord(ScanRecord r) => cloud.uploadScan(r.id, jsonEncode(r.toJson()), {
    'target': r.target,
    'profile': r.profile,
    'openPorts': r.open.length,
    'riskScore': r.riskScore,
    'started': r.started,
  });

  Future<void> _uploadFinding(Finding f) => cloud.uploadFinding(f.id, jsonEncode(f.toJson()), {
    'title': f.title,
    'severity': f.severity.label,
    'status': f.status,
  });

  Future<String> cloudUploadAll() async {
    for (final r in history) {
      await _uploadRecord(r);
    }
    for (final f in findings) {
      await _uploadFinding(f);
    }
    await _audit('upload', '${history.length} scans, ${findings.length} findings');
    return 'Uploaded ${history.length} scans and ${findings.length} findings · ${shortTime(DateTime.now())}';
  }

  /// Pulls the vault. Reports whose content no longer matches their SHA-256
  /// seal, or that differ from this phone's copy, are flagged and skipped.
  Future<String> cloudDownload() async {
    var added = 0, tampered = 0;
    final localHash = {for (final h in history) h.id: CloudSync.sha256Of(jsonEncode(h.toJson()))};
    for (final d in await cloud.scans()) {
      final json = d.fields['json'];
      if (!CloudSync.verify(d) || json is! String) {
        tampered++;
        continue;
      }
      final r = ScanRecord.fromJson(jsonDecode(json) as Map<String, dynamic>);
      if (localHash.containsKey(r.id)) {
        if (localHash[r.id] != d.fields['sha256']) tampered++;
        continue;
      }
      history.add(r);
      added++;
    }
    history.sort((a, b) => b.started.compareTo(a.started));
    final incoming = <Finding>[];
    for (final d in await cloud.findings()) {
      final json = d.fields['json'];
      if (json is String) incoming.add(Finding.fromJson(jsonDecode(json) as Map<String, dynamic>));
    }
    final newFindings = mergeFindings(incoming);
    await saveHistory();
    await saveFindings();
    await _audit('download', '$added scans, $newFindings findings, $tampered integrity failures');
    return 'Downloaded $added scans, $newFindings findings'
        '${tampered > 0 ? ' · ⚠ $tampered reports FAILED integrity check' : ' · all integrity seals valid'}';
  }

  Future<String> publishRules(String name) async {
    await cloud.publishRules(name, rules.encode(), rules.services.length, rules.evidenceRules.length);
    await _audit('rules-publish', name);
    return 'Published rule set "$name"';
  }

  Future<String> pullRules(CloudDoc d) async {
    if (!CloudSync.verify(d)) throw CloudException('Rule set "${d.id}" failed its SHA-256 integrity check.');
    await applyRules(RuleSet.decode(d.fields['json'] as String));
    await _audit('rules-pull', d.id);
    return 'Applied team rule set "${d.id}"';
  }

  // ------------------------------------------------------------------- AI
  List<String> observations() => [
    'Assessment snapshot captured at ${DateTime.now().toUtc().toIso8601String()}.',
    'Overall open-finding risk score: $overallRisk/100 (${risk.grade(overallRisk)}).',
    if (lastRecord != null) ...[
      'Latest scan profile: ${lastRecord!.profile}. Tested ${lastRecord!.tested} ports. '
          'Stopped early: ${lastRecord!.stopped}. Scan risk ${lastRecord!.riskScore}/100.',
      for (final r in lastRecord!.open.take(60))
        'TCP port ${r.port}: open; service hint ${r.service}; latency ${r.latencyMs} ms; '
            'rule severity ${risk.severityFor(r.port).label}.',
    ] else
      'No network scan has been completed in this session.',
    for (final f in findings.take(30))
      'Audit item (${f.id.startsWith('scan') ? 'generated from scan' : f.source}): '
          '${f.title}. Severity ${f.severity.label}. Status ${f.status}. Suggested remediation: ${f.fix}',
    if (lastRecord != null && lastRecord!.os.isNotEmpty)
      'OS guess for the latest target: ${lastRecord!.os} (based on ${lastRecord!.osBasis}).',
    if (lastRecord != null)
      for (final u in lastRecord!.udp.where((u) => u.status == 'open')) 'UDP port ${u.port} (${u.service}) answered.',
    if (lastRecord != null)
      for (final v in lastRecord!.vulns)
        'Version check: ${v.headline}. ${v.error == null && v.totalCves > 0 ? v.advice : ''} '
            'Top CVEs: ${v.cves.take(5).map((c) => '${c.id} (CVSS ${c.score}${c.kev ? ', exploited in the wild' : ''}${c.versionNote.isEmpty ? '' : ', ${c.versionNote}'})').join('; ')}.',
    'LAN discovery found ${lanHosts.length} live hosts in the last sweep.',
    'Scan history entries: ${history.length}.',
  ].map((t) => t.length > 1500 ? t.substring(0, 1500) : t).toList();

  @override
  void dispose() {
    cancelScan = true;
    cancelSweep = true;
    _proxy?.stop();
    targetController.dispose();
    portsController.dispose();
    subnetController.dispose();
    proxyPortController.dispose();
    super.dispose();
  }
}
