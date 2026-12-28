import 'dart:convert';

import 'models.dart';

/// All detection knowledge lives in a JSON rule set (assets/rules/default_rules.json
/// as the starting point, then the user's edited copy). Nothing in the engine
/// hard-codes ports, services, severities, patterns, device types or grades.

List<String> _strings(Object? v) => [for (final e in (v as List? ?? const [])) '$e'];
List<int> _ints(Object? v) => [for (final e in (v as List? ?? const [])) (e as num).toInt()];

void _checkPort(int p, String where) {
  if (p < 1 || p > 65535) throw FormatException('$where: port $p must be 1-65535');
}

Severity _sev(Object? v, String where) {
  final s = Severity.values.where((s) => s.label == v || s.name == v).firstOrNull;
  if (s == null) throw FormatException('$where: unknown severity "$v"');
  return s;
}

class ServiceRule {
  ServiceRule({
    required this.port,
    required this.name,
    this.tags = const [],
    this.severity = Severity.info,
    this.title = '',
    this.why = '',
    this.fix = '',
    this.enabled = true,
  });
  int port;
  String name, title, why, fix;
  List<String> tags;
  Severity severity;
  bool enabled;

  bool get raisesFinding => enabled && severity != Severity.info && title.isNotEmpty;

  Map<String, dynamic> toJson() => {
    'port': port, 'name': name, 'tags': tags, 'severity': severity.label,
    'title': title, 'why': why, 'fix': fix, 'enabled': enabled,
  };

  static ServiceRule fromJson(Map<String, dynamic> j) {
    final port = (j['port'] as num?)?.toInt() ?? 0;
    _checkPort(port, 'Service');
    final name = (j['name'] as String? ?? '').trim();
    if (name.isEmpty) throw FormatException('Service $port: name is required');
    return ServiceRule(
      port: port,
      name: name,
      tags: _strings(j['tags']).map((t) => t.trim().toLowerCase()).where((t) => t.isNotEmpty).toList(),
      severity: _sev(j['severity'] ?? 'Info', 'Service $port'),
      title: j['title'] as String? ?? '',
      why: j['why'] as String? ?? '',
      fix: j['fix'] as String? ?? '',
      enabled: j['enabled'] != false,
    );
  }
}

class EvidenceRule {
  EvidenceRule({
    required this.id,
    required this.pattern,
    required this.severity,
    required this.title,
    this.field = 'evidence',
    this.fix = '',
    this.ignoreCase = false,
    this.enabled = true,
  }) {
    regex = RegExp(pattern, caseSensitive: !ignoreCase);
  }
  String id, pattern, title, field, fix;
  Severity severity;
  bool ignoreCase, enabled;
  late RegExp regex;

  static const fields = ['evidence', 'version', 'service', 'any'];

  /// Text from an open-port result that this rule inspects.
  String textOf(String evidence, String version, String service) => switch (field) {
    'version' => version,
    'service' => service,
    'any' => '$service | $version | $evidence',
    _ => evidence,
  };

  Map<String, dynamic> toJson() => {
    'id': id, 'field': field, 'pattern': pattern, 'severity': severity.label,
    'title': title, 'fix': fix, 'enabled': enabled, 'ignoreCase': ignoreCase,
  };

  static EvidenceRule fromJson(Map<String, dynamic> j) {
    final id = (j['id'] as String? ?? '').trim();
    if (id.isEmpty) throw const FormatException('Evidence rule: id is required');
    final field = j['field'] as String? ?? 'evidence';
    if (!fields.contains(field)) throw FormatException('Evidence rule $id: field must be one of $fields');
    final pattern = j['pattern'] as String? ?? '';
    if (pattern.isEmpty) throw FormatException('Evidence rule $id: pattern is required');
    try {
      RegExp(pattern);
    } catch (_) {
      throw FormatException('Evidence rule $id: invalid regular expression');
    }
    return EvidenceRule(
      id: id,
      field: field,
      pattern: pattern,
      severity: _sev(j['severity'], 'Evidence rule $id'),
      title: (j['title'] as String? ?? id),
      fix: j['fix'] as String? ?? '',
      ignoreCase: j['ignoreCase'] == true,
      enabled: j['enabled'] != false,
    );
  }
}

class AgentRule {
  AgentRule(this.ports, this.probes);
  String ports;
  List<String> probes;
  static const probeTypes = ['ping', 'banner', 'web', 'tls', 'detect', 'scripts', 'udp', 'os'];
  Map<String, dynamic> toJson() => {'ports': ports, 'probes': probes};
}

class DeviceRule {
  DeviceRule(this.kind, this.icon, this.anyPorts, this.allPorts);
  String kind, icon;
  List<int> anyPorts, allPorts;

  bool matches(Set<int> open) =>
      allPorts.every(open.contains) && (anyPorts.isEmpty || anyPorts.any(open.contains));

  Map<String, dynamic> toJson() => {'kind': kind, 'icon': icon, 'anyPorts': anyPorts, 'allPorts': allPorts};
}

class HeaderRule {
  HeaderRule({
    required this.name,
    required this.type,
    required this.headers,
    required this.weight,
    required this.severity,
    this.value = '',
    this.contains = const {},
    this.missing = 'Missing',
  });
  String name, type, value, missing;
  List<String> headers;
  Map<String, String> contains;
  int weight;
  Severity severity;
  static const types = ['https', 'present', 'equals', 'no_version', 'cookie_flags'];

  Map<String, dynamic> toJson() => {
    'name': name, 'type': type, 'headers': headers, 'value': value,
    'contains': contains, 'weight': weight, 'severity': severity.label, 'missing': missing,
  };
}

/// Turns banner/header evidence into a named service, product and version.
/// `cpe` ("vendor:product") lets the online vulnerability lookup query NVD.
class Fingerprint {
  Fingerprint({
    required this.id,
    required this.pattern,
    required this.service,
    this.product = '',
    this.cpe = '',
    this.versionGroup = 1,
    this.ignoreCase = true,
  }) {
    regex = RegExp(pattern, caseSensitive: !ignoreCase);
  }
  String id, pattern, service, product, cpe;
  int versionGroup;
  bool ignoreCase;
  late RegExp regex;

  Map<String, dynamic> toJson() => {
    'id': id, 'pattern': pattern, 'service': service, 'product': product,
    'cpe': cpe, 'versionGroup': versionGroup, 'ignoreCase': ignoreCase,
  };
}

/// An nmap-style service probe (like nmap-service-probes): sent to an open
/// port that stays silent, to make the service reveal itself. `payload`
/// accepts \r \n \t \0 and \xHH escapes, and {host}. `ports` is a port spec or "any".
class ServiceProbe {
  ServiceProbe({required this.id, required this.payload, this.ports = 'any', this.waitMs = 1500, this.tls = false, this.service = ''});
  String id, payload, ports;
  /// Once this service is recognised, the probe is still sent to find its version.
  String service;
  int waitMs;
  bool tls;

  List<int> get bytes => bytesFor('');

  List<int> bytesFor(String host) => encodeByteString(payload, host);

  Map<String, dynamic> toJson() => {'id': id, 'payload': payload, 'ports': ports, 'waitMs': waitMs, 'tls': tls, 'service': service};
}

/// Turns a payload string with C-style escapes (\r \n \t \0 \xHH \\) and the
/// {host} placeholder into raw bytes. Shared by service probes and the
/// user-defined custom scripts.
List<int> encodeByteString(String payload, String host) {
  payload = payload.replaceAll('{host}', host);
  final out = <int>[];
  for (var i = 0; i < payload.length; i++) {
    final c = payload[i];
    if (c == '\\' && i + 1 < payload.length) {
      final n = payload[i + 1];
      if (n == 'x' && i + 3 < payload.length) {
        out.add(int.parse(payload.substring(i + 2, i + 4), radix: 16));
        i += 3;
        continue;
      }
      const map = {'r': 13, 'n': 10, 't': 9, '0': 0, '\\': 92};
      if (map.containsKey(n)) {
        out.add(map[n]!);
        i++;
        continue;
      }
    }
    out.addAll(utf8.encode(c));
  }
  return out;
}

/// Best-effort OS guess from evidence text and/or open ports.
class OsRule {
  OsRule({required this.os, this.pattern = '', this.anyPorts = const [], this.allPorts = const []}) {
    regex = pattern.isEmpty ? null : RegExp(pattern, caseSensitive: false);
  }
  String os, pattern;
  List<int> anyPorts, allPorts;
  RegExp? regex;
  Map<String, dynamic> toJson() => {'os': os, 'pattern': pattern, 'anyPorts': anyPorts, 'allPorts': allPorts};
}

/// A UDP service probe: a real protocol request whose reply proves the port open.
class UdpProbe {
  UdpProbe({required this.port, required this.name, required this.payloadHex});
  int port;
  String name, payloadHex;
  List<int> get payload => [
    for (var i = 0; i + 1 < payloadHex.length; i += 2) int.parse(payloadHex.substring(i, i + 2), radix: 16),
  ];
  Map<String, dynamic> toJson() => {'port': port, 'name': name, 'payloadHex': payloadHex};
}

/// A safe, read-only check run on open ports (like nmap's "safe" scripts).
class ScriptRule {
  ScriptRule({
    required this.id,
    required this.type,
    required this.ports,
    this.enabled = true,
    String? category,
    this.send = '',
    this.match = '',
    this.service = '',
    this.versionGroup = 1,
    this.tls = false,
    this.waitMs = 1500,
    this.findingSeverity,
    this.findingTitle = '',
    this.findingFix = '',
  }) : category = category ?? defaultCategory(type) {
    if (match.isNotEmpty) matchRegex = RegExp(match, caseSensitive: false, multiLine: true);
  }
  String id, type, ports, category;
  bool enabled;

  // Behaviour for a user-defined `custom` script (ignored for built-in types):
  // send [send], read the reply, and if it matches [match] record the service
  // and the version in capture group [versionGroup]; optionally raise a finding.
  String send, match, service;
  int versionGroup, waitMs;
  bool tls;
  Severity? findingSeverity;
  String findingTitle, findingFix;
  RegExp? matchRegex;

  bool get hasFinding => findingSeverity != null && findingTitle.isNotEmpty;
  List<int> sendBytes(String host) => encodeByteString(send, host);

  static const types = [
    'http-title', 'http-methods', 'http-robots', 'http-paths', 'cors-check',
    'redis-info', 'memcached-version', 'ftp-anon', 'tls-info',
    'smtp-open-relay', 'default-creds', 'custom',
  ];

  /// Three levels of intent, like nmap's script categories. "scanning" reads
  /// what a service volunteers; "assessment" judges configuration without
  /// changing it; "offensive" actively probes for abuse (a documented-default
  /// login, an open-relay test) but never damages or exploits the target.
  static const categories = ['scanning', 'assessment', 'offensive'];
  static String categoryLabel(String c) => switch (c) {
    'scanning' => 'Scanning',
    'assessment' => 'Vulnerability assessment',
    'offensive' => 'Offensive',
    _ => c,
  };
  static String defaultCategory(String type) => switch (type) {
    'http-title' || 'http-methods' || 'http-robots' || 'tls-info' => 'scanning',
    'http-paths' || 'cors-check' || 'redis-info' || 'memcached-version' || 'ftp-anon' => 'assessment',
    'smtp-open-relay' || 'default-creds' => 'offensive',
    _ => 'scanning',
  };

  Map<String, dynamic> toJson() {
    final m = <String, dynamic>{'id': id, 'type': type, 'ports': ports, 'category': category, 'enabled': enabled};
    if (type == 'custom') {
      m.addAll({'send': send, 'match': match, 'service': service, 'versionGroup': versionGroup, 'tls': tls, 'waitMs': waitMs});
      if (hasFinding) {
        m['finding'] = {'severity': findingSeverity!.label, 'title': findingTitle, 'fix': findingFix};
      }
    }
    return m;
  }

  /// Parses and validates one script from a decoded JSON map. Used both when
  /// loading the rule set and when importing a script file at runtime.
  static ScriptRule fromMap(Map<String, dynamic> m) {
    final type = m['type'] as String? ?? '';
    if (!types.contains(type)) {
      throw FormatException('Script ${m['id']}: type must be one of $types');
    }
    final category = m['category'] as String?;
    if (category != null && !categories.contains(category)) {
      throw FormatException('Script ${m['id']}: category must be one of $categories');
    }
    final id = (m['id'] as String? ?? type).trim();
    if (id.isEmpty) throw const FormatException('Script: id is required');
    if (m['ports'] == null || '${m['ports']}'.trim().isEmpty) {
      throw FormatException('Script $id: ports are required');
    }

    Severity? sev;
    var title = '', fix = '';
    final f = m['finding'];
    if (f is Map) {
      sev = Severity.parse(f['severity']);
      title = f['title'] as String? ?? '';
      fix = f['fix'] as String? ?? '';
      if (title.isEmpty) throw FormatException('Script $id: finding needs a title');
    }

    final send = m['send'] as String? ?? '';
    final match = m['match'] as String? ?? '';
    if (type == 'custom') {
      if (send.isEmpty) throw FormatException('Script $id: a custom script needs a "send" payload');
      if (match.isNotEmpty) {
        try {
          RegExp(match, caseSensitive: false, multiLine: true);
        } catch (_) {
          throw FormatException('Script $id: "match" is not a valid regular expression');
        }
      }
    }

    return ScriptRule(
      id: id,
      type: type,
      ports: '${m['ports']}',
      enabled: m['enabled'] != false,
      category: category,
      send: send,
      match: match,
      service: m['service'] as String? ?? '',
      versionGroup: (m['versionGroup'] as num?)?.toInt() ?? 1,
      tls: m['tls'] == true,
      waitMs: ((m['waitMs'] as num?)?.toInt() ?? 1500).clamp(200, 8000),
      findingSeverity: sev,
      findingTitle: title,
      findingFix: fix,
    );
  }
}

/// Online vulnerability-intelligence endpoints (queried live, nothing stored).
class IntelConfig {
  IntelConfig({
    required this.nvdUrl,
    required this.cpeUrl,
    required this.kevUrl,
    required this.epssUrl,
    this.maxCves = 15,
    this.ignoreProducts = const [],
    this.versionHeaders = defaultVersionHeaders,
    this.productAliases = const {},
  });
  static const defaultVersionHeaders = ['server', 'x-powered-by'];
  /// Banner name (lower case) -> NVD "vendor:product" where the names differ.
  Map<String, String> productAliases;
  /// HTTP headers (lower case) that can carry software versions.
  List<String> versionHeaders;
  String nvdUrl, cpeUrl, kevUrl, epssUrl;
  int maxCves;
  /// Words that look like "Name/1.2" but are protocols, not products (HTTP/1.1, SSH-2.0).
  List<String> ignoreProducts;
  Map<String, dynamic> toJson() => {
    'nvdUrl': nvdUrl, 'cpeUrl': cpeUrl, 'kevUrl': kevUrl, 'epssUrl': epssUrl,
    'maxCves': maxCves, 'ignoreProducts': ignoreProducts,
    'versionHeaders': versionHeaders, 'productAliases': productAliases,
  };
}

class Grade {
  Grade(this.bound, this.label);
  int bound;
  String label;
}

class RuleSet {
  RuleSet({
    required this.weights,
    required this.grades,
    required this.agents,
    required this.services,
    required this.evidenceRules,
    required this.probePorts,
    required this.discoveryTimeoutMs,
    required this.discoveryConcurrency,
    required this.deviceRules,
    required this.headerChecks,
    required this.headerGrades,
    this.fingerprints = const [],
    this.osRules = const [],
    this.udpProbes = const [],
    this.scripts = const [],
    this.serviceProbes = const [],
    this.icmpDiscovery = true,
    this.multicastDiscovery = true,
    IntelConfig? intel,
  }) : intel = intel ?? IntelConfig(
          nvdUrl: 'https://services.nvd.nist.gov/rest/json/cves/2.0',
          cpeUrl: 'https://services.nvd.nist.gov/rest/json/cpes/2.0',
          kevUrl: 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
          epssUrl: 'https://api.first.org/data/v1/epss');

  final Map<Severity, int> weights;
  final List<Grade> grades; // ascending by max score
  final Map<String, AgentRule> agents;
  final List<ServiceRule> services;
  final List<EvidenceRule> evidenceRules;
  final List<int> probePorts;
  final int discoveryTimeoutMs, discoveryConcurrency;
  final List<DeviceRule> deviceRules;
  final List<HeaderRule> headerChecks;
  final List<Grade> headerGrades; // descending by min score
  final List<Fingerprint> fingerprints;
  final List<OsRule> osRules;
  final List<UdpProbe> udpProbes;
  final List<ScriptRule> scripts;
  final List<ServiceProbe> serviceProbes;
  final bool icmpDiscovery, multicastDiscovery;

  /// Probes to try on [port], in rule order.
  List<ServiceProbe> probesFor(int port) => [
    for (final p in serviceProbes)
      if (p.ports.trim() == 'any' ||
          _portsCache.putIfAbsent(p.ports, () => resolvePorts(p.ports).toSet()).contains(port)) p,
  ];

  /// Names a service from its response using the fingerprint rules.
  (String, Fingerprint)? identify(String response) {
    for (final f in fingerprints) {
      if (f.regex.hasMatch(response)) return (f.service, f);
    }
    return null;
  }
  final IntelConfig intel;

  /// Scripts that apply to [port]: enabled, the port is in their spec, and
  /// (when [categories] is given) their category is one the scan turned on.
  List<ScriptRule> scriptsFor(int port, {Set<String>? categories}) => [
    for (final s in scripts)
      if (s.enabled &&
          (categories == null || categories.contains(s.category)) &&
          _portsCache.putIfAbsent(s.ports, () => resolvePorts(s.ports).toSet()).contains(port)) s,
  ];
  final Map<String, Set<int>> _portsCache = {};

  /// The best OS guess for a scan: evidence-based rules first, then port rules.
  (String, String)? guessOs(Iterable<String> evidence, Set<int> openPorts) {
    final text = evidence.join(' | ');
    for (final r in osRules.where((r) => r.regex != null)) {
      final m = r.regex!.firstMatch(text);
      if (m != null) return (r.os, 'evidence "${m.group(0)}"');
    }
    for (final r in osRules.where((r) => r.regex == null)) {
      if (r.allPorts.every(openPorts.contains) && (r.anyPorts.isEmpty || r.anyPorts.any(openPorts.contains)) &&
          (r.allPorts.isNotEmpty || r.anyPorts.isNotEmpty)) {
        return (r.os, 'open ports ${[...r.allPorts, ...r.anyPorts.where(openPorts.contains)].join(', ')}');
      }
    }
    return null;
  }

  // ------------------------------------------------------------- lookups
  ServiceRule? service(int port) =>
      services.where((s) => s.port == port && s.enabled).firstOrNull;

  String serviceName(int port) => service(port)?.name ?? 'unknown';

  bool hasTag(int port, String tag) => service(port)?.tags.contains(tag) ?? false;

  int weight(Severity s) => weights[s] ?? 0;

  String grade(int score) =>
      grades.where((g) => score <= g.bound).firstOrNull?.label ?? grades.last.label;

  String headerGrade(int score) =>
      headerGrades.where((g) => score >= g.bound).firstOrNull?.label ?? headerGrades.last.label;

  String deviceKind(List<int> open) {
    final set = open.toSet();
    return deviceRules.where((r) => r.matches(set)).firstOrNull?.kind ?? 'Host';
  }

  String deviceIcon(String kind) =>
      deviceRules.where((r) => r.kind == kind).firstOrNull?.icon ?? 'unknown';

  /// Resolves "1-128,tag:web,8080" into a sorted, de-duplicated port list.
  /// `tag:catalog` means every enabled service in the rule set.
  List<int> resolvePorts(String spec, {int max = 65535}) {
    final ports = <int>{};
    for (final raw in spec.split(',')) {
      final item = raw.trim();
      if (item.isEmpty) continue;
      if (item.startsWith('tag:')) {
        final tag = item.substring(4).trim().toLowerCase();
        for (final s in services.where((s) => s.enabled)) {
          if (tag == 'catalog' || s.tags.contains(tag)) ports.add(s.port);
        }
      } else if (item.contains('-')) {
        final ends = item.split('-');
        final a = ends.length == 2 ? int.tryParse(ends[0].trim()) : null;
        final b = ends.length == 2 ? int.tryParse(ends[1].trim()) : null;
        if (a == null || b == null || b < a) throw FormatException('Invalid range "$item"');
        _checkPort(a, 'Range');
        _checkPort(b, 'Range');
        for (var i = a; i <= b; i++) {
          ports.add(i);
        }
      } else {
        final p = int.tryParse(item);
        if (p == null) throw FormatException('Invalid port "$item"');
        _checkPort(p, 'Port list');
        ports.add(p);
      }
      if (ports.length > max) throw FormatException('Port list exceeds $max ports');
    }
    return ports.toList()..sort();
  }

  // ------------------------------------------------------------- serialization
  Map<String, dynamic> toJson() => {
    'version': 1,
    'scoring': {
      'weights': {for (final e in weights.entries) e.key.label: e.value},
      'grades': [for (final g in grades) {'max': g.bound, 'label': g.label}],
    },
    'agents': {for (final e in agents.entries) e.key: e.value.toJson()},
    'services': [for (final s in services) s.toJson()],
    'evidenceRules': [for (final r in evidenceRules) r.toJson()],
    'discovery': {
      'probePorts': probePorts,
      'timeoutMs': discoveryTimeoutMs,
      'concurrency': discoveryConcurrency,
      'icmp': icmpDiscovery,
      'multicast': multicastDiscovery,
    },
    'fingerprints': [for (final f in fingerprints) f.toJson()],
    'osRules': [for (final o in osRules) o.toJson()],
    'udpProbes': [for (final u in udpProbes) u.toJson()],
    'scripts': [for (final x in scripts) x.toJson()],
    'serviceProbes': [for (final x in serviceProbes) x.toJson()],
    'intel': intel.toJson(),
    'deviceRules': [for (final d in deviceRules) d.toJson()],
    'headerChecks': [for (final h in headerChecks) h.toJson()],
    'headerGrades': [for (final g in headerGrades) {'min': g.bound, 'label': g.label}],
  };

  String encode() => const JsonEncoder.withIndent(' ').convert(toJson());

  static RuleSet decode(String text) {
    final Object? data;
    try {
      data = jsonDecode(text);
    } catch (_) {
      throw const FormatException('Rules are not valid JSON');
    }
    if (data is! Map) throw const FormatException('Rules must be a JSON object');
    try {
      return fromJson(Map<String, dynamic>.from(data));
    } on FormatException {
      rethrow;
    } catch (e) {
      throw FormatException('Rules have a wrong value type: $e');
    }
  }

  static RuleSet fromJson(Map<String, dynamic> j) {
    final scoring = Map<String, dynamic>.from(j['scoring'] as Map? ?? const {});
    final w = Map<String, dynamic>.from(scoring['weights'] as Map? ?? const {});
    final weights = <Severity, int>{
      for (final e in w.entries) _sev(e.key, 'Scoring weights'): (e.value as num).toInt(),
    };
    if (weights.values.any((v) => v < 0)) throw const FormatException('Weights must be ≥ 0');
    final grades = [
      for (final g in (scoring['grades'] as List? ?? const []))
        Grade(((g as Map)['max'] as num).toInt(), g['label'] as String),
    ]..sort((a, b) => a.bound.compareTo(b.bound));
    if (grades.isEmpty) throw const FormatException('At least one risk grade is required');

    final agents = <String, AgentRule>{};
    for (final e in Map<String, dynamic>.from(j['agents'] as Map? ?? const {}).entries) {
      final a = Map<String, dynamic>.from(e.value as Map);
      final probes = _strings(a['probes']);
      final bad = probes.where((p) => !AgentRule.probeTypes.contains(p));
      if (bad.isNotEmpty) throw FormatException('Agent ${e.key}: unknown probe ${bad.first}');
      agents[e.key] = AgentRule(a['ports'] as String? ?? '', probes);
    }

    final services = [
      for (final s in (j['services'] as List? ?? const []))
        ServiceRule.fromJson(Map<String, dynamic>.from(s as Map)),
    ]..sort((a, b) => a.port.compareTo(b.port));
    final dupes = <int>{};
    for (final s in services) {
      if (!dupes.add(s.port)) throw FormatException('Duplicate service rule for port ${s.port}');
    }

    final evidence = [
      for (final r in (j['evidenceRules'] as List? ?? const []))
        EvidenceRule.fromJson(Map<String, dynamic>.from(r as Map)),
    ];
    final ids = <String>{};
    for (final r in evidence) {
      if (!ids.add(r.id)) throw FormatException('Duplicate evidence rule id ${r.id}');
    }

    final d = Map<String, dynamic>.from(j['discovery'] as Map? ?? const {});
    final probePorts = _ints(d['probePorts']);
    for (final p in probePorts) {
      _checkPort(p, 'Discovery');
    }
    if (probePorts.isEmpty) throw const FormatException('Discovery needs at least one probe port');

    final devices = [
      for (final r in (j['deviceRules'] as List? ?? const []))
        DeviceRule(
          (r as Map)['kind'] as String,
          r['icon'] as String? ?? 'unknown',
          _ints(r['anyPorts']),
          _ints(r['allPorts']),
        ),
    ];

    final headers = <HeaderRule>[];
    for (final h in (j['headerChecks'] as List? ?? const [])) {
      final m = Map<String, dynamic>.from(h as Map);
      final name = m['name'] as String? ?? '';
      final type = m['type'] as String? ?? '';
      if (!HeaderRule.types.contains(type)) {
        throw FormatException('Header check "$name": type must be one of ${HeaderRule.types}');
      }
      headers.add(HeaderRule(
        name: name,
        type: type,
        headers: _strings(m['headers']).map((s) => s.toLowerCase()).toList(),
        value: m['value'] as String? ?? '',
        contains: {
          for (final e in Map<String, dynamic>.from(m['contains'] as Map? ?? const {}).entries)
            e.key.toLowerCase(): '${e.value}',
        },
        weight: (m['weight'] as num?)?.toInt() ?? 0,
        severity: _sev(m['severity'] ?? 'Low', 'Header check $name'),
        missing: m['missing'] as String? ?? 'Missing',
      ));
    }

    final headerGrades = [
      for (final g in (j['headerGrades'] as List? ?? const []))
        Grade(((g as Map)['min'] as num).toInt(), g['label'] as String),
    ]..sort((a, b) => b.bound.compareTo(a.bound));
    if (headerGrades.isEmpty) throw const FormatException('At least one header grade is required');

    final fingerprints = <Fingerprint>[];
    for (final f in (j['fingerprints'] as List? ?? const [])) {
      final m = Map<String, dynamic>.from(f as Map);
      final id = m['id'] as String? ?? '';
      try {
        fingerprints.add(Fingerprint(
          id: id,
          pattern: m['pattern'] as String,
          service: m['service'] as String? ?? 'unknown',
          product: m['product'] as String? ?? '',
          cpe: m['cpe'] as String? ?? '',
          versionGroup: (m['versionGroup'] as num?)?.toInt() ?? 1,
          ignoreCase: m['ignoreCase'] != false,
        ));
      } on FormatException {
        throw FormatException('Fingerprint $id: invalid regular expression');
      }
      final cpe = fingerprints.last.cpe;
      if (cpe.isNotEmpty && !RegExp(r'^[a-z0-9_\-\.]+:[a-z0-9_\-\.]+$').hasMatch(cpe)) {
        throw FormatException('Fingerprint $id: cpe must look like "vendor:product"');
      }
    }
    final osRules = <OsRule>[];
    for (final o in (j['osRules'] as List? ?? const [])) {
      final m = Map<String, dynamic>.from(o as Map);
      try {
        osRules.add(OsRule(os: m['os'] as String, pattern: m['pattern'] as String? ?? '',
            anyPorts: _ints(m['anyPorts']), allPorts: _ints(m['allPorts'])));
      } on FormatException {
        throw FormatException('OS rule ${m['os']}: invalid regular expression');
      }
    }
    final udp = <UdpProbe>[];
    for (final u in (j['udpProbes'] as List? ?? const [])) {
      final m = Map<String, dynamic>.from(u as Map);
      final port = (m['port'] as num).toInt();
      _checkPort(port, 'UDP probe');
      final hex = (m['payloadHex'] as String? ?? '').toLowerCase();
      if (hex.isEmpty || hex.length.isOdd || !RegExp(r'^[0-9a-f]+$').hasMatch(hex)) {
        throw FormatException('UDP probe $port: payloadHex must be even-length hex');
      }
      udp.add(UdpProbe(port: port, name: m['name'] as String? ?? 'udp', payloadHex: hex));
    }
    final scripts = <ScriptRule>[];
    for (final x in (j['scripts'] as List? ?? const [])) {
      scripts.add(ScriptRule.fromMap(Map<String, dynamic>.from(x as Map)));
    }
    final scriptIds = <String>{};
    for (final s in scripts) {
      if (!scriptIds.add(s.id)) throw FormatException('Duplicate script id ${s.id}');
    }
    final serviceProbes = <ServiceProbe>[];
    for (final x in (j['serviceProbes'] as List? ?? const [])) {
      final m = Map<String, dynamic>.from(x as Map);
      final probe = ServiceProbe(id: m['id'] as String? ?? 'probe', payload: m['payload'] as String? ?? '',
          ports: m['ports'] as String? ?? 'any', waitMs: ((m['waitMs'] as num?)?.toInt() ?? 1500).clamp(200, 8000),
          tls: m['tls'] == true, service: m['service'] as String? ?? '');
      if (probe.payload.isEmpty && !probe.tls) throw FormatException('Service probe ${probe.id}: payload is empty');
      try {
        probe.bytes;
      } catch (_) {
        throw FormatException('Service probe ${probe.id}: bad escape in payload');
      }
      serviceProbes.add(probe);
    }
    final i = Map<String, dynamic>.from(j['intel'] as Map? ?? const {});
    IntelConfig? intel;
    if (i.isNotEmpty) {
      for (final k in ['nvdUrl', 'cpeUrl', 'kevUrl', 'epssUrl']) {
        if (!(i[k] as String? ?? '').startsWith('https://')) throw FormatException('Intel $k must be an https:// URL');
      }
      intel = IntelConfig(nvdUrl: i['nvdUrl'] as String, cpeUrl: i['cpeUrl'] as String,
          kevUrl: i['kevUrl'] as String, epssUrl: i['epssUrl'] as String,
          maxCves: ((i['maxCves'] as num?)?.toInt() ?? 15).clamp(1, 100),
          ignoreProducts: _strings(i['ignoreProducts']).map((e) => e.toLowerCase()).toList(),
          versionHeaders: i['versionHeaders'] == null
              ? IntelConfig.defaultVersionHeaders
              : _strings(i['versionHeaders']).map((e) => e.toLowerCase()).toList(),
          productAliases: {
            for (final e in (i['productAliases'] as Map? ?? const {}).entries) '${e.key}'.toLowerCase(): '${e.value}',
          });
      for (final v in intel.productAliases.values) {
        if (!RegExp(r'^[a-z0-9_\-\.+]+:[a-z0-9_\-\.+]+$').hasMatch(v)) {
          throw FormatException('Product alias "$v" must look like "vendor:product"');
        }
      }
    }

    final set = RuleSet(
      fingerprints: fingerprints,
      osRules: osRules,
      udpProbes: udp,
      scripts: scripts,
      serviceProbes: serviceProbes,
      icmpDiscovery: d['icmp'] != false,
      multicastDiscovery: d['multicast'] != false,
      intel: intel,
      weights: weights,
      grades: grades,
      agents: agents,
      services: services,
      evidenceRules: evidence,
      probePorts: probePorts,
      discoveryTimeoutMs: ((d['timeoutMs'] as num?)?.toInt() ?? 450).clamp(100, 5000),
      discoveryConcurrency: ((d['concurrency'] as num?)?.toInt() ?? 24).clamp(1, 64),
      deviceRules: devices,
      headerChecks: headers,
      headerGrades: headerGrades,
    );
    for (final x in serviceProbes.where((p) => p.ports.trim() != 'any')) {
      try {
        set.resolvePorts(x.ports);
      } on FormatException catch (e) {
        throw FormatException('Service probe ${x.id}: ${e.message}');
      }
    }
    for (final x in scripts) {
      try {
        set.resolvePorts(x.ports);
      } on FormatException catch (e) {
        throw FormatException('Script ${x.id}: ${e.message}');
      }
    }
    // Validate every agent's port spec now, not at scan time.
    for (final e in agents.entries) {
      try {
        set.resolvePorts(e.value.ports);
      } on FormatException catch (x) {
        throw FormatException('Agent ${e.key}: ${x.message}');
      }
    }
    return set;
  }
}
