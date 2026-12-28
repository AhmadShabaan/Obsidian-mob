import 'package:flutter/material.dart';

import 'network_scanner.dart';
import 'vuln_intel.dart';

enum Severity {
  critical('Critical', Color(0xffff3b5c)),
  high('High', Color(0xffff8b41)),
  medium('Medium', Color(0xffffc531)),
  low('Low', Color(0xff5f9dff)),
  info('Info', Color(0xff8e99ab));

  const Severity(this.label, this.color);
  final String label;
  final Color color;

  static Severity parse(Object? value) => Severity.values.firstWhere(
    (s) => s.label == value || s.name == value,
    orElse: () => Severity.info,
  );
}

const findingStatuses = ['Open', 'In progress', 'Resolved', 'Accepted risk'];

class Finding {
  Finding({
    required this.id,
    required this.title,
    required this.severity,
    required this.fix,
    this.detail = '',
    this.source = 'Manual',
    this.status = 'Open',
    this.note = '',
    DateTime? created,
  }) : created = created ?? DateTime.now();

  final String id;
  String title;
  Severity severity;
  String fix;
  String detail;
  String source;
  String status;
  String note;
  final DateTime created;

  bool get isOpen => status == 'Open' || status == 'In progress';

  Map<String, dynamic> toJson() => {
    'id': id,
    'title': title,
    'severity': severity.label,
    'fix': fix,
    'detail': detail,
    'source': source,
    'status': status,
    'note': note,
    'created': created.toIso8601String(),
  };

  static Finding fromJson(Map<String, dynamic> j) => Finding(
    id: j['id'] as String,
    title: j['title'] as String? ?? 'Untitled',
    severity: Severity.parse(j['severity']),
    fix: j['fix'] as String? ?? '',
    detail: j['detail'] as String? ?? '',
    source: j['source'] as String? ?? 'Manual',
    status: findingStatuses.contains(j['status']) ? j['status'] as String : 'Open',
    note: j['note'] as String? ?? '',
    created: DateTime.tryParse(j['created'] as String? ?? ''),
  );
}

class ScanRecord {
  ScanRecord({
    required this.id,
    required this.target,
    required this.ip,
    required this.profile,
    required this.started,
    required this.durationMs,
    required this.tested,
    required this.stopped,
    required this.open,
    required this.riskScore,
    this.os = '',
    this.osBasis = '',
    List<PortResult>? udp,
    List<VulnReport>? vulns,
  })  : udp = udp ?? [],
        vulns = vulns ?? [];

  final String id, target, ip, profile;
  final DateTime started;
  final int durationMs, tested, riskScore;
  final bool stopped;
  final List<PortResult> open;
  /// Best-effort OS guess and what it was based on.
  String os, osBasis;
  final List<PortResult> udp;
  /// Live vulnerability lookups for detected product versions (dated snapshot).
  final List<VulnReport> vulns;

  Map<String, dynamic> toJson() => {
    'id': id,
    'target': target,
    'ip': ip,
    'profile': profile,
    'started': started.toIso8601String(),
    'durationMs': durationMs,
    'tested': tested,
    'stopped': stopped,
    'riskScore': riskScore,
    'open': [for (final p in open) p.toJson()],
    'os': os,
    'osBasis': osBasis,
    'udp': [for (final p in udp) p.toJson()],
    'vulns': [for (final v in vulns) v.toJson()],
  };

  static ScanRecord fromJson(Map<String, dynamic> j) => ScanRecord(
    id: j['id'] as String,
    target: j['target'] as String? ?? '',
    ip: j['ip'] as String? ?? '',
    profile: j['profile'] as String? ?? '',
    started: DateTime.tryParse(j['started'] as String? ?? '') ?? DateTime.now(),
    durationMs: (j['durationMs'] as num?)?.toInt() ?? 0,
    tested: (j['tested'] as num?)?.toInt() ?? 0,
    stopped: j['stopped'] == true,
    riskScore: (j['riskScore'] as num?)?.toInt() ?? 0,
    open: [
      for (final p in (j['open'] as List? ?? const []))
        PortResult.fromJson(Map<String, dynamic>.from(p as Map)),
    ],
    os: j['os'] as String? ?? '',
    osBasis: j['osBasis'] as String? ?? '',
    udp: [
      for (final p in (j['udp'] as List? ?? const []))
        PortResult.fromJson(Map<String, dynamic>.from(p as Map)),
    ],
    vulns: [
      for (final v in (j['vulns'] as List? ?? const []))
        VulnReport.fromJson(Map<String, dynamic>.from(v as Map)),
    ],
  );
}

String shortTime(DateTime t) {
  String two(int v) => v.toString().padLeft(2, '0');
  return '${t.year}-${two(t.month)}-${two(t.day)} ${two(t.hour)}:${two(t.minute)}';
}

/// A lightweight record of any tool run started from the Tools section -
/// which tool, against what target, when, and a short outcome summary.
class ToolRun {
  ToolRun({
    required this.id,
    required this.tool,
    required this.target,
    required this.started,
    this.summary = '',
    this.details = '',
    this.findingsAdded = 0,
  });
  final String id, tool, target;
  final DateTime started;
  String summary;      // one-line outcome, filled in when the run finishes
  String details;      // full captured result, shown when the run is opened
  int findingsAdded;   // findings saved by this run, if any

  Map<String, dynamic> toJson() => {
        'id': id,
        'tool': tool,
        'target': target,
        'started': started.toIso8601String(),
        'summary': summary,
        'details': details,
        'findingsAdded': findingsAdded,
      };

  static ToolRun fromJson(Map<String, dynamic> j) => ToolRun(
        id: j['id'] as String? ?? DateTime.now().microsecondsSinceEpoch.toString(),
        tool: j['tool'] as String? ?? 'Tool',
        target: j['target'] as String? ?? '',
        started: DateTime.tryParse(j['started'] as String? ?? '') ?? DateTime.now(),
        summary: j['summary'] as String? ?? '',
        details: j['details'] as String? ?? '',
        findingsAdded: (j['findingsAdded'] as num?)?.toInt() ?? 0,
      );
}
