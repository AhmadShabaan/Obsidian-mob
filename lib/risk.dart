import 'dart:convert';

import 'models.dart';
import 'network_scanner.dart';
import 'rules.dart';

/// Turns observed open ports and evidence into findings using the active
/// [RuleSet]. It contains no built-in knowledge of its own.
class RiskEngine {
  const RiskEngine(this.rules);
  final RuleSet rules;

  Severity severityFor(int port) {
    final s = rules.service(port);
    return s != null && s.raisesFinding ? s.severity : Severity.info;
  }

  List<Finding> assess(String target, List<PortResult> open) {
    final out = <Finding>[];
    for (final r in open) {
      final source = '$target:${r.port}';
      final s = rules.service(r.port);
      if (s != null && s.raisesFinding) {
        out.add(Finding(
          id: 'scan:$source:port',
          title: '${s.title} (${r.port}/tcp)',
          severity: s.severity,
          fix: s.fix,
          detail: [
            if (s.why.isNotEmpty) s.why,
            'Observed: TCP ${r.port} accepted a connection${r.version.isEmpty ? '' : ' · ${r.version}'}.',
            'An open port alone does not confirm a vulnerability - verify the configuration.',
          ].join('\n'),
          source: source,
        ));
      }
      for (final rule in rules.evidenceRules.where((e) => e.enabled)) {
        final text = rule.textOf(r.evidence, r.version, r.service);
        if (text.isEmpty) continue;
        final m = rule.regex.firstMatch(text);
        if (m == null) continue;
        out.add(Finding(
          id: 'scan:$source:rule:${rule.id}',
          title: '${rule.title.replaceAll('{match}', m.group(0)!).replaceAll('{port}', '${r.port}')}'
              ' (${r.port}/tcp)',
          severity: rule.severity,
          fix: rule.fix,
          detail: 'Matched rule "${rule.id}" on ${rule.field}: ${m.group(0)}\nEvidence: $text',
          source: source,
        ));
      }
      // Findings raised by user-defined custom scripts (encoded in the evidence).
      for (final mk in RegExp('${NetworkScanner.findingMarker}([A-Za-z0-9+/=]+)').allMatches(r.evidence)) {
        try {
          final j = jsonDecode(utf8.decode(base64.decode(mk.group(1)!))) as Map<String, dynamic>;
          out.add(Finding(
            id: 'scan:$source:script:${j['id']}',
            title: '${j['title']} (${r.port}/tcp)',
            severity: Severity.parse(j['severity']),
            fix: j['fix'] as String? ?? '',
            detail: j['detail'] as String? ?? '',
            source: source,
          ));
        } catch (_) {}
      }
    }
    return out;
  }

  /// 0 = nothing observed, 100 = maximum exposure.
  int score(String target, List<PortResult> open) => assess(target, open)
      .fold<int>(0, (sum, f) => sum + rules.weight(f.severity))
      .clamp(0, 100);

  String grade(int score) => rules.grade(score);
}
