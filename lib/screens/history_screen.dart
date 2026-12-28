import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../app_state.dart';
import '../models.dart';
import '../network_scanner.dart';
import '../widgets.dart';
import 'vuln_widgets.dart';

class HistoryScreen extends StatelessWidget {
  const HistoryScreen({super.key, required this.app});
  final AppState app;

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: app,
    builder: (context, _) => Scaffold(
      appBar: AppBar(title: const Text('Scan history'), actions: [
        if (app.history.isNotEmpty)
          IconButton(
            tooltip: 'Clear history',
            icon: const Icon(Icons.delete_sweep_outlined),
            onPressed: () async {
              final ok = await showDialog<bool>(
                context: context,
                builder: (c) => AlertDialog(
                  title: const Text('Clear all scan history?'),
                  content: const Text('Findings are kept. This cannot be undone.'),
                  actions: [
                    TextButton(onPressed: () => Navigator.pop(c, false), child: const Text('Cancel')),
                    FilledButton(onPressed: () => Navigator.pop(c, true), child: const Text('Clear')),
                  ],
                ),
              );
              if (ok == true) await app.clearHistory();
            },
          ),
      ]),
      body: (app.history.isEmpty && app.toolRuns.isEmpty)
          ? const Center(child: Text('No scans recorded yet.'))
          : ListView(
              padding: const EdgeInsets.all(12),
              children: [
                if (app.history.isNotEmpty) ...[
                  const SectionTitle('Port scans'),
                  for (final r in app.history)
                    Dismissible(
                      key: ValueKey(r.id),
                      direction: DismissDirection.endToStart,
                      background: Container(
                        alignment: Alignment.centerRight,
                        padding: const EdgeInsets.only(right: 20),
                        color: Severity.critical.color.withValues(alpha: 0.3),
                        child: const Icon(Icons.delete_outline),
                      ),
                      onDismissed: (_) => app.deleteRecord(r),
                      child: Card(
                        child: ListTile(
                          leading: CircleAvatar(
                            backgroundColor: riskColor(app.rules, r.riskScore).withValues(alpha: 0.2),
                            child: Text('${r.riskScore}',
                                style: TextStyle(color: riskColor(app.rules, r.riskScore), fontWeight: FontWeight.bold)),
                          ),
                          title: Text(r.target),
                          subtitle: Text('${r.profile} · ${r.open.length} open / ${r.tested}\n${shortTime(r.started)}'),
                          isThreeLine: true,
                          trailing: const Icon(Icons.chevron_right),
                          onTap: () => Navigator.of(context).push(
                              MaterialPageRoute(builder: (_) => ScanDetailScreen(app: app, record: r))),
                        ),
                      ),
                    ),
                ],
                if (app.toolRuns.isNotEmpty) ...[
                  Row(children: [
                    const Expanded(child: SectionTitle('Tool runs')),
                    TextButton.icon(
                      icon: const Icon(Icons.delete_sweep_outlined, size: 18),
                      label: const Text('Clear'),
                      onPressed: () async {
                        final ok = await showDialog<bool>(
                          context: context,
                          builder: (c) => AlertDialog(
                            title: const Text('Clear tool-run history?'),
                            content: const Text('Findings are kept. This cannot be undone.'),
                            actions: [
                              TextButton(onPressed: () => Navigator.pop(c, false), child: const Text('Cancel')),
                              FilledButton(onPressed: () => Navigator.pop(c, true), child: const Text('Clear')),
                            ],
                          ),
                        );
                        if (ok == true) await app.clearToolRuns();
                      },
                    ),
                  ]),
                  for (final t in app.toolRuns)
                    Dismissible(
                      key: ValueKey('tool:${t.id}'),
                      direction: DismissDirection.endToStart,
                      background: Container(
                        alignment: Alignment.centerRight,
                        padding: const EdgeInsets.only(right: 20),
                        color: Severity.critical.color.withValues(alpha: 0.3),
                        child: const Icon(Icons.delete_outline),
                      ),
                      onDismissed: (_) => app.deleteToolRun(t),
                      child: Card(
                        child: ListTile(
                          dense: true,
                          leading: Icon(_toolIcon(t.tool), color: const Color(0xff5f9dff)),
                          title: Text('${t.tool} - ${t.target.isEmpty ? '(no target)' : t.target}'),
                          subtitle: Text([
                            shortTime(t.started),
                            if (t.summary.isNotEmpty) t.summary,
                          ].join('\n')),
                          isThreeLine: t.summary.isNotEmpty,
                          trailing: Row(mainAxisSize: MainAxisSize.min, children: [
                            if (t.findingsAdded > 0)
                              Chip(
                                visualDensity: VisualDensity.compact,
                                label: Text('${t.findingsAdded}'),
                                backgroundColor: Severity.high.color.withValues(alpha: 0.2),
                              ),
                            const Icon(Icons.chevron_right),
                          ]),
                          onTap: () => Navigator.of(context).push(
                              MaterialPageRoute(builder: (_) => ToolRunDetailScreen(run: t))),
                        ),
                      ),
                    ),
                ],
              ],
            ),
    ),
  );

  static IconData _toolIcon(String tool) {
    final t = tool.toLowerCase();
    if (t.contains('sql')) return Icons.bug_report;
    if (t.contains('cloudflare')) return Icons.cloud_off;
    if (t.contains('subdomain')) return Icons.travel_explore;
    if (t.contains('fingerprint') || t.contains('waf')) return Icons.fingerprint;
    if (t.contains('dns')) return Icons.dns_outlined;
    if (t.contains('content')) return Icons.manage_search;
    if (t.contains('snmp')) return Icons.account_tree_outlined;
    if (t.contains('proxy')) return Icons.wifi_tethering;
    if (t.contains('repeater')) return Icons.send;
    if (t.contains('intruder')) return Icons.my_location;
    if (t.contains('hydra')) return Icons.vpn_key;
    if (t.contains('decoder')) return Icons.transform;
    if (t.contains('header')) return Icons.http;
    if (t.contains('certificate')) return Icons.workspace_premium_outlined;
    if (t.contains('ping')) return Icons.timeline;
    if (t.contains('web server')) return Icons.security;
    return Icons.build_outlined;
  }
}

/// A label/value row: fixed-width label on the left, value wrapping on the
/// right. Replaces ListTile(trailing: Flexible(...)), which crushed the label
/// to one character per line and rendered the value as a broken grey box.
Widget _kvRow(String label, String value) => Padding(
      padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
      child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
        SizedBox(
          width: 104,
          child: Text(label, style: const TextStyle(color: Color(0xff8e99ab))),
        ),
        const SizedBox(width: 12),
        Expanded(child: SelectableText(value)),
      ]),
    );

/// Full captured output of a single Tools-section run.
class ToolRunDetailScreen extends StatelessWidget {
  const ToolRunDetailScreen({super.key, required this.run});
  final ToolRun run;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final hasDetails = run.details.trim().isNotEmpty;
    return Scaffold(
      appBar: AppBar(title: Text(run.tool), actions: [
        if (hasDetails)
          IconButton(
            tooltip: 'Copy result',
            icon: const Icon(Icons.copy_all_outlined),
            onPressed: () async {
              await Clipboard.setData(ClipboardData(text: run.details));
              if (context.mounted) {
                ScaffoldMessenger.of(context)
                    .showSnackBar(const SnackBar(content: Text('Result copied.')));
              }
            },
          ),
      ]),
      body: ListView(padding: const EdgeInsets.all(16), children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.symmetric(vertical: 6),
            child: Column(children: [
              _kvRow('Tool', run.tool),
              _kvRow('Target', run.target.isEmpty ? '(none)' : run.target),
              _kvRow('Started', shortTime(run.started)),
              if (run.summary.isNotEmpty) _kvRow('Outcome', run.summary),
              if (run.findingsAdded > 0) _kvRow('Findings saved', '${run.findingsAdded}'),
            ]),
          ),
        ),
        const SectionTitle('Result'),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(14),
            child: hasDetails
                ? SelectableText(run.details,
                    style: const TextStyle(fontFamily: 'monospace', fontSize: 12.5, height: 1.4))
                : Text('No detailed output was captured for this run.',
                    style: theme.textTheme.bodyMedium?.copyWith(color: const Color(0xff8e99ab))),
          ),
        ),
      ]),
    );
  }
}

class ScanDetailScreen extends StatelessWidget {
  const ScanDetailScreen({super.key, required this.app, required this.record});
  final AppState app;
  final ScanRecord record;

  @override
  Widget build(BuildContext context) {
    final r = record;
    final theme = Theme.of(context);
    final prev = app.previousOf(r);
    final now = {for (final p in r.open) p.port};
    final before = prev == null ? <int>{} : {for (final p in prev.open) p.port};
    final opened = now.difference(before).toList()..sort();
    final closed = before.difference(now).toList()..sort();
    final findings = app.risk.assess(r.target, r.open);
    return Scaffold(
      appBar: AppBar(title: Text(r.target), actions: [
        IconButton(
          tooltip: 'Copy report',
          icon: const Icon(Icons.copy_all_outlined),
          onPressed: () async {
            await Clipboard.setData(ClipboardData(text: app.reportFor(r)));
            if (context.mounted) {
              ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('Report copied.')));
            }
          },
        ),
        IconButton(
          tooltip: 'Save report file',
          icon: const Icon(Icons.save_alt),
          onPressed: () async {
            final messenger = ScaffoldMessenger.of(context);
            try {
              final path = await app.saveReportFile(r);
              messenger.showSnackBar(SnackBar(content: Text('Saved to $path')));
            } catch (_) {
              messenger.showSnackBar(const SnackBar(content: Text('Could not save the report.')));
            }
          },
        ),
      ]),
      body: ListView(padding: const EdgeInsets.all(16), children: [
        Center(child: RiskGauge(rules: app.rules, score: r.riskScore, label: 'Scan risk')),
        const SizedBox(height: 8),
        Card(
          child: Column(children: [
            ListTile(dense: true, title: const Text('Address'), trailing: Text(r.ip)),
            ListTile(dense: true, title: const Text('Agent'), trailing: Text(r.profile)),
            ListTile(dense: true, title: const Text('Started'), trailing: Text(shortTime(r.started))),
            ListTile(
                dense: true,
                title: const Text('Duration'),
                trailing: Text('${(r.durationMs / 1000).toStringAsFixed(1)} s')),
            ListTile(
                dense: true,
                title: const Text('Ports tested'),
                trailing: Text('${r.tested}${r.stopped ? ' (stopped)' : ''}')),
          ]),
        ),
        const SectionTitle('Change since previous scan'),
        if (prev == null)
          const Card(child: ListTile(title: Text('No earlier scan of this target to compare.')))
        else
          Card(
            child: Padding(
              padding: const EdgeInsets.all(14),
              child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                Text('Compared with ${shortTime(prev.started)} (${prev.profile})',
                    style: theme.textTheme.bodySmall),
                const SizedBox(height: 8),
                if (opened.isEmpty && closed.isEmpty) const Text('No change in open ports.'),
                if (opened.isNotEmpty)
                  Text('▲ Newly open: ${opened.join(', ')}',
                      style: TextStyle(color: Severity.high.color)),
                if (closed.isNotEmpty)
                  Text('▼ Now closed: ${closed.join(', ')}',
                      style: const TextStyle(color: Color(0xff49e7b7))),
                const SizedBox(height: 4),
                Text('Risk ${prev.riskScore} → ${r.riskScore}'),
              ]),
            ),
          ),
        SectionTitle('Open ports (${r.open.length})'),
        for (final p in r.open)
          Card(
            child: ListTile(
              leading: Icon(Icons.lock_open, color: app.risk.severityFor(p.port).color),
              title: Text('${p.port}/tcp · ${p.service}'),
              subtitle: Text([
                '${p.latencyMs} ms',
                if (p.version.isNotEmpty) p.version,
                if (NetworkScanner.cleanEvidence(p.evidence).isNotEmpty) NetworkScanner.cleanEvidence(p.evidence),
              ].join('\n')),
            ),
          ),
        ListenableBuilder(
          listenable: app,
          builder: (context, _) => ScanExtras(
            record: r,
            checking: app.vulnChecking,
            status: app.vulnStatus,
            onRecheck: () => app.checkVersions(r),
          ),
        ),
        SectionTitle('Findings (${findings.length})'),
        if (findings.isEmpty) const Card(child: ListTile(title: Text('No risky exposure observed.'))),
        for (final f in findings)
          Card(
            child: ListTile(
              title: Text(f.title),
              subtitle: Text(f.fix),
              trailing: SeverityChip(f.severity),
            ),
          ),
      ]),
    );
  }
}
