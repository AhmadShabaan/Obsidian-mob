import 'package:flutter/material.dart';

import '../app_state.dart';
import '../models.dart';
import '../network_scanner.dart';
import '../widgets.dart';
import 'history_screen.dart';

class DashboardScreen extends StatelessWidget {
  const DashboardScreen({
    super.key,
    required this.app,
    required this.go,
    required this.openAssistant,
    required this.openHistory,
  });
  final AppState app;
  final void Function(int) go;
  final VoidCallback openAssistant, openHistory;

  @override
  Widget build(BuildContext context) {
    final last = app.history.firstOrNull;
    final theme = Theme.of(context);
    return ListView(padding: const EdgeInsets.fromLTRB(16, 8, 16, 24), children: [
      if (app.storageError != null)
        Card(
          color: theme.colorScheme.errorContainer,
          child: ListTile(leading: const Icon(Icons.warning_amber), title: Text(app.storageError!)),
        ),
      Card(
        child: Padding(
          padding: const EdgeInsets.symmetric(vertical: 16, horizontal: 12),
          child: Column(children: [
            Text('Security posture', style: theme.textTheme.titleMedium),
            const SizedBox(height: 10),
            RiskGauge(rules: app.rules, score: app.overallRisk, label: 'Open findings'),
            const SizedBox(height: 6),
            Text(
              app.openFindings == 0
                  ? 'No open findings - run a scan to assess a target.'
                  : '${app.openFindings} open findings · ${app.countOpen(Severity.critical)} critical · '
                      '${app.countOpen(Severity.high)} high',
              textAlign: TextAlign.center,
              style: theme.textTheme.bodySmall,
            ),
          ]),
        ),
      ),
      const SizedBox(height: 12),
      GridView.count(
        crossAxisCount: 2,
        shrinkWrap: true,
        physics: const NeverScrollableScrollPhysics(),
        mainAxisSpacing: 10,
        crossAxisSpacing: 10,
        childAspectRatio: 1.65,
        children: [
          StatTile('Scans run', '${app.history.length}', Icons.radar, const Color(0xffbea3ff),
              onTap: openHistory),
          StatTile('Open findings', '${app.openFindings}', Icons.report_gmailerrorred,
              Severity.high.color, onTap: () => go(4)),
          StatTile('LAN hosts found', '${app.lanHosts.length}', Icons.devices_other,
              const Color(0xff49e7b7), onTap: () => go(2)),
          StatTile(
              'Resolved',
              '${app.findings.where((f) => f.status == 'Resolved').length}',
              Icons.verified_outlined,
              const Color(0xff5f9dff),
              onTap: () => go(4)),
        ],
      ),
      const SectionTitle('Open findings by severity'),
      Card(
        child: Padding(
          padding: const EdgeInsets.all(14),
          child: SeverityBars(counts: {for (final s in Severity.values) s: app.countOpen(s)}),
        ),
      ),
      SectionTitle('Latest scan',
          trailing: TextButton(onPressed: openHistory, child: const Text('History'))),
      if (last == null)
        Card(
          child: ListTile(
            leading: const Icon(Icons.radar),
            title: const Text('No scans yet'),
            subtitle: const Text('Pick an agent below or discover devices on your Wi-Fi.'),
            trailing: const Icon(Icons.chevron_right),
            onTap: () => go(1),
          ),
        )
      else
        Card(
          child: ListTile(
            leading: CircleAvatar(
              backgroundColor: riskColor(app.rules, last.riskScore).withValues(alpha: 0.2),
              child: Text('${last.riskScore}',
                  style: TextStyle(color: riskColor(app.rules, last.riskScore), fontWeight: FontWeight.bold)),
            ),
            title: Text(last.target),
            subtitle: Text('${last.profile}\n${last.open.length} open of ${last.tested} · '
                '${app.rules.grade(last.riskScore)} risk · ${shortTime(last.started)}'),
            isThreeLine: true,
            trailing: const Icon(Icons.chevron_right),
            onTap: () => Navigator.of(context).push(MaterialPageRoute(
                builder: (_) => ScanDetailScreen(app: app, record: last))),
          ),
        ),
      const SectionTitle('Quick actions'),
      Wrap(spacing: 8, runSpacing: 8, children: [
        FilledButton.icon(onPressed: () => go(1), icon: const Icon(Icons.radar), label: const Text('New scan')),
        FilledButton.tonalIcon(
            onPressed: () => go(2), icon: const Icon(Icons.wifi_find), label: const Text('Discover LAN')),
        FilledButton.tonalIcon(
            onPressed: () => go(3), icon: const Icon(Icons.http), label: const Text('Header audit')),
        OutlinedButton.icon(
            onPressed: app.scanning ? null : openAssistant,
            icon: const Icon(Icons.auto_awesome),
            label: const Text('Ask AI')),
      ]),
      const SectionTitle('Scanner agents'),
      const Text('Tap an agent to load its scan workflow.'),
      const SizedBox(height: 8),
      Wrap(alignment: WrapAlignment.spaceBetween, spacing: 4, runSpacing: 6, children: [
        for (final p in ScanProfile.values)
          AgentOrb(
            label: p.agent,
            icon: agentStyle[p]!.$1,
            color: agentStyle[p]!.$2,
            selected: p == app.profile,
            onTap: () {
              app.selectProfile(p);
              go(1);
            },
          ),
      ]),
    ]);
  }
}
