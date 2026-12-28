import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../app_state.dart';
import '../network_scanner.dart';
import '../rules.dart';
import '../widgets.dart';
import 'history_screen.dart';
import 'vuln_widgets.dart';

class ScanScreen extends StatefulWidget {
  const ScanScreen({super.key, required this.app});
  final AppState app;
  @override
  State<ScanScreen> createState() => _ScanScreenState();
}

class _ScanScreenState extends State<ScanScreen> {
  bool showClosed = false;
  AppState get app => widget.app;

  void message(String text) =>
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(text)));

  Future<void> run() async {
    FocusScope.of(context).unfocus();
    final error = await app.startScan();
    if (error != null && mounted) message(error);
    if (mounted && app.lastNewFindings > 0) {
      message('${app.lastNewFindings} findings added to the Findings tab.');
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final opened = [...app.openResults]..sort((a, b) => a.port.compareTo(b.port));
    final otherCount = app.scanResults.length - app.openResults.length;
    // Only materialize the (possibly 65k-long) closed list when it is shown.
    final others = showClosed && !app.scanning
        ? (app.scanResults.where((r) => r.status != 'open').toList()
          ..sort((a, b) => a.port.compareTo(b.port)))
        : const <PortResult>[];
    final style = agentStyle[app.profile]!;
    final live = app.risk.score(app.targetController.text.trim(), opened);
    return ListView(padding: const EdgeInsets.fromLTRB(16, 8, 16, 24), children: [
      const SectionTitle('01 · Target'),
      TextField(
        controller: app.targetController,
        enabled: !app.scanning,
        keyboardType: TextInputType.url,
        decoration: InputDecoration(
          labelText: 'Target IPv4 or hostname',
          hintText: '192.168.1.10 or scanme.example.com',
          prefixIcon: const Icon(Icons.gps_fixed),
          suffixIcon: app.history.isEmpty
              ? null
              : PopupMenuButton<String>(
                  tooltip: 'Recent targets',
                  icon: const Icon(Icons.history),
                  onSelected: (v) => app.targetController.text = v,
                  itemBuilder: (_) => [
                    for (final t in {for (final h in app.history) h.target}.take(8))
                      PopupMenuItem(value: t, child: Text(t)),
                  ],
                ),
        ),
      ),
      const SectionTitle('02 · Agent'),
      SizedBox(
        // Grows with the system font size so orb labels never overflow.
        height: 84 + MediaQuery.textScalerOf(context).scale(22),
        child: ListView(scrollDirection: Axis.horizontal, children: [
          for (final p in ScanProfile.values)
            AgentOrb(
              label: p.agent,
              icon: agentStyle[p]!.$1,
              color: agentStyle[p]!.$2,
              selected: p == app.profile,
              onTap: () => app.scanning
                  ? message('Stop the running scan before switching agents.')
                  : app.selectProfile(p),
            ),
        ]),
      ),
      Card(
        child: ListTile(
          leading: Icon(style.$1, color: style.$2),
          title: Text('${app.profile.agent} - ${app.profile.title}'),
          subtitle: Text(app.profile.description),
        ),
      ),
      const SizedBox(height: 8),
      TextField(
        controller: app.portsController,
        enabled: !app.scanning,
        decoration: const InputDecoration(
          labelText: 'Custom ports (optional, any agent)',
          hintText: '22,80,443,8000-8010',
          helperText: 'Empty = the agent\'s ports from the rules · ranges up to 1-65535 allowed',
        ),
      ),
      const SizedBox(height: 6),
      Wrap(spacing: 8, children: [
        ActionChip(
            label: const Text('All rule ports'),
            onPressed: app.scanning
                ? null
                : () => app.portsController.text = app.rules.resolvePorts('tag:catalog').join(',')),
        ActionChip(
            label: const Text('All 1-65535'),
            onPressed: app.scanning ? null : () => app.portsController.text = '1-65535'),
        ActionChip(
            label: const Text('1-1024'),
            onPressed: app.scanning ? null : () => app.portsController.text = '1-1024'),
        ActionChip(
            label: const Text('Web (tag)'),
            onPressed: app.scanning
                ? null
                : () => app.portsController.text = app.rules.resolvePorts('tag:web').join(',')),
        ActionChip(
            label: const Text('Defaults'),
            onPressed: app.scanning ? null : app.portsController.clear),
      ]),
      const SectionTitle('03 · Speed'),
      SegmentedButton<ScanSpeed>(
        segments: [
          for (final s in ScanSpeed.values)
            ButtonSegment(value: s, label: Text(s.label)),
        ],
        selected: {app.speed},
        onSelectionChanged: app.scanning ? null : (s) => app.setSpeed(s.first),
      ),
      Padding(
        padding: const EdgeInsets.only(top: 4),
        child: Text('${app.speed.concurrency} parallel connections · timeout learned live from responses '
            '(max ${app.speed.timeoutMs} ms) · timed-out ports retried',
            style: theme.textTheme.bodySmall),
      ),
      if (app.agentProbes.contains('udp')) SwitchListTile(
        contentPadding: EdgeInsets.zero,
        value: app.includeUdp,
        onChanged: app.scanning ? null : app.setIncludeUdp,
        title: const Text('UDP probes'),
        subtitle: Text(app.rules.udpProbes.map((u) => '${u.port} ${u.name}').join(' · ')),
      ),
      if (app.agentProbes.contains('detect')) SwitchListTile(
        contentPadding: EdgeInsets.zero,
        value: app.checkVulns,
        onChanged: app.scanning ? null : app.setCheckVulns,
        title: const Text('Check detected versions for known exploits'),
        subtitle: const Text('Live lookup in NVD, CISA KEV (exploited in the wild) and FIRST EPSS. '
            'Only product names and versions are sent.'),
      ),
      if (app.agentProbes.contains('scripts') && app.agentScriptsByCategory.isNotEmpty) ...[
        Padding(
          padding: const EdgeInsets.only(top: 8, bottom: 2),
          child: Text('Scripts to run', style: theme.textTheme.titleSmall),
        ),
        for (final category in ScriptRule.categories)
          if (app.agentScriptsByCategory[category]?.isNotEmpty ?? false)
            SwitchListTile(
              contentPadding: EdgeInsets.zero,
              value: app.isScriptCategoryOn(category),
              onChanged: app.scanning
                  ? null
                  : (v) async {
                      if (v && category == 'offensive') {
                        final ok = await showDialog<bool>(
                          context: context,
                          builder: (c) => AlertDialog(
                            title: const Text('Enable offensive scripts?'),
                            content: const Text(
                                'Offensive scripts actively probe the target: they try documented default '
                                'logins and test for an open mail relay. They do not exploit or disrupt the '
                                'service, but run them only on systems you are authorized to test. You are '
                                'responsible for how you use them.'),
                            actions: [
                              TextButton(onPressed: () => Navigator.pop(c, false), child: const Text('Cancel')),
                              FilledButton(onPressed: () => Navigator.pop(c, true), child: const Text('Enable')),
                            ],
                          ),
                        );
                        if (ok != true) return;
                      }
                      app.setScriptCategory(category, v);
                    },
              title: Text(ScriptRule.categoryLabel(category)),
              subtitle: Text(app.agentScriptsByCategory[category]!.map((s) => s.id).join(' · ')),
            ),
      ],
      CheckboxListTile(
        contentPadding: EdgeInsets.zero,
        value: app.authorized,
        onChanged: app.scanning ? null : (v) => app.setAuthorized(v ?? false),
        title: const Text('I own this target or am authorized to scan it'),
      ),
      ProgressButton(
        busy: app.scanning,
        onPressed: run,
        icon: Icons.play_arrow_rounded,
        label: 'Run ${app.profile.agent} scan',
        busyLabel: app.cancelScan ? 'Stopping…' : '${app.completed}/${app.total}',
        progress: app.total == 0 ? null : app.completed / app.total,
        onStop: app.cancelScan ? null : app.stopScan,
        color: agentStyle[app.profile]?.$2,
      ),
      if (app.vulnAlert != null) VulnAlertBanner(text: app.vulnAlert!, onClose: app.dismissVulnAlert),
      const SectionTitle('04 · Live console'),
      if (app.scanning || app.total > 0) ...[
        // The Scan button itself now shows the fill + count, so no separate bar.
        Text(app.scanStatus, style: theme.textTheme.bodySmall),
        if (app.scanning && app.scanRate.isNotEmpty)
          Text(app.scanRate, style: theme.textTheme.bodySmall),
        const SizedBox(height: 8),
      ],
      ConsoleView(app.console),
      SectionTitle('05 · Open ports (${opened.length})',
          trailing: opened.isEmpty
              ? null
              : Chip(
                  avatar: Icon(Icons.shield, size: 16, color: riskColor(app.rules, live)),
                  label: Text('Risk $live · ${app.rules.grade(live)}'),
                )),
      if (!app.scanning && opened.isEmpty && app.completed > 0)
        const Card(child: ListTile(title: Text('No open TCP ports detected in the tested range'))),
      for (final r in opened)
        Card(
          child: ExpansionTile(
            leading: CircleAvatar(
              radius: 16,
              backgroundColor: app.risk.severityFor(r.port).color.withValues(alpha: 0.2),
              child: Icon(Icons.lock_open, size: 16, color: app.risk.severityFor(r.port).color),
            ),
            title: Text('${r.port}/tcp · ${r.service}'),
            subtitle: Text([
              '${r.latencyMs} ms',
              app.risk.severityFor(r.port).label,
              if (r.version.isNotEmpty)
                r.version
              else if (!app.scanning && app.agentProbes.contains('detect'))
                'version not disclosed',
            ].join(' · '), maxLines: 2, overflow: TextOverflow.ellipsis),
            childrenPadding: const EdgeInsets.fromLTRB(16, 0, 16, 12),
            expandedCrossAxisAlignment: CrossAxisAlignment.start,
            children: [
              if (app.rules.service(r.port) case final risk? when risk.raisesFinding) ...[
                Text(risk.why),
                const SizedBox(height: 4),
                Text('Fix: ${risk.fix}', style: theme.textTheme.bodySmall),
              ],
              if (r.evidence.isNotEmpty) ...[
                const SizedBox(height: 6),
                SelectableText('Evidence: ${r.evidence}',
                    style: const TextStyle(fontFamily: 'monospace', fontSize: 12)),
              ],
            ],
          ),
        ),
      if (otherCount > 0 && !app.scanning)
        SwitchListTile(
          contentPadding: EdgeInsets.zero,
          value: showClosed,
          onChanged: (v) => setState(() => showClosed = v),
          title: Text('Show $otherCount closed / filtered ports'),
        ),
      if (showClosed && others.length > 400)
        Text('Showing the first 400 of ${others.length}.', style: theme.textTheme.bodySmall),
      if (showClosed)
        Wrap(spacing: 6, runSpacing: 6, children: [
          for (final r in others.take(400))
            Tooltip(
              message: '${r.service} · ${r.status}',
              child: Chip(
                visualDensity: VisualDensity.compact,
                label: Text('${r.port}', style: const TextStyle(fontSize: 11)),
                backgroundColor: r.status == 'closed' ? null : const Color(0xff2a1d24),
              ),
            ),
        ]),
      if (app.lastRecord != null && !app.scanning)
        ScanExtras(
          record: app.lastRecord!,
          checking: app.vulnChecking,
          status: app.vulnStatus,
          onRecheck: () => app.checkVersions(app.lastRecord!),
        ),
      if (app.lastRecord != null && !app.scanning) ...[
        const SizedBox(height: 12),
        Wrap(spacing: 8, children: [
          FilledButton.tonalIcon(
            onPressed: () => Navigator.of(context).push(MaterialPageRoute(
                builder: (_) => ScanDetailScreen(app: app, record: app.lastRecord!))),
            icon: const Icon(Icons.assessment_outlined),
            label: const Text('Full report'),
          ),
          OutlinedButton.icon(
            onPressed: () async {
              await Clipboard.setData(ClipboardData(text: app.reportFor(app.lastRecord!)));
              if (context.mounted) message('Report copied.');
            },
            icon: const Icon(Icons.copy_all_outlined),
            label: const Text('Copy report'),
          ),
        ]),
      ],
      const SizedBox(height: 16),
      Text(
        'TCP-connect scan with read-only checks. Versions are what each service reports about itself. '
        'Scan only systems you are authorized to test.',
        style: theme.textTheme.bodySmall,
      ),
    ]);
  }
}
