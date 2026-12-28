import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../models.dart';
import '../network_scanner.dart';
import '../vuln_intel.dart';
import '../widgets.dart';

/// Red banner telling the user to update services with exploited CVEs.
class VulnAlertBanner extends StatelessWidget {
  const VulnAlertBanner({super.key, required this.text, required this.onClose});
  final String text;
  final VoidCallback onClose;
  @override
  Widget build(BuildContext context) => Card(
    color: Severity.critical.color.withValues(alpha: 0.16),
    shape: RoundedRectangleBorder(
      borderRadius: BorderRadius.circular(12),
      side: BorderSide(color: Severity.critical.color),
    ),
    child: ListTile(
      leading: Icon(Icons.warning_amber_rounded, color: Severity.critical.color, size: 30),
      title: const Text('Update alert', style: TextStyle(fontWeight: FontWeight.w700)),
      subtitle: Text(text),
      trailing: IconButton(tooltip: 'Dismiss alert', icon: const Icon(Icons.close), onPressed: onClose),
    ),
  );
}

/// One detected product version and what the live lookup found.
class VulnReportCard extends StatelessWidget {
  const VulnReportCard(this.report, {super.key});
  final VulnReport report;

  void _copy(BuildContext context, String text, String what) {
    Clipboard.setData(ClipboardData(text: text));
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('$what copied.')));
  }

  @override
  Widget build(BuildContext context) {
    final r = report;
    final theme = Theme.of(context);
    final sev = r.severity;
    return Card(
      child: ExpansionTile(
        leading: CircleAvatar(
          backgroundColor: sev.color.withValues(alpha: 0.18),
          child: Icon(
            r.error != null
                ? Icons.cloud_off
                : r.kevCount > 0
                    ? Icons.local_fire_department
                    : r.totalCves > 0
                        ? Icons.system_update_alt
                        : Icons.verified_outlined,
            color: sev.color,
          ),
        ),
        title: Text('${r.hit.product} ${r.hit.version} · ${r.hit.port}/tcp'),
        subtitle: Text(
          r.error != null
              ? 'Lookup failed: ${r.error}'
              : r.totalCves == 0
                  ? 'No known CVEs in NVD for this version'
                  : '${r.totalCves} CVEs · max CVSS ${r.maxScore.toStringAsFixed(1)}'
                      '${r.kevCount > 0 ? ' · ${r.kevCount} EXPLOITED IN THE WILD' : ''}'
                      '${r.exploitCount > 0 ? ' · ${r.exploitCount} with public exploits' : ''}',
          style: TextStyle(color: r.kevCount > 0 ? sev.color : null),
        ),
        childrenPadding: const EdgeInsets.fromLTRB(16, 0, 16, 12),
        expandedCrossAxisAlignment: CrossAxisAlignment.start,
        children: [
          if (r.error == null && r.totalCves > 0)
            Container(
              width: double.infinity,
              padding: const EdgeInsets.all(10),
              margin: const EdgeInsets.only(bottom: 8),
              decoration: BoxDecoration(
                color: sev.color.withValues(alpha: 0.10),
                borderRadius: BorderRadius.circular(8),
              ),
              child: Text(r.advice, style: const TextStyle(fontWeight: FontWeight.w600)),
            ),
          if (r.cpe.isNotEmpty)
            Text('Matched as cpe:2.3:a:${r.cpe} · checked ${shortTime(r.checkedAt.toLocal())}',
                style: theme.textTheme.bodySmall),
          for (final c in r.cves)
            Padding(
              padding: const EdgeInsets.only(top: 8),
              child: InkWell(
                onTap: () => _copy(context, c.url, '${c.id} link'),
                child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                  Wrap(spacing: 6, runSpacing: 4, crossAxisAlignment: WrapCrossAlignment.center, children: [
                    Text(c.id, style: const TextStyle(fontWeight: FontWeight.w700)),
                    _chip('CVSS ${c.score.toStringAsFixed(1)}', _scoreColor(c.score)),
                    if (c.kev) _chip('Exploited in the wild', Severity.critical.color),
                    if (c.epss != null) _chip('EPSS ${(c.epss! * 100).toStringAsFixed(1)}%', Severity.medium.color),
                    for (final e in c.exploitDbIds) _chip(e, Severity.high.color),
                    if (c.exploitDbIds.isEmpty && c.exploitRefs.isNotEmpty) _chip('Public exploit', Severity.high.color),
                  ]),
                  const SizedBox(height: 2),
                  if (c.versionNote.isNotEmpty)
                    Text('${c.versionNote} · detected ${r.hit.version}',
                        style: theme.textTheme.bodySmall?.copyWith(fontWeight: FontWeight.w700)),
                  Text(c.summary, style: theme.textTheme.bodySmall),
                ]),
              ),
            ),
          if (r.totalCves > r.cves.length)
            Padding(
              padding: const EdgeInsets.only(top: 8),
              child: Text('Showing the ${r.cves.length} most urgent of ${r.totalCves}. Tap a CVE to copy its NVD link.',
                  style: theme.textTheme.bodySmall),
            ),
          const SizedBox(height: 8),
          Text('Sources: NVD (CVEs, exploit references), CISA KEV (exploited in the wild), FIRST EPSS '
              '(exploit probability). Only the product name and version were sent.',
              style: theme.textTheme.bodySmall),
        ],
      ),
    );
  }

  static Color _scoreColor(double s) => s >= 9
      ? Severity.critical.color
      : s >= 7
          ? Severity.high.color
          : s >= 4
              ? Severity.medium.color
              : Severity.low.color;

  static Widget _chip(String text, Color color) => Container(
    padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 1),
    decoration: BoxDecoration(
      color: color.withValues(alpha: 0.15),
      borderRadius: BorderRadius.circular(10),
      border: Border.all(color: color.withValues(alpha: 0.6)),
    ),
    child: Text(text, style: TextStyle(fontSize: 11, color: color, fontWeight: FontWeight.w600)),
  );
}

/// OS guess + UDP results + version checks for one scan.
class ScanExtras extends StatelessWidget {
  const ScanExtras({super.key, required this.record, this.checking = false, this.status = '', this.onRecheck});
  final ScanRecord record;
  final bool checking;
  final String status;
  final VoidCallback? onRecheck;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final udpOpen = record.udp.where((u) => u.status == 'open').toList();
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      if (record.os.isNotEmpty) ...[
        const SectionTitle('OS guess'),
        Card(
          child: ListTile(
            leading: const Icon(Icons.memory),
            title: Text(record.os),
            subtitle: Text('Based on ${record.osBasis}. A guess: no raw-packet fingerprinting without root.'),
          ),
        ),
      ],
      if (record.udp.isNotEmpty) ...[
        SectionTitle('UDP services (${udpOpen.length} open)'),
        for (final u in record.udp) _udpTile(u, theme),
        Text('Silent UDP ports are "open|filtered": without root the phone cannot see ICMP unreachable replies.',
            style: theme.textTheme.bodySmall),
      ],
      SectionTitle('Version check (live)',
          trailing: onRecheck == null
              ? null
              : TextButton.icon(
                  onPressed: checking ? null : onRecheck,
                  icon: const Icon(Icons.refresh, size: 18),
                  label: const Text('Check again'),
                )),
      if (checking)
        Padding(
          padding: const EdgeInsets.only(bottom: 8),
          child: Row(children: [
            const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2)),
            const SizedBox(width: 10),
            Expanded(child: Text(status, style: theme.textTheme.bodySmall)),
          ]),
        )
      else if (status.isNotEmpty)
        Padding(padding: const EdgeInsets.only(bottom: 6), child: Text(status, style: theme.textTheme.bodySmall)),
      if (record.vulns.isEmpty && !checking)
        Card(
          child: ListTile(
            leading: const Icon(Icons.manage_search),
            title: const Text('No product versions checked yet'),
            subtitle: const Text('Versions found in banners and headers are looked up in NVD, CISA KEV and EPSS. '
                'Use an agent with version detection (JARVIS, U, Ultron…).'),
          ),
        ),
      for (final v in record.vulns) VulnReportCard(v),
    ]);
  }

  Widget _udpTile(PortResult u, ThemeData theme) => Card(
    child: ListTile(
      dense: true,
      leading: Icon(u.status == 'open' ? Icons.check_circle_outline : Icons.help_outline,
          color: u.status == 'open' ? const Color(0xff49e7b7) : theme.colorScheme.outline),
      title: Text('${u.port}/udp · ${u.service}'),
      subtitle: Text(u.status == 'open' ? u.evidence : u.status, maxLines: 2, overflow: TextOverflow.ellipsis),
    ),
  );
}
