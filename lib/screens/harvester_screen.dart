import 'package:flutter/material.dart';

import '../app_state.dart';
import '../harvester.dart';
import '../models.dart';
import '../pentest_tools.dart' show DnsRecord;
import '../widgets.dart';
import 'whois_screen.dart';

/// theHarvester-style OSINT workspace for one authorized domain:
///  • Emails  — crawl the target site + mail infra (MX / SPF / DMARC)
///  • Dig     — dig(1)-style DNS queries (all record types + -x / @ / +trace)
///  • WHOIS   — full WhoisFreaks panel (domain / IP / reverse)
class HarvesterScreen extends StatelessWidget {
  const HarvesterScreen({super.key, required this.app});
  final AppState app;

  @override
  Widget build(BuildContext context) => DefaultTabController(
        length: 3,
        child: Scaffold(
          appBar: AppBar(
            title: const Text('Harvester (OSINT)'),
            bottom: const TabBar(tabs: [
              Tab(icon: Icon(Icons.alternate_email), text: 'Emails'),
              Tab(icon: Icon(Icons.dns), text: 'Dig'),
              Tab(icon: Icon(Icons.travel_explore), text: 'WHOIS'),
            ]),
          ),
          body: TabBarView(children: [
            _EmailTab(app: app),
            _DigTab(app: app),
            WhoisFreaksPanel(app: app),
          ]),
        ),
      );
}

// ===========================================================================
// Emails tab
// ===========================================================================
class _EmailTab extends StatefulWidget {
  const _EmailTab({required this.app});
  final AppState app;
  @override
  State<_EmailTab> createState() => _EmailTabState();
}

class _EmailTabState extends State<_EmailTab> with AutomaticKeepAliveClientMixin {
  final domain = TextEditingController();
  EmailHarvestResult? result;
  String? error;
  bool busy = false;
  bool cancel = false;
  int pages = 0, found = 0;

  @override
  bool get wantKeepAlive => true;

  Future<void> run() async {
    FocusScope.of(context).unfocus();
    final d = domain.text.trim();
    if (d.isEmpty) { setState(() => error = 'Enter a domain like example.com'); return; }
    setState(() { busy = true; cancel = false; error = null; result = null; pages = 0; found = 0; });
    final log = widget.app.logToolRun('Harvester e-mail crawl', d);
    try {
      final r = await EmailHarvest.run(
        d,
        onProgress: (p, f) { if (mounted) setState(() { pages = p; found = f; }); },
        isCancelled: () => cancel,
      );
      if (!mounted) return;
      setState(() => result = r);
      widget.app.finishToolRun(log,
          '${r.total} e-mail(s) · ${r.pagesCrawled} page(s)'
          '${r.pattern.isEmpty ? '' : ' · pattern ${r.pattern.split('  ').first}'}',
          details: [
            '${r.total} e-mail(s) across ${r.pagesCrawled} page(s)',
            if (r.pattern.isNotEmpty) 'Pattern: ${r.pattern}',
            if (r.mx.isNotEmpty) 'MX: ${r.mx.join(', ')}',
            if (r.spf.isNotEmpty) 'SPF: ${r.spf}',
            if (r.dmarc.isNotEmpty) 'DMARC: ${r.dmarc}',
            '',
            'On-domain:',
            for (final e in r.onDomain) '  ${e.address}',
            if (r.offDomain.isNotEmpty) 'Other:',
            for (final e in r.offDomain) '  ${e.address}',
          ].join('\n'));
    } catch (e) {
      if (mounted) setState(() => error = '$e');
      widget.app.finishToolRun(log, 'Failed: $e');
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  @override
  void dispose() { domain.dispose(); super.dispose(); }

  Widget _emailCard(HarvestedEmail e) => Card(child: ListTile(
        dense: true,
        leading: const Icon(Icons.alternate_email, size: 20, color: Color(0xff49e7b7)),
        title: SelectableText(e.address),
        subtitle: Text('seen on ${e.sources.length} page(s)', style: const TextStyle(fontSize: 11)),
      ));

  @override
  Widget build(BuildContext context) {
    super.build(context);
    final theme = Theme.of(context);
    final r = result;
    return ListView(padding: const EdgeInsets.all(16), children: [
      TextField(
        controller: domain,
        enabled: !busy,
        keyboardType: TextInputType.url,
        textInputAction: TextInputAction.go,
        onSubmitted: (_) => busy ? null : run(),
        decoration: const InputDecoration(labelText: 'Domain', hintText: 'example.com'),
      ),
      const SizedBox(height: 12),
      ProgressButton(
        busy: busy,
        onPressed: run,
        icon: Icons.travel_explore,
        label: 'Harvest e-mails',
        busyLabel: 'Crawling… $pages page(s) · $found found — tap to stop',
        onStop: () => setState(() => cancel = true),
      ),
      const SizedBox(height: 6),
      Text(
        'Crawls the target domain\'s OWN website (same-domain links only, bounded) and extracts e-mail '
        'addresses from page text and mailto: links, then infers the corporate address pattern. Also reads '
        'the domain\'s mail infrastructure (MX, SPF, DMARC). No search-engine scraping. Authorized targets only.',
        style: theme.textTheme.bodySmall?.copyWith(color: const Color(0xff8e99ab)),
      ),
      if (error != null)
        Padding(padding: const EdgeInsets.only(top: 12),
            child: Text(error!, style: TextStyle(color: theme.colorScheme.error))),
      if (r != null) ...[
        const SizedBox(height: 14),
        Card(
          color: const Color(0x3349e7b7),
          child: ListTile(
            leading: const Icon(Icons.mark_email_read_outlined, color: Color(0xff49e7b7)),
            title: Text('${r.total} e-mail(s) harvested'),
            subtitle: Text('${r.onDomain.length} on-domain · ${r.offDomain.length} other · ${r.pagesCrawled} page(s) crawled'),
          ),
        ),
        if (r.pattern.isNotEmpty)
          Card(child: ListTile(
            dense: true,
            leading: const Icon(Icons.pattern, color: Color(0xffbea3ff)),
            title: const Text('Likely address pattern'),
            subtitle: SelectableText(r.pattern),
          )),
        // Mail infrastructure.
        if (r.mx.isNotEmpty || r.spf.isNotEmpty || r.dmarc.isNotEmpty)
          Card(child: Padding(padding: const EdgeInsets.all(14), child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Text('MAIL INFRASTRUCTURE', style: TextStyle(fontSize: 11, fontWeight: FontWeight.w700, color: Color(0xff8e99ab))),
              const SizedBox(height: 6),
              if (r.mx.isNotEmpty) ...[
                for (final mx in r.mx) SelectableText('MX  $mx', style: const TextStyle(fontSize: 12.5)),
              ],
              if (r.spf.isNotEmpty) Padding(padding: const EdgeInsets.only(top: 4),
                  child: SelectableText('SPF  ${r.spf}', style: const TextStyle(fontSize: 12))),
              if (r.dmarc.isNotEmpty) Padding(padding: const EdgeInsets.only(top: 4),
                  child: SelectableText('DMARC  ${r.dmarc}', style: const TextStyle(fontSize: 12))),
              if (r.dmarc.isEmpty) const Padding(padding: EdgeInsets.only(top: 4),
                  child: Text('DMARC  not published', style: TextStyle(fontSize: 12, color: Color(0xffffb631)))),
            ],
          ))),
        if (r.onDomain.isNotEmpty) ...[
          const Padding(padding: EdgeInsets.only(top: 10, bottom: 2, left: 4),
              child: Text('ON-DOMAIN E-MAILS', style: TextStyle(fontSize: 11, fontWeight: FontWeight.w700, color: Color(0xff8e99ab)))),
          for (final e in r.onDomain) _emailCard(e),
        ],
        if (r.offDomain.isNotEmpty) ...[
          const Padding(padding: EdgeInsets.only(top: 10, bottom: 2, left: 4),
              child: Text('OTHER E-MAILS SEEN', style: TextStyle(fontSize: 11, fontWeight: FontWeight.w700, color: Color(0xff8e99ab)))),
          for (final e in r.offDomain) _emailCard(e),
        ],
        if (r.note.isNotEmpty)
          Padding(padding: const EdgeInsets.only(top: 10),
              child: Text(r.note, style: theme.textTheme.bodySmall?.copyWith(color: const Color(0xff8e99ab)))),
      ],
    ]);
  }
}

// ===========================================================================
// Dig tab
// ===========================================================================
class _DigTab extends StatefulWidget {
  const _DigTab({required this.app});
  final AppState app;
  @override
  State<_DigTab> createState() => _DigTabState();
}

class _DigTabState extends State<_DigTab> with AutomaticKeepAliveClientMixin {
  final target = TextEditingController();
  final resolver = TextEditingController(text: '1.1.1.1');
  final axfrServer = TextEditingController();
  DigType type = DigType.a;
  bool reverse = false;
  bool trace = false;
  bool shortOut = false;
  DigResult? result;
  bool busy = false;

  @override
  bool get wantKeepAlive => true;

  Future<void> run() async {
    FocusScope.of(context).unfocus();
    final t = target.text.trim();
    if (t.isEmpty) { setState(() => result = DigResult(command: 'dig', records: const [], ms: 0, note: 'Enter a domain or IP.', trace: const [])); return; }
    setState(() { busy = true; result = null; });
    final res = resolver.text.trim().isEmpty ? '1.1.1.1' : resolver.text.trim();
    final log = widget.app.logToolRun('Harvester dig', '${reverse ? '-x ' : ''}$t ${type.code}');
    try {
      final r = await Dig.run(t, type: type, resolver: res, reverse: reverse, trace: trace, axfrServer: axfrServer.text);
      if (!mounted) return;
      setState(() => result = r);
      // A successful AXFR is a High-severity finding — record it.
      if (r.axfrVulnerableNs != null) {
        widget.app.mergeFindings([
          Finding(
            id: 'axfr:$t',
            title: 'DNS zone transfer (AXFR) allowed on $t',
            severity: Severity.high,
            fix: 'Restrict zone transfers to authorised secondary name servers only.',
            detail: '${r.axfrVulnerableNs} returned ${r.records.length} records for a full AXFR request, '
                'exposing the entire DNS zone.',
            source: r.axfrVulnerableNs!,
          ),
        ]);
        await widget.app.saveFindings();
        widget.app.refresh();
      }
      widget.app.finishToolRun(log, '${r.records.length} record(s)${r.note.isEmpty ? '' : ' · ${r.note}'}',
          details: [
            r.command,
            if (r.trace.isNotEmpty) ...['', ...r.trace, ''],
            for (final rec in r.records) '${rec.type}\t${rec.name}\t${rec.value}',
            if (r.records.isEmpty && r.note.isNotEmpty) r.note,
          ].join('\n'));
    } catch (e) {
      if (mounted) setState(() => result = DigResult(command: 'dig', records: const [], ms: 0, note: '$e', trace: const []));
      widget.app.finishToolRun(log, 'Failed: $e');
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  @override
  void dispose() { target.dispose(); resolver.dispose(); axfrServer.dispose(); super.dispose(); }

  @override
  Widget build(BuildContext context) {
    super.build(context);
    final theme = Theme.of(context);
    final r = result;
    return ListView(padding: const EdgeInsets.all(16), children: [
      TextField(
        controller: target,
        enabled: !busy,
        keyboardType: TextInputType.url,
        textInputAction: TextInputAction.go,
        onSubmitted: (_) => busy ? null : run(),
        decoration: InputDecoration(
          labelText: reverse ? 'IP address (reverse -x)' : 'Domain or host',
          hintText: reverse ? '8.8.8.8' : 'example.com',
        ),
      ),
      const SizedBox(height: 8),
      DropdownButtonFormField<DigType>(
        initialValue: type,
        decoration: const InputDecoration(labelText: 'Record type', isDense: true),
        items: [
          for (final t in DigType.values)
            DropdownMenuItem(value: t, child: Text('${t.code} — ${t.desc}', overflow: TextOverflow.ellipsis)),
        ],
        onChanged: busy ? null : (v) => setState(() {
          type = v ?? DigType.a;
          if (type == DigType.axfr) { reverse = false; trace = false; }
        }),
      ),
      const SizedBox(height: 4),
      // Live description of the selected type.
      Padding(padding: const EdgeInsets.only(left: 4, bottom: 4),
          child: Text(reverse ? 'Reverse PTR lookup (dig -x): IP → host name.' : type.desc,
              style: theme.textTheme.bodySmall?.copyWith(color: const Color(0xff8e99ab)))),
      TextField(
        controller: resolver,
        enabled: !busy && !trace,
        keyboardType: TextInputType.number,
        decoration: InputDecoration(
          labelText: trace ? 'Resolver (ignored for +trace)' : 'Resolver  (dig @server)',
          hintText: '1.1.1.1',
          prefixText: '@',
        ),
      ),
      const SizedBox(height: 4),
      if (type == DigType.axfr) ...[
        TextField(
          controller: axfrServer,
          enabled: !busy,
          keyboardType: TextInputType.text,
          decoration: const InputDecoration(
            labelText: 'AXFR server (@)  — blank = try all NS',
            hintText: 'name server hostname or IP',
            prefixText: '@',
          ),
        ),
        const Padding(padding: EdgeInsets.only(left: 4, top: 4, bottom: 4),
            child: Text(
              'Leave blank to auto-discover the zone\'s name servers (via the resolver above) and try each. '
              'Or set a specific authoritative name server — its hostname or IP — to transfer straight from it, '
              'the dig axfr @server domain form. Use an IP when the server\'s name is not publicly resolvable.',
              style: TextStyle(fontSize: 11, color: Color(0xff8e99ab)))),
      ],
      _toggle('Reverse lookup  (-x)', 'Treat the input as an IP and resolve its PTR host name.', reverse,
          (busy || type == DigType.axfr) ? null : (v) => setState(() => reverse = v)),
      _toggle('Trace delegation  (+trace)', 'Resolve iteratively from the root servers, showing each referral hop.', trace,
          (busy || type == DigType.axfr) ? null : (v) => setState(() => trace = v)),
      _toggle('Short output  (+short)', 'Show only the record values, like dig +short.', shortOut,
          busy ? null : (v) => setState(() => shortOut = v)),
      const SizedBox(height: 10),
      ProgressButton(
        busy: busy,
        onPressed: run,
        icon: Icons.dns,
        label: 'Run dig',
        busyLabel: 'Querying…',
      ),
      const SizedBox(height: 6),
      Text(
        'A dig(1)-style resolver. Pick a record type, optionally a specific name server (@), a reverse '
        '(-x) PTR lookup, or a full +trace from the roots. Equivalent command is shown with each result. '
        'Authorized targets only.',
        style: theme.textTheme.bodySmall?.copyWith(color: const Color(0xff8e99ab)),
      ),
      if (r != null) ...[
        const SizedBox(height: 14),
        // Command line, dig-style.
        Container(
          width: double.infinity,
          padding: const EdgeInsets.all(10),
          decoration: BoxDecoration(color: const Color(0x14ffffff), borderRadius: BorderRadius.circular(6)),
          child: SelectableText('\$ ${r.command}',
              style: const TextStyle(fontFamily: 'monospace', fontSize: 12.5, color: Color(0xffd7e0ee))),
        ),
        if (r.axfrVulnerableNs != null) ...[
          const SizedBox(height: 8),
          Card(
            color: const Color(0x33ff3b5c),
            child: ListTile(
              leading: const Icon(Icons.gpp_bad, color: Color(0xffff3b5c)),
              title: Text('Zone transfer allowed on ${r.axfrVulnerableNs}'),
              subtitle: Text('${r.records.length} records exposed · saved as a High finding'),
            ),
          ),
        ],
        if (r.trace.isNotEmpty) ...[
          const SizedBox(height: 8),
          Text(type == DigType.axfr ? 'ZONE TRANSFER (per name server)' : 'TRACE',
              style: const TextStyle(fontSize: 11, fontWeight: FontWeight.w700, color: Color(0xff8e99ab))),
          for (final h in r.trace)
            Padding(padding: const EdgeInsets.only(top: 2),
                child: SelectableText(h, style: const TextStyle(fontFamily: 'monospace', fontSize: 11.5, color: Color(0xff8e99ab)))),
        ],
        const SizedBox(height: 8),
        if (r.records.isEmpty)
          Text(r.note.isEmpty ? 'No records.' : r.note,
              style: theme.textTheme.bodyMedium?.copyWith(color: const Color(0xffffb631)))
        else ...[
          Text('ANSWER (${r.records.length}) · ${r.ms} ms',
              style: const TextStyle(fontSize: 11, fontWeight: FontWeight.w700, color: Color(0xff8e99ab))),
          const SizedBox(height: 4),
          if (shortOut)
            Container(
              width: double.infinity,
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(color: const Color(0x14ffffff), borderRadius: BorderRadius.circular(6)),
              child: SelectableText(r.records.map((e) => e.value).join('\n'),
                  style: const TextStyle(fontFamily: 'monospace', fontSize: 12.5)),
            )
          else
            for (final rec in r.records) _recordCard(rec),
          if (r.note.isNotEmpty)
            Padding(padding: const EdgeInsets.only(top: 8),
                child: Text(r.note, style: theme.textTheme.bodySmall?.copyWith(color: const Color(0xff8e99ab)))),
        ],
      ],
    ]);
  }

  Widget _toggle(String title, String sub, bool value, void Function(bool)? onChanged) => Padding(
        padding: const EdgeInsets.symmetric(vertical: 2),
        child: Row(children: [
          Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Text(title, style: const TextStyle(fontSize: 13)),
            Text(sub, style: const TextStyle(fontSize: 11, color: Color(0xff8e99ab))),
          ])),
          Switch(value: value, onChanged: onChanged),
        ]),
      );

  Color _chip(String t) => switch (t) {
        'A' || 'AAAA' => const Color(0xff49e7b7),
        'MX' => const Color(0xff5f9dff),
        'NS' => const Color(0xffbea3ff),
        'TXT' => const Color(0xffffb631),
        'SOA' => const Color(0xffff8b41),
        'CNAME' => const Color(0xff5f9dff),
        'PTR' => const Color(0xffbea3ff),
        _ => const Color(0xff8e99ab),
      };

  Widget _recordCard(DnsRecord rec) => Card(child: ListTile(
        dense: true,
        leading: Chip(
          label: Text(rec.type, style: const TextStyle(fontSize: 11)),
          backgroundColor: _chip(rec.type).withValues(alpha: 0.2),
          visualDensity: VisualDensity.compact,
        ),
        title: SelectableText(rec.value),
        subtitle: Text(rec.name, style: const TextStyle(fontSize: 11)),
      ));
}
