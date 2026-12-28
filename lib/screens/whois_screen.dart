import 'package:flutter/material.dart';

import '../app_state.dart';
import '../whoisfreaks.dart';
import '../widgets.dart';

/// Standalone WhoisFreaks tool: a Scaffold wrapper around [WhoisFreaksPanel].
class WhoisFreaksPage extends StatelessWidget {
  const WhoisFreaksPage({super.key, required this.app});
  final AppState app;
  @override
  Widget build(BuildContext context) => Scaffold(
        appBar: AppBar(title: const Text('WhoisFreaks lookup')),
        body: WhoisFreaksPanel(app: app),
      );
}

/// Reusable WhoisFreaks body (no Scaffold/AppBar) so it can live on its own
/// tool page and also as a tab inside the Harvester OSINT page. Covers live
/// domain WHOIS, IP WHOIS and reverse WHOIS. The user supplies their own API
/// key (prompted on first use); a hard [WhoisFreaks.dailyLimit] lookups/day
/// budget is enforced on-device.
class WhoisFreaksPanel extends StatefulWidget {
  const WhoisFreaksPanel({super.key, required this.app});
  final AppState app;
  @override
  State<WhoisFreaksPanel> createState() => _WhoisFreaksPanelState();
}

enum _Mode { domain, ip, reverse }

class _WhoisFreaksPanelState extends State<WhoisFreaksPanel> {
  final input = TextEditingController();
  _Mode mode = _Mode.domain;
  ReverseField reverseField = ReverseField.email;

  bool busy = false;
  String? error;
  bool hasKey = false;
  int remaining = WhoisFreaks.dailyLimit;

  WhoisDomain? domainResult;
  IpWhois? ipResult;
  ReverseWhois? reverseResult;

  @override
  void initState() {
    super.initState();
    _refreshStatus();
  }

  Future<void> _refreshStatus() async {
    final k = await WhoisFreaks.hasKey();
    final r = await WhoisFreaks.remainingToday();
    if (mounted) setState(() { hasKey = k; remaining = r; });
  }

  // --------------------------------------------------------------- API key
  Future<bool> _ensureKey() async {
    if (await WhoisFreaks.hasKey()) return true;
    if (!mounted) return false;
    await _editKey(firstRun: true);
    return WhoisFreaks.hasKey();
  }

  Future<void> _editKey({bool firstRun = false}) async {
    final controller = TextEditingController(text: await WhoisFreaks.apiKey() ?? '');
    if (!mounted) return;
    final action = await showDialog<String>(
      context: context,
      builder: (c) => AlertDialog(
        title: Text(firstRun ? 'WhoisFreaks API key' : 'WhoisFreaks API key'),
        content: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.start, children: [
          const Text('Your own key from whoisfreaks.com - the app ships none. '
              'It is stored only on this device and sent only to api.whoisfreaks.com. '
              'This tool is capped at ${WhoisFreaks.dailyLimit} lookups per day to protect your credits.'),
          const SizedBox(height: 6),
          const Text('Get credits & key: billing.whoisfreaks.com/api-solutions/credits',
              style: TextStyle(fontSize: 12, color: Color(0xff8e99ab))),
          const SizedBox(height: 12),
          TextField(
            controller: controller,
            autofocus: true,
            obscureText: true,
            decoration: const InputDecoration(hintText: 'paste API key'),
          ),
        ]),
        actions: [
          TextButton(onPressed: () => Navigator.pop(c, 'cancel'), child: const Text('Cancel')),
          if (controller.text.isNotEmpty)
            TextButton(onPressed: () => Navigator.pop(c, 'delete'), child: const Text('Remove')),
          FilledButton(
            onPressed: () => Navigator.pop(c, controller.text.trim().isEmpty ? 'cancel' : 'save:${controller.text.trim()}'),
            child: const Text('Save'),
          ),
        ],
      ),
    );
    if (action == null || action == 'cancel') return;
    if (action == 'delete') {
      await WhoisFreaks.deleteKey();
      if (mounted) { await _refreshStatus(); _snack('WhoisFreaks key removed.'); }
    } else if (action.startsWith('save:')) {
      await WhoisFreaks.saveKey(action.substring(5));
      if (mounted) { await _refreshStatus(); _snack('WhoisFreaks key saved.'); }
    }
  }

  void _snack(String msg) {
    if (mounted) ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(msg)));
  }

  // ------------------------------------------------------------------ run
  Future<void> run() async {
    FocusScope.of(context).unfocus();
    if (!await _ensureKey()) return;
    if (!mounted) return;
    setState(() {
      busy = true;
      error = null;
      domainResult = null;
      ipResult = null;
      reverseResult = null;
    });
    final label = switch (mode) {
      _Mode.domain => 'WhoisFreaks domain WHOIS',
      _Mode.ip => 'WhoisFreaks IP WHOIS',
      _Mode.reverse => 'WhoisFreaks reverse WHOIS',
    };
    final log = widget.app.logToolRun(label, input.text.trim());
    try {
      switch (mode) {
        case _Mode.domain:
          final r = await WhoisFreaks.liveWhois(input.text);
          if (!mounted) return;
          setState(() => domainResult = r);
          widget.app.finishToolRun(log,
              '${r.domainName} · ${r.registrarName.isEmpty ? 'registrar n/a' : r.registrarName}'
              '${r.daysToExpiry == null ? '' : ' · ${r.daysToExpiry} days to expiry'}',
              details: [
                'Domain: ${r.domainName}',
                'Registered: ${r.registered}',
                'Created: ${r.createDate}   Updated: ${r.updateDate}   Expires: ${r.expiryDate}',
                'Registrar: ${r.registrarName}${r.registrarUrl.isEmpty ? '' : ' (${r.registrarUrl})'}',
                if (r.registrantName.isNotEmpty || r.registrantEmail.isNotEmpty)
                  'Registrant: ${r.registrantName}${r.registrantCompany.isEmpty ? '' : ' / ${r.registrantCompany}'}'
                      '${r.registrantEmail.isEmpty ? '' : ' <${r.registrantEmail}>'}',
                if (r.nameServers.isNotEmpty) 'Name servers: ${r.nameServers.join(', ')}',
                if (r.domainStatus.isNotEmpty) 'Status: ${r.domainStatus.join(', ')}',
              ].join('\n'));
        case _Mode.ip:
          final r = await WhoisFreaks.ipWhois(input.text);
          if (!mounted) return;
          setState(() => ipResult = r);
          widget.app.finishToolRun(log,
              '${r.ip} · ${r.orgName.isEmpty ? 'owner n/a' : r.orgName}'
              '${r.nets.isEmpty ? '' : ' · ${r.nets.first.cidr}'}',
              details: [
                'IP: ${r.ip}',
                'Owner: ${r.orgName}${r.orgCountry.isEmpty ? '' : ' (${r.orgCountry})'}',
                for (final n in r.nets)
                  'Net: ${n.cidr}  ${n.netName}  ${n.organization}  [${n.status}]',
                if (r.abuseEmails.isNotEmpty) 'Abuse: ${r.abuseEmails.join(', ')}',
              ].join('\n'));
        case _Mode.reverse:
          final r = await WhoisFreaks.reverseWhois(field: reverseField, value: input.text);
          if (!mounted) return;
          setState(() => reverseResult = r);
          widget.app.finishToolRun(log,
              '${r.total} domain(s) match ${reverseField.label.toLowerCase()} "${input.text.trim()}"',
              details: [
                '${r.total} total · page ${r.currentPage}/${r.totalPages} (showing ${r.domains.length})',
                '',
                for (final d in r.domains)
                  '${d.domainName}  created ${d.createDate}  expires ${d.expiryDate}',
              ].join('\n'));
      }
      await _refreshStatus();
    } on WhoisFreaksException catch (e) {
      if (mounted) setState(() => error = e.message);
      widget.app.finishToolRun(log, 'Failed: ${e.message}');
      await _refreshStatus();
    } catch (e) {
      if (mounted) setState(() => error = '$e');
      widget.app.finishToolRun(log, 'Failed: $e');
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  @override
  void dispose() {
    input.dispose();
    super.dispose();
  }

  // --------------------------------------------------------------- build
  String get _hint => switch (mode) {
        _Mode.domain => 'example.com',
        _Mode.ip => '8.8.8.8',
        _Mode.reverse => switch (reverseField) {
            ReverseField.email => 'admin@example.com',
            ReverseField.company => 'Example Inc',
            ReverseField.owner => 'John Smith',
            ReverseField.keyword => 'example',
          },
      };

  String get _fieldLabel => switch (mode) {
        _Mode.domain => 'Domain',
        _Mode.ip => 'IP address',
        _Mode.reverse => reverseField.label,
      };

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final outOfBudget = remaining <= 0;
    return ListView(padding: const EdgeInsets.all(16), children: [
        // Mode selector.
        SegmentedButton<_Mode>(
          segments: const [
            ButtonSegment(value: _Mode.domain, icon: Icon(Icons.language), label: Text('Domain')),
            ButtonSegment(value: _Mode.ip, icon: Icon(Icons.router_outlined), label: Text('IP')),
            ButtonSegment(value: _Mode.reverse, icon: Icon(Icons.manage_search), label: Text('Reverse')),
          ],
          selected: {mode},
          onSelectionChanged: busy ? null : (s) => setState(() { mode = s.first; error = null; }),
        ),
        const SizedBox(height: 12),
        if (mode == _Mode.reverse) ...[
          DropdownButtonFormField<ReverseField>(
            initialValue: reverseField,
            decoration: const InputDecoration(labelText: 'Search domains by', isDense: true),
            items: [
              for (final f in ReverseField.values)
                DropdownMenuItem(value: f, child: Text(f.label)),
            ],
            onChanged: busy ? null : (v) => setState(() => reverseField = v ?? ReverseField.email),
          ),
          const SizedBox(height: 8),
        ],
        TextField(
          controller: input,
          enabled: !busy,
          keyboardType: mode == _Mode.ip ? TextInputType.number : TextInputType.text,
          textInputAction: TextInputAction.go,
          onSubmitted: (_) => busy ? null : run(),
          decoration: InputDecoration(labelText: _fieldLabel, hintText: _hint),
        ),
        const SizedBox(height: 12),
        ProgressButton(
          busy: busy,
          onPressed: outOfBudget ? () => _snack('Daily limit reached (${WhoisFreaks.dailyLimit}/day). Resets at midnight.') : run,
          icon: Icons.travel_explore,
          label: outOfBudget ? 'Daily limit reached' : 'Look up  ($remaining/${WhoisFreaks.dailyLimit} today)',
          busyLabel: 'Querying WhoisFreaks…',
        ),
        const SizedBox(height: 6),
        Text(
          'Queries the WhoisFreaks API for live domain registration (registrar, dates, registrant, '
          'name servers), IP ownership (network range, CIDR, organization, abuse contact) and reverse '
          'WHOIS (domains linked to an email, company, registrant or keyword). Authorized recon only.',
          style: theme.textTheme.bodySmall?.copyWith(color: const Color(0xff8e99ab)),
        ),
        const SizedBox(height: 6),
        // API-key tile.
        Card(
          child: ListTile(
            dense: true,
            leading: Icon(hasKey ? Icons.key : Icons.key_off,
                color: hasKey ? const Color(0xff49e7b7) : const Color(0xff8e99ab)),
            title: Text(hasKey ? 'WhoisFreaks: key set' : 'WhoisFreaks API key (required)'),
            subtitle: Text(hasKey
                ? '$remaining of ${WhoisFreaks.dailyLimit} lookups left today · tap to change'
                : 'Tap to add your key · you will also be asked on first lookup'),
            trailing: const Icon(Icons.edit),
            onTap: busy ? null : () => _editKey(),
          ),
        ),
        if (error != null)
          Padding(
            padding: const EdgeInsets.only(top: 12),
            child: Text(error!, style: TextStyle(color: theme.colorScheme.error)),
          ),
        if (domainResult != null) ...[const SizedBox(height: 8), ..._domainView(domainResult!)],
        if (ipResult != null) ...[const SizedBox(height: 8), ..._ipView(ipResult!)],
        if (reverseResult != null) ...[const SizedBox(height: 8), ..._reverseView(reverseResult!)],
      ]);
  }

  // ------------------------------------------------------------ result views
  Widget _row(String k, String v) => Padding(
        padding: const EdgeInsets.symmetric(vertical: 3),
        child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
          SizedBox(width: 108, child: Text(k, style: const TextStyle(color: Color(0xff8e99ab), fontSize: 13))),
          Expanded(child: SelectableText(v.isEmpty ? '—' : v, style: const TextStyle(fontSize: 13))),
        ]),
      );

  Widget _rawTile(String raw) => raw.isEmpty
      ? const SizedBox.shrink()
      : Card(child: ExpansionTile(
          leading: const Icon(Icons.description_outlined),
          title: const Text('Raw WHOIS'),
          childrenPadding: const EdgeInsets.fromLTRB(16, 0, 16, 12),
          children: [
            Align(
              alignment: Alignment.centerLeft,
              child: SelectableText(raw, style: const TextStyle(fontFamily: 'monospace', fontSize: 11.5)),
            ),
          ],
        ));

  List<Widget> _domainView(WhoisDomain r) {
    final exp = r.daysToExpiry;
    final expColor = exp == null
        ? const Color(0xff8e99ab)
        : exp < 0
            ? const Color(0xffff3b5c)
            : exp < 30
                ? const Color(0xffffb631)
                : const Color(0xff49e7b7);
    return [
      Card(child: ListTile(
        leading: const Icon(Icons.language, color: Color(0xff5f9dff)),
        title: SelectableText(r.domainName.isEmpty ? '(unknown)' : r.domainName),
        subtitle: Text(exp == null
            ? 'Registered: ${r.registered}'
            : exp < 0 ? 'Expired ${-exp} days ago' : 'Expires in $exp days'),
        trailing: exp == null ? null : Icon(
            exp < 30 ? Icons.warning_amber : Icons.check_circle, color: expColor),
      )),
      Card(child: Padding(padding: const EdgeInsets.all(14), child: Column(children: [
        _row('Created', r.createDate),
        _row('Updated', r.updateDate),
        _row('Expires', r.expiryDate),
        _row('Registrar', r.registrarName),
        if (r.registrarUrl.isNotEmpty) _row('Registrar URL', r.registrarUrl),
        if (r.registrarEmail.isNotEmpty) _row('Registrar email', r.registrarEmail),
        if (r.registrantName.isNotEmpty) _row('Registrant', r.registrantName),
        if (r.registrantCompany.isNotEmpty) _row('Company', r.registrantCompany),
        if (r.registrantEmail.isNotEmpty) _row('Reg. email', r.registrantEmail),
        if (r.registrantCountry.isNotEmpty) _row('Country', r.registrantCountry),
        _row('DNSSEC', r.secureDns ? 'enabled' : 'not enabled'),
      ]))),
      if (r.nameServers.isNotEmpty)
        Card(child: Padding(padding: const EdgeInsets.all(14), child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text('NAME SERVERS', style: TextStyle(fontSize: 11, fontWeight: FontWeight.w700, color: Color(0xff8e99ab))),
            const SizedBox(height: 4),
            for (final ns in r.nameServers) SelectableText(ns, style: const TextStyle(fontSize: 13)),
          ],
        ))),
      if (r.domainStatus.isNotEmpty)
        Padding(padding: const EdgeInsets.symmetric(vertical: 6), child: Wrap(spacing: 6, runSpacing: 6, children: [
          for (final s in r.domainStatus)
            Chip(label: Text(s, style: const TextStyle(fontSize: 11)), visualDensity: VisualDensity.compact),
        ])),
      _rawTile(r.raw),
    ];
  }

  List<Widget> _ipView(IpWhois r) => [
        Card(child: ListTile(
          leading: const Icon(Icons.router_outlined, color: Color(0xff49e7b7)),
          title: SelectableText(r.ip.isEmpty ? '(unknown)' : r.ip),
          subtitle: Text(r.orgName.isEmpty ? (r.whoisServer.isEmpty ? '' : 'via ${r.whoisServer}') : r.orgName),
        )),
        Card(child: Padding(padding: const EdgeInsets.all(14), child: Column(children: [
          _row('Owner', r.orgName),
          if (r.orgCity.isNotEmpty) _row('City', r.orgCity),
          if (r.orgCountry.isNotEmpty) _row('Country', r.orgCountry),
          if (r.whoisServer.isNotEmpty) _row('WHOIS server', r.whoisServer),
          if (r.abuseEmails.isNotEmpty) _row('Abuse email', r.abuseEmails.join(', ')),
          if (r.abusePhones.isNotEmpty) _row('Abuse phone', r.abusePhones.join(', ')),
        ]))),
        if (r.nets.isNotEmpty) ...[
          const Padding(padding: EdgeInsets.only(top: 6, bottom: 2, left: 4),
              child: Text('NETWORK RANGES', style: TextStyle(fontSize: 11, fontWeight: FontWeight.w700, color: Color(0xff8e99ab)))),
          for (final n in r.nets)
            Card(child: ListTile(
              dense: true,
              leading: const Icon(Icons.lan_outlined, size: 20),
              title: SelectableText(n.cidr.isEmpty ? '${n.startIp} – ${n.endIp}' : n.cidr),
              subtitle: Text([
                if (n.netName.isNotEmpty) n.netName,
                if (n.organization.isNotEmpty) n.organization,
                if (n.status.isNotEmpty) n.status,
              ].join(' · ')),
            )),
        ],
        _rawTile(r.raw),
      ];

  List<Widget> _reverseView(ReverseWhois r) => [
        Card(
          color: const Color(0x335f9dff),
          child: ListTile(
            leading: const Icon(Icons.manage_search, color: Color(0xff5f9dff)),
            title: Text('${r.total} domain(s) matched'),
            subtitle: Text('Page ${r.currentPage} of ${r.totalPages} · showing ${r.domains.length}'
                '${r.totalPages > 1 ? ' (first page only)' : ''}'),
          ),
        ),
        for (final d in r.domains)
          Card(child: ListTile(
            dense: true,
            leading: const Icon(Icons.public, size: 20),
            title: SelectableText(d.domainName),
            subtitle: Text([
              if (d.createDate.isNotEmpty) 'created ${d.createDate}',
              if (d.expiryDate.isNotEmpty) 'expires ${d.expiryDate}',
              if (d.registrantCompany.isNotEmpty) d.registrantCompany
              else if (d.registrantName.isNotEmpty) d.registrantName,
            ].join(' · ')),
          )),
      ];
}
