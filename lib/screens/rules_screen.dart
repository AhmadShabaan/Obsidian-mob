import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../app_state.dart';
import '../models.dart';
import '../network_scanner.dart';
import '../rules.dart';
import '../widgets.dart';

/// Editor for every detection rule the app uses. Changes are validated by
/// re-parsing the whole rule set before they are saved.
class RulesScreen extends StatefulWidget {
  const RulesScreen({super.key, required this.app});
  final AppState app;
  @override
  State<RulesScreen> createState() => _RulesScreenState();
}

class _RulesScreenState extends State<RulesScreen> {
  AppState get app => widget.app;
  String query = '';

  void message(String t) => ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(t)));

  /// Works on a copy, validates, and only then replaces the active rules.
  Future<bool> commit(void Function(RuleSet copy) change) async {
    try {
      final copy = RuleSet.decode(app.rules.encode());
      change(copy);
      await app.applyRules(copy);
      return true;
    } on FormatException catch (e) {
      message('Not saved: ${e.message}');
      return false;
    }
  }

  Future<void> rawEditor() async {
    final saved = await Navigator.of(context).push<bool>(MaterialPageRoute(
      builder: (_) => _RawRulesEditor(app: app),
    ));
    if (saved == true) message('Rules saved.');
  }

  Future<void> reset() async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (c) => AlertDialog(
        title: const Text('Reset rules to defaults?'),
        content: const Text('Your edited rules will be replaced. Findings and history are kept.'),
        actions: [
          TextButton(onPressed: () => Navigator.pop(c, false), child: const Text('Cancel')),
          FilledButton(onPressed: () => Navigator.pop(c, true), child: const Text('Reset')),
        ],
      ),
    );
    if (ok == true) {
      await app.resetRules();
      message('Default rules restored.');
    }
  }

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: app,
    builder: (context, _) => DefaultTabController(
      length: 4,
      child: Scaffold(
        appBar: AppBar(
          title: const Text('Detection rules'),
          actions: [
            PopupMenuButton<String>(
              onSelected: (v) async {
                switch (v) {
                  case 'json':
                    await rawEditor();
                  case 'copy':
                    await Clipboard.setData(ClipboardData(text: app.rules.encode()));
                    message('Rules JSON copied.');
                  case 'reset':
                    await reset();
                }
              },
              itemBuilder: (_) => const [
                PopupMenuItem(value: 'json', child: Text('Edit / import JSON')),
                PopupMenuItem(value: 'copy', child: Text('Export (copy JSON)')),
                PopupMenuItem(value: 'reset', child: Text('Reset to defaults')),
              ],
            ),
          ],
          bottom: const TabBar(isScrollable: true, tabs: [
            Tab(text: 'Services'),
            Tab(text: 'Evidence'),
            Tab(text: 'Agents'),
            Tab(text: 'More'),
          ]),
        ),
        body: TabBarView(children: [services(), evidence(), agents(), more()]),
      ),
    ),
  );

  // ------------------------------------------------------------- services
  Widget services() {
    final q = query.toLowerCase();
    final list = app.rules.services
        .where((s) => q.isEmpty || '${s.port} ${s.name} ${s.tags.join(' ')}'.toLowerCase().contains(q))
        .toList();
    return Scaffold(
      floatingActionButton: FloatingActionButton(
        heroTag: 'svc',
        tooltip: 'Add service rule',
        onPressed: () => editService(null),
        child: const Icon(Icons.add),
      ),
      body: ListView(padding: const EdgeInsets.fromLTRB(12, 12, 12, 90), children: [
        Text(app.customRules ? 'Using your edited rules.' : 'Using the default rules.',
            style: Theme.of(context).textTheme.bodySmall),
        const SizedBox(height: 8),
        TextField(
          onChanged: (v) => setState(() => query = v),
          decoration: const InputDecoration(
              isDense: true, prefixIcon: Icon(Icons.search), hintText: 'Search port, name or tag'),
        ),
        const SizedBox(height: 8),
        for (final s in list)
          Card(
            key: ValueKey('svc-${s.port}'),
            child: ListTile(
              leading: CircleAvatar(
                radius: 22,
                backgroundColor: s.severity.color.withValues(alpha: 0.18),
                child: FittedBox(child: Padding(
                  padding: const EdgeInsets.all(4),
                  child: Text('${s.port}', style: TextStyle(color: s.severity.color)),
                )),
              ),
              title: Text(s.name, style: s.enabled ? null : const TextStyle(decoration: TextDecoration.lineThrough)),
              subtitle: Text([
                s.severity.label,
                if (s.tags.isNotEmpty) s.tags.join(', '),
                if (s.raisesFinding) s.title,
              ].join(' · '), maxLines: 2, overflow: TextOverflow.ellipsis),
              onTap: () => editService(s),
            ),
          ),
      ]),
    );
  }

  Future<void> editService(ServiceRule? s) async {
    final result = await Navigator.of(context).push<(ServiceRule?, bool)>(
      MaterialPageRoute(builder: (_) => _ServiceEditor(rule: s)),
    );
    if (result == null) return;
    final (rule, delete) = result;
    final ok = await commit((copy) {
      if (s != null) copy.services.removeWhere((x) => x.port == s.port);
      if (!delete && rule != null) {
        if (copy.services.any((x) => x.port == rule.port)) {
          throw FormatException('A rule for port ${rule.port} already exists');
        }
        copy.services.add(rule);
      }
    });
    if (ok) message(delete ? 'Service rule deleted.' : 'Service rule saved.');
  }

  // ------------------------------------------------------------- evidence
  Widget evidence() => Scaffold(
    floatingActionButton: FloatingActionButton(
      heroTag: 'ev',
      tooltip: 'Add evidence rule',
      onPressed: () => editEvidence(null),
      child: const Icon(Icons.add),
    ),
    body: ListView(padding: const EdgeInsets.fromLTRB(12, 12, 12, 90), children: [
      Text('Regular expressions matched against banners, versions and HTTP/TLS evidence. '
          'Use {match} or {port} in the title.', style: Theme.of(context).textTheme.bodySmall),
      const SizedBox(height: 8),
      for (final r in app.rules.evidenceRules)
        Card(
          key: ValueKey('ev-${r.id}'),
          child: ListTile(
            leading: Icon(Icons.rule, color: r.severity.color),
            title: Text(r.title, style: r.enabled ? null : const TextStyle(decoration: TextDecoration.lineThrough)),
            subtitle: Text('${r.field} ~ /${r.pattern}/${r.ignoreCase ? 'i' : ''}',
                style: const TextStyle(fontFamily: 'monospace', fontSize: 12)),
            trailing: SeverityChip(r.severity),
            onTap: () => editEvidence(r),
          ),
        ),
    ]),
  );

  Future<void> editEvidence(EvidenceRule? r) async {
    final result = await Navigator.of(context).push<(EvidenceRule?, bool)>(
      MaterialPageRoute(builder: (_) => _EvidenceEditor(rule: r)),
    );
    if (result == null) return;
    final (rule, delete) = result;
    final ok = await commit((copy) {
      if (r != null) copy.evidenceRules.removeWhere((x) => x.id == r.id);
      if (!delete && rule != null) {
        if (copy.evidenceRules.any((x) => x.id == rule.id)) {
          throw FormatException('Rule id ${rule.id} already exists');
        }
        copy.evidenceRules.add(rule);
      }
    });
    if (ok) message(delete ? 'Evidence rule deleted.' : 'Evidence rule saved.');
  }

  // --------------------------------------------------------------- agents
  Widget agents() => ListView(padding: const EdgeInsets.all(12), children: [
    Text('Port specs accept numbers, ranges (1-65535) and tags (tag:web, tag:catalog = every service rule).',
        style: Theme.of(context).textTheme.bodySmall),
    const SizedBox(height: 8),
    for (final p in ScanProfile.values)
      Card(
        child: ListTile(
          leading: Icon(agentStyle[p]!.$1, color: agentStyle[p]!.$2),
          title: Text('${p.agent} · ${p.title}'),
          subtitle: Text(() {
            final a = app.rules.agents[p.name];
            if (a == null) return 'No rule - this agent cannot run';
            int count;
            try {
              count = app.rules.resolvePorts(a.ports).length;
            } catch (_) {
              count = 0;
            }
            return '${a.ports}\n$count ports · probes: ${a.probes.isEmpty ? 'connect only' : a.probes.join(', ')}';
          }()),
          isThreeLine: true,
          trailing: const Icon(Icons.edit_outlined),
          onTap: () => editAgent(p),
        ),
      ),
  ]);

  Future<void> editAgent(ScanProfile p) async {
    final current = app.rules.agents[p.name];
    final ports = TextEditingController(text: current?.ports ?? '');
    final probes = {...?current?.probes};
    final saved = await showDialog<bool>(
      context: context,
      builder: (c) => StatefulBuilder(
        builder: (c, set) => AlertDialog(
          title: Text('${p.agent} rule'),
          content: Column(mainAxisSize: MainAxisSize.min, children: [
            TextField(
              controller: ports,
              maxLines: 3,
              decoration: const InputDecoration(labelText: 'Ports', hintText: '1-1024,tag:catalog'),
            ),
            for (final t in AgentRule.probeTypes)
              CheckboxListTile(
                contentPadding: EdgeInsets.zero,
                value: probes.contains(t),
                title: Text('$t probe'),
                onChanged: (v) => set(() => v == true ? probes.add(t) : probes.remove(t)),
              ),
          ]),
          actions: [
            TextButton(onPressed: () => Navigator.pop(c, false), child: const Text('Cancel')),
            FilledButton(onPressed: () => Navigator.pop(c, true), child: const Text('Save')),
          ],
        ),
      ),
    );
    final spec = ports.text.trim();
    WidgetsBinding.instance.addPostFrameCallback((_) => ports.dispose());
    if (saved != true) return;
    final ok = await commit((copy) => copy.agents[p.name] = AgentRule(spec, probes.toList()));
    if (ok) message('${p.agent} rule saved.');
  }

  // ----------------------------------------------------------------- more
  Widget more() {
    final r = app.rules;
    final theme = Theme.of(context);
    return ListView(padding: const EdgeInsets.all(12), children: [
      const SectionTitle('Risk scoring'),
      Card(
        child: Column(children: [
          for (final s in Severity.values)
            ListTile(dense: true, title: Text('${s.label} weight'), trailing: Text('${r.weight(s)}')),
          ListTile(
            dense: true,
            title: const Text('Grades (score ≤ max)'),
            subtitle: Text(r.grades.map((g) => '${g.label} ≤ ${g.bound}').join(' · ')),
          ),
        ]),
      ),
      const SectionTitle('LAN discovery'),
      Card(
        child: ListTile(
          title: Text('${r.probePorts.length} probe ports · ${r.discoveryTimeoutMs} ms · '
              '${r.discoveryConcurrency} hosts in parallel'),
          subtitle: Text(r.probePorts.join(', ')),
        ),
      ),
      SectionTitle('Device rules (${r.deviceRules.length})'),
      Card(
        child: Column(children: [
          for (final d in r.deviceRules)
            ListTile(
              dense: true,
              title: Text(d.kind),
              subtitle: Text([
                if (d.allPorts.isNotEmpty) 'all of ${d.allPorts.join(', ')}',
                if (d.anyPorts.isNotEmpty) 'any of ${d.anyPorts.join(', ')}',
              ].join(' + ')),
            ),
        ]),
      ),
      SectionTitle('HTTP header checks (${r.headerChecks.length})'),
      Card(
        child: Column(children: [
          for (final h in r.headerChecks)
            ListTile(dense: true, title: Text(h.name), subtitle: Text('${h.type} · weight ${h.weight}'),
                trailing: SeverityChip(h.severity)),
          ListTile(
            dense: true,
            title: const Text('Header grades (score ≥ min)'),
            subtitle: Text(r.headerGrades.map((g) => '${g.label} ≥ ${g.bound}').join(' · ')),
          ),
        ]),
      ),
      SectionTitle('Service probes · nmap -sV style (${r.serviceProbes.length})'),
      Card(
        child: Column(children: [
          for (final p in r.serviceProbes)
            ListTile(
              dense: true,
              title: Text(p.id),
              subtitle: Text(p.tls ? 'TLS handshake · ports ${p.ports}' : '${p.payload} · ports ${p.ports}',
                  style: const TextStyle(fontFamily: 'monospace', fontSize: 12)),
              trailing: Text('${p.waitMs} ms'),
            ),
        ]),
      ),
      SectionTitle('Protocol fingerprints (${r.fingerprints.length})'),
      Card(
        child: Column(children: [
          for (final f in r.fingerprints)
            ListTile(dense: true, title: Text(f.service),
                subtitle: Text(f.pattern, style: const TextStyle(fontFamily: 'monospace', fontSize: 12))),
        ]),
      ),
      SectionTitle('Safe check scripts (${r.scripts.length})'),
      Card(
        child: Column(children: [
          for (final x in r.scripts)
            ListTile(dense: true, title: Text(x.id), subtitle: Text('${x.type} · ports ${x.ports}'),
                trailing: Icon(x.enabled ? Icons.check_circle : Icons.block, size: 18)),
        ]),
      ),
      SectionTitle('UDP probes (${r.udpProbes.length})'),
      Card(
        child: Column(children: [
          for (final u in r.udpProbes)
            ListTile(dense: true, title: Text('${u.port}/udp · ${u.name}'), subtitle: Text('${u.payload.length}-byte request')),
        ]),
      ),
      SectionTitle('OS guess rules (${r.osRules.length})'),
      Card(
        child: Column(children: [
          for (final o in r.osRules)
            ListTile(dense: true, title: Text(o.os),
                subtitle: Text(o.pattern.isNotEmpty ? 'evidence ~ /${o.pattern}/'
                    : [if (o.allPorts.isNotEmpty) 'all of ${o.allPorts.join(', ')}', if (o.anyPorts.isNotEmpty) 'any of ${o.anyPorts.join(', ')}'].join(' + '))),
        ]),
      ),
      const SectionTitle('Vulnerability intelligence (live)'),
      Card(
        child: ListTile(
          title: Text('NVD CPE + CVE APIs · CISA KEV · FIRST EPSS · top ${r.intel.maxCves} CVEs per version'),
          subtitle: Text('Ignored protocol words: ${r.intel.ignoreProducts.join(', ')}'),
        ),
      ),
      const SizedBox(height: 12),
      FilledButton.tonalIcon(
        onPressed: rawEditor,
        icon: const Icon(Icons.data_object),
        label: const Text('Edit these in JSON'),
      ),
      const SizedBox(height: 8),
      Text('Every section is validated before saving. Invalid rules are never applied.',
          style: theme.textTheme.bodySmall),
    ]);
  }
}

// ------------------------------------------------------------ service form
class _ServiceEditor extends StatefulWidget {
  const _ServiceEditor({this.rule});
  final ServiceRule? rule;
  @override
  State<_ServiceEditor> createState() => _ServiceEditorState();
}

class _ServiceEditorState extends State<_ServiceEditor> {
  final form = GlobalKey<FormState>();
  late final port = TextEditingController(text: widget.rule == null ? '' : '${widget.rule!.port}');
  late final name = TextEditingController(text: widget.rule?.name ?? '');
  late final tags = TextEditingController(text: widget.rule?.tags.join(', ') ?? '');
  late final title = TextEditingController(text: widget.rule?.title ?? '');
  late final why = TextEditingController(text: widget.rule?.why ?? '');
  late final fix = TextEditingController(text: widget.rule?.fix ?? '');
  late Severity severity = widget.rule?.severity ?? Severity.info;
  late bool enabled = widget.rule?.enabled ?? true;

  @override
  void dispose() {
    for (final c in [port, name, tags, title, why, fix]) {
      c.dispose();
    }
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(title: Text(widget.rule == null ? 'New service rule' : 'Port ${widget.rule!.port}'), actions: [
      if (widget.rule != null)
        IconButton(
          tooltip: 'Delete rule',
          icon: const Icon(Icons.delete_outline),
          onPressed: () => Navigator.pop(context, (null, true)),
        ),
    ]),
    body: Form(
      key: form,
      child: ListView(padding: const EdgeInsets.all(16), children: [
        TextFormField(
          controller: port,
          keyboardType: TextInputType.number,
          decoration: const InputDecoration(labelText: 'Port (1-65535)'),
          validator: (v) {
            final p = int.tryParse(v ?? '');
            return p == null || p < 1 || p > 65535 ? 'Enter a port between 1 and 65535' : null;
          },
        ),
        const SizedBox(height: 12),
        TextFormField(
          controller: name,
          decoration: const InputDecoration(labelText: 'Service name'),
          validator: (v) => (v ?? '').trim().isEmpty ? 'Required' : null,
        ),
        const SizedBox(height: 12),
        TextFormField(
          controller: tags,
          decoration: const InputDecoration(
              labelText: 'Tags', helperText: 'Comma separated: banner, web, tls, reachability, or your own'),
        ),
        const SizedBox(height: 12),
        Wrap(spacing: 6, children: [
          for (final s in Severity.values)
            ChoiceChip(
              label: Text(s.label),
              selected: severity == s,
              selectedColor: s.color.withValues(alpha: 0.3),
              onSelected: (_) => setState(() => severity = s),
            ),
        ]),
        const Text('Info = recognised but never raises a finding.'),
        const SizedBox(height: 12),
        TextFormField(
          controller: title,
          decoration: const InputDecoration(labelText: 'Finding title'),
          validator: (v) => severity != Severity.info && (v ?? '').trim().isEmpty
              ? 'A finding title is required for this severity'
              : null,
        ),
        const SizedBox(height: 12),
        TextFormField(controller: why, maxLines: 3, minLines: 1,
            decoration: const InputDecoration(labelText: 'Why it matters')),
        const SizedBox(height: 12),
        TextFormField(controller: fix, maxLines: 3, minLines: 1,
            decoration: const InputDecoration(labelText: 'Recommended fix')),
        SwitchListTile(
          contentPadding: EdgeInsets.zero,
          value: enabled,
          onChanged: (v) => setState(() => enabled = v),
          title: const Text('Enabled'),
        ),
        FilledButton.icon(
          icon: const Icon(Icons.save_outlined),
          label: const Text('Save rule'),
          onPressed: () {
            if (!form.currentState!.validate()) return;
            Navigator.pop(context, (
              ServiceRule(
                port: int.parse(port.text),
                name: name.text.trim(),
                tags: tags.text.split(',').map((t) => t.trim().toLowerCase()).where((t) => t.isNotEmpty).toList(),
                severity: severity,
                title: title.text.trim(),
                why: why.text.trim(),
                fix: fix.text.trim(),
                enabled: enabled,
              ),
              false,
            ));
          },
        ),
      ]),
    ),
  );
}

// ----------------------------------------------------------- evidence form
class _EvidenceEditor extends StatefulWidget {
  const _EvidenceEditor({this.rule});
  final EvidenceRule? rule;
  @override
  State<_EvidenceEditor> createState() => _EvidenceEditorState();
}

class _EvidenceEditorState extends State<_EvidenceEditor> {
  final form = GlobalKey<FormState>();
  late final id = TextEditingController(text: widget.rule?.id ?? '');
  late final pattern = TextEditingController(text: widget.rule?.pattern ?? '');
  late final title = TextEditingController(text: widget.rule?.title ?? '');
  late final fix = TextEditingController(text: widget.rule?.fix ?? '');
  final sample = TextEditingController();
  late String field = widget.rule?.field ?? 'evidence';
  late Severity severity = widget.rule?.severity ?? Severity.medium;
  late bool ignoreCase = widget.rule?.ignoreCase ?? false;
  late bool enabled = widget.rule?.enabled ?? true;

  @override
  void dispose() {
    for (final c in [id, pattern, title, fix, sample]) {
      c.dispose();
    }
    super.dispose();
  }

  String testResult() {
    if (sample.text.isEmpty || pattern.text.isEmpty) return '';
    try {
      final m = RegExp(pattern.text, caseSensitive: !ignoreCase).firstMatch(sample.text);
      return m == null ? 'No match' : 'Match: "${m.group(0)}"';
    } catch (_) {
      return 'Invalid regular expression';
    }
  }

  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(title: Text(widget.rule == null ? 'New evidence rule' : widget.rule!.id), actions: [
      if (widget.rule != null)
        IconButton(
          tooltip: 'Delete rule',
          icon: const Icon(Icons.delete_outline),
          onPressed: () => Navigator.pop(context, (null, true)),
        ),
    ]),
    body: Form(
      key: form,
      child: ListView(padding: const EdgeInsets.all(16), children: [
        TextFormField(
          controller: id,
          decoration: const InputDecoration(labelText: 'Rule id', hintText: 'apache-outdated'),
          validator: (v) => RegExp(r'^[a-z0-9\-_]+$').hasMatch(v ?? '') ? null : 'Use a-z, 0-9, - or _',
        ),
        const SizedBox(height: 12),
        DropdownButtonFormField<String>(
          initialValue: field,
          decoration: const InputDecoration(labelText: 'Match against'),
          items: [for (final f in EvidenceRule.fields) DropdownMenuItem(value: f, child: Text(f))],
          onChanged: (v) => setState(() => field = v ?? field),
        ),
        const SizedBox(height: 12),
        TextFormField(
          controller: pattern,
          onChanged: (_) => setState(() {}),
          style: const TextStyle(fontFamily: 'monospace'),
          decoration: const InputDecoration(labelText: 'Regular expression', hintText: r'Apache/2\.[0-3]\.'),
          validator: (v) {
            if ((v ?? '').isEmpty) return 'Required';
            try {
              RegExp(v!);
              return null;
            } catch (_) {
              return 'Invalid regular expression';
            }
          },
        ),
        CheckboxListTile(
          contentPadding: EdgeInsets.zero,
          value: ignoreCase,
          onChanged: (v) => setState(() => ignoreCase = v ?? false),
          title: const Text('Ignore case'),
        ),
        TextField(
          controller: sample,
          onChanged: (_) => setState(() {}),
          decoration: InputDecoration(labelText: 'Test text (optional)', helperText: testResult()),
        ),
        const SizedBox(height: 12),
        Wrap(spacing: 6, children: [
          for (final s in Severity.values)
            ChoiceChip(
              label: Text(s.label),
              selected: severity == s,
              selectedColor: s.color.withValues(alpha: 0.3),
              onSelected: (_) => setState(() => severity = s),
            ),
        ]),
        const SizedBox(height: 12),
        TextFormField(
          controller: title,
          decoration: const InputDecoration(labelText: 'Finding title', hintText: 'Outdated {match}'),
          validator: (v) => (v ?? '').trim().isEmpty ? 'Required' : null,
        ),
        const SizedBox(height: 12),
        TextFormField(controller: fix, maxLines: 3, minLines: 1,
            decoration: const InputDecoration(labelText: 'Recommended fix')),
        SwitchListTile(
          contentPadding: EdgeInsets.zero,
          value: enabled,
          onChanged: (v) => setState(() => enabled = v),
          title: const Text('Enabled'),
        ),
        FilledButton.icon(
          icon: const Icon(Icons.save_outlined),
          label: const Text('Save rule'),
          onPressed: () {
            if (!form.currentState!.validate()) return;
            Navigator.pop(context, (
              EvidenceRule(
                id: id.text.trim(),
                field: field,
                pattern: pattern.text,
                severity: severity,
                title: title.text.trim(),
                fix: fix.text.trim(),
                ignoreCase: ignoreCase,
                enabled: enabled,
              ),
              false,
            ));
          },
        ),
      ]),
    ),
  );
}

// ------------------------------------------------------------- raw JSON
class _RawRulesEditor extends StatefulWidget {
  const _RawRulesEditor({required this.app});
  final AppState app;
  @override
  State<_RawRulesEditor> createState() => _RawRulesEditorState();
}

class _RawRulesEditorState extends State<_RawRulesEditor> {
  late final text = TextEditingController(text: widget.app.rules.encode());
  String? error;

  @override
  void dispose() {
    text.dispose();
    super.dispose();
  }

  Future<void> save() async {
    try {
      final rules = RuleSet.decode(text.text);
      await widget.app.applyRules(rules);
      if (mounted) Navigator.pop(context, true);
    } on FormatException catch (e) {
      setState(() => error = e.message);
    }
  }

  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(title: const Text('Rules JSON'), actions: [
      IconButton(
        tooltip: 'Paste from clipboard',
        icon: const Icon(Icons.content_paste),
        onPressed: () async {
          final data = await Clipboard.getData(Clipboard.kTextPlain);
          if (data?.text != null) text.text = data!.text!;
        },
      ),
      IconButton(tooltip: 'Validate and save', icon: const Icon(Icons.check), onPressed: save),
    ]),
    body: Column(children: [
      if (error != null)
        MaterialBanner(
          content: Text(error!),
          leading: const Icon(Icons.error_outline),
          actions: [TextButton(onPressed: () => setState(() => error = null), child: const Text('OK'))],
        ),
      Expanded(
        child: Padding(
          padding: const EdgeInsets.all(8),
          child: TextField(
            controller: text,
            expands: true,
            maxLines: null,
            style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
            decoration: const InputDecoration(border: OutlineInputBorder()),
          ),
        ),
      ),
    ]),
  );
}
