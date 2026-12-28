import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../app_state.dart';
import '../models.dart';
import '../widgets.dart';

class FindingsScreen extends StatefulWidget {
  const FindingsScreen({super.key, required this.app});
  final AppState app;
  @override
  State<FindingsScreen> createState() => _FindingsScreenState();
}

class _FindingsScreenState extends State<FindingsScreen> {
  Severity? severity;
  String status = 'Active';
  String query = '';
  AppState get app => widget.app;

  void message(String t) => ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(t)));

  Future<void> openEditor([Finding? f]) => Navigator.of(context)
      .push(MaterialPageRoute(builder: (_) => FindingEditor(app: app, finding: f)));

  Future<void> copySummary() async {
    final text = [
      'Obsidian findings summary',
      for (final f in app.findings) '${f.severity.label} | ${f.title} | ${f.status} | ${f.source}',
    ].join('\n');
    await Clipboard.setData(ClipboardData(text: text));
    message('Findings summary copied.');
  }

  Future<void> importReport() async {
    var input = '';
    final report = await showDialog<String>(
      context: context,
      builder: (context) => AlertDialog(
        title: const Text('Import report'),
        content: TextField(
          maxLines: 8,
          onChanged: (v) => input = v,
          decoration: const InputDecoration(
            labelText: 'Paste port results',
            helperText: 'One open port per line: port,service,version',
            helperMaxLines: 2,
          ),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(context), child: const Text('Cancel')),
          FilledButton(onPressed: () => Navigator.pop(context, input), child: const Text('Import')),
        ],
      ),
    );
    if (report == null || !mounted) return;
    final lines = const LineSplitter().convert(report.trim());
    if (lines.isEmpty || report.length > 200000) {
      message('Paste a report with at least one row and at most 200,000 characters.');
      return;
    }
    final imported = <Finding>[];
    for (var i = 0; i < lines.length; i++) {
      if (lines[i].trim().isEmpty) continue;
      final fields = lines[i].split(',').map((f) => f.trim()).toList();
      final port = int.tryParse(fields.first);
      if (fields.length < 2 || port == null || port < 1 || port > 65535 || fields[1].isEmpty) {
        message('Invalid port or service on line ${i + 1}.');
        return;
      }
      final version = fields.skip(2).join(', ');
      imported.add(Finding(
        id: 'import:$port:${fields[1]}',
        title: 'Imported service ${fields[1]} on $port/tcp',
        severity: Severity.info,
        fix: 'Confirm the service is required and restrict exposure.',
        detail: version.isEmpty ? 'No version supplied' : 'Version: $version',
        source: 'Imported report',
      ));
    }
    final n = app.mergeFindings(imported);
    await app.saveFindings();
    app.refresh();
    message('Imported ${imported.length} records ($n new).');
  }

  @override
  Widget build(BuildContext context) {
    final q = query.toLowerCase();
    final visible = app.findings.where((f) {
      if (severity != null && f.severity != severity) return false;
      if (status == 'Active' && !f.isOpen) return false;
      if (status != 'Active' && status != 'All' && f.status != status) return false;
      return q.isEmpty || f.title.toLowerCase().contains(q) || f.source.toLowerCase().contains(q);
    }).toList()
      ..sort((a, b) => a.severity.index.compareTo(b.severity.index));
    return Scaffold(
      floatingActionButton: FloatingActionButton.extended(
        onPressed: () => openEditor(),
        icon: const Icon(Icons.add),
        label: const Text('Finding'),
      ),
      body: Column(children: [
        Padding(
          padding: const EdgeInsets.fromLTRB(16, 8, 8, 0),
          child: Row(children: [
            Expanded(
              child: TextField(
                onChanged: (v) => setState(() => query = v),
                decoration: const InputDecoration(
                  isDense: true,
                  hintText: 'Search findings',
                  prefixIcon: Icon(Icons.search),
                ),
              ),
            ),
            PopupMenuButton<String>(
              onSelected: (v) => v == 'import' ? importReport() : copySummary(),
              itemBuilder: (_) => const [
                PopupMenuItem(value: 'import', child: Text('Import report')),
                PopupMenuItem(value: 'copy', child: Text('Copy summary')),
              ],
            ),
          ]),
        ),
        SizedBox(
          height: 48,
          child: ListView(
            scrollDirection: Axis.horizontal,
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
            children: [
              for (final s in ['Active', 'All', ...findingStatuses])
                Padding(
                  padding: const EdgeInsets.only(right: 6),
                  child: ChoiceChip(
                    label: Text(s),
                    selected: status == s,
                    onSelected: (_) => setState(() => status = s),
                  ),
                ),
            ],
          ),
        ),
        SizedBox(
          height: 44,
          child: ListView(
            scrollDirection: Axis.horizontal,
            padding: const EdgeInsets.symmetric(horizontal: 12),
            children: [
              Padding(
                padding: const EdgeInsets.only(right: 6),
                child: FilterChip(
                  label: const Text('Any severity'),
                  selected: severity == null,
                  onSelected: (_) => setState(() => severity = null),
                ),
              ),
              for (final s in Severity.values)
                Padding(
                  padding: const EdgeInsets.only(right: 6),
                  child: FilterChip(
                    label: Text('${s.label} ${app.findings.where((f) => f.severity == s && f.isOpen).length}'),
                    selected: severity == s,
                    selectedColor: s.color.withValues(alpha: 0.25),
                    onSelected: (_) => setState(() => severity = severity == s ? null : s),
                  ),
                ),
            ],
          ),
        ),
        Expanded(
          child: visible.isEmpty
              ? const Center(child: Text('No findings match these filters.'))
              : ListView.builder(
                  padding: const EdgeInsets.fromLTRB(12, 4, 12, 90),
                  itemCount: visible.length,
                  itemBuilder: (context, i) {
                    final f = visible[i];
                    return Card(
                      child: ListTile(
                        leading: Container(width: 4, height: 40, color: f.severity.color),
                        minLeadingWidth: 4,
                        title: Text(f.title,
                            style: f.isOpen
                                ? null
                                : const TextStyle(decoration: TextDecoration.lineThrough)),
                        subtitle: Text('${f.status} · ${f.source}', maxLines: 1, overflow: TextOverflow.ellipsis),
                        trailing: SeverityChip(f.severity),
                        onTap: () => openEditor(f),
                      ),
                    );
                  },
                ),
        ),
      ]),
    );
  }
}

class FindingEditor extends StatefulWidget {
  const FindingEditor({super.key, required this.app, this.finding});
  final AppState app;
  final Finding? finding;
  @override
  State<FindingEditor> createState() => _FindingEditorState();
}

class _FindingEditorState extends State<FindingEditor> {
  final form = GlobalKey<FormState>();
  late final bool creating = widget.finding == null;
  late String status = widget.finding?.status ?? 'Open';
  late Severity severity = widget.finding?.severity ?? Severity.medium;
  late final title = TextEditingController(text: widget.finding?.title ?? '');
  late final fix = TextEditingController(text: widget.finding?.fix ?? '');
  late final note = TextEditingController(text: widget.finding?.note ?? '');

  @override
  void dispose() {
    title.dispose();
    fix.dispose();
    note.dispose();
    super.dispose();
  }

  Future<void> save() async {
    if (!form.currentState!.validate()) return;
    if (creating) {
      await widget.app.addFinding(Finding(
        id: 'manual:${DateTime.now().microsecondsSinceEpoch}',
        title: title.text.trim(),
        severity: severity,
        fix: fix.text.trim(),
        status: status,
        note: note.text.trim(),
      ));
    } else {
      widget.finding!
        ..severity = severity
        ..fix = fix.text.trim();
      await widget.app.updateFinding(widget.finding!, status, note.text.trim());
    }
    if (mounted) Navigator.pop(context);
  }

  @override
  Widget build(BuildContext context) {
    final f = widget.finding;
    return Scaffold(
      appBar: AppBar(title: Text(creating ? 'New finding' : 'Finding details'), actions: [
        if (!creating)
          IconButton(
            tooltip: 'Delete finding',
            icon: const Icon(Icons.delete_outline),
            onPressed: () async {
              final ok = await showDialog<bool>(
                context: context,
                builder: (c) => AlertDialog(
                  title: const Text('Delete this finding?'),
                  actions: [
                    TextButton(onPressed: () => Navigator.pop(c, false), child: const Text('Cancel')),
                    FilledButton(onPressed: () => Navigator.pop(c, true), child: const Text('Delete')),
                  ],
                ),
              );
              if (ok == true) {
                await widget.app.deleteFinding(f!);
                if (context.mounted) Navigator.pop(context);
              }
            },
          ),
      ]),
      body: Form(
        key: form,
        child: ListView(padding: const EdgeInsets.all(20), children: [
          if (creating)
            TextFormField(
              controller: title,
              maxLength: 160,
              decoration: const InputDecoration(labelText: 'Title'),
              validator: (v) => (v ?? '').trim().isEmpty ? 'Enter a title.' : null,
            )
          else ...[
            Text(f!.title, style: Theme.of(context).textTheme.headlineSmall),
            const SizedBox(height: 6),
            Text('Source: ${f.source} · created ${shortTime(f.created)}',
                style: Theme.of(context).textTheme.bodySmall),
            if (f.detail.isNotEmpty) ...[
              const SizedBox(height: 12),
              Card(child: Padding(padding: const EdgeInsets.all(12), child: SelectableText(f.detail))),
            ],
          ],
          const SizedBox(height: 16),
          Text('Severity', style: Theme.of(context).textTheme.labelLarge),
          const SizedBox(height: 6),
          Wrap(spacing: 6, children: [
            for (final s in Severity.values)
              ChoiceChip(
                label: Text(s.label),
                selected: severity == s,
                selectedColor: s.color.withValues(alpha: 0.3),
                onSelected: (_) => setState(() => severity = s),
              ),
          ]),
          const SizedBox(height: 16),
          TextFormField(
            controller: fix,
            minLines: 2,
            maxLines: 4,
            decoration: const InputDecoration(labelText: 'Recommended fix'),
          ),
          const SizedBox(height: 16),
          DropdownButtonFormField<String>(
            initialValue: status,
            decoration: const InputDecoration(labelText: 'Status'),
            items: [for (final v in findingStatuses) DropdownMenuItem(value: v, child: Text(v))],
            onChanged: (v) => setState(() => status = v ?? status),
          ),
          const SizedBox(height: 16),
          TextFormField(
            controller: note,
            maxLength: 2000,
            minLines: 2,
            maxLines: 6,
            decoration: const InputDecoration(labelText: 'Remediation note'),
            validator: (v) => status == 'Resolved' && (v ?? '').trim().isEmpty
                ? 'Describe the fix before resolving this finding.'
                : null,
          ),
          const SizedBox(height: 8),
          FilledButton.icon(
            onPressed: save,
            icon: const Icon(Icons.save_outlined),
            label: Text(creating ? 'Add finding' : 'Save remediation'),
          ),
        ]),
      ),
    );
  }
}
