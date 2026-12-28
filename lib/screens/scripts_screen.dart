import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../app_state.dart';
import '../models.dart';
import '../rules.dart';

/// Browse and edit the script library: safe scanning and vulnerability-
/// assessment checks, plus offensive checks that are active but not
/// destructive. Each script is tagged with a category the scan can turn on or
/// off. Editing goes through the same validated apply path as the rules editor.
class ScriptsScreen extends StatefulWidget {
  const ScriptsScreen({super.key, required this.app});
  final AppState app;
  @override
  State<ScriptsScreen> createState() => _ScriptsScreenState();
}

class _ScriptsScreenState extends State<ScriptsScreen> {
  AppState get app => widget.app;

  void message(String t) => ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(t)));

  Future<bool> commit(void Function(RuleSet copy) change) async {
    try {
      final copy = RuleSet.decode(app.rules.encode());
      change(copy);
      await app.applyRules(copy);
      setState(() {});
      return true;
    } on FormatException catch (e) {
      message('Not saved: ${e.message}');
      return false;
    }
  }

  static const _about = {
    'scanning': 'Reads what a service volunteers - banners, titles, methods, certificates. No change to the target.',
    'assessment': 'Judges configuration without changing anything - no-auth datastores, anonymous FTP, exposed files, weak CORS.',
    'offensive': 'Actively probes for abuse - a documented-default login, an open-relay test. Active but not destructive, and never an exploit, brute-force or denial of service.',
  };

  Color _color(String category) => switch (category) {
    'scanning' => const Color(0xff49e7b7),
    'assessment' => const Color(0xffffb631),
    'offensive' => const Color(0xffff3b5c),
    _ => const Color(0xff8e99ab),
  };

  Future<void> edit(ScriptRule? existing) async {
    final result = await showDialog<ScriptRule>(
      context: context,
      builder: (_) => _ScriptEditor(rule: existing, taken: {for (final s in app.rules.scripts) s.id}..remove(existing?.id)),
    );
    if (result == null) return;
    await commit((copy) {
      copy.scripts.removeWhere((s) => s.id == existing?.id);
      copy.scripts.add(result);
    });
  }

  Future<void> exportScript(ScriptRule s) async {
    final json = const JsonEncoder.withIndent('  ').convert(s.toJson());
    await Clipboard.setData(ClipboardData(text: json));
    if (mounted) message('Copied "${s.id}" JSON to the clipboard.');
  }

  Future<void> importText() async {
    final controller = TextEditingController();
    final clip = await Clipboard.getData(Clipboard.kTextPlain);
    if (clip?.text != null) controller.text = clip!.text!;
    if (!mounted) return;
    final text = await showDialog<String>(
      context: context,
      builder: (c) => AlertDialog(
        title: const Text('Import script JSON'),
        content: SizedBox(
          width: double.maxFinite,
          child: TextField(
            controller: controller,
            maxLines: 12,
            style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
            decoration: const InputDecoration(border: OutlineInputBorder(), hintText: '{ "id": "...", "type": "custom", ... }'),
          ),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(c), child: const Text('Cancel')),
          FilledButton(onPressed: () => Navigator.pop(c, controller.text), child: const Text('Import')),
        ],
      ),
    );
    if (text == null || text.trim().isEmpty) return;
    await runImport(() => app.importScripts(text));
  }

  Future<void> importFromFiles() async {
    final files = await app.scriptFiles();
    if (!mounted) return;
    if (files.isEmpty) {
      await showDialog<void>(
        context: context,
        builder: (c) => AlertDialog(
          title: const Text('No script files found'),
          content: const Text('Put .json script files in a "scripts" folder inside the app\'s files directory '
              '(Android/data/edu.mad.obsidian_audit/files/scripts), e.g. with a file manager or:\n\n'
              'adb push my-script.json /sdcard/Android/data/edu.mad.obsidian_audit/files/scripts/'),
          actions: [TextButton(onPressed: () => Navigator.pop(c), child: const Text('OK'))],
        ),
      );
      return;
    }
    final file = await showDialog<File>(
      context: context,
      builder: (c) => SimpleDialog(
        title: const Text('Import from a file'),
        children: [
          for (final f in files)
            SimpleDialogOption(
              onPressed: () => Navigator.pop(c, f),
              child: Text(f.path.split(RegExp(r'[\\/]')).last),
            ),
        ],
      ),
    );
    if (file == null) return;
    await runImport(() async => app.importScripts(await file.readAsString()));
  }

  Future<void> addBuiltInPack() async {
    await runImport(() async => app.importScripts(await rootBundle.loadString('assets/scripts/pack.json')));
  }

  Future<void> runImport(Future<int> Function() run) async {
    try {
      final n = await run();
      message('Imported $n script${n == 1 ? '' : 's'}.');
    } on FormatException catch (e) {
      message('Import failed: ${e.message}');
    } catch (e) {
      message('Import failed: $e');
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final byCategory = <String, List<ScriptRule>>{};
    for (final s in app.rules.scripts) {
      byCategory.putIfAbsent(s.category, () => []).add(s);
    }
    return Scaffold(
      appBar: AppBar(title: const Text('Script engine'), actions: [
        PopupMenuButton<String>(
          icon: const Icon(Icons.file_download_outlined),
          tooltip: 'Import script',
          onSelected: (v) => switch (v) {
            'paste' => importText(),
            'file' => importFromFiles(),
            _ => addBuiltInPack(),
          },
          itemBuilder: (_) => const [
            PopupMenuItem(value: 'pack', child: Text('Add built-in pack (16 checks)')),
            PopupMenuItem(value: 'paste', child: Text('Paste / enter JSON')),
            PopupMenuItem(value: 'file', child: Text('Import from a file')),
          ],
        ),
      ]),
      floatingActionButton: FloatingActionButton.extended(
        onPressed: () => edit(null),
        icon: const Icon(Icons.add),
        label: const Text('New script'),
      ),
      body: ListView(padding: const EdgeInsets.fromLTRB(16, 8, 16, 90), children: [
        Text('${app.rules.scripts.length} scripts. Ultron runs them on open ports; '
            'turn categories on or off for each scan on the Scan screen.',
            style: theme.textTheme.bodySmall),
        for (final category in ScriptRule.categories) ...[
          Padding(
            padding: const EdgeInsets.only(top: 16, bottom: 2),
            child: Row(children: [
              Icon(Icons.circle, size: 12, color: _color(category)),
              const SizedBox(width: 8),
              Text(ScriptRule.categoryLabel(category), style: theme.textTheme.titleMedium),
              const Spacer(),
              Text('${byCategory[category]?.length ?? 0}', style: theme.textTheme.bodySmall),
            ]),
          ),
          Text(_about[category] ?? '', style: theme.textTheme.bodySmall),
          const SizedBox(height: 6),
          if ((byCategory[category] ?? const []).isEmpty)
            const Card(child: ListTile(dense: true, title: Text('No scripts in this category.')))
          else
            for (final s in byCategory[category]!)
              Card(
                child: ListTile(
                  leading: Icon(s.enabled ? Icons.check_circle : Icons.block,
                      color: s.enabled ? _color(category) : theme.colorScheme.outline),
                  title: Text(s.id),
                  subtitle: Text('${s.type} · ports ${s.ports}',
                      style: const TextStyle(fontFamily: 'monospace', fontSize: 12)),
                  trailing: PopupMenuButton<String>(
                    onSelected: (v) {
                      if (v == 'toggle') {
                        commit((copy) => copy.scripts.firstWhere((x) => x.id == s.id).enabled = !s.enabled);
                      } else if (v == 'edit') {
                        edit(s);
                      } else if (v == 'export') {
                        exportScript(s);
                      } else if (v == 'delete') {
                        commit((copy) => copy.scripts.removeWhere((x) => x.id == s.id));
                      }
                    },
                    itemBuilder: (_) => [
                      PopupMenuItem(value: 'toggle', child: Text(s.enabled ? 'Disable' : 'Enable')),
                      const PopupMenuItem(value: 'edit', child: Text('Edit')),
                      const PopupMenuItem(value: 'export', child: Text('Export JSON')),
                      const PopupMenuItem(value: 'delete', child: Text('Delete')),
                    ],
                  ),
                  onTap: () => edit(s),
                ),
              ),
        ],
        const SizedBox(height: 12),
        Text('Obsidian deliberately has no brute-force, denial-of-service or exploit scripts: '
            'those damage or attack a target rather than audit it.',
            style: theme.textTheme.bodySmall),
      ]),
    );
  }
}

class _ScriptEditor extends StatefulWidget {
  const _ScriptEditor({this.rule, required this.taken});
  final ScriptRule? rule;
  final Set<String> taken;
  @override
  State<_ScriptEditor> createState() => _ScriptEditorState();
}

class _ScriptEditorState extends State<_ScriptEditor> {
  final form = GlobalKey<FormState>();
  late final id = TextEditingController(text: widget.rule?.id ?? '');
  late final ports = TextEditingController(text: widget.rule?.ports ?? 'tag:web');
  late final send = TextEditingController(text: widget.rule?.send ?? '');
  late final match = TextEditingController(text: widget.rule?.match ?? '');
  late final service = TextEditingController(text: widget.rule?.service ?? '');
  late final findingTitle = TextEditingController(text: widget.rule?.findingTitle ?? '');
  late final findingFix = TextEditingController(text: widget.rule?.findingFix ?? '');
  late String type = widget.rule?.type ?? ScriptRule.types.first;
  late String category = widget.rule?.category ?? ScriptRule.defaultCategory(type);
  late bool enabled = widget.rule?.enabled ?? true;
  late bool tls = widget.rule?.tls ?? false;
  late bool raiseFinding = widget.rule?.hasFinding ?? false;
  late Severity findingSeverity = widget.rule?.findingSeverity ?? Severity.medium;

  @override
  void dispose() {
    for (final c in [id, ports, send, match, service, findingTitle, findingFix]) {
      c.dispose();
    }
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final custom = type == 'custom';
    return AlertDialog(
      title: Text(widget.rule == null ? 'New script' : 'Edit ${widget.rule!.id}'),
      content: Form(
        key: form,
        child: SizedBox(
          width: double.maxFinite,
          child: SingleChildScrollView(
            child: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.stretch, children: [
              TextFormField(
                controller: id,
                decoration: const InputDecoration(labelText: 'Script id'),
                validator: (v) => (v ?? '').trim().isEmpty
                    ? 'Required'
                    : widget.taken.contains(v!.trim())
                        ? 'Already used'
                        : null,
              ),
              DropdownButtonFormField<String>(
                initialValue: type,
                decoration: const InputDecoration(labelText: 'Check type'),
                items: [for (final t in ScriptRule.types) DropdownMenuItem(value: t, child: Text(t))],
                onChanged: (v) => setState(() => type = v ?? type),
              ),
              DropdownButtonFormField<String>(
                initialValue: category,
                decoration: const InputDecoration(labelText: 'Category'),
                items: [
                  for (final c in ScriptRule.categories)
                    DropdownMenuItem(value: c, child: Text(ScriptRule.categoryLabel(c))),
                ],
                onChanged: (v) => setState(() => category = v ?? category),
              ),
              TextFormField(
                controller: ports,
                decoration: const InputDecoration(labelText: 'Ports', hintText: 'e.g. 80,443 or tag:web'),
                validator: (v) => (v ?? '').trim().isEmpty ? 'Required' : null,
              ),
              if (custom) ...[
                const SizedBox(height: 8),
                Text('Custom check', style: Theme.of(context).textTheme.labelLarge),
                TextFormField(
                  controller: send,
                  decoration: const InputDecoration(labelText: 'Send', hintText: r'bytes with \r \n \xHH and {host}'),
                  validator: (v) => custom && (v ?? '').isEmpty ? 'A custom script must send something' : null,
                ),
                TextFormField(
                  controller: match,
                  decoration: const InputDecoration(labelText: 'Match (regex, optional)', hintText: r'e.g. Server: (\S+)'),
                  validator: (v) {
                    if ((v ?? '').isEmpty) return null;
                    try {
                      RegExp(v!);
                      return null;
                    } catch (_) {
                      return 'Invalid regular expression';
                    }
                  },
                ),
                TextFormField(
                  controller: service,
                  decoration: const InputDecoration(labelText: 'Service name (optional)'),
                ),
                SwitchListTile(
                  contentPadding: EdgeInsets.zero,
                  value: tls,
                  onChanged: (v) => setState(() => tls = v),
                  title: const Text('Connect over TLS'),
                ),
                SwitchListTile(
                  contentPadding: EdgeInsets.zero,
                  value: raiseFinding,
                  onChanged: (v) => setState(() => raiseFinding = v),
                  title: const Text('Raise a finding on match'),
                ),
                if (raiseFinding) ...[
                  DropdownButtonFormField<Severity>(
                    initialValue: findingSeverity,
                    decoration: const InputDecoration(labelText: 'Severity'),
                    items: [for (final s in Severity.values) DropdownMenuItem(value: s, child: Text(s.label))],
                    onChanged: (v) => setState(() => findingSeverity = v ?? findingSeverity),
                  ),
                  TextFormField(
                    controller: findingTitle,
                    decoration: const InputDecoration(labelText: 'Finding title'),
                    validator: (v) => raiseFinding && (v ?? '').trim().isEmpty ? 'Required for a finding' : null,
                  ),
                  TextFormField(
                    controller: findingFix,
                    decoration: const InputDecoration(labelText: 'Fix / advice (optional)'),
                  ),
                ],
              ],
              SwitchListTile(
                contentPadding: EdgeInsets.zero,
                value: enabled,
                onChanged: (v) => setState(() => enabled = v),
                title: const Text('Enabled'),
              ),
            ]),
          ),
        ),
      ),
      actions: [
        TextButton(onPressed: () => Navigator.pop(context), child: const Text('Cancel')),
        FilledButton(
          onPressed: () {
            if (form.currentState?.validate() != true) return;
            Navigator.pop(
              context,
              ScriptRule(
                id: id.text.trim(),
                type: type,
                ports: ports.text.trim(),
                enabled: enabled,
                category: category,
                send: custom ? send.text : '',
                match: custom ? match.text : '',
                service: custom ? service.text.trim() : '',
                tls: custom && tls,
                findingSeverity: custom && raiseFinding ? findingSeverity : null,
                findingTitle: custom && raiseFinding ? findingTitle.text.trim() : '',
                findingFix: custom && raiseFinding ? findingFix.text.trim() : '',
              ),
            );
          },
          child: const Text('Save'),
        ),
      ],
    );
  }
}
