import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../app_state.dart';
import '../hydra.dart';
import '../widgets.dart';

/// Online guessing is capped at [HydraConfig.maxAttempts] (50k) total, so there
/// is never a reason to pull a whole 14-million-line list into memory. A file
/// picked from the wordlists folder is streamed and only the first [_fileCap]
/// entries are kept - enough to feed the attack, safe for a phone.
const int _fileCap = 50000;

const _mono = TextStyle(fontFamily: 'monospace', fontSize: 12.5, height: 1.35);
const _muted = Color(0xff8e99ab);
const _ok = Color(0xff49e7b7);
const _bad = Color(0xffff3b5c);

/// Credential auditor ("Hydra") - real on-device online login testing across
/// many password-authenticated services. Authorized targets only.
class HydraPage extends StatefulWidget {
  const HydraPage({super.key, required this.app});
  final AppState app;
  @override
  State<HydraPage> createState() => _HydraPageState();
}

class _HydraPageState extends State<HydraPage> {
  final host = TextEditingController();
  final port = TextEditingController(text: '22');
  final users = TextEditingController();
  final passwords = TextEditingController();
  final httpPath = TextEditingController(text: '/');
  final httpBody = TextEditingController(text: 'username=^USER^&password=^PASS^');
  final httpFail = TextEditingController(text: 'invalid|incorrect|failed|denied');
  final concurrency = TextEditingController(text: '8');

  CredService service = CredService.ssh;
  bool useUsername = true;
  bool stopOnSuccess = true;
  bool tls = false;
  bool busy = false;
  bool cancel = false;
  final results = <HydraAttempt>[];
  int _sent = 0, _total = 0;

  // A wordlist streamed from the wordlists folder. When set, it is used instead
  // of the (manual) text field, so a 134 MB list never touches a TextField.
  List<String>? usersFile;
  String? usersFileLabel;
  List<String>? pwFile;
  String? pwFileLabel;

  @override
  void dispose() {
    for (final c in [host, port, users, passwords, httpPath, httpBody, httpFail, concurrency]) {
      c.dispose();
    }
    super.dispose();
  }

  void _onService(CredService s) {
    setState(() {
      service = s;
      port.text = '${s.defaultPort}';
      useUsername = s.userMode == UserMode.required;
      tls = false;
    });
  }

  static String _basename(String p) => p.split(RegExp(r'[\\/]')).last;
  static String _count(int n) {
    if (n >= 1000000) return '${(n / 1000000).toStringAsFixed(1)}M';
    if (n >= 1000) return '${(n / 1000).toStringAsFixed(0)}k';
    return '$n';
  }

  /// Stream a wordlist file, keeping only the first [_fileCap] non-empty lines.
  static Future<List<String>> _streamList(File f) async {
    final out = <String>[];
    // allowMalformed: rockyou-style lists carry non-UTF-8 bytes that would
    // otherwise throw "Missing extension byte" mid-stream.
    final lines = f.openRead().transform(const Utf8Decoder(allowMalformed: true)).transform(const LineSplitter());
    await for (final line in lines) {
      final t = line.trimRight();
      if (t.isEmpty) continue;
      out.add(t);
      if (out.length >= _fileCap) break;
    }
    return out;
  }

  /// Pick a wordlist from the app's wordlists folder (where the operator pushes
  /// their lists). Streamed and capped so even a rockyou-sized file is safe.
  Future<void> _pickWordlist({required bool forUsers}) async {
    final List<File> files;
    try {
      files = await widget.app.wordlistFiles();
    } catch (e) {
      if (mounted) _snack('Could not read the wordlists folder: $e');
      return;
    }
    if (!mounted) return;
    if (files.isEmpty) {
      await showDialog<void>(
        context: context,
        builder: (c) => AlertDialog(
          title: const Text('No wordlist files found'),
          content: const Text(
              'Put .txt / .lst files in a "wordlists" folder inside the app\'s files directory:\n\n'
              '/sdcard/Android/data/edu.mad.obsidian_audit/files/wordlists/\n\n'
              'e.g.  adb push rockyou.txt /sdcard/Android/data/edu.mad.obsidian_audit/files/wordlists/'),
          actions: [TextButton(onPressed: () => Navigator.pop(c), child: const Text('OK'))],
        ),
      );
      return;
    }
    final file = await showDialog<File>(
      context: context,
      builder: (c) => SimpleDialog(
        title: Text(forUsers ? 'Choose a username list' : 'Choose a password list'),
        children: [
          for (final f in files)
            FutureBuilder<int>(
              future: f.length(),
              builder: (_, snap) => SimpleDialogOption(
                onPressed: () => Navigator.pop(c, f),
                child: Text('${_basename(f.path)}'
                    '${snap.hasData ? '   (${(snap.data! / 1048576).toStringAsFixed(1)} MB)' : ''}'),
              ),
            ),
        ],
      ),
    );
    if (file == null || !mounted) return;
    final list = await _streamList(file);
    if (!mounted) return;
    if (list.isEmpty) {
      _snack('That file was empty.');
      return;
    }
    final label = '${_basename(file.path)} · ${_count(list.length)}'
        '${list.length >= _fileCap ? '+ (capped)' : ''} entries';
    setState(() {
      if (forUsers) {
        usersFile = list;
        usersFileLabel = label;
      } else {
        pwFile = list;
        pwFileLabel = label;
      }
    });
    _snack('Loaded ${list.length} ${forUsers ? 'usernames' : 'passwords'} from ${_basename(file.path)}.');
  }

  HydraConfig _config() => HydraConfig(
        service: service,
        host: host.text.trim(),
        port: int.tryParse(port.text.trim()) ?? service.defaultPort,
        usernames: usersFile ?? Hydra.parseList(users.text),
        passwords: pwFile ?? Hydra.parseList(passwords.text),
        useUsername: useUsername,
        concurrency: int.tryParse(concurrency.text.trim()) ?? 8,
        stopOnSuccess: stopOnSuccess,
        tls: tls,
        httpPath: httpPath.text.trim().isEmpty ? '/' : httpPath.text.trim(),
        httpFormBody: httpBody.text,
        httpFailRegex: httpFail.text,
      );

  Future<void> start() async {
    FocusScope.of(context).unfocus();
    final cfg = _config();
    if (cfg.host.isEmpty) {
      _snack('Enter a target host.');
      return;
    }
    if (cfg.passwords.isEmpty) {
      _snack('Add at least one password (one per line, or Load .txt).');
      return;
    }
    final needUser = service.userMode == UserMode.required && useUsername;
    if (needUser && cfg.usernames.isEmpty) {
      _snack('This service needs a username. Add one (or a list), or turn off "Use username".');
      return;
    }
    setState(() {
      busy = true;
      cancel = false;
      results.clear();
      _sent = 0;
      _total = Hydra.plannedAttempts(cfg);
    });
    final log = widget.app.logToolRun('Hydra', '${service.label} · ${cfg.host}:${cfg.port}');
    await for (final a in Hydra.run(cfg, isCancelled: () => cancel)) {
      if (!mounted) return;
      setState(() {
        results.add(a);
        _sent = results.length;
      });
    }
    final hits = results.where((r) => r.success).toList();
    final shownAttempts = results.length > 500 ? results.take(500).toList() : results;
    widget.app.finishToolRun(
      log,
      hits.isEmpty
          ? '${results.length} tried · no valid credentials'
          : '${hits.length} valid: ${hits.map((h) => h.label).take(3).join(', ')}',
      findingsAdded: 0,
      details: [
        'Target: ${service.label} · ${cfg.host}:${cfg.port}',
        '${results.length} attempt(s) · ${hits.length} valid',
        '',
        if (hits.isNotEmpty) ...[
          'VALID CREDENTIALS:',
          for (final h in hits) '  ${h.label}${h.detail.isEmpty ? '' : '  (${h.detail})'}',
          '',
        ],
        'Attempts:',
        for (final r in shownAttempts)
          '  ${r.success ? 'OK' : '--'}  ${r.label}${r.detail.isEmpty ? '' : '  ${r.detail}'}  ${r.ms}ms',
        if (results.length > 500) '  …(${results.length - 500} more)',
      ].join('\n'),
    );
    if (mounted) setState(() => busy = false);
  }

  void _snack(String m) => ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(m)));

  @override
  Widget build(BuildContext context) {
    final mode = service.userMode;
    final showUser = mode != UserMode.none && useUsername;
    final hits = results.where((r) => r.success).toList();
    return Scaffold(
      appBar: AppBar(title: const Text('Hydra - credential auditor')),
      body: ListView(padding: const EdgeInsets.all(14), children: [
        Container(
          padding: const EdgeInsets.all(10),
          decoration: BoxDecoration(
            color: const Color(0xff2a2030),
            borderRadius: BorderRadius.circular(8),
            border: Border.all(color: const Color(0xff5a3a4a)),
          ),
          child: const Text('Authorized targets only. Online password guessing is intrusive and can lock '
              'accounts - run it only against systems you own or have written permission to test.',
              style: TextStyle(fontSize: 12.5)),
        ),
        const SizedBox(height: 14),

        DropdownButtonFormField<CredService>(
          initialValue: service,
          decoration: const InputDecoration(labelText: 'Service', isDense: true, border: OutlineInputBorder()),
          onChanged: busy ? null : (v) => _onService(v!),
          items: [for (final s in CredService.values) DropdownMenuItem(value: s, child: Text(s.label))],
        ),
        const SizedBox(height: 10),
        Row(children: [
          Expanded(flex: 3, child: TextField(controller: host, enabled: !busy,
              decoration: const InputDecoration(labelText: 'Target host / IP', isDense: true, border: OutlineInputBorder()))),
          const SizedBox(width: 10),
          Expanded(child: TextField(controller: port, enabled: !busy, keyboardType: TextInputType.number,
              decoration: const InputDecoration(labelText: 'Port', isDense: true, border: OutlineInputBorder()))),
        ]),
        const SizedBox(height: 10),

        // Username handling
        if (mode == UserMode.none)
          const Padding(
            padding: EdgeInsets.only(bottom: 4),
            child: Text('Password-only service - no username is used.', style: TextStyle(fontSize: 12, color: _muted)),
          )
        else
          Row(children: [
            const Expanded(child: Text('Use username', style: TextStyle(fontWeight: FontWeight.w600))),
            if (mode == UserMode.optional)
              const Text('optional  ', style: TextStyle(fontSize: 11, color: _muted)),
            Switch(value: useUsername, onChanged: busy ? null : (v) => setState(() => useUsername = v)),
          ]),
        if (showUser) ...[
          _loaderLabel('Usernames (one per line)', () => _pickWordlist(forUsers: true)),
          if (usersFileLabel != null)
            _fileChip(usersFileLabel!, () => setState(() { usersFile = null; usersFileLabel = null; }))
          else
            TextField(controller: users, enabled: !busy, maxLines: 4, style: _mono,
                decoration: const InputDecoration(border: OutlineInputBorder(), isDense: true, hintText: 'admin\nroot\nuser')),
          const SizedBox(height: 10),
        ],

        _loaderLabel(mode == UserMode.none ? 'Passwords / strings (one per line)' : 'Passwords (one per line)',
            () => _pickWordlist(forUsers: false)),
        if (pwFileLabel != null)
          _fileChip(pwFileLabel!, () => setState(() { pwFile = null; pwFileLabel = null; }))
        else
          TextField(controller: passwords, enabled: !busy, maxLines: 5, style: _mono,
              decoration: const InputDecoration(border: OutlineInputBorder(), isDense: true, hintText: 'password\n123456\nadmin')),
        const SizedBox(height: 10),

        if (service.isHttp) ...[
          TextField(controller: httpPath, enabled: !busy,
              decoration: const InputDecoration(labelText: 'Path', isDense: true, border: OutlineInputBorder(), hintText: '/login')),
          if (service == CredService.httpForm) ...[
            const SizedBox(height: 8),
            TextField(controller: httpBody, enabled: !busy, style: _mono,
                decoration: const InputDecoration(labelText: 'POST body (^USER^ / ^PASS^)', isDense: true, border: OutlineInputBorder())),
            const SizedBox(height: 8),
            TextField(controller: httpFail, enabled: !busy, style: _mono,
                decoration: const InputDecoration(labelText: 'Failure marker (regex) - absent ⇒ success', isDense: true, border: OutlineInputBorder())),
          ],
          Row(children: [
            const Text('HTTPS (TLS)', style: TextStyle(fontSize: 13, color: _muted)),
            const Spacer(),
            Switch(value: tls, onChanged: busy ? null : (v) => setState(() => tls = v)),
          ]),
        ],

        Row(children: [
          Expanded(child: TextField(controller: concurrency, enabled: !busy, keyboardType: TextInputType.number,
              decoration: const InputDecoration(labelText: 'Parallel tasks', isDense: true, border: OutlineInputBorder()))),
          const SizedBox(width: 12),
          Expanded(child: Row(children: [
            const Expanded(child: Text('Stop on first hit', style: TextStyle(fontSize: 13, color: _muted))),
            Switch(value: stopOnSuccess, onChanged: busy ? null : (v) => setState(() => stopOnSuccess = v)),
          ])),
        ]),
        const SizedBox(height: 8),

        ProgressButton(
          busy: busy,
          onPressed: start,
          icon: Icons.vpn_key,
          label: 'Start',
          busyLabel: '$_sent${_total > 0 ? ' / $_total' : ''} tried',
          progress: _total > 0 ? _sent / _total : null,
          onStop: () => setState(() => cancel = true),
          color: _bad,
        ),

        // Equivalent hydra command
        const SizedBox(height: 12),
        _commandCard(),

        if (busy || results.isNotEmpty) ...[
          const SizedBox(height: 14),
          Row(children: [
            Text('$_sent${_total > 0 ? ' / $_total' : ''} tried · ${hits.length} valid',
                style: const TextStyle(fontWeight: FontWeight.w700)),
          ]),
          if (hits.isNotEmpty) ...[
            const SizedBox(height: 6),
            for (final h in hits)
              Container(
                margin: const EdgeInsets.only(bottom: 4),
                padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
                decoration: BoxDecoration(color: const Color(0x3349e7b7), borderRadius: BorderRadius.circular(6)),
                child: Row(children: [
                  const Icon(Icons.check_circle, color: _ok, size: 18),
                  const SizedBox(width: 8),
                  Expanded(child: SelectableText(h.label, style: _mono.copyWith(fontWeight: FontWeight.w600))),
                ]),
              ),
          ],
          const SizedBox(height: 6),
          const Text('Attempts', style: TextStyle(fontSize: 12, color: _muted, fontWeight: FontWeight.w600)),
          const SizedBox(height: 4),
          Container(
            decoration: BoxDecoration(color: const Color(0x14ffffff), borderRadius: BorderRadius.circular(8)),
            child: Column(children: [
              for (final r in results.reversed.take(200))
                Padding(
                  padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
                  child: Row(children: [
                    Icon(r.success ? Icons.check : Icons.close, size: 14, color: r.success ? _ok : _bad),
                    const SizedBox(width: 8),
                    Expanded(flex: 3, child: Text(r.label, style: _mono, maxLines: 1, overflow: TextOverflow.ellipsis)),
                    Expanded(flex: 4, child: Text(r.detail, style: _mono.copyWith(color: _muted, fontSize: 11), maxLines: 1, overflow: TextOverflow.ellipsis)),
                    Text('${r.ms}ms', style: _mono.copyWith(color: _muted, fontSize: 11)),
                  ]),
                ),
            ]),
          ),
          const Padding(
            padding: EdgeInsets.only(top: 8),
            child: Text('Obsidian performs the logins itself and reports which pairs authenticate. '
                'It does not act on the accounts. Authorized testing only.',
                style: TextStyle(fontSize: 11, color: _muted)),
          ),
        ],
      ]),
    );
  }

  Widget _loaderLabel(String label, VoidCallback onLoad) => Row(children: [
        Expanded(child: Text(label, style: const TextStyle(fontSize: 12, color: _muted, fontWeight: FontWeight.w600))),
        TextButton.icon(
          onPressed: busy ? null : onLoad,
          icon: const Icon(Icons.folder_open, size: 16),
          label: const Text('Load list'),
          style: TextButton.styleFrom(padding: const EdgeInsets.symmetric(horizontal: 8), visualDensity: VisualDensity.compact),
        ),
      ]);

  Widget _fileChip(String label, VoidCallback onClear) => Container(
        margin: const EdgeInsets.only(top: 2),
        padding: const EdgeInsets.fromLTRB(10, 4, 4, 4),
        decoration: BoxDecoration(
          color: const Color(0x1a5f9dff),
          borderRadius: BorderRadius.circular(8),
          border: Border.all(color: const Color(0x335f9dff)),
        ),
        child: Row(children: [
          const Icon(Icons.description_outlined, size: 18, color: Color(0xff5f9dff)),
          const SizedBox(width: 8),
          Expanded(child: Text(label, style: const TextStyle(fontSize: 12.5))),
          IconButton(
            tooltip: 'Clear',
            visualDensity: VisualDensity.compact,
            icon: const Icon(Icons.close, size: 16),
            onPressed: busy ? null : onClear,
          ),
        ]),
      );

  Widget _commandCard() {
    final cmd = Hydra.hydraCommand(_config());
    return Container(
      padding: const EdgeInsets.all(10),
      decoration: BoxDecoration(color: const Color(0x14ffffff), borderRadius: BorderRadius.circular(8)),
      child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Row(children: [
          const Expanded(child: Text('Equivalent THC-Hydra command', style: TextStyle(fontSize: 11, color: _muted, fontWeight: FontWeight.w600))),
          IconButton(
            tooltip: 'Copy',
            icon: const Icon(Icons.copy, size: 16),
            visualDensity: VisualDensity.compact,
            onPressed: () => Clipboard.setData(ClipboardData(text: cmd)),
          ),
        ]),
        SelectableText(cmd, style: _mono.copyWith(fontSize: 11.5)),
      ]),
    );
  }
}
