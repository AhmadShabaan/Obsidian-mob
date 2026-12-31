import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../app_state.dart';
import '../burp_tools.dart';
import '../capture.dart';
import '../protocol_decode.dart';
import '../widgets.dart';

/// Cap on payloads streamed from a device wordlist into an Intruder set, so a
/// 14M-line list (rockyou) neither exhausts memory nor queues millions of HTTP
/// requests. The loaded chip shows when this cap was hit.
const int _intruderListCap = 50000;

const _mono = TextStyle(fontFamily: 'monospace', fontSize: 12.5, height: 1.35);
const _muted = Color(0xff8e99ab);

Color _statusColor(int s) {
  if (s == 0) return _muted;
  if (s < 300) return const Color(0xff49e7b7);
  if (s < 400) return const Color(0xff5f9dff);
  if (s < 500) return const Color(0xffffb631);
  return const Color(0xffff3b5c);
}

// ===========================================================================
// Repeater
// ===========================================================================
class RepeaterPage extends StatefulWidget {
  const RepeaterPage({super.key, required this.app, this.seed});
  final AppState app;
  final HttpExchange? seed;
  @override
  State<RepeaterPage> createState() => _RepeaterPageState();
}

class _RepeaterPageState extends State<RepeaterPage> {
  final url = TextEditingController();
  final headers = TextEditingController();
  final body = TextEditingController();
  String method = 'GET';
  bool follow = false;
  bool busy = false;
  final history = <HttpExchange>[];
  HttpExchange? current;
  int _respTab = 0; // 0 = raw, 1 = body, 2 = headers

  @override
  void initState() {
    super.initState();
    final s = widget.seed;
    if (s != null) {
      method = Repeater.commonMethods.contains(s.method) ? s.method : 'GET';
      url.text = s.url;
      headers.text = s.reqHeaders.entries.map((e) => '${e.key}: ${e.value}').join('\n');
      body.text = s.reqBody;
    }
  }

  Future<void> send() async {
    FocusScope.of(context).unfocus();
    if (url.text.trim().isEmpty) return;
    setState(() => busy = true);
    final log = widget.app.logToolRun('Repeater', url.text.trim());
    final ex = await Repeater.send(
      method: method,
      url: url.text.trim(),
      headers: Repeater.parseHeaderBlock(headers.text),
      body: body.text,
      followRedirects: follow,
    );
    widget.app.finishToolRun(log, ex.ok ? '$method → ${ex.status} · ${ex.respBytes}B · ${ex.elapsedMs}ms' : 'Error: ${ex.error}',
        details: ex.ok
            ? '$method ${url.text.trim()} → ${ex.statusLine} · ${ex.respBytes}B · ${ex.elapsedMs}ms\n\n'
                '${ex.rawResponse.length > 8000 ? '${ex.rawResponse.substring(0, 8000)}\n…(truncated)' : ex.rawResponse}'
            : 'Error: ${ex.error}');
    if (!mounted) return;
    setState(() {
      current = ex;
      history.insert(0, ex);
      if (history.length > 50) history.removeLast();
      busy = false;
      _respTab = 0;
    });
  }

  void _loadFromHistory(HttpExchange ex) {
    setState(() {
      method = Repeater.commonMethods.contains(ex.method) ? ex.method : 'GET';
      url.text = ex.url;
      headers.text = ex.reqHeaders.entries.map((e) => '${e.key}: ${e.value}').join('\n');
      body.text = ex.reqBody;
      current = ex;
      _respTab = 0;
    });
  }

  @override
  void dispose() {
    url.dispose(); headers.dispose(); body.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final ex = current;
    return Scaffold(
      appBar: AppBar(title: const Text('Repeater'), actions: [
        IconButton(
          tooltip: 'Send to Intruder',
          icon: const Icon(Icons.my_location),
          onPressed: url.text.trim().isEmpty ? null : () {
            final seed = HttpExchange(
              method: method, url: url.text.trim(),
              reqHeaders: Repeater.parseHeaderBlock(headers.text),
              reqBody: body.text, at: DateTime.now(),
            );
            Navigator.of(context).push(MaterialPageRoute(builder: (_) => IntruderPage(app: widget.app, seed: seed)));
          },
        ),
        if (history.isNotEmpty)
          IconButton(
            tooltip: 'Request history',
            icon: const Icon(Icons.history),
            onPressed: () => showModalBottomSheet(
              context: context,
              showDragHandle: true,
              builder: (_) => ListView(
                children: [
                  for (final h in history)
                    ListTile(
                      dense: true,
                      leading: Icon(Icons.circle, size: 12, color: _statusColor(h.status)),
                      title: Text('${h.method}  ${h.url}', maxLines: 1, overflow: TextOverflow.ellipsis),
                      subtitle: Text(h.ok ? '${h.status} · ${h.respBytes}B · ${h.elapsedMs}ms' : (h.error ?? 'error')),
                      onTap: () { Navigator.pop(context); _loadFromHistory(h); },
                    ),
                ],
              ),
            ),
          ),
      ]),
      body: ListView(padding: const EdgeInsets.all(14), children: [
        Row(children: [
          DropdownButton<String>(
            value: method,
            onChanged: busy ? null : (v) => setState(() => method = v!),
            items: [for (final m in Repeater.commonMethods) DropdownMenuItem(value: m, child: Text(m))],
          ),
          const SizedBox(width: 10),
          Expanded(child: TextField(
            controller: url,
            enabled: !busy,
            keyboardType: TextInputType.url,
            decoration: const InputDecoration(hintText: 'https://host/path?x=1', isDense: true),
            onSubmitted: (_) => send(),
          )),
        ]),
        const SizedBox(height: 10),
        _label('Request headers (one per line)'),
        TextField(
          controller: headers,
          enabled: !busy,
          maxLines: 5,
          style: _mono,
          decoration: const InputDecoration(
            hintText: 'Content-Type: application/json\nAuthorization: Bearer …',
            border: OutlineInputBorder(), isDense: true,
          ),
        ),
        const SizedBox(height: 10),
        _label('Request body'),
        TextField(
          controller: body,
          enabled: !busy,
          maxLines: 6,
          style: _mono,
          decoration: const InputDecoration(border: OutlineInputBorder(), isDense: true, hintText: 'name=value&…  or  {"json":true}'),
        ),
        const SizedBox(height: 8),
        Row(children: [
          const Text('Follow redirects', style: TextStyle(fontSize: 13, color: _muted)),
          const Spacer(),
          Switch(value: follow, onChanged: busy ? null : (v) => setState(() => follow = v)),
        ]),
        ProgressButton(
          busy: busy,
          onPressed: send,
          icon: Icons.send,
          label: 'Send',
          busyLabel: 'Sending…',
        ),
        if (ex != null) ...[
          const SizedBox(height: 16),
          Card(
            color: _statusColor(ex.status).withValues(alpha: 0.15),
            child: ListTile(
              dense: true,
              leading: Icon(ex.ok ? Icons.call_received : Icons.error_outline, color: _statusColor(ex.status)),
              title: Text(ex.ok ? ex.statusLine : 'Request failed'),
              subtitle: Text(ex.ok ? '${ex.respBytes} bytes · ${ex.elapsedMs} ms · ${ex.respHeaders.length} headers' : (ex.error ?? '')),
              trailing: ex.ok ? IconButton(
                tooltip: 'Copy response',
                icon: const Icon(Icons.copy_all_outlined),
                onPressed: () async {
                  await Clipboard.setData(ClipboardData(text: ex.rawResponse));
                  if (context.mounted) ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('Response copied.')));
                },
              ) : null,
            ),
          ),
          if (ex.ok) ...[
            SegmentedButton<int>(
              segments: const [
                ButtonSegment(value: 0, label: Text('Raw')),
                ButtonSegment(value: 1, label: Text('Body')),
                ButtonSegment(value: 2, label: Text('Headers')),
              ],
              selected: {_respTab},
              onSelectionChanged: (s) => setState(() => _respTab = s.first),
              showSelectedIcon: false,
            ),
            const SizedBox(height: 8),
            Container(
              width: double.infinity,
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(color: const Color(0x14ffffff), borderRadius: BorderRadius.circular(8)),
              child: SelectableText(
                switch (_respTab) {
                  1 => ex.respBody,
                  2 => ex.respHeaders.map((h) => '${h.key}: ${h.value}').join('\n'),
                  _ => ex.rawResponse,
                },
                style: _mono,
              ),
            ),
          ],
        ],
      ]),
    );
  }

  Widget _label(String t) => Padding(
        padding: const EdgeInsets.only(bottom: 4),
        child: Text(t, style: const TextStyle(fontSize: 12, color: _muted, fontWeight: FontWeight.w600)),
      );
}

// ===========================================================================
// Intruder - web credential guessing / HTTP fuzzing (authorized testing only)
// ===========================================================================
class IntruderPage extends StatefulWidget {
  const IntruderPage({super.key, required this.app, this.seed});
  final AppState app;
  final HttpExchange? seed; // prefilled when sent from Repeater
  @override
  State<IntruderPage> createState() => _IntruderPageState();
}

class _IntruderPageState extends State<IntruderPage> {
  final url = TextEditingController();
  final headers = TextEditingController();
  final body = TextEditingController();
  final grep = TextEditingController();
  final payloadControllers = <TextEditingController>[]; // one per set
  // Payload sets loaded from a big device wordlist, kept out of the TextField so
  // rockyou-sized lists don't freeze the UI. Keyed by set index.
  final loadedSets = <int, ({String label, List<String> items})>{};
  String method = 'POST';
  AttackType attack = AttackType.clusterBomb;
  bool follow = false;
  bool busy = false;
  bool cancel = false;
  final results = <IntruderResult>[];
  int _sort = 0; // 0=#,1=status,2=length,3=time
  int _sent = 0, _total = 0;

  @override
  void initState() {
    super.initState();
    final s = widget.seed;
    if (s != null) {
      method = s.method;
      url.text = s.url;
      headers.text = s.reqHeaders.entries.map((e) => '${e.key}: ${e.value}').join('\n');
      body.text = s.reqBody;
    }
  }

  int get _positions => Intruder.positionsIn([url.text, headers.text, body.text]).length;
  int get _setCount => attack.perPosition ? _positions : (_positions > 0 ? 1 : 0);

  void _syncSetEditors() {
    final want = _setCount;
    while (payloadControllers.length < want) {
      payloadControllers.add(TextEditingController());
    }
    while (payloadControllers.length > want) {
      payloadControllers.removeLast().dispose();
    }
    loadedSets.removeWhere((i, _) => i >= want); // drop lists for removed sets
  }

  static String _basename(String p) => p.split(RegExp(r'[\\/]')).last;

  /// Load a payload set from the app's wordlists folder (username.txt, rockyou,
  /// etc.), streaming and capping so huge files stay usable.
  Future<void> _pickWordlist(int index) async {
    final List<File> files;
    try {
      files = await widget.app.wordlistFiles();
    } catch (e) {
      _snack('Could not read the wordlists folder: $e');
      return;
    }
    if (!mounted) return;
    if (files.isEmpty) {
      await showDialog<void>(
        context: context,
        builder: (c) => AlertDialog(
          title: const Text('No wordlist files found'),
          content: const Text(
              'Put .txt / .lst files in the app\'s wordlists folder:\n\n'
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
        title: const Text('Choose a wordlist'),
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
    final items = <String>[];
    try {
      final lines = file
          .openRead()
          .transform(const Utf8Decoder(allowMalformed: true))
          .transform(const LineSplitter());
      await for (final line in lines) {
        final t = line.trimRight();
        if (t.isEmpty) continue;
        items.add(t);
        if (items.length >= _intruderListCap) break;
      }
    } catch (e) {
      if (mounted) _snack('Could not read the file: $e');
      return;
    }
    if (!mounted) return;
    if (items.isEmpty) {
      _snack('That file was empty.');
      return;
    }
    final capped = items.length >= _intruderListCap;
    setState(() {
      loadedSets[index] = (
        label: '${_basename(file.path)} · ${items.length}${capped ? '+ (capped)' : ''} entries',
        items: items,
      );
    });
  }

  void _wrapSelection(TextEditingController c) {
    final sel = c.selection;
    final t = c.text;
    if (sel.isValid && !sel.isCollapsed) {
      final chosen = t.substring(sel.start, sel.end);
      c.text = t.replaceRange(sel.start, sel.end, '§$chosen§');
    } else {
      c.text = '$t§§';
    }
    setState(() {});
  }

  Future<void> start() async {
    FocusScope.of(context).unfocus();
    _syncSetEditors();
    if (_positions == 0) {
      _snack('Mark at least one payload position with § markers (select text, then “Mark §”).');
      return;
    }
    final sets = [
      for (var i = 0; i < payloadControllers.length; i++)
        loadedSets[i]?.items ?? Intruder.parseList(payloadControllers[i].text),
    ];
    if (sets.any((s) => s.isEmpty)) {
      _snack('Add payloads to every set (one per line, or Load list).');
      return;
    }
    final cfg = IntruderConfig(
      attack: attack,
      method: method,
      url: url.text.trim(),
      headersRaw: headers.text,
      body: body.text,
      payloadSets: sets,
      grepMatch: grep.text.trim().isEmpty ? null : grep.text.trim(),
      followRedirects: follow,
    );
    final planned = Intruder.assignments(attack, _positions, attack.perPosition ? sets : [sets.first]).length;
    setState(() { busy = true; cancel = false; results.clear(); _sent = 0; _total = planned; });
    final log = widget.app.logToolRun('Intruder', url.text.trim());
    await for (final r in Intruder.run(cfg, isCancelled: () => cancel)) {
      if (!mounted) return;
      setState(() { results.add(r); _sent = results.length; });
    }
    final matched = results.where((r) => r.matched).length;
    widget.app.finishToolRun(log, '${results.length} request(s)${cfg.grepMatch == null ? '' : ' · $matched matched'}',
        details: [
          '${results.length} request(s)${cfg.grepMatch == null ? '' : ' · $matched matched'}',
          '',
          'payloads\tstatus\tlen\tms\tmatch',
          for (final r in results)
            '${r.payloads.join(',')}\t${r.status}\t${r.length}\t${r.elapsedMs}\t${r.matched ? '✓' : ''}',
        ].join('\n'));
    if (mounted) setState(() => busy = false);
  }

  Future<void> _loadPayloadFile(int index) async {
    final picked = await widget.app.pickTextFile();
    if (!mounted || picked == null) return;
    final list = Intruder.parseList(picked.content);
    if (list.isEmpty) {
      _snack('No usable lines in ${picked.name}.');
      return;
    }
    setState(() => payloadControllers[index].text = list.join('\n'));
    _snack('Loaded ${list.length} payload(s) from ${picked.name}.');
  }

  void _snack(String m) => ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(m)));

  List<IntruderResult> get _sorted {
    final list = [...results];
    switch (_sort) {
      case 1: list.sort((a, b) => a.status.compareTo(b.status));
      case 2: list.sort((a, b) => b.length.compareTo(a.length));
      case 3: list.sort((a, b) => b.elapsedMs.compareTo(a.elapsedMs));
      default: list.sort((a, b) => a.id.compareTo(b.id));
    }
    return list;
  }

  @override
  void dispose() {
    url.dispose(); headers.dispose(); body.dispose(); grep.dispose();
    for (final c in payloadControllers) { c.dispose(); }
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    _syncSetEditors();
    final positions = _positions;
    return Scaffold(
      appBar: AppBar(title: const Text('Intruder')),
      body: ListView(padding: const EdgeInsets.all(14), children: [
        const Text('Web credential guessing / HTTP fuzzer. Mark each payload position with § … §, '
            'choose an attack, add your payload lists, and read the response table. Authorized targets only.',
            style: TextStyle(fontSize: 12, color: _muted)),
        const SizedBox(height: 12),
        Row(children: [
          DropdownButton<String>(
            value: method,
            onChanged: busy ? null : (v) => setState(() => method = v!),
            items: [for (final m in Repeater.commonMethods) DropdownMenuItem(value: m, child: Text(m))],
          ),
          const SizedBox(width: 10),
          Expanded(child: TextField(
            controller: url, enabled: !busy,
            decoration: const InputDecoration(hintText: 'https://host/login?u=§admin§', isDense: true),
          )),
          IconButton(tooltip: 'Mark selection §', onPressed: busy ? null : () => _wrapSelection(url), icon: const Text('§', style: TextStyle(fontSize: 20))),
        ]),
        const SizedBox(height: 8),
        _labelRow('Headers', busy ? null : () => _wrapSelection(headers)),
        TextField(controller: headers, enabled: !busy, maxLines: 4, style: _mono,
            decoration: const InputDecoration(border: OutlineInputBorder(), isDense: true,
                hintText: 'Content-Type: application/x-www-form-urlencoded')),
        const SizedBox(height: 8),
        _labelRow('Body', busy ? null : () => _wrapSelection(body)),
        TextField(controller: body, enabled: !busy, maxLines: 4, style: _mono,
            decoration: const InputDecoration(border: OutlineInputBorder(), isDense: true,
                hintText: 'username=§admin§&password=§pass§')),
        const SizedBox(height: 12),
        DropdownButtonFormField<AttackType>(
          initialValue: attack,
          decoration: const InputDecoration(labelText: 'Attack type', isDense: true, border: OutlineInputBorder()),
          onChanged: busy ? null : (v) => setState(() => attack = v!),
          items: [for (final a in AttackType.values) DropdownMenuItem(value: a, child: Text(a.label))],
        ),
        Padding(padding: const EdgeInsets.only(top: 4), child: Text(attack.blurb, style: const TextStyle(fontSize: 11, color: _muted))),
        const SizedBox(height: 6),
        Text('$positions position(s) marked · $_setCount payload set(s)',
            style: const TextStyle(fontSize: 12, color: _muted)),
        const SizedBox(height: 8),
        for (var i = 0; i < payloadControllers.length; i++) ...[
          Row(children: [
            Expanded(
              child: Text(attack.perPosition ? 'Payload set ${i + 1} (position ${i + 1})' : 'Payload set (one per line)',
                  style: const TextStyle(fontSize: 12, color: _muted, fontWeight: FontWeight.w600)),
            ),
            TextButton.icon(
              onPressed: busy ? null : () => _pickWordlist(i),
              icon: const Icon(Icons.folder_open, size: 16),
              label: const Text('Load list'),
              style: TextButton.styleFrom(padding: const EdgeInsets.symmetric(horizontal: 8), visualDensity: VisualDensity.compact),
            ),
            TextButton.icon(
              onPressed: busy ? null : () => _loadPayloadFile(i),
              icon: const Icon(Icons.upload_file, size: 16),
              label: const Text('Load .txt'),
              style: TextButton.styleFrom(padding: const EdgeInsets.symmetric(horizontal: 8), visualDensity: VisualDensity.compact),
            ),
          ]),
          if (loadedSets[i] != null)
            Container(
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
                Expanded(child: Text(loadedSets[i]!.label, style: const TextStyle(fontSize: 12.5))),
                IconButton(
                  tooltip: 'Clear',
                  visualDensity: VisualDensity.compact,
                  icon: const Icon(Icons.close, size: 16),
                  onPressed: busy ? null : () => setState(() => loadedSets.remove(i)),
                ),
              ]),
            )
          else
            TextField(controller: payloadControllers[i], enabled: !busy, maxLines: 4, style: _mono,
                decoration: const InputDecoration(border: OutlineInputBorder(), isDense: true, hintText: '(empty - paste payloads one per line, Load list, or Load .txt)')),
          const SizedBox(height: 8),
        ],
        TextField(controller: grep, enabled: !busy,
            decoration: const InputDecoration(labelText: 'Flag responses matching (regex, optional)', isDense: true,
                border: OutlineInputBorder(), hintText: 'e.g. Welcome|Set-Cookie|Invalid')),
        const SizedBox(height: 8),
        Row(children: [
          const Text('Follow redirects', style: TextStyle(fontSize: 13, color: _muted)),
          const Spacer(),
          Switch(value: follow, onChanged: busy ? null : (v) => setState(() => follow = v)),
        ]),
        Row(children: [
          Expanded(
            child: ProgressButton(
              busy: busy,
              onPressed: start,
              icon: Icons.play_arrow,
              label: 'Start attack',
              busyLabel: '$_sent${_total > 0 ? ' / $_total' : ''} sent',
              progress: _total > 0 ? _sent / _total : null,
              onStop: () => setState(() => cancel = true),
            ),
          ),
        ]),
        if (busy || results.isNotEmpty) ...[
          const SizedBox(height: 12),
          Row(children: [
            Text('$_sent${_total > 0 ? ' / $_total' : ''} sent · ${results.where((r) => r.matched).length} flagged',
                style: const TextStyle(fontWeight: FontWeight.w600)),
            const Spacer(),
            DropdownButton<int>(
              value: _sort,
              onChanged: (v) => setState(() => _sort = v!),
              items: const [
                DropdownMenuItem(value: 0, child: Text('Sort: #')),
                DropdownMenuItem(value: 1, child: Text('Sort: status')),
                DropdownMenuItem(value: 2, child: Text('Sort: length')),
                DropdownMenuItem(value: 3, child: Text('Sort: time')),
              ],
            ),
          ]),
          const SizedBox(height: 4),
          Container(
            decoration: BoxDecoration(color: const Color(0x14ffffff), borderRadius: BorderRadius.circular(8)),
            child: Column(children: [
              const Padding(
                padding: EdgeInsets.fromLTRB(10, 8, 10, 6),
                child: Row(children: [
                  SizedBox(width: 34, child: Text('#', style: _th)),
                  Expanded(flex: 3, child: Text('Payload', style: _th)),
                  SizedBox(width: 50, child: Text('Status', style: _th)),
                  SizedBox(width: 60, child: Text('Length', style: _th)),
                  SizedBox(width: 52, child: Text('Time', style: _th)),
                ]),
              ),
              for (final r in _sorted)
                Container(
                  color: r.matched ? const Color(0x3349e7b7) : Colors.transparent,
                  padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
                  child: Row(children: [
                    SizedBox(width: 34, child: Text('${r.id}', style: _mono)),
                    Expanded(flex: 3, child: Text(r.error != null ? '⚠ ${r.error}' : r.payloads.join(' · '),
                        style: _mono.copyWith(color: r.error != null ? const Color(0xffff8b41) : null),
                        maxLines: 1, overflow: TextOverflow.ellipsis)),
                    SizedBox(width: 50, child: Text(r.status == 0 ? '-' : '${r.status}',
                        style: _mono.copyWith(color: _statusColor(r.status)))),
                    SizedBox(width: 60, child: Text('${r.length}', style: _mono)),
                    SizedBox(width: 52, child: Text('${r.elapsedMs}', style: _mono)),
                  ]),
                ),
            ]),
          ),
          const Padding(
            padding: EdgeInsets.only(top: 8),
            child: Text('Read the table: an outlier status, length or a flagged (green) row is the signal - '
                'Intruder reports, it does not decide. Authorized testing only.',
                style: TextStyle(fontSize: 11, color: _muted)),
          ),
        ],
      ]),
    );
  }

  Widget _labelRow(String t, VoidCallback? onMark) => Row(children: [
        Text(t, style: const TextStyle(fontSize: 12, color: _muted, fontWeight: FontWeight.w600)),
        const Spacer(),
        TextButton(onPressed: onMark, child: const Text('Mark §')),
      ]);
}

const _th = TextStyle(fontSize: 11, fontWeight: FontWeight.w700, color: _muted);

// ===========================================================================
// Decoder & Comparer
// ===========================================================================
class DecoderComparerPage extends StatefulWidget {
  const DecoderComparerPage({super.key});
  @override
  State<DecoderComparerPage> createState() => _DecoderComparerPageState();
}

class _DecoderComparerPageState extends State<DecoderComparerPage> {
  @override
  Widget build(BuildContext context) => DefaultTabController(
        length: 2,
        child: Scaffold(
          appBar: AppBar(
            title: const Text('Decoder & Comparer'),
            bottom: const TabBar(tabs: [Tab(text: 'Decoder'), Tab(text: 'Comparer')]),
          ),
          body: const TabBarView(children: [DecoderTab(), ComparerTab()]),
        ),
      );
}

/// Burp-style Decoder + Encoder in one tab: an Encode/Decode switch picks the
/// direction, a dropdown picks the algorithm, and the result updates live.
class DecoderTab extends StatefulWidget {
  const DecoderTab({super.key});
  @override
  State<DecoderTab> createState() => _DecoderTabState();
}

class _DecoderTabState extends State<DecoderTab> {
  final input = TextEditingController();
  final secret = TextEditingController();
  bool encode = false; // false = decode, true = encode
  late CodecOp op = _opsFor(false).first;
  String jwtAlg = 'HS256';
  String output = '';
  String? error;
  bool hexOut = false; // output view: false = text, true = hex dump

  List<CodecOp> _opsFor(bool enc) =>
      CodecOp.values.where((o) => o.isEncode == enc).toList();

  bool get _isJwtEncode => encode && op == CodecOp.jwtEncode;

  void _run() {
    setState(() {
      if (input.text.isEmpty) { output = ''; error = null; return; }
      try {
        output = Codecs.apply(op, input.text, secret: secret.text, jwtAlg: jwtAlg);
        error = null;
      } catch (e) {
        error = e is FormatException ? e.message : '$e';
        output = '';
      }
    });
  }

  void _setDirection(bool enc) {
    setState(() {
      encode = enc;
      op = _opsFor(enc).first; // reset to a valid algorithm for this direction
    });
    _run();
  }

  @override
  void dispose() { input.dispose(); secret.dispose(); super.dispose(); }

  /// A Wireshark-style hex dump of [s] (its UTF-8 bytes) for the Hex output view.
  String _hexDump(String s) {
    final b = utf8.encode(s);
    final sb = StringBuffer();
    for (var base = 0; base < b.length; base += 16) {
      sb.write(base.toRadixString(16).padLeft(4, '0'));
      sb.write('  ');
      final ascii = StringBuffer();
      for (var i = 0; i < 16; i++) {
        final idx = base + i;
        if (idx < b.length) {
          sb.write(b[idx].toRadixString(16).padLeft(2, '0'));
          sb.write(' ');
          final c = b[idx];
          ascii.write(c >= 32 && c < 127 ? String.fromCharCode(c) : '.');
        } else {
          sb.write('   ');
          ascii.write(' ');
        }
        if (i == 7) sb.write(' ');
      }
      sb.write(' ');
      sb.write(ascii.toString());
      sb.write('\n');
    }
    return sb.toString();
  }

  @override
  Widget build(BuildContext context) {
    final ops = _opsFor(encode);
    return ListView(padding: const EdgeInsets.all(14), children: [
        SegmentedButton<bool>(
          segments: const [
            ButtonSegment(value: false, label: Text('Decode'), icon: Icon(Icons.lock_open, size: 16)),
            ButtonSegment(value: true, label: Text('Encode'), icon: Icon(Icons.lock, size: 16)),
          ],
          selected: {encode},
          onSelectionChanged: (s) => _setDirection(s.first),
        ),
        const SizedBox(height: 12),
        DropdownButtonFormField<CodecOp>(
          initialValue: op,
          isExpanded: true,
          decoration: const InputDecoration(labelText: 'Algorithm', isDense: true, border: OutlineInputBorder()),
          items: [for (final o in ops) DropdownMenuItem(value: o, child: Text(o.label))],
          onChanged: (v) { if (v != null) { setState(() => op = v); _run(); } },
        ),
        const SizedBox(height: 12),
        // JWT signing controls (only when encoding a JWT).
        if (_isJwtEncode) ...[
          DropdownButtonFormField<String>(
            initialValue: jwtAlg,
            isExpanded: true,
            decoration: const InputDecoration(labelText: 'JWT algorithm', isDense: true, border: OutlineInputBorder()),
            items: [for (final a in Codecs.jwtAlgs) DropdownMenuItem(value: a, child: Text(a))],
            onChanged: (v) { if (v != null) { setState(() => jwtAlg = v); _run(); } },
          ),
          const SizedBox(height: 10),
          if (jwtAlg != 'none')
            TextField(
              controller: secret,
              style: _mono,
              onChanged: (_) => _run(),
              decoration: const InputDecoration(
                  labelText: 'Secret (HMAC key)', isDense: true, border: OutlineInputBorder()),
            ),
          if (jwtAlg != 'none') const SizedBox(height: 12),
        ],
        TextField(
          controller: input,
          maxLines: 5,
          style: _mono,
          onChanged: (_) => _run(),
          decoration: InputDecoration(
              labelText: _isJwtEncode ? 'Payload JSON' : (encode ? 'Input (plain text)' : 'Input (encoded)'),
              border: const OutlineInputBorder()),
        ),
        const SizedBox(height: 14),
        Row(children: [
          const Text('Output', style: TextStyle(fontSize: 12, color: _muted, fontWeight: FontWeight.w600)),
          const Spacer(),
          if (output.isNotEmpty) ...[
            SegmentedButton<bool>(
              style: const ButtonStyle(visualDensity: VisualDensity(horizontal: -3, vertical: -3)),
              segments: const [
                ButtonSegment(value: false, label: Text('Text')),
                ButtonSegment(value: true, label: Text('Hex')),
              ],
              selected: {hexOut},
              onSelectionChanged: (s) => setState(() => hexOut = s.first),
            ),
            IconButton(
              tooltip: 'Copy',
              icon: const Icon(Icons.copy, size: 18),
              onPressed: () async {
                await Clipboard.setData(ClipboardData(text: hexOut ? _hexDump(output) : output));
                if (context.mounted) ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('Copied.')));
              },
            ),
            IconButton(
              tooltip: 'Use as input',
              icon: const Icon(Icons.arrow_upward, size: 18),
              onPressed: () { input.text = output; setState(() => hexOut = false); _run(); },
            ),
          ],
        ]),
        if (error != null)
          Text(error!, style: TextStyle(color: Theme.of(context).colorScheme.error))
        else
          Container(
            width: double.infinity,
            constraints: const BoxConstraints(minHeight: 80),
            padding: const EdgeInsets.all(10),
            decoration: BoxDecoration(color: const Color(0x14ffffff), borderRadius: BorderRadius.circular(8)),
            child: output.isEmpty
                ? const SelectableText('-', style: _mono)
                : hexOut
                    ? SingleChildScrollView(
                        scrollDirection: Axis.horizontal,
                        child: SelectableText(_hexDump(output), style: _mono.copyWith(fontSize: 11.5)),
                      )
                    : SelectableText(output, style: _mono),
          ),
      ]);
  }
}

/// Wireshark-style packet / payload Dissector. Paste a blob (hex, Base64 or
/// raw), optionally force the starting layer ("Decode as"), and it walks the
/// protocol stack — Ethernet → IP → TCP/UDP/ICMP → DNS / TLS / HTTP — into an
/// expandable field tree with a byte-highlighting hex view. Tap any field to
/// light up the exact bytes it covers. Structure only; TLS payloads stay
/// encrypted (the handshake, SNI and JA3 are read from cleartext).
class DissectorTab extends StatefulWidget {
  const DissectorTab({super.key, this.seedHex});

  /// When set, pre-fills the input with this hex and dissects it immediately —
  /// used by "Send to Dissector" from HTTP history.
  final String? seedHex;

  @override
  State<DissectorTab> createState() => _DissectorTabState();
}

class _DissectorTabState extends State<DissectorTab> {
  final _input = TextEditingController();
  PayloadEncoding _enc = PayloadEncoding.auto;
  TopLayer _layer = TopLayer.auto;
  List<int> _bytes = const [];
  List<DissectNode> _roots = const [];
  String? _error;
  int _selOff = -1, _selLen = 0;

  static const _accent = Color(0xff5f9dff);
  static const _hexCap = 4096;

  @override
  void initState() {
    super.initState();
    if (widget.seedHex != null) {
      _input.text = widget.seedHex!;
      _enc = PayloadEncoding.hex;
      WidgetsBinding.instance.addPostFrameCallback((_) => _run());
    }
  }

  @override
  void dispose() {
    _input.dispose();
    super.dispose();
  }

  void _run() {
    setState(() {
      _selOff = -1;
      _selLen = 0;
      try {
        if (_input.text.trim().isEmpty) {
          _bytes = const [];
          _roots = const [];
          _error = null;
          return;
        }
        _bytes = decodePayload(_input.text, _enc);
        _roots = Dissector.dissect(_bytes, hint: _layer);
        _error = null;
      } catch (e) {
        _error = e is FormatException ? e.message : '$e';
        _bytes = const [];
        _roots = const [];
      }
    });
  }

  void _select(DissectNode n) {
    if (n.length <= 0) return;
    setState(() {
      _selOff = n.offset;
      _selLen = n.length;
    });
  }

  @override
  Widget build(BuildContext context) {
    return ListView(padding: const EdgeInsets.all(14), children: [
      Container(
        padding: const EdgeInsets.all(10),
        decoration: BoxDecoration(
          color: const Color(0xff2a2030),
          borderRadius: BorderRadius.circular(8),
          border: Border.all(color: const Color(0xff5a3a4a)),
        ),
        child: const Text(
          'Dissect captured or pasted bytes. Parses structure only — it does not '
          'decrypt. Authorized data only.',
          style: TextStyle(fontSize: 12.5),
        ),
      ),
      const SizedBox(height: 12),
      Row(children: [
        Expanded(
          child: DropdownButtonFormField<PayloadEncoding>(
            initialValue: _enc,
            isExpanded: true,
            decoration: const InputDecoration(labelText: 'Input', isDense: true, border: OutlineInputBorder()),
            items: [for (final e in PayloadEncoding.values) DropdownMenuItem(value: e, child: Text(e.label))],
            onChanged: (v) { if (v != null) { _enc = v; _run(); } },
          ),
        ),
        const SizedBox(width: 10),
        Expanded(
          child: DropdownButtonFormField<TopLayer>(
            initialValue: _layer,
            isExpanded: true,
            decoration: const InputDecoration(labelText: 'Decode as', isDense: true, border: OutlineInputBorder()),
            items: [for (final l in TopLayer.values) DropdownMenuItem(value: l, child: Text(l.label))],
            onChanged: (v) { if (v != null) { _layer = v; _run(); } },
          ),
        ),
      ]),
      const SizedBox(height: 12),
      TextField(
        controller: _input,
        maxLines: 6,
        minLines: 4,
        style: _mono,
        onChanged: (_) => _run(),
        decoration: const InputDecoration(
          labelText: 'Payload (hex, Base64 or raw)',
          hintText: '45 00 00 3c …  or  RQAA…',
          border: OutlineInputBorder(),
        ),
      ),
      const SizedBox(height: 10),
      Row(children: [
        FilledButton.icon(onPressed: _run, icon: const Icon(Icons.account_tree_outlined, size: 18), label: const Text('Dissect')),
        const Spacer(),
        if (_bytes.isNotEmpty) Text('${_bytes.length} bytes', style: const TextStyle(color: _muted, fontSize: 12)),
      ]),
      if (_error != null) ...[
        const SizedBox(height: 12),
        Text(_error!, style: TextStyle(color: Theme.of(context).colorScheme.error)),
      ],
      if (_roots.isNotEmpty) ...[
        const SizedBox(height: 16),
        const Text('PROTOCOL TREE', style: TextStyle(fontSize: 11, fontWeight: FontWeight.w700, color: _accent, letterSpacing: 0.5)),
        const SizedBox(height: 6),
        Container(
          width: double.infinity,
          padding: const EdgeInsets.symmetric(vertical: 4),
          decoration: BoxDecoration(color: const Color(0x14ffffff), borderRadius: BorderRadius.circular(8)),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [for (final r in _roots) ..._treeRows(r, 0)],
          ),
        ),
        const SizedBox(height: 16),
        const Text('HEX', style: TextStyle(fontSize: 11, fontWeight: FontWeight.w700, color: _accent, letterSpacing: 0.5)),
        const SizedBox(height: 6),
        _hexView(),
      ],
    ]);
  }

  List<Widget> _treeRows(DissectNode n, int depth) {
    final selected = n.length > 0 && n.offset == _selOff && n.length == _selLen;
    final rows = <Widget>[
      InkWell(
        onTap: n.length > 0 ? () => _select(n) : null,
        child: Container(
          color: selected ? _accent.withValues(alpha: 0.18) : null,
          padding: EdgeInsets.fromLTRB(10 + depth * 14.0, 3, 10, 3),
          child: RichText(
            text: TextSpan(style: _mono, children: [
              TextSpan(text: n.label, style: const TextStyle(color: Color(0xffd6ccff), fontWeight: FontWeight.w600)),
              if (n.detail.isNotEmpty) TextSpan(text: '  ${n.detail}', style: const TextStyle(color: Color(0xffc8ceda))),
            ]),
          ),
        ),
      ),
    ];
    for (final c in n.children) {
      rows.addAll(_treeRows(c, depth + 1));
    }
    return rows;
  }

  Widget _hexView() {
    final n = _bytes.length < _hexCap ? _bytes.length : _hexCap;
    final rows = <Widget>[];
    for (var base = 0; base < n; base += 16) {
      final spans = <TextSpan>[
        TextSpan(text: '${base.toRadixString(16).padLeft(4, '0')}  ', style: const TextStyle(color: _muted)),
      ];
      final ascii = StringBuffer();
      for (var i = 0; i < 16; i++) {
        final idx = base + i;
        if (idx < n) {
          final sel = _selOff >= 0 && idx >= _selOff && idx < _selOff + _selLen;
          spans.add(TextSpan(
            text: '${_bytes[idx].toRadixString(16).padLeft(2, '0')} ',
            style: TextStyle(
              color: sel ? Colors.white : const Color(0xffc8ceda),
              backgroundColor: sel ? _accent.withValues(alpha: 0.5) : null,
            ),
          ));
          final c = _bytes[idx];
          ascii.write(c >= 32 && c < 127 ? String.fromCharCode(c) : '.');
        } else {
          spans.add(const TextSpan(text: '   '));
          ascii.write(' ');
        }
        if (i == 7) spans.add(const TextSpan(text: ' '));
      }
      spans.add(TextSpan(text: '  ${ascii.toString()}', style: const TextStyle(color: _muted)));
      rows.add(RichText(text: TextSpan(style: _mono.copyWith(fontSize: 11.5), children: spans)));
    }
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(10),
      decoration: BoxDecoration(color: const Color(0xff0c0b14), borderRadius: BorderRadius.circular(8)),
      child: SingleChildScrollView(
        scrollDirection: Axis.horizontal,
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          ...rows,
          if (_bytes.length > _hexCap)
            Padding(
              padding: const EdgeInsets.only(top: 6),
              child: Text('… ${_bytes.length - _hexCap} more bytes not shown', style: const TextStyle(color: _muted, fontSize: 11)),
            ),
        ]),
      ),
    );
  }
}

/// Live packet capture (no root) via the VpnService engine. Starts/stops the
/// capture, lists packets as they arrive, and opens any one in the Dissector.
/// This device's own traffic only; authorized testing only.
class CaptureTab extends StatefulWidget {
  const CaptureTab({super.key});
  @override
  State<CaptureTab> createState() => _CaptureTabState();
}

class _CaptureTabState extends State<CaptureTab> {
  final _cap = CaptureController();
  static const _accent = Color(0xff5f9dff);

  @override
  void dispose() {
    _cap.dispose();
    super.dispose();
  }

  Future<void> _toggle() async {
    if (_cap.running) {
      await _cap.stop();
    } else {
      await _cap.start();
    }
  }

  void _open(CapturedPacket p) {
    Navigator.of(context).push(MaterialPageRoute(
      builder: (_) => Scaffold(
        appBar: AppBar(title: const Text('Dissector')),
        body: DissectorTab(seedHex: p.hex),
      ),
    ));
  }

  Widget _chip(IconData icon, String label, Color color) => Container(
        padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 1),
        decoration: BoxDecoration(
          color: color.withValues(alpha: 0.14),
          borderRadius: BorderRadius.circular(5),
        ),
        child: Row(mainAxisSize: MainAxisSize.min, children: [
          Icon(icon, size: 12, color: color),
          const SizedBox(width: 4),
          Text(label, style: TextStyle(fontSize: 11, color: color, fontWeight: FontWeight.w600)),
        ]),
      );

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: _cap,
      builder: (context, _) {
        return Column(children: [
          Padding(
            padding: const EdgeInsets.all(14),
            child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              Container(
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: const Color(0xff2a2030),
                  borderRadius: BorderRadius.circular(8),
                  border: Border.all(color: const Color(0xff5a3a4a)),
                ),
                child: const Text(
                  'Captures THIS device\'s own traffic through a local VPN (no root). '
                  'It cannot see other devices\u2019 traffic, and HTTPS payloads stay '
                  'encrypted. Authorized testing only.',
                  style: TextStyle(fontSize: 12.5),
                ),
              ),
              const SizedBox(height: 12),
              if (!_cap.supported)
                const Text('Packet capture needs Android (VpnService).', style: TextStyle(color: _muted))
              else
                Row(children: [
                  Icon(Icons.fiber_manual_record, size: 14, color: _cap.running ? const Color(0xff49e7b7) : _muted),
                  const SizedBox(width: 8),
                  Expanded(child: Text(
                    _cap.starting ? 'Requesting VPN permission…' : _cap.running ? 'Capturing · ${_cap.packets.length} packet(s)' : 'Stopped',
                    style: const TextStyle(fontWeight: FontWeight.w600),
                  )),
                  if (_cap.packets.isNotEmpty)
                    IconButton(tooltip: 'Clear', icon: const Icon(Icons.delete_sweep), onPressed: _cap.clear),
                ]),
              if (_cap.supported) ...[
                const SizedBox(height: 8),
                FilledButton.icon(
                  style: _cap.running ? FilledButton.styleFrom(backgroundColor: const Color(0xffff3b5c)) : null,
                  onPressed: _cap.starting ? null : _toggle,
                  icon: Icon(_cap.running ? Icons.stop : Icons.play_arrow),
                  label: Text(_cap.running ? 'Stop capture' : 'Start capture'),
                ),
                if (!_cap.running && !_cap.starting)
                  const Padding(
                    padding: EdgeInsets.only(top: 6),
                    child: Text('Android will ask you to allow the VPN connection the first time.',
                        style: TextStyle(color: _muted, fontSize: 12)),
                  ),
              ],
              if (_cap.error != null) ...[
                const SizedBox(height: 8),
                Text(_cap.error!, style: TextStyle(color: Theme.of(context).colorScheme.error)),
              ],
            ]),
          ),
          const Divider(height: 1),
          Expanded(
            child: _cap.packets.isEmpty
                ? const Center(
                    child: Padding(
                      padding: EdgeInsets.all(32),
                      child: Text('No packets yet.\n\nStart capture, then use the phone — every IP packet this '
                          'device sends or receives appears here. Tap one to dissect it.',
                          textAlign: TextAlign.center, style: TextStyle(color: _muted)),
                    ),
                  )
                : ListView.builder(
                    padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
                    itemCount: _cap.packets.length,
                    itemBuilder: (_, i) {
                      final p = _cap.packets[i];
                      final host = _cap.hostFor(p.remoteIp);
                      final t = '${p.at.hour.toString().padLeft(2, '0')}:${p.at.minute.toString().padLeft(2, '0')}:${p.at.second.toString().padLeft(2, '0')}';
                      return Card(
                        margin: const EdgeInsets.only(bottom: 5),
                        child: ListTile(
                          dense: true,
                          isThreeLine: host != null || p.app != null,
                          leading: const Icon(Icons.bolt, size: 16, color: _accent),
                          title: Text(p.summary, style: _mono, maxLines: 1, overflow: TextOverflow.ellipsis),
                          subtitle: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              if (p.app != null || host != null)
                                Padding(
                                  padding: const EdgeInsets.only(top: 2),
                                  child: Wrap(spacing: 6, runSpacing: 2, crossAxisAlignment: WrapCrossAlignment.center, children: [
                                    if (p.app != null)
                                      _chip(Icons.apps, p.app!, const Color(0xffbea3ff)),
                                    if (host != null)
                                      _chip(Icons.language, host, const Color(0xff49e7b7)),
                                  ]),
                                ),
                              Padding(
                                padding: const EdgeInsets.only(top: 2),
                                child: Text('${p.bytes.length} B · $t', style: const TextStyle(fontSize: 11, color: _muted)),
                              ),
                            ],
                          ),
                          trailing: const Icon(Icons.account_tree_outlined, size: 18),
                          onTap: () => _open(p),
                        ),
                      );
                    },
                  ),
          ),
        ]);
      },
    );
  }
}

/// Burp-style Comparer, also used as its own tab in the Relay suite.
class ComparerTab extends StatefulWidget {
  const ComparerTab({super.key});
  @override
  State<ComparerTab> createState() => _ComparerTabState();
}

class _ComparerTabState extends State<ComparerTab> {
  final a = TextEditingController();
  final b = TextEditingController();
  List<DiffLine>? diff;

  @override
  void dispose() { a.dispose(); b.dispose(); super.dispose(); }

  @override
  Widget build(BuildContext context) {
    final d = diff;
    final s = d == null ? null : Comparer.stats(d);
    return ListView(padding: const EdgeInsets.all(14), children: [
      TextField(controller: a, maxLines: 5, style: _mono,
          decoration: const InputDecoration(labelText: 'A', border: OutlineInputBorder())),
      const SizedBox(height: 10),
      TextField(controller: b, maxLines: 5, style: _mono,
          decoration: const InputDecoration(labelText: 'B', border: OutlineInputBorder())),
      const SizedBox(height: 10),
      FilledButton.icon(
        onPressed: () => setState(() => diff = Comparer.diffLines(a.text, b.text)),
        icon: const Icon(Icons.compare_arrows),
        label: const Text('Compare'),
      ),
      if (d != null) ...[
        const SizedBox(height: 12),
        Text('${s!.added} added · ${s.removed} removed · ${s.same} unchanged',
            style: const TextStyle(fontSize: 12, color: _muted)),
        const SizedBox(height: 8),
        Container(
          width: double.infinity,
          padding: const EdgeInsets.all(8),
          decoration: BoxDecoration(color: const Color(0x14ffffff), borderRadius: BorderRadius.circular(8)),
          child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            for (final line in d)
              Container(
                color: switch (line.op) {
                  DiffOp.added => const Color(0x3349e7b7),
                  DiffOp.removed => const Color(0x33ff3b5c),
                  DiffOp.same => Colors.transparent,
                },
                padding: const EdgeInsets.symmetric(vertical: 1, horizontal: 4),
                child: Text(
                  '${switch (line.op) { DiffOp.added => '+ ', DiffOp.removed => '- ', DiffOp.same => '  ' }}${line.text}',
                  style: _mono.copyWith(
                    color: switch (line.op) {
                      DiffOp.added => const Color(0xff49e7b7),
                      DiffOp.removed => const Color(0xffff3b5c),
                      DiffOp.same => _muted,
                    },
                  ),
                ),
              ),
          ]),
        ),
      ],
    ]);
  }
}
