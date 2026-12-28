import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../app_state.dart';
import '../hashcracker.dart';
import '../widgets.dart';

const _mono = TextStyle(fontFamily: 'monospace', fontSize: 12.5, height: 1.35);
const _muted = Color(0xff8e99ab);
const _ok = Color(0xff49e7b7);
const _bad = Color(0xffff3b5c);
const _accent = Color(0xff9b7bff);

/// "Basilisk" - Obsidian's offline hash cracker. A hashcat/john-style straight
/// dictionary attack that runs entirely on the device: paste a hash, pick a
/// wordlist (rockyou is already pushed to the wordlists folder), and it finds
/// the plaintext. Pairs with Hydra, which does the online side.
class BasiliskPage extends StatefulWidget {
  const BasiliskPage({super.key, required this.app});
  final AppState app;
  @override
  State<BasiliskPage> createState() => _BasiliskPageState();
}

class _BasiliskPageState extends State<BasiliskPage> {
  final hash = TextEditingController();
  HashKind? mode; // null = auto-detect
  File? wordlist;
  String? wordlistLabel;

  bool busy = false;
  bool cancel = false;
  int tried = 0;
  CrackHit? hit;
  bool finished = false; // a run completed with no hit
  String? error;
  final _sw = Stopwatch();

  @override
  void dispose() {
    hash.dispose();
    super.dispose();
  }

  HashGuess get _guess => HashCracker.identify(hash.text);
  HashKind? get _effective => mode ?? _guess.best;

  static String _basename(String p) => p.split(RegExp(r'[\\/]')).last;
  static String _count(int n) {
    if (n >= 1000000) return '${(n / 1000000).toStringAsFixed(1)}M';
    if (n >= 1000) return '${(n / 1000).toStringAsFixed(0)}k';
    return '$n';
  }

  void _snack(String m) => ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(m)));

  Future<void> _pickWordlist() async {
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
    setState(() {
      wordlist = file;
      wordlistLabel = _basename(file.path);
    });
  }

  Future<void> start() async {
    FocusScope.of(context).unfocus();
    final kind = _effective;
    if (hash.text.trim().isEmpty) {
      _snack('Paste a hash first.');
      return;
    }
    if (kind == null) {
      _snack(_guess.note.isEmpty ? 'Pick a hash mode.' : _guess.note);
      return;
    }
    if (wordlist == null) {
      _snack('Choose a wordlist (rockyou is in the wordlists folder).');
      return;
    }
    if (kind.needsSalt && !hash.text.contains(':')) {
      _snack('This mode needs a salt - paste it as  hash:salt');
      return;
    }
    setState(() {
      busy = true;
      cancel = false;
      tried = 0;
      hit = null;
      finished = false;
      error = null;
    });
    _sw
      ..reset()
      ..start();
    final log = widget.app.logToolRun('Basilisk', '${kind.label} · ${_basename(wordlist!.path)}');
    try {
      // rockyou and similar lists contain non-UTF-8 bytes; allowMalformed keeps
      // the stream from throwing "Missing extension byte" on those lines.
      final stream = wordlist!
          .openRead()
          .transform(const Utf8Decoder(allowMalformed: true))
          .transform(const LineSplitter());
      final result = await HashCracker.crack(
        kind: kind,
        rawHash: hash.text.trim(),
        candidates: stream,
        isCancelled: () => cancel,
        onProgress: (n) {
          if (mounted) setState(() => tried = n);
        },
      );
      _sw.stop();
      if (!mounted) return;
      setState(() {
        hit = result;
        finished = result == null && !cancel;
      });
      widget.app.finishToolRun(
        log,
        result != null
            ? 'CRACKED: ${result.plaintext}'
            : cancel
                ? 'Stopped after $tried candidates'
                : 'Exhausted $tried candidates - no match',
        details: [
          'Mode: ${kind.label}${kind.hashcatMode == null ? '' : ' (hashcat -m ${kind.hashcatMode})'}',
          'Hash: ${hash.text.trim()}',
          'Wordlist: ${_basename(wordlist!.path)}',
          '$tried candidates tried in ${_sw.elapsedMilliseconds} ms',
          '',
          if (result != null) 'PLAINTEXT: ${result.plaintext}' else 'No match.',
        ].join('\n'),
      );
    } catch (e) {
      _sw.stop();
      if (mounted) setState(() => error = '$e');
      widget.app.finishToolRun(log, 'Failed: $e');
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  String get _command {
    final kind = _effective;
    if (kind == null) return '';
    final m = kind.hashcatMode;
    final wl = wordlistLabel ?? 'rockyou.txt';
    final hc = m == null ? '# no direct hashcat mode' : 'hashcat -m $m -a 0 hash.txt $wl';
    final jtr = 'john --format=${kind.johnFormat} --wordlist=$wl hash.txt';
    return '$hc\n$jtr';
  }

  @override
  Widget build(BuildContext context) {
    final guess = _guess;
    final kind = _effective;
    final rate = _sw.elapsedMilliseconds > 0 ? (tried * 1000 / _sw.elapsedMilliseconds) : 0;
    return Scaffold(
      appBar: AppBar(title: const Text('Basilisk - hash cracker')),
      body: ListView(padding: const EdgeInsets.all(14), children: [
        Container(
          padding: const EdgeInsets.all(10),
          decoration: BoxDecoration(
            color: const Color(0xff241f33),
            borderRadius: BorderRadius.circular(8),
            border: Border.all(color: const Color(0xff46397a)),
          ),
          child: const Text('Crack hashes you have permission to test. It all runs on the phone; '
              'nothing is uploaded.', style: TextStyle(fontSize: 12.5)),
        ),
        const SizedBox(height: 14),

        TextField(
          controller: hash,
          maxLines: 2,
          minLines: 1,
          style: _mono,
          enabled: !busy,
          onChanged: (_) => setState(() {}),
          decoration: const InputDecoration(
            labelText: 'Hash  (or  hash:salt  for salted modes)',
            border: OutlineInputBorder(),
            isDense: true,
            hintText: '5f4dcc3b5aa765d61d8327deb882cf99',
          ),
        ),
        const SizedBox(height: 6),
        if (hash.text.trim().isNotEmpty)
          Text(
            guess.best != null
                ? 'Detected: ${guess.kinds.map((k) => k.label).join(' · ')}'
                : guess.note,
            style: TextStyle(fontSize: 12, color: guess.best != null ? _ok : const Color(0xffffb631)),
          ),
        const SizedBox(height: 10),

        DropdownButtonFormField<HashKind?>(
          initialValue: mode,
          isExpanded: true,
          decoration: const InputDecoration(labelText: 'Mode', isDense: true, border: OutlineInputBorder()),
          onChanged: busy ? null : (v) => setState(() => mode = v),
          items: [
            const DropdownMenuItem(value: null, child: Text('Auto-detect')),
            for (final k in HashKind.values)
              DropdownMenuItem(
                value: k,
                child: Text('${k.label}${k.hashcatMode == null ? '' : '  · -m ${k.hashcatMode}'}',
                    overflow: TextOverflow.ellipsis),
              ),
          ],
        ),
        const SizedBox(height: 10),

        _loaderLabel('Wordlist', _pickWordlist),
        if (wordlistLabel != null)
          _fileChip(wordlistLabel!, () => setState(() { wordlist = null; wordlistLabel = null; }))
        else
          const Text('No wordlist picked yet. Tap Load list (rockyou is already on the phone).',
              style: TextStyle(fontSize: 12.5, color: _muted)),
        const SizedBox(height: 12),

        ProgressButton(
          busy: busy,
          onPressed: start,
          icon: Icons.lock_open,
          label: 'Crack',
          busyLabel: 'Tried ${_count(tried)}${rate > 0 ? ' · ${_count(rate.round())}/s' : ''}',
          onStop: () => setState(() => cancel = true),
          color: _accent,
        ),

        if (kind != null) ...[
          const SizedBox(height: 12),
          _commandCard(),
        ],

        if (error != null)
          Padding(padding: const EdgeInsets.only(top: 12),
              child: Text(error!, style: const TextStyle(color: _bad))),

        if (hit != null) ...[
          const SizedBox(height: 14),
          Container(
            padding: const EdgeInsets.all(14),
            decoration: BoxDecoration(
              color: const Color(0x3349e7b7),
              borderRadius: BorderRadius.circular(10),
              border: Border.all(color: _ok),
            ),
            child: Row(children: [
              const Icon(Icons.lock_open, color: _ok),
              const SizedBox(width: 10),
              Expanded(
                child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                  const Text('CRACKED', style: TextStyle(color: _ok, fontWeight: FontWeight.w800, fontSize: 12)),
                  const SizedBox(height: 2),
                  SelectableText(hit!.plaintext, style: _mono.copyWith(fontSize: 16, fontWeight: FontWeight.w700)),
                  Text('found at candidate #${hit!.triedAt} · ${_sw.elapsedMilliseconds} ms',
                      style: const TextStyle(fontSize: 11, color: _muted)),
                ]),
              ),
              IconButton(
                tooltip: 'Copy',
                icon: const Icon(Icons.copy, size: 18),
                onPressed: () => Clipboard.setData(ClipboardData(text: hit!.plaintext)),
              ),
            ]),
          ),
        ] else if (finished) ...[
          const SizedBox(height: 14),
          Container(
            padding: const EdgeInsets.all(12),
            decoration: BoxDecoration(
              color: const Color(0x14ffffff),
              borderRadius: BorderRadius.circular(8),
            ),
            child: Row(children: [
              const Icon(Icons.search_off, color: _muted),
              const SizedBox(width: 10),
              Expanded(child: Text('Not found - exhausted $tried candidates in ${_sw.elapsedMilliseconds} ms.',
                  style: const TextStyle(color: _muted))),
            ]),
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
          color: const Color(0x1a9b7bff),
          borderRadius: BorderRadius.circular(8),
          border: Border.all(color: const Color(0x339b7bff)),
        ),
        child: Row(children: [
          const Icon(Icons.description_outlined, size: 18, color: _accent),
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

  Widget _commandCard() => Container(
        padding: const EdgeInsets.all(10),
        decoration: BoxDecoration(color: const Color(0x14ffffff), borderRadius: BorderRadius.circular(8)),
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Row(children: [
            const Expanded(child: Text('Equivalent desktop command', style: TextStyle(fontSize: 11, color: _muted, fontWeight: FontWeight.w600))),
            IconButton(
              tooltip: 'Copy',
              icon: const Icon(Icons.copy, size: 16),
              visualDensity: VisualDensity.compact,
              onPressed: () => Clipboard.setData(ClipboardData(text: _command)),
            ),
          ]),
          SelectableText(_command, style: _mono.copyWith(fontSize: 11.5)),
        ]),
      );
}
