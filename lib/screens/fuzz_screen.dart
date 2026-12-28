import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../app_state.dart';
import '../fuzz_scanner.dart';
import '../models.dart';
import '../widgets.dart';

/// Content & vhost discovery with a choice of tool behaviour — gobuster, ffuf
/// or feroxbuster — reproduced natively in Dart. Each tool preset sets its real
/// defaults and surfaces its scan flags (labelled with the matching flag name);
/// an expander lists the flags that don't apply inside a phone app.
class FuzzDiscoveryPage extends StatefulWidget {
  const FuzzDiscoveryPage({super.key, required this.app});
  final AppState app;
  @override
  State<FuzzDiscoveryPage> createState() => _FuzzDiscoveryPageState();
}

class _FuzzDiscoveryPageState extends State<FuzzDiscoveryPage> {
  // target / wordlist
  final target = TextEditingController();
  final vhostDomain = TextEditingController();
  final exts = TextEditingController();
  List<String>? customWords;
  String wordlistLabel = 'Built-in list';
  int builtInCount = 183;

  // tool + mode
  FuzzTool tool = FuzzTool.feroxbuster;
  FuzzMode mode = FuzzMode.content;

  // matching / filtering
  final mc = TextEditingController();
  final fc = TextEditingController();
  final ms = TextEditingController();
  final fs = TextEditingController();
  final mw = TextEditingController();
  final fw = TextEditingController();
  final ml = TextEditingController();
  final fl = TextEditingController();
  final mr = TextEditingController();
  final fr = TextEditingController();
  bool autoCalibrate = false;

  // behaviour
  bool recursion = true;
  final depth = TextEditingController(text: '2');
  bool extractLinks = true;
  bool addSlash = false;
  bool followRedirects = false;
  final threads = TextEditingController(text: '20');
  final delay = TextEditingController(text: '0');
  final rate = TextEditingController(text: '0');
  final timeout = TextEditingController(text: '8');

  // request
  final method = TextEditingController(text: 'GET');
  final headers = TextEditingController();
  final cookies = TextEditingController();
  final data = TextEditingController();
  final userAgent = TextEditingController(text: 'Obsidian-Audit');
  final basicAuth = TextEditingController();

  // run state
  final found = <FuzzHit>[];
  bool busy = false;
  bool cancel = false;
  String? error;
  int done = 0, total = 0;

  @override
  void initState() {
    super.initState();
    _applyToolDefaults(FuzzTool.feroxbuster);
  }

  void _applyToolDefaults(FuzzTool t) {
    setState(() {
      tool = t;
      switch (t) {
        case FuzzTool.gobuster:
          recursion = false; extractLinks = false; addSlash = false; autoCalibrate = false;
          threads.text = '10';
        case FuzzTool.ffuf:
          recursion = false; extractLinks = false; addSlash = false; autoCalibrate = true;
          threads.text = '40';
        case FuzzTool.feroxbuster:
          recursion = true; extractLinks = true; addSlash = false; autoCalibrate = true;
          threads.text = '20';
      }
    });
  }

  // ---------------------------------------------------------------- wordlist
  static List<String> _parse(String text) => const LineSplitter()
      .convert(text)
      .map((l) => l.trim())
      .where((l) => l.isNotEmpty && !l.startsWith('#'))
      .toList();

  Future<List<String>> _words() async {
    if (customWords != null) return customWords!;
    final asset = mode == FuzzMode.vhost ? 'assets/wordlists/subdomains-20k.txt' : 'assets/wordlists/common.txt';
    final list = _parse(await rootBundle.loadString(asset));
    builtInCount = list.length;
    return list;
  }

  Future<void> _useBuiltIn() async {
    setState(() { customWords = null; wordlistLabel = mode == FuzzMode.vhost ? 'Built-in subdomains (20k)' : 'Built-in list'; });
  }

  Future<void> _useLarge() async {
    final list = _parse(await rootBundle.loadString('assets/wordlists/content-common-4700.txt'));
    if (mounted) setState(() { customWords = list; wordlistLabel = 'Large list (${list.length})'; });
  }

  Future<void> _useSubs() async {
    final list = _parse(await rootBundle.loadString('assets/wordlists/subdomains-20k.txt'));
    if (mounted) setState(() { customWords = list; wordlistLabel = 'Subdomains (${list.length})'; });
  }

  Future<void> _paste() async {
    final c = TextEditingController();
    final text = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Paste a wordlist'),
        content: TextField(controller: c, maxLines: 10, minLines: 5,
            decoration: const InputDecoration(hintText: 'one entry per line')),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx), child: const Text('Cancel')),
          FilledButton(onPressed: () => Navigator.pop(ctx, c.text), child: const Text('Use')),
        ],
      ),
    );
    if (text == null) return;
    final list = _parse(text);
    if (list.isEmpty) { _snack('That wordlist was empty.'); return; }
    setState(() { customWords = list; wordlistLabel = 'Pasted (${list.length})'; });
  }

  Future<void> _file() async {
    final files = await widget.app.wordlistFiles();
    if (!mounted) return;
    if (files.isEmpty) { _snack('No .txt wordlists in the app files/wordlists folder.'); return; }
    final f = await showDialog<File>(
      context: context,
      builder: (ctx) => SimpleDialog(title: const Text('Choose a wordlist'), children: [
        for (final file in files)
          SimpleDialogOption(
            onPressed: () => Navigator.pop(ctx, file),
            child: Text(file.path.split(RegExp(r'[\\/]')).last)),
      ]),
    );
    if (f == null) return;
    final list = _parse(await f.readAsString());
    if (list.isEmpty) { _snack('That file had no usable entries.'); return; }
    setState(() { customWords = list; wordlistLabel = f.path.split(RegExp(r'[\\/]')).last; });
  }

  void _snack(String m) {
    if (mounted) ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(m)));
  }

  // --------------------------------------------------------------------- run
  List<(String, String)> _parseHeaders() {
    final out = <(String, String)>[];
    for (final line in const LineSplitter().convert(headers.text)) {
      final i = line.indexOf(':');
      if (i > 0) out.add((line.substring(0, i).trim(), line.substring(i + 1).trim()));
    }
    return out;
  }

  Future<void> run() async {
    FocusScope.of(context).unfocus();
    final t = target.text.trim();
    if (t.isEmpty) { setState(() => error = 'Enter a target URL.'); return; }
    var url = t.contains('://') ? t : 'http://$t';
    setState(() { busy = true; cancel = false; error = null; found.clear(); done = 0; total = 0; });
    final log = widget.app.logToolRun('${tool.cli} ${mode == FuzzMode.vhost ? 'vhost' : 'content'} discovery', url);
    try {
      final opts = FuzzOptions(
        tool: tool,
        mode: mode,
        target: url,
        words: await _words(),
        extensions: ['', ...exts.text.split(',').map((e) => e.trim()).where((e) => e.isNotEmpty).map((e) => e.startsWith('.') ? e : '.$e')],
        matchCodes: parseIntSet(mc.text),
        filterCodes: parseIntSet(fc.text),
        matchSizes: parseIntSet(ms.text),
        filterSizes: parseIntSet(fs.text),
        matchWords: parseIntSet(mw.text),
        filterWords: parseIntSet(fw.text),
        matchLines: parseIntSet(ml.text),
        filterLines: parseIntSet(fl.text),
        matchRegex: mr.text.trim(),
        filterRegex: fr.text.trim(),
        autoCalibrate: autoCalibrate,
        recursion: recursion,
        recursionDepth: int.tryParse(depth.text.trim()) ?? 2,
        extractLinks: extractLinks,
        addSlash: addSlash,
        followRedirects: followRedirects,
        threads: (int.tryParse(threads.text.trim()) ?? 20).clamp(1, 100),
        delayMs: int.tryParse(delay.text.trim()) ?? 0,
        rateLimit: double.tryParse(rate.text.trim()) ?? 0,
        timeoutSec: (int.tryParse(timeout.text.trim()) ?? 8).clamp(1, 60),
        method: method.text.trim().isEmpty ? 'GET' : method.text.trim().toUpperCase(),
        data: data.text,
        userAgent: userAgent.text.trim().isEmpty ? 'Obsidian-Audit' : userAgent.text.trim(),
        headers: _parseHeaders(),
        cookies: cookies.text.trim(),
        basicAuth: basicAuth.text.trim(),
        vhostDomain: vhostDomain.text.trim(),
      );
      await for (final hit in FuzzScanner.scan(opts,
          onProgress: (d, tot, f) { if (mounted) setState(() { done = d; total = tot; }); },
          isCancelled: () => cancel)) {
        if (!mounted) return;
        setState(() => found.add(hit));
      }
      widget.app.finishToolRun(log, '${found.length} result(s)',
          details: [
            '${tool.cli} · ${mode == FuzzMode.vhost ? 'vhost' : 'content'} · $url',
            '${found.length} result(s)',
            '',
            for (final h in found)
              '${h.status} ${httpReason(h.status)}  ${h.value}  [${h.size}b ${h.words}w ${h.lines}l]${h.location.isEmpty ? '' : ' -> ${h.location}'}',
          ].join('\n'));
    } catch (e) {
      if (mounted) setState(() => error = e is FormatException ? e.message : '$e');
      widget.app.finishToolRun(log, 'Failed: $e');
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  Future<void> _saveFindings() async {
    final host = Uri.parse(target.text.contains('://') ? target.text : 'http://${target.text}').host;
    final n = widget.app.mergeFindings([
      for (final h in found.where((h) => !h.isVhost && (h.status == 200 || h.status == 401 || h.status == 403)))
        Finding(
          id: 'fuzz:$host:${h.value}',
          title: 'Reachable path ${h.value} on $host (HTTP ${h.status})',
          severity: h.status == 200 ? Severity.low : Severity.info,
          fix: 'Confirm this path should be publicly reachable; remove or protect it if not.',
          detail: 'HTTP ${h.status} ${httpReason(h.status)}, ${h.size} bytes${h.location.isEmpty ? '' : ', → ${h.location}'}.',
          source: '$host${h.value}',
        ),
      for (final h in found.where((h) => h.isVhost))
        Finding(
          id: 'vhost:$host:${h.value}',
          title: 'Virtual host ${h.value} on $host',
          severity: Severity.info,
          fix: 'Confirm this virtual host is meant to be served from this address.',
          detail: 'Host: ${h.value} returned HTTP ${h.status} ${httpReason(h.status)} (${h.size} bytes).',
          source: h.value,
        ),
    ]);
    await widget.app.saveFindings();
    widget.app.refresh();
    if (mounted) _snack(n == 0 ? 'Already recorded.' : '$n findings added.');
  }

  @override
  void dispose() {
    for (final c in [target, vhostDomain, exts, mc, fc, ms, fs, mw, fw, ml, fl, mr, fr,
      depth, threads, delay, rate, timeout, method, headers, cookies, data, userAgent, basicAuth]) {
      c.dispose();
    }
    super.dispose();
  }

  // ------------------------------------------------------------------- build
  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final isFerox = tool == FuzzTool.feroxbuster;
    final isGobuster = tool == FuzzTool.gobuster;
    final isFfuf = tool == FuzzTool.ffuf;
    return Scaffold(
      appBar: AppBar(title: const Text('Content & vhost discovery')),
      body: ListView(padding: const EdgeInsets.all(16), children: [
        // Tool of choice.
        const Text('TOOL OF CHOICE', style: TextStyle(fontSize: 11, fontWeight: FontWeight.w700, color: Color(0xff8e99ab))),
        const SizedBox(height: 6),
        SegmentedButton<FuzzTool>(
          segments: const [
            ButtonSegment(value: FuzzTool.gobuster, label: Text('gobuster')),
            ButtonSegment(value: FuzzTool.ffuf, label: Text('ffuf')),
            ButtonSegment(value: FuzzTool.feroxbuster, label: Text('ferox')),
          ],
          selected: {tool},
          onSelectionChanged: busy ? null : (s) => _applyToolDefaults(s.first),
        ),
        Padding(padding: const EdgeInsets.only(top: 4, left: 2),
            child: Text(tool.blurb, style: theme.textTheme.bodySmall?.copyWith(color: const Color(0xff8e99ab)))),
        const SizedBox(height: 12),
        // Mode.
        SegmentedButton<FuzzMode>(
          segments: const [
            ButtonSegment(value: FuzzMode.content, icon: Icon(Icons.manage_search), label: Text('Content')),
            ButtonSegment(value: FuzzMode.vhost, icon: Icon(Icons.dns_outlined), label: Text('VHost')),
          ],
          selected: {mode},
          onSelectionChanged: busy ? null : (s) => setState(() { mode = s.first; customWords = null; }),
        ),
        if (mode == FuzzMode.vhost && isFerox)
          Padding(padding: const EdgeInsets.only(top: 4, left: 2),
              child: Text('Note: vhost brute-forcing is a gobuster/ffuf feature; feroxbuster has no vhost mode. Obsidian provides it here anyway.',
                  style: theme.textTheme.bodySmall?.copyWith(color: const Color(0xffffb631)))),
        const SizedBox(height: 12),

        // Target.
        TextField(
          controller: target,
          enabled: !busy,
          keyboardType: TextInputType.url,
          decoration: InputDecoration(
            labelText: mode == FuzzMode.vhost ? 'Target URL / IP' : 'Base URL',
            hintText: mode == FuzzMode.vhost ? 'http://10.0.0.5' : 'http://example.com',
          ),
        ),
        if (mode == FuzzMode.vhost) ...[
          const SizedBox(height: 8),
          TextField(
            controller: vhostDomain,
            enabled: !busy,
            decoration: const InputDecoration(labelText: 'Base domain', hintText: 'example.com — tried as WORD.example.com'),
          ),
        ],
        const SizedBox(height: 8),

        // Wordlist.
        Card(child: ListTile(
          dense: true,
          leading: const Icon(Icons.list_alt),
          title: Text('Wordlist (-w): $wordlistLabel'),
          subtitle: Text(customWords == null ? 'built-in · tap to change' : '${customWords!.length} entries · tap to change'),
          trailing: PopupMenuButton<String>(
            enabled: !busy,
            icon: const Icon(Icons.edit),
            onSelected: (v) => switch (v) {
              'builtin' => _useBuiltIn(),
              'large' => _useLarge(),
              'subs' => _useSubs(),
              'paste' => _paste(),
              _ => _file(),
            },
            itemBuilder: (_) => const [
              PopupMenuItem(value: 'builtin', child: Text('Built-in (context)')),
              PopupMenuItem(value: 'large', child: Text('Large content list (4,751)')),
              PopupMenuItem(value: 'subs', child: Text('Subdomain list (20k)')),
              PopupMenuItem(value: 'paste', child: Text('Paste a wordlist')),
              PopupMenuItem(value: 'file', child: Text('Load a .txt file')),
            ],
          ),
        )),

        if (mode == FuzzMode.content) ...[
          const SizedBox(height: 8),
          TextField(
            controller: exts,
            enabled: !busy,
            decoration: const InputDecoration(labelText: 'Extensions (-x)', hintText: 'php, bak, zip'),
          ),
        ],

        const SizedBox(height: 8),
        // ---- Matching & filtering ----
        _section('Matching & filtering', [
          _fieldTag(mc, 'Match status (-mc / gobuster -s / ferox -s)',
              'Only show these codes. Blank = tool default (${(tool.cli == 'gobuster' ? '200,204,301,302,307,401,403,405' : tool.cli == 'ffuf' ? '200,204,301,302,307,401,403,405,500' : '200,204,301,302,307,308,401,403,405')}).', '200,301,403'),
          _fieldTag(fc, 'Filter status (-fc / gobuster -b / ferox -C)', 'Hide these codes.', '404,400'),
          Row(children: [
            Expanded(child: _fieldTag(ms, 'Match size (-ms)', 'Only this byte size.', '1234')),
            const SizedBox(width: 8),
            Expanded(child: _fieldTag(fs, 'Filter size (-fs / ferox -S)', 'Hide this size.', '0')),
          ]),
          Row(children: [
            Expanded(child: _fieldTag(mw, 'Match words (-mw)', 'Only this word count.', '')),
            const SizedBox(width: 8),
            Expanded(child: _fieldTag(fw, 'Filter words (-fw / ferox -W)', 'Hide this word count.', '')),
          ]),
          Row(children: [
            Expanded(child: _fieldTag(ml, 'Match lines (-ml)', 'Only this line count.', '')),
            const SizedBox(width: 8),
            Expanded(child: _fieldTag(fl, 'Filter lines (-fl / ferox -N)', 'Hide this line count.', '')),
          ]),
          _fieldTag(mr, 'Match regex (-mr)', 'Only responses whose body matches.', ''),
          _fieldTag(fr, 'Filter regex (-fr)', 'Hide responses whose body matches.', ''),
          _switchTag('Auto-calibrate (ffuf -ac / ferox wildcard filter)',
              'Probe a random path first and auto-hide responses identical to that "not found" baseline.',
              autoCalibrate, (v) => setState(() => autoCalibrate = v)),
        ]),

        // ---- Behaviour ----
        _section('Behaviour', [
          _switchTag('Recursion (ferox default / ffuf -recursion)',
              'Descend into discovered directories.', recursion, (v) => setState(() => recursion = v)),
          if (recursion)
            _fieldTag(depth, 'Recursion depth (-d / -recursion-depth)', 'How many levels deep.', '2'),
          _switchTag('Extract links (ferox --extract-links)',
              'Parse responses for same-host links/paths and queue them.', extractLinks, (v) => setState(() => extractLinks = v)),
          _switchTag('Add trailing slash (gobuster -f)',
              'Append "/" to each word (find directories).', addSlash, (v) => setState(() => addSlash = v)),
          _switchTag('Follow redirects (-r)',
              'Follow 3xx instead of reporting the redirect.', followRedirects, (v) => setState(() => followRedirects = v)),
          Row(children: [
            Expanded(child: _fieldTag(threads, 'Threads (-t)', 'Concurrent requests.', '20')),
            const SizedBox(width: 8),
            Expanded(child: _fieldTag(timeout, 'Timeout (--timeout)', 'Seconds per request.', '8')),
          ]),
          Row(children: [
            Expanded(child: _fieldTag(delay, 'Delay ms (-p / --delay)', 'Pause between requests.', '0')),
            const SizedBox(width: 8),
            Expanded(child: _fieldTag(rate, 'Rate /s (ffuf -rate / ferox --rate-limit)', 'Max requests per second (0 = unlimited).', '0')),
          ]),
        ]),

        // ---- Request ----
        _section('Request', [
          _fieldTag(method, 'Method (-X)', 'HTTP method.', 'GET'),
          _fieldTag(headers, 'Headers (-H)', 'One "Name: Value" per line.', 'X-Api-Key: abc', lines: 3),
          _fieldTag(cookies, 'Cookies (-b)', 'Cookie header value.', 'session=...'),
          if (isFfuf || !isGobuster) _fieldTag(data, 'POST data (ffuf -d / ferox --data)', 'Body for POST/PUT.', 'id=FUZZ', lines: 2),
          _fieldTag(userAgent, 'User-Agent (-a)', 'Request User-Agent.', 'Obsidian-Audit'),
          _fieldTag(basicAuth, 'Basic auth (gobuster -U/-P)', 'user:pass for HTTP basic auth.', 'admin:admin'),
        ]),

        // ---- Not applicable ----
        _naSection(),

        const SizedBox(height: 12),
        ProgressButton(
          busy: busy,
          onPressed: run,
          icon: Icons.manage_search,
          label: mode == FuzzMode.vhost ? 'Discover vhosts' : 'Start ${tool.cli}',
          busyLabel: 'Scanning… $done${total > 0 ? '/$total' : ''} · ${found.length} found — tap to stop',
          progress: total > 0 ? (done / total).clamp(0.0, 1.0) : null,
          onStop: () => setState(() => cancel = true),
        ),
        if (isFfuf && mode == FuzzMode.content)
          Padding(padding: const EdgeInsets.only(top: 6, left: 2),
              child: Text('ffuf FUZZ keyword: put FUZZ in the URL, a header or POST data to fuzz that spot; '
                  'otherwise the wordlist is appended to the path like gobuster.',
                  style: theme.textTheme.bodySmall?.copyWith(color: const Color(0xff8e99ab)))),
        if (error != null)
          Padding(padding: const EdgeInsets.only(top: 12),
              child: Text(error!, style: TextStyle(color: theme.colorScheme.error))),

        // Results.
        if (found.isNotEmpty) ...[
          const SizedBox(height: 14),
          Row(mainAxisAlignment: MainAxisAlignment.spaceBetween, children: [
            Text('${found.length} result(s)', style: theme.textTheme.titleSmall),
            TextButton.icon(onPressed: _saveFindings, icon: const Icon(Icons.playlist_add), label: const Text('Save findings')),
          ]),
          for (final h in found) _hitTile(h),
        ],
      ]),
    );
  }

  // ---- small UI helpers ----
  Widget _section(String title, List<Widget> children) => Card(
        child: ExpansionTile(
          title: Text(title),
          childrenPadding: const EdgeInsets.fromLTRB(14, 0, 14, 12),
          children: children,
        ),
      );

  Widget _fieldTag(TextEditingController c, String label, String tag, String hint, {int lines = 1}) => Padding(
        padding: const EdgeInsets.symmetric(vertical: 6),
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          TextField(
            controller: c,
            enabled: !busy,
            minLines: lines,
            maxLines: lines,
            decoration: InputDecoration(labelText: label, hintText: hint, isDense: true),
          ),
          Padding(padding: const EdgeInsets.only(top: 2, left: 2),
              child: Text(tag, style: const TextStyle(fontSize: 11, color: Color(0xff8e99ab)))),
        ]),
      );

  Widget _switchTag(String label, String tag, bool value, void Function(bool) onChanged) => Padding(
        padding: const EdgeInsets.symmetric(vertical: 2),
        child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Text(label, style: const TextStyle(fontSize: 13)),
            Text(tag, style: const TextStyle(fontSize: 11, color: Color(0xff8e99ab))),
          ])),
          Switch(value: value, onChanged: busy ? null : onChanged),
        ]),
      );

  Widget _naSection() {
    final na = switch (tool) {
      FuzzTool.gobuster => [
        '-o/--output, -q quiet, --no-color, -z no-progress, --debug, -v — console/file output only',
        '--proxy — routing through an external proxy',
        'dns / vhost-is-here / s3 / gcs / tftp — gobuster\'s non-dir modes (vhost is a mode here)',
        '--retry/--retry-attempts, --pattern — minor request-shaping',
      ],
      FuzzTool.ffuf => [
        '-o/-of/-or, -json, -v, -s silent, -c color, -debug-log — output only',
        '-replay-proxy, -x proxy — external proxy integrations',
        '-mode clusterbomb/pitchfork — multi-FUZZ (single FUZZ supported)',
        '-input-cmd, -recursion-strategy, -maxtime-job, -sa/-se stop-on — runner internals',
      ],
      FuzzTool.feroxbuster => [
        '-o/--output, --json, -q/--silent — output only',
        '--resume-from/--no-state — scan state files',
        '--burp/--replay-proxy/--proxy — external proxy integrations',
        '--parallel, --limit-bars, --smart/--thorough presets — runner internals',
      ],
    };
    return Card(
      child: ExpansionTile(
        leading: const Icon(Icons.info_outline, size: 20),
        title: const Text('Flags not applicable in-app'),
        subtitle: Text('${tool.cli} flags that don\'t map to a phone scanner'),
        childrenPadding: const EdgeInsets.fromLTRB(16, 0, 16, 12),
        children: [
          for (final line in na)
            Padding(padding: const EdgeInsets.symmetric(vertical: 3),
                child: Text('• $line', style: const TextStyle(fontSize: 12, color: Color(0xff8e99ab)))),
        ],
      ),
    );
  }

  Widget _hitTile(FuzzHit h) {
    final color = httpStatusColor(h.status);
    return Card(child: ListTile(
      dense: true,
      contentPadding: EdgeInsets.only(left: 12.0 + h.depth * 14, right: 12),
      leading: CircleAvatar(
        radius: 18,
        backgroundColor: color.withValues(alpha: 0.2),
        child: Text('${h.status}', style: TextStyle(fontSize: 12, fontWeight: FontWeight.bold, color: color)),
      ),
      title: SelectableText(h.value),
      subtitle: Text([
        'HTTP ${h.status} ${httpReason(h.status)}',
        '${h.size}b · ${h.words}w · ${h.lines}l',
        if (h.location.isNotEmpty) '→ ${h.location}',
      ].join(' · ')),
      isThreeLine: h.location.isNotEmpty,
    ));
  }
}
