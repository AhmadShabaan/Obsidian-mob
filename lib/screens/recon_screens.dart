import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../app_state.dart';
import '../cloudflare_audit.dart';
import '../fingerprint.dart';
import '../models.dart';
import '../pentest_tools.dart';
import '../sqli_scan.dart';
import '../sqli_site_scan.dart';
import '../subdomain_takeover.dart';
import '../wafw00f.dart';
import '../web_audit.dart';
import '../widgets.dart';
import 'login_screen.dart';

/// Parse a wordlist (one entry per line), dropping blank lines and # comments.
List<String> _parseWords(String text) => const LineSplitter()
    .convert(text)
    .map((l) => l.trim())
    .where((l) => l.isNotEmpty && !l.startsWith('#'))
    .toList();

String _err(Object e) => switch (e) {
      FormatException(:final message) => message,
      SocketException(:final message) => 'Network error: $message',
      _ => '$e',
    };

Widget _field(TextEditingController c, String label, String hint, bool enabled,
        {VoidCallback? onGo, TextInputType? type}) =>
    TextField(
      controller: c,
      enabled: enabled,
      keyboardType: type ?? TextInputType.url,
      textInputAction: TextInputAction.go,
      onSubmitted: onGo == null ? null : (_) => onGo(),
      decoration: InputDecoration(labelText: label, hintText: hint),
    );

Future<void> _toast(BuildContext context, String msg) async {
  ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(msg)));
}

// ===========================================================================
// DNS enumeration
// ===========================================================================
class DnsEnumPage extends StatefulWidget {
  const DnsEnumPage({super.key, required this.app});
  final AppState app;
  @override
  State<DnsEnumPage> createState() => _DnsEnumPageState();
}

class _DnsEnumPageState extends State<DnsEnumPage> {
  final domain = TextEditingController();
  final resolver = TextEditingController(text: '1.1.1.1');
  final records = <DnsRecord>[];
  String? error;
  bool busy = false;
  bool cancel = false;
  String phase = '';
  bool axfrFound = false;

  DnsClient _client() {
    final r = resolver.text.trim();
    if (!RegExp(r'^\d{1,3}(\.\d{1,3}){3}$').hasMatch(r)) {
      throw const FormatException('Resolver must be an IPv4 address');
    }
    return DnsClient(InternetAddress(r));
  }

  String _domain() {
    final d = domain.text.trim().replaceFirst(RegExp(r'^[a-z]+://', caseSensitive: false), '').split('/').first;
    if (!RegExp(r'^[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$').hasMatch(d)) {
      throw const FormatException('Enter a domain like example.com');
    }
    return d;
  }

  Future<void> _wrap(Future<void> Function() body, String label) async {
    FocusScope.of(context).unfocus();
    setState(() {
      busy = true;
      cancel = false;
      error = null;
      phase = label;
    });
    final log = widget.app.logToolRun('DNS enumeration', domain.text);
    try {
      await body();
      widget.app.finishToolRun(log, '$label - done',
          details: records.map((r) => '${r.type}\t${r.name}\t${r.value}').join('\n'));
    } catch (e) {
      if (mounted) setState(() => error = _err(e));
      widget.app.finishToolRun(log, 'Failed: ${_err(e)}');
    } finally {
      if (mounted) setState(() { busy = false; phase = ''; });
    }
  }

  Future<void> records_() => _wrap(() async {
        final c = _client();
        final d = _domain();
        setState(records.clear);
        final found = await c.enumerate(d);
        if (mounted) setState(() => records.addAll(found));
      }, 'Enumerating records…');

  Future<void> axfr() => _wrap(() async {
        final d = _domain();
        final ns = await _client().query(d, 'NS');
        if (ns.isEmpty) throw const FormatException('No name servers found for this domain');
        for (final server in ns) {
          if (cancel) break;
          final nsName = server.value.split(' ').last;
          setState(() => phase = 'AXFR via $nsName…');
          try {
            final addrs = await InternetAddress.lookup(nsName);
            if (addrs.isEmpty) continue;
            final transferred = await DnsClient(addrs.first).zoneTransfer(d);
            if (transferred.length > 1) {
              if (!mounted) return;
              setState(() {
                axfrFound = true;
                records.addAll(transferred);
              });
              widget.app.mergeFindings([
                Finding(
                  id: 'dns:$d:axfr',
                  title: 'DNS zone transfer (AXFR) allowed on $d',
                  severity: Severity.high,
                  fix: 'Restrict zone transfers to authorised secondary name servers only.',
                  detail: '$nsName returned ${transferred.length} records for a full AXFR request.',
                  source: nsName,
                ),
              ]);
              await widget.app.saveFindings();
              widget.app.refresh();
              return;
            }
          } catch (_) {}
        }
        if (mounted && !axfrFound) await _toast(context, 'No name server allowed a zone transfer (good).');
      }, 'Attempting zone transfer…');

  @override
  void dispose() {
    domain.dispose();
    resolver.dispose();
    super.dispose();
  }

  Color _chipColor(String t) => switch (t) {
        'A' || 'AAAA' => const Color(0xff49e7b7),
        'MX' => const Color(0xff5f9dff),
        'NS' => const Color(0xffbea3ff),
        'TXT' => const Color(0xffffb631),
        _ => const Color(0xff8e99ab),
      };

  @override
  Widget build(BuildContext context) => Scaffold(
        appBar: AppBar(title: const Text('DNS enumeration')),
        body: ListView(padding: const EdgeInsets.all(16), children: [
          _field(domain, 'Domain', 'example.com', !busy, onGo: records_),
          const SizedBox(height: 8),
          _field(resolver, 'Resolver', '1.1.1.1', !busy),
          const SizedBox(height: 12),
          Wrap(spacing: 8, runSpacing: 8, children: [
            FilledButton.icon(onPressed: busy ? null : records_, icon: const Icon(Icons.dns), label: const Text('Records')),
            OutlinedButton.icon(onPressed: busy ? null : axfr, icon: const Icon(Icons.download_for_offline_outlined), label: const Text('Zone transfer')),
            if (busy) TextButton.icon(onPressed: () => setState(() => cancel = true), icon: const Icon(Icons.stop), label: const Text('Stop')),
          ]),
          const SizedBox(height: 6),
          Text(
            'Queries the domain\'s public DNS records (A, AAAA, MX, NS, TXT, SOA, CNAME) and tests each '
            'name server for an unrestricted zone transfer (AXFR) - a misconfiguration that leaks the '
            'whole zone. For brute-forcing hostnames, use the Subdomain discovery tool. Authorized testing only.',
            style: Theme.of(context).textTheme.bodySmall?.copyWith(color: const Color(0xff8e99ab)),
          ),
          if (busy) Padding(padding: const EdgeInsets.only(top: 12), child: Row(children: [
            const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2)),
            const SizedBox(width: 10), Expanded(child: Text(phase.isEmpty ? 'Working…' : phase)),
          ])),
          if (error != null) Padding(padding: const EdgeInsets.only(top: 12),
              child: Text(error!, style: TextStyle(color: Theme.of(context).colorScheme.error))),
          if (axfrFound) const Card(color: Color(0x33ff8b41), child: ListTile(
              leading: Icon(Icons.warning_amber, color: Color(0xffff8b41)),
              title: Text('Zone transfer succeeded'), subtitle: Text('Recorded as a High finding.'))),
          if (records.isNotEmpty) ...[
            const SizedBox(height: 12),
            Text('${records.length} records', style: Theme.of(context).textTheme.bodySmall),
            for (final r in records)
              Card(child: ListTile(
                dense: true,
                leading: Chip(label: Text(r.type), backgroundColor: _chipColor(r.type).withValues(alpha: 0.2)),
                title: SelectableText(r.value),
                subtitle: Text(r.name),
              )),
          ],
        ]),
      );
}

// ===========================================================================
// SNMP walk
// ===========================================================================
class SnmpWalkPage extends StatefulWidget {
  const SnmpWalkPage({super.key, required this.app});
  final AppState app;
  @override
  State<SnmpWalkPage> createState() => _SnmpWalkPageState();
}

class _SnmpWalkPageState extends State<SnmpWalkPage> {
  final host = TextEditingController();
  final community = TextEditingController(text: 'public');
  final oid = TextEditingController(text: '1.3.6.1.2.1.1');
  final vars = <SnmpVar>[];
  String? error;
  bool busy = false;
  bool cancel = false;

  Future<void> run() async {
    FocusScope.of(context).unfocus();
    setState(() {
      busy = true;
      cancel = false;
      error = null;
      vars.clear();
    });
    final log = widget.app.logToolRun('SNMP walk', host.text);
    try {
      final h = host.text.trim();
      if (h.isEmpty) throw const FormatException('Enter the target host or IP');
      final addr = (await InternetAddress.lookup(h)).first;
      final base = oid.text.trim();
      if (!RegExp(r'^\d+(\.\d+)+$').hasMatch(base)) throw const FormatException('Enter a numeric OID like 1.3.6.1.2.1.1');
      await for (final v in Snmp.walk(addr, community.text.trim(), base, isCancelled: () => cancel)) {
        if (!mounted) return;
        setState(() => vars.add(v));
      }
      widget.app.finishToolRun(log, vars.isEmpty ? 'No response' : '${vars.length} objects read',
          details: vars.map((v) => '${v.oid} = ${v.value.isEmpty ? '(empty)' : v.value}').join('\n'));
      if (vars.isNotEmpty) {
        widget.app.mergeFindings([
          Finding(
            id: 'snmp:$h:${community.text.trim()}',
            title: 'SNMP readable with community "${community.text.trim()}" on $h',
            severity: community.text.trim() == 'public' ? Severity.high : Severity.medium,
            fix: 'Disable SNMP if unused, change default community strings, or restrict to SNMPv3 with auth/privacy.',
            detail: 'A GETNEXT walk returned ${vars.length} objects, confirming the community string is valid.',
            source: h,
          ),
        ]);
        await widget.app.saveFindings();
        widget.app.refresh();
      } else if (mounted) {
        await _toast(context, 'No response - SNMP closed or the community is wrong.');
      }
    } catch (e) {
      if (mounted) setState(() => error = _err(e));
      widget.app.finishToolRun(log, 'Failed: ${_err(e)}');
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  @override
  void dispose() {
    host.dispose();
    community.dispose();
    oid.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => Scaffold(
        appBar: AppBar(title: const Text('SNMP walk')),
        body: ListView(padding: const EdgeInsets.all(16), children: [
          _field(host, 'Host', '192.168.1.1', !busy, onGo: run),
          const SizedBox(height: 8),
          Row(children: [
            Expanded(child: _field(community, 'Community', 'public', !busy)),
            const SizedBox(width: 8),
            Expanded(flex: 2, child: _field(oid, 'Base OID', '1.3.6.1.2.1.1', !busy)),
          ]),
          const SizedBox(height: 12),
          ProgressButton(
            busy: busy,
            onPressed: run,
            icon: Icons.account_tree_outlined,
            label: 'Walk',
            busyLabel: 'Walking… ${vars.length}',
            onStop: () => setState(() => cancel = true),
          ),
          if (error != null) Padding(padding: const EdgeInsets.only(top: 12),
              child: Text(error!, style: TextStyle(color: Theme.of(context).colorScheme.error))),
          if (vars.isNotEmpty) ...[
            const SizedBox(height: 12),
            Text('${vars.length} objects', style: Theme.of(context).textTheme.bodySmall),
            for (final v in vars)
              Card(child: ListTile(dense: true, title: SelectableText(v.value.isEmpty ? '(empty)' : v.value), subtitle: Text(v.oid))),
          ],
        ]),
      );
}

// ===========================================================================
// Web content discovery
// ===========================================================================
class ContentDiscoveryPage extends StatefulWidget {
  const ContentDiscoveryPage({super.key, required this.app});
  final AppState app;
  @override
  State<ContentDiscoveryPage> createState() => _ContentDiscoveryPageState();
}

class _ContentDiscoveryPageState extends State<ContentDiscoveryPage> {
  final base = TextEditingController();
  final exts = TextEditingController();
  final found = <FoundPath>[];
  List<String>? customWords; // null = use the built-in list
  int builtInCount = 183;
  String wordlistLabel = 'Built-in list';
  String? error;
  bool busy = false;
  bool cancel = false;

  static List<String> _parse(String text) => const LineSplitter()
      .convert(text)
      .map((l) => l.trim())
      .where((l) => l.isNotEmpty && !l.startsWith('#'))
      .toList();

  Future<List<String>> _wordlist() async {
    if (customWords != null) return customWords!;
    final list = _parse(await rootBundle.loadString('assets/wordlists/common.txt'));
    builtInCount = list.length;
    return list;
  }

  Future<void> pasteWordlist() async {
    final controller = TextEditingController();
    final text = await showDialog<String>(
      context: context,
      builder: (c) => AlertDialog(
        title: const Text('Paste a wordlist'),
        content: TextField(
          controller: controller,
          maxLines: 10,
          minLines: 5,
          decoration: const InputDecoration(hintText: 'One path per line\nadmin\nbackup.zip\n.git/config'),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(c), child: const Text('Cancel')),
          FilledButton(onPressed: () => Navigator.pop(c, controller.text), child: const Text('Use')),
        ],
      ),
    );
    if (text == null) return;
    final list = _parse(text);
    if (list.isEmpty) {
      if (mounted) await _toast(context, 'That wordlist was empty.');
      return;
    }
    setState(() {
      customWords = list;
      wordlistLabel = 'Pasted list';
    });
  }

  Future<void> fileWordlist() async {
    final files = await widget.app.wordlistFiles();
    if (!mounted) return;
    if (files.isEmpty) {
      await showDialog<void>(
        context: context,
        builder: (c) => AlertDialog(
          title: const Text('No wordlist files found'),
          content: const Text('Put .txt / .lst files in a "wordlists" folder inside the app\'s files '
              'directory (Android/data/edu.mad.obsidian_audit/files/wordlists), e.g.:\n\n'
              'adb push mylist.txt /sdcard/Android/data/edu.mad.obsidian_audit/files/wordlists/'),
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
            SimpleDialogOption(
              onPressed: () => Navigator.pop(c, f),
              child: Text(f.path.split(RegExp(r'[\\/]')).last),
            ),
        ],
      ),
    );
    if (file == null) return;
    final list = _parse(await file.readAsString());
    if (list.isEmpty) {
      if (mounted) await _toast(context, 'That file had no usable entries.');
      return;
    }
    setState(() {
      customWords = list;
      wordlistLabel = file.path.split(RegExp(r'[\\/]')).last;
    });
  }

  void useBuiltIn() => setState(() {
        customWords = null;
        wordlistLabel = 'Built-in list';
      });

  Future<void> useLargeList() async {
    final list = _parse(await rootBundle.loadString('assets/wordlists/content-common-4700.txt'));
    if (!mounted) return;
    setState(() {
      customWords = list;
      wordlistLabel = 'Large list (${list.length})';
    });
  }

  Future<void> run() async {
    FocusScope.of(context).unfocus();
    setState(() {
      busy = true;
      cancel = false;
      error = null;
      found.clear();
    });
    final log = widget.app.logToolRun('Content discovery', base.text);
    try {
      var url = base.text.trim();
      if (!url.contains('://')) url = 'http://$url';
      final uri = Uri.parse(url);
      if (!(uri.scheme == 'http' || uri.scheme == 'https') || uri.host.isEmpty) {
        throw const FormatException('Enter a web address like http://192.168.1.1');
      }
      final extensions = ['', ...exts.text.split(',').map((e) => e.trim()).where((e) => e.isNotEmpty).map((e) => e.startsWith('.') ? e : '.$e')];
      final list = await _wordlist();
      if (customWords == null) setState(() {});
      await for (final f in ContentScanner.scan(url, list, extensions: extensions, isCancelled: () => cancel)) {
        if (!mounted) return;
        setState(() { found.add(f); });
      }
      widget.app.finishToolRun(log, '${found.length} path(s) found',
          details: found
              .map((f) => 'HTTP ${f.status}  ${f.path}  ${f.size}B${f.location.isEmpty ? '' : '  -> ${f.location}'}')
              .join('\n'));
    } catch (e) {
      if (mounted) setState(() => error = _err(e));
      widget.app.finishToolRun(log, 'Failed: ${_err(e)}');
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  Future<void> save() async {
    final host = Uri.parse(base.text.contains('://') ? base.text : 'http://${base.text}').host;
    final n = widget.app.mergeFindings([
      for (final f in found.where((f) => f.status == 200 || f.status == 401 || f.status == 403))
        Finding(
          id: 'content:$host:${f.path}',
          title: 'Reachable path ${f.path} on $host (HTTP ${f.status})',
          severity: f.status == 200 ? Severity.low : Severity.info,
          fix: 'Confirm this path should be publicly reachable; remove or protect it if not.',
          detail: 'HTTP ${f.status}, ${f.size} bytes${f.location.isEmpty ? '' : ', redirects to ${f.location}'}.',
          source: '$host${f.path}',
        ),
    ]);
    await widget.app.saveFindings();
    widget.app.refresh();
    if (mounted) await _toast(context, n == 0 ? 'Already recorded.' : '$n findings added.');
  }

  Color _statusColor(int s) => switch (s) {
        >= 200 && < 300 => const Color(0xff49e7b7),
        >= 300 && < 400 => const Color(0xff5f9dff),
        401 || 403 => const Color(0xffffb631),
        _ => const Color(0xff8e99ab),
      };

  @override
  void dispose() {
    base.dispose();
    exts.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => Scaffold(
        appBar: AppBar(title: const Text('Content discovery')),
        body: ListView(padding: const EdgeInsets.all(16), children: [
          _field(base, 'Base URL', 'http://192.168.1.10', !busy, onGo: run),
          const SizedBox(height: 8),
          _field(exts, 'Extensions (optional)', 'php, bak, zip', !busy),
          const SizedBox(height: 8),
          Card(
            child: ListTile(
              dense: true,
              leading: const Icon(Icons.list_alt),
              title: Text('Wordlist: $wordlistLabel'),
              subtitle: Text(customWords == null ? '$builtInCount paths · tap to change' : '${customWords!.length} paths · tap to change'),
              trailing: PopupMenuButton<String>(
                enabled: !busy,
                icon: const Icon(Icons.edit),
                onSelected: (v) => switch (v) {
                  'builtin' => useBuiltIn(),
                  'large' => useLargeList(),
                  'paste' => pasteWordlist(),
                  _ => fileWordlist(),
                },
                itemBuilder: (_) => const [
                  PopupMenuItem(value: 'builtin', child: Text('Use built-in list (183)')),
                  PopupMenuItem(value: 'large', child: Text('Large list (4,751)')),
                  PopupMenuItem(value: 'paste', child: Text('Paste a wordlist')),
                  PopupMenuItem(value: 'file', child: Text('Load a .txt file')),
                ],
              ),
            ),
          ),
          const SizedBox(height: 8),
          ProgressButton(
            busy: busy,
            onPressed: run,
            icon: Icons.manage_search,
            label: 'Start scan',
            busyLabel: 'Scanning… ${found.length} found',
            onStop: () => setState(() => cancel = true),
          ),
          if (error != null) Padding(padding: const EdgeInsets.only(top: 12),
              child: Text(error!, style: TextStyle(color: Theme.of(context).colorScheme.error))),
          if (found.isNotEmpty) ...[
            const SizedBox(height: 12),
            Row(mainAxisAlignment: MainAxisAlignment.spaceBetween, children: [
              Text('${found.length} found', style: Theme.of(context).textTheme.bodySmall),
              TextButton.icon(onPressed: save, icon: const Icon(Icons.playlist_add), label: const Text('Save findings')),
            ]),
            for (final f in found)
              Card(child: ListTile(
                dense: true,
                leading: CircleAvatar(radius: 18, backgroundColor: _statusColor(f.status).withValues(alpha: 0.2),
                    child: Text('${f.status}', style: TextStyle(fontSize: 12, fontWeight: FontWeight.bold, color: _statusColor(f.status)))),
                title: SelectableText(f.path),
                subtitle: Text('HTTP ${f.status} ${httpReason(f.status)} · ${f.size} bytes${f.location.isEmpty ? '' : ' → ${f.location}'}'),
              )),
          ],
        ]),
      );
}

// ===========================================================================
// Web server audit (Nikto-style, one pass)
// ===========================================================================
class WebAuditPage extends StatefulWidget {
  const WebAuditPage({super.key, required this.app});
  final AppState app;
  @override
  State<WebAuditPage> createState() => _WebAuditPageState();
}

class _WebAuditPageState extends State<WebAuditPage> {
  final url = TextEditingController();
  WebAuditReport? report;
  String? error;
  bool busy = false;
  bool cancel = false;
  String phase = '';

  Future<void> run() async {
    FocusScope.of(context).unfocus();
    setState(() {
      busy = true;
      cancel = false;
      error = null;
      report = null;
      phase = 'Starting…';
    });
    final log = widget.app.logToolRun('Web server audit', url.text);
    try {
      final r = await WebAudit.run(
        url.text,
        widget.app.rules,
        isCancelled: () => cancel,
        progress: (p) { if (mounted) setState(() => phase = p); },
      );
      if (mounted) setState(() => report = r);
      widget.app.finishToolRun(log, '${r.findings.length} issue(s) found',
          details: [
            'Header grade ${r.headerGrade} · ${r.headerScore}/100',
            'HTTP ${r.status} · ${r.finalUrl}',
            if (r.server.isNotEmpty) 'Server: ${r.server}',
            if (r.outdated != null) 'Outdated: ${r.outdated}',
            if (r.allowedMethods.isNotEmpty) 'Allowed methods: ${r.allowedMethods.join(', ')}',
            if (r.traceEnabled) 'TRACE enabled (XST risk)',
            '',
            '${r.hits.length} risky path(s):',
            for (final h in r.hits)
              '[${h.check.severity.label}] ${h.check.title} - ${h.check.path} (HTTP ${h.status})${h.evidence.isEmpty ? '' : ' · ${h.evidence}'}',
          ].join('\n'));
    } catch (e) {
      if (mounted) setState(() => error = _err(e));
      widget.app.finishToolRun(log, 'Failed: ${_err(e)}');
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  Future<void> save() async {
    final n = widget.app.mergeFindings(report!.findings);
    await widget.app.saveFindings();
    widget.app.refresh();
    if (mounted) await _toast(context, n == 0 ? 'All already recorded.' : '$n findings added.');
  }

  @override
  void dispose() {
    url.dispose();
    super.dispose();
  }

  Color _grade(String g) => switch (g) {
        'A' => const Color(0xff49e7b7),
        'B' => Severity.low.color,
        'C' => Severity.medium.color,
        'D' => Severity.high.color,
        _ => Severity.critical.color,
      };

  @override
  Widget build(BuildContext context) {
    final r = report;
    return Scaffold(
      appBar: AppBar(title: const Text('Web server audit')),
      body: ListView(padding: const EdgeInsets.all(16), children: [
        _field(url, 'Website', 'example.com', !busy, onGo: run),
        const SizedBox(height: 12),
        ProgressButton(
          busy: busy,
          onPressed: run,
          icon: Icons.security,
          label: 'Run audit',
          busyLabel: phase.isEmpty ? 'Auditing…' : phase,
          progress: phaseFraction(phase),
          onStop: () => setState(() => cancel = true),
        ),
        if (error != null) Padding(padding: const EdgeInsets.only(top: 12),
            child: Text(error!, style: TextStyle(color: Theme.of(context).colorScheme.error))),
        if (r != null) ...[
          const SizedBox(height: 16),
          Card(child: ListTile(
            leading: CircleAvatar(radius: 24, backgroundColor: _grade(r.headerGrade).withValues(alpha: 0.2),
                child: Text(r.headerGrade, style: TextStyle(fontSize: 22, fontWeight: FontWeight.w900, color: _grade(r.headerGrade)))),
            title: Text('Header grade ${r.headerGrade} · ${r.headerScore}/100'),
            subtitle: Text('HTTP ${r.status} · ${r.finalUrl}${r.server.isEmpty ? '' : '\nServer: ${r.server}'}'),
            isThreeLine: r.server.isNotEmpty,
          )),
          if (r.outdated != null)
            Card(color: const Color(0x33ff8b41), child: ListTile(
              leading: Icon(Icons.update, color: Severity.high.color),
              title: const Text('Outdated server software'),
              subtitle: Text(r.outdated!))),
          Card(child: ListTile(
            leading: Icon(r.traceEnabled ? Icons.warning_amber : Icons.http, color: r.traceEnabled ? Severity.medium.color : const Color(0xff8e99ab)),
            title: Text(r.allowedMethods.isEmpty ? 'Allowed methods: not reported' : 'Allowed methods: ${r.allowedMethods.join(', ')}'),
            subtitle: r.traceEnabled ? const Text('TRACE is enabled (Cross-Site Tracing risk)') : null,
          )),
          const SizedBox(height: 8),
          Row(mainAxisAlignment: MainAxisAlignment.spaceBetween, children: [
            Text(r.hits.isEmpty ? 'No risky paths found' : '${r.hits.length} risky paths/interfaces',
                style: Theme.of(context).textTheme.titleSmall),
            if (r.findings.isNotEmpty)
              TextButton.icon(onPressed: save, icon: const Icon(Icons.playlist_add), label: Text('Save ${r.findings.length}')),
          ]),
          for (final h in r.hits)
            Card(child: ListTile(
              dense: true,
              leading: CircleAvatar(radius: 16, backgroundColor: h.check.severity.color.withValues(alpha: 0.2),
                  child: Text(h.check.severity.label[0], style: TextStyle(fontSize: 12, fontWeight: FontWeight.bold, color: h.check.severity.color))),
              title: Text(h.check.title),
              subtitle: SelectableText('${h.check.path} · HTTP ${h.status}${h.evidence.isEmpty ? '' : ' · ${h.evidence}'}'),
            )),
        ],
      ]),
    );
  }
}

// ===========================================================================
// Cloudflare origin & misconfiguration audit
// ===========================================================================
class CloudflareAuditPage extends StatefulWidget {
  const CloudflareAuditPage({super.key, required this.app});
  final AppState app;
  @override
  State<CloudflareAuditPage> createState() => _CloudflareAuditPageState();
}

class _CloudflareAuditPageState extends State<CloudflareAuditPage> {
  final domain = TextEditingController();
  final resolver = TextEditingController(text: '1.1.1.1');
  CloudflareReport? report;
  String? error;
  bool busy = false;
  bool cancel = false;
  String phase = '';
  bool hasStKey = false;

  @override
  void initState() {
    super.initState();
    CloudflareAudit.hasSecurityTrailsKey().then((v) {
      if (mounted) setState(() => hasStKey = v);
    });
  }

  Future<void> _editStKey() async {
    final controller = TextEditingController(text: await CloudflareAudit.securityTrailsKey() ?? '');
    if (!mounted) return;
    final action = await showDialog<String>(
      context: context,
      builder: (c) => AlertDialog(
        title: const Text('SecurityTrails API key'),
        content: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.start, children: [
          const Text('Optional. Your own free key from securitytrails.com - the app ships none. '
              'With a key set, each audit makes one request for the domain\'s historical A records '
              '(pre-Cloudflare origins). Stored only on this device.'),
          const SizedBox(height: 12),
          TextField(controller: controller, decoration: const InputDecoration(hintText: 'paste API key'), obscureText: true),
        ]),
        actions: [
          TextButton(onPressed: () => Navigator.pop(c, 'cancel'), child: const Text('Cancel')),
          if (controller.text.isNotEmpty)
            TextButton(onPressed: () => Navigator.pop(c, 'delete'), child: const Text('Remove')),
          FilledButton(onPressed: () => Navigator.pop(c, controller.text.trim().isEmpty ? 'cancel' : 'save:${controller.text.trim()}'), child: const Text('Save')),
        ],
      ),
    );
    if (action == null || action == 'cancel') return;
    if (action == 'delete') {
      await CloudflareAudit.deleteSecurityTrailsKey();
      if (mounted) { setState(() => hasStKey = false); await _toast(context, 'SecurityTrails key removed.'); }
    } else if (action.startsWith('save:')) {
      await CloudflareAudit.saveSecurityTrailsKey(action.substring(5));
      if (mounted) { setState(() => hasStKey = true); await _toast(context, 'SecurityTrails key saved.'); }
    }
  }

  String _domain() {
    final d = domain.text.trim().replaceFirst(RegExp(r'^[a-z]+://', caseSensitive: false), '').split('/').first;
    if (!RegExp(r'^[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$').hasMatch(d)) {
      throw const FormatException('Enter a domain like example.com');
    }
    return d;
  }

  InternetAddress _resolver() {
    final r = resolver.text.trim();
    if (!RegExp(r'^\d{1,3}(\.\d{1,3}){3}$').hasMatch(r)) {
      throw const FormatException('Resolver must be an IPv4 address');
    }
    return InternetAddress(r);
  }

  Future<void> run() async {
    FocusScope.of(context).unfocus();
    setState(() {
      busy = true;
      cancel = false;
      error = null;
      report = null;
      phase = 'Starting…';
    });
    final log = widget.app.logToolRun('Cloudflare origin audit', domain.text);
    try {
      final d = _domain();
      final res = _resolver();
      final stKey = await CloudflareAudit.securityTrailsKey();
      final r = await CloudflareAudit.run(
        d,
        resolver: res,
        stKey: stKey,
        isCancelled: () => cancel,
        progress: (p) { if (mounted) setState(() => phase = p); },
      );
      if (!mounted) return;
      setState(() => report = r);
      if (r.findings.isNotEmpty) {
        widget.app.mergeFindings(r.findings);
        await widget.app.saveFindings();
        widget.app.refresh();
      }
      widget.app.finishToolRun(log, '${r.findings.length} finding(s)', findingsAdded: r.findings.length,
          details: [
            r.behindCloudflare
                ? 'Behind Cloudflare${r.cfEvidence.isEmpty ? '' : ' - ${r.cfEvidence}'}'
                : 'No Cloudflare detected',
            if (r.enrichNote.isNotEmpty) 'Passive sources: ${r.enrichNote}',
            if (r.confirmedOrigin != null)
              'CONFIRMED ORIGIN: ${r.confirmedOrigin!.ip} - ${r.confirmedOrigin!.evidence}',
            '',
            '${r.candidates.length} candidate IP(s):',
            for (final c in r.candidates)
              '${c.ip}  ${c.confidence}%  ${c.reach.name}${c.provider.isEmpty ? '' : '  ${c.provider}'}${c.confirmed ? '  CONFIRMED' : ''}',
          ].join('\n'));
    } catch (e) {
      if (mounted) setState(() => error = _err(e));
      widget.app.finishToolRun(log, 'Failed: ${_err(e)}');
    } finally {
      if (mounted) setState(() { busy = false; phase = ''; });
    }
  }

  @override
  void dispose() {
    domain.dispose();
    resolver.dispose();
    super.dispose();
  }

  Color _confColor(int c) => switch (c) {
        >= 70 => const Color(0xffff3b5c),
        >= 40 => const Color(0xffffc531),
        _ => const Color(0xff8e99ab),
      };

  static int _reachRank(Reachability r) => switch (r) {
        Reachability.reachable => 3,
        Reachability.refused => 2,
        Reachability.filtered => 1,
        Reachability.untested => 0,
      };

  Widget _reachChip(Reachability r) {
    final (text, color) = switch (r) {
      Reachability.reachable => ('reachable', const Color(0xff49e7b7)),
      Reachability.refused => ('port closed', const Color(0xff8e99ab)),
      Reachability.filtered => ('firewalled?', const Color(0xffffc531)),
      Reachability.untested => ('untested', const Color(0xff8e99ab)),
    };
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.2),
        borderRadius: BorderRadius.circular(10),
      ),
      child: Text(text, style: TextStyle(fontSize: 11, color: color, fontWeight: FontWeight.w600)),
    );
  }

  Widget _ownerChip(OriginCandidate c) {
    final color = switch (c.providerKind) {
      IpOwnerKind.cdn => const Color(0xffff8b41),
      IpOwnerKind.cloud => const Color(0xff5f9dff),
      IpOwnerKind.isp => const Color(0xff8e99ab),
      IpOwnerKind.unknown => const Color(0xff8e99ab),
    };
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
      decoration: BoxDecoration(color: color.withValues(alpha: 0.2), borderRadius: BorderRadius.circular(10)),
      child: Text(c.providerKind == IpOwnerKind.cdn ? 'CDN' : (c.providerKind == IpOwnerKind.cloud ? 'cloud' : 'owned'),
          style: TextStyle(fontSize: 11, color: color, fontWeight: FontWeight.w600)),
    );
  }

  @override
  Widget build(BuildContext context) {
    final r = report;
    return Scaffold(
      appBar: AppBar(title: const Text('Cloudflare origin audit')),
      body: ListView(padding: const EdgeInsets.all(16), children: [
        _field(domain, 'Domain', 'example.com', !busy, onGo: run),
        const SizedBox(height: 8),
        _field(resolver, 'Resolver', '1.1.1.1', !busy),
        const SizedBox(height: 12),
        ProgressButton(
          busy: busy,
          onPressed: run,
          icon: Icons.travel_explore,
          label: 'Find origin',
          busyLabel: phase.isEmpty ? 'Working…' : phase,
          progress: phaseFraction(phase),
          onStop: () => setState(() => cancel = true),
        ),
        const SizedBox(height: 6),
        Text(
          'Detects Cloudflare, hunts for the real origin IP through DNS side-channels '
          '(MX, SPF, non-proxied subdomains) and free passive sources (HackerTarget, crt.sh), '
          'then confirms each candidate by connecting to it directly with the real Host header. '
          'Each reachable IP is attributed to its owning network via reverse DNS + RDAP, so a CDN/edge '
          'address (Akamai, Fastly…) is flagged as a front rather than the origin. Authorized testing only.',
          style: Theme.of(context).textTheme.bodySmall?.copyWith(color: const Color(0xff8e99ab)),
        ),
        const SizedBox(height: 4),
        Card(
          child: ListTile(
            dense: true,
            leading: Icon(hasStKey ? Icons.key : Icons.key_off, color: hasStKey ? const Color(0xff49e7b7) : const Color(0xff8e99ab)),
            title: Text(hasStKey ? 'SecurityTrails: key set (optional)' : 'SecurityTrails key (optional)'),
            subtitle: Text(hasStKey
                ? 'Adds historical A records (1 request per audit) · tap to change'
                : 'Free passive sources already run without a key. Add a SecurityTrails key here if you have one · tap to add'),
            trailing: const Icon(Icons.edit),
            onTap: busy ? null : _editStKey,
          ),
        ),
        if (error != null) Padding(padding: const EdgeInsets.only(top: 12),
            child: Text(error!, style: TextStyle(color: Theme.of(context).colorScheme.error))),
        if (r != null) ...[
          const SizedBox(height: 16),
          Card(
            color: r.behindCloudflare ? const Color(0x335f9dff) : const Color(0x338e99ab),
            child: ListTile(
              leading: Icon(r.behindCloudflare ? Icons.cloud : Icons.cloud_off,
                  color: r.behindCloudflare ? const Color(0xff5f9dff) : const Color(0xff8e99ab)),
              title: Text(r.behindCloudflare ? 'Behind Cloudflare' : 'No Cloudflare detected'),
              subtitle: Text(r.behindCloudflare
                  ? (r.cfEvidence.isEmpty ? 'Proxied' : r.cfEvidence)
                  : 'The domain does not appear to be proxied by Cloudflare.'),
            ),
          ),
          if (r.enrichNote.isNotEmpty)
            Padding(padding: const EdgeInsets.only(top: 2, bottom: 2, left: 4),
                child: Text('Passive sources - ${r.enrichNote}', style: Theme.of(context).textTheme.bodySmall?.copyWith(color: const Color(0xff8e99ab)))),
          if (r.confirmedOrigin != null)
            Card(
              color: const Color(0x33ff3b5c),
              child: ListTile(
                leading: const Icon(Icons.gpp_bad, color: Color(0xffff3b5c)),
                title: Text('Origin IP confirmed: ${r.confirmedOrigin!.ip}'),
                subtitle: Text('${r.confirmedOrigin!.evidence} · recorded as a High finding'),
              ),
            ),
          const SizedBox(height: 8),
          Text('${r.candidates.length} candidate IP(s)', style: Theme.of(context).textTheme.bodySmall),
          if (r.candidates.isEmpty)
            const Padding(padding: EdgeInsets.symmetric(vertical: 8),
                child: Text('No origin candidates found outside Cloudflare - no obvious leak.')),
          for (final c in (r.candidates.toList()
                ..sort((a, b) {
                  final byReach = _reachRank(b.reach).compareTo(_reachRank(a.reach));
                  return byReach != 0 ? byReach : b.confidence.compareTo(a.confidence);
                })))
            Card(child: ListTile(
              dense: true,
              leading: Chip(
                label: Text('${c.confidence}%'),
                backgroundColor: _confColor(c.confidence).withValues(alpha: 0.25),
              ),
              title: Row(children: [
                Expanded(child: SelectableText(c.ip)),
                if (c.provider.isNotEmpty) ...[_ownerChip(c), const SizedBox(width: 6)],
                _reachChip(c.reach),
              ]),
              subtitle: Text([
                if (c.confirmed) 'CONFIRMED ORIGIN'
                else if (c.providerKind == IpOwnerKind.cdn) 'CDN edge - not origin'
                else 'candidate',
                c.subdomain ?? c.source,
                if (c.provider.isNotEmpty) 'owner: ${c.provider}',
                if (c.evidence.isNotEmpty) c.evidence,
              ].join(' · ')),
              trailing: c.confirmed ? const Icon(Icons.warning_amber, color: Color(0xffff3b5c)) : null,
            )),
          if (r.findings.isNotEmpty) Padding(
            padding: const EdgeInsets.only(top: 8),
            child: Text('${r.findings.length} finding(s) saved to the Findings list.',
                style: Theme.of(context).textTheme.bodySmall),
          ),
        ],
      ]),
    );
  }
}

// ===========================================================================
// Subdomain takeover
// ===========================================================================
class SubdomainTakeoverPage extends StatefulWidget {
  const SubdomainTakeoverPage({super.key, required this.app});
  final AppState app;
  @override
  State<SubdomainTakeoverPage> createState() => _SubdomainTakeoverPageState();
}

class _SubdomainTakeoverPageState extends State<SubdomainTakeoverPage> {
  final domain = TextEditingController();
  final resolver = TextEditingController(text: '1.1.1.1');
  SubdomainReport? report;
  String? error;
  bool busy = false;
  bool cancel = false;
  String phase = '';
  int savedFindings = 0;
  bool resolvingOnly = true; // hide non-resolving entries by default
  final search = TextEditingController();
  bool searchOpen = false;

  String _domain() {
    final d = domain.text.trim().replaceFirst(RegExp(r'^[a-z]+://', caseSensitive: false), '').split('/').first;
    if (!RegExp(r'^[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$').hasMatch(d)) {
      throw const FormatException('Enter a domain like example.com');
    }
    return d;
  }

  InternetAddress _resolver() {
    final r = resolver.text.trim();
    if (!RegExp(r'^\d{1,3}(\.\d{1,3}){3}$').hasMatch(r)) {
      throw const FormatException('Resolver must be an IPv4 address');
    }
    return InternetAddress(r);
  }

  Future<void> run() async {
    FocusScope.of(context).unfocus();
    setState(() { busy = true; cancel = false; error = null; report = null; savedFindings = 0; phase = 'Starting…'; });
    final log = widget.app.logToolRun('Subdomain discovery', domain.text);
    try {
      final d = _domain();
      final res = _resolver();
      // Big brute-force set: the 20k list + passive sources (HackerTarget, crt.sh)
      // + the built-in hints, all merged and deduped.
      if (mounted) setState(() => phase = 'Loading 20k wordlist…');
      final brute = _parseWords(await rootBundle.loadString('assets/wordlists/subdomains-20k.txt'))
          .map((w) => '$w.$d');
      final passive = await SubdomainTakeover.gatherSubdomains(d,
          progress: (p) { if (mounted) setState(() => phase = p); });
      final merged = <String>{...passive, ...brute}.toList();
      final rep = await SubdomainTakeover.discover(
        d,
        subdomains: merged,
        maxResolve: merged.length,
        resolver: res,
        isCancelled: () => cancel,
        progress: (p) { if (mounted) setState(() => phase = p); },
      );
      if (!mounted) return;
      final findings = SubdomainTakeover.findings(rep);
      if (findings.isNotEmpty) {
        widget.app.mergeFindings(findings);
        await widget.app.saveFindings();
        widget.app.refresh();
      }
      setState(() { report = rep; savedFindings = findings.length; });
      widget.app.finishToolRun(log, '${rep.found} found · ${rep.resolving} resolving · ${rep.vulnerable} takeover',
          findingsAdded: findings.length,
          details: [
            'Domain: $d',
            '${rep.found} subdomains · ${rep.resolving} resolving · ${rep.takeoverProne} takeover-prone · ${rep.vulnerable} vulnerable',
            '',
            for (final e in rep.entries)
              [
                e.subdomain,
                if (e.httpStatus > 0) 'HTTP ${e.httpStatus} ${httpReason(e.httpStatus)}',
                if (e.ips.isNotEmpty) e.ips.join(', '),
                if (e.cname.isNotEmpty) 'CNAME ${e.cname}',
                if (e.provider.isNotEmpty) '[${e.provider}]',
                if (e.vulnerable) 'VULNERABLE ${e.takeoverService} - ${e.takeoverEvidence}'
                else if (e.takeoverService.isNotEmpty) '${e.takeoverService} (${e.takeoverEvidence})',
              ].join('  '),
          ].join('\n'));
    } catch (e) {
      if (mounted) setState(() => error = _err(e));
      widget.app.finishToolRun(log, 'Failed: ${_err(e)}');
    } finally {
      if (mounted) setState(() { busy = false; phase = ''; });
    }
  }

  @override
  void dispose() { domain.dispose(); resolver.dispose(); search.dispose(); super.dispose(); }

  Widget _ownerChip(SubdomainEntry e) {
    final color = switch (e.providerKind) {
      IpOwnerKind.cdn => const Color(0xffff8b41),
      IpOwnerKind.cloud => const Color(0xff5f9dff),
      _ => const Color(0xff8e99ab),
    };
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
      decoration: BoxDecoration(color: color.withValues(alpha: 0.2), borderRadius: BorderRadius.circular(10)),
      child: Text(e.provider, style: TextStyle(fontSize: 11, color: color, fontWeight: FontWeight.w600)),
    );
  }

  /// Compact coloured HTTP status badge (e.g. 200 / 301 / 403).
  Widget _statusBadge(int code) {
    final color = httpStatusColor(code);
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
      decoration: BoxDecoration(color: color.withValues(alpha: 0.2), borderRadius: BorderRadius.circular(10)),
      child: Text('$code', style: TextStyle(fontSize: 11, color: color, fontWeight: FontWeight.w700)),
    );
  }

  @override
  Widget build(BuildContext context) {
    if (!widget.app.fullAccess) {
      return Scaffold(
        appBar: AppBar(title: const Text('Subdomain discovery')),
        body: LockedPage(app: widget.app, feature: 'Subdomain discovery'),
      );
    }
    final r = report;
    final base = r == null ? <SubdomainEntry>[] :
        (resolvingOnly ? r.entries.where((e) => e.resolves || e.takeoverService.isNotEmpty).toList() : r.entries);
    final q = search.text.trim().toLowerCase();
    final shown = q.isEmpty
        ? base
        : base.where((e) =>
            e.subdomain.toLowerCase().contains(q) ||
            e.ips.any((ip) => ip.contains(q)) ||
            e.cname.toLowerCase().contains(q) ||
            e.provider.toLowerCase().contains(q)).toList();
    return Scaffold(
      appBar: AppBar(title: const Text('Subdomain discovery')),
      body: ListView(padding: const EdgeInsets.all(16), children: [
        _field(domain, 'Domain', 'example.com', !busy, onGo: run),
        const SizedBox(height: 8),
        _field(resolver, 'Resolver', '1.1.1.1', !busy),
        const SizedBox(height: 12),
        ProgressButton(
          busy: busy,
          onPressed: run,
          icon: Icons.travel_explore,
          label: 'Discover',
          busyLabel: phase.isEmpty ? 'Discovering…' : phase,
          progress: phaseFraction(phase),
          onStop: () => setState(() => cancel = true),
        ),
        const SizedBox(height: 6),
        Text(
          'Enumerates subdomains (a 20k brute-force wordlist + HackerTarget + crt.sh), resolves each to '
          'its A record / CNAME, attributes the owning network of every IP (reverse DNS + RDAP), and flags '
          'dangling CNAMEs that point at an unclaimed cloud resource as takeovers. Authorized testing only.',
          style: Theme.of(context).textTheme.bodySmall?.copyWith(color: const Color(0xff8e99ab)),
        ),
        if (error != null) Padding(padding: const EdgeInsets.only(top: 12),
            child: Text(error!, style: TextStyle(color: Theme.of(context).colorScheme.error))),
        if (r != null) ...[
          const SizedBox(height: 16),
          Card(
            color: r.vulnerable > 0 ? const Color(0x33ff8b41) : const Color(0x335f9dff),
            child: ListTile(
              leading: Icon(r.vulnerable > 0 ? Icons.gpp_bad : Icons.dns,
                  color: r.vulnerable > 0 ? const Color(0xffff8b41) : const Color(0xff5f9dff)),
              title: Text('${r.found} subdomains · ${r.resolving} resolving'),
              subtitle: Text([
                '${r.takeoverProne} on takeover-prone services',
                if (r.vulnerable > 0) '${r.vulnerable} VULNERABLE' else '0 vulnerable',
              ].join(' · ')),
            ),
          ),
          Row(children: [
            Text('Showing ${shown.length}', style: Theme.of(context).textTheme.bodySmall),
            const Spacer(),
            IconButton(
              tooltip: 'Find',
              visualDensity: VisualDensity.compact,
              icon: Icon(searchOpen ? Icons.search_off : Icons.search),
              onPressed: () => setState(() {
                searchOpen = !searchOpen;
                if (!searchOpen) search.clear();
              }),
            ),
            const Text('resolving only', style: TextStyle(fontSize: 12, color: Color(0xff8e99ab))),
            Switch(value: resolvingOnly, onChanged: busy ? null : (v) => setState(() => resolvingOnly = v)),
          ]),
          // Expand-on-click find box, directly beneath the toggle row.
          AnimatedSize(
            duration: const Duration(milliseconds: 200),
            curve: Curves.easeOut,
            child: searchOpen
                ? Padding(
                    padding: const EdgeInsets.only(bottom: 8),
                    child: TextField(
                      controller: search,
                      autofocus: true,
                      onChanged: (_) => setState(() {}),
                      decoration: InputDecoration(
                        isDense: true,
                        hintText: 'Filter by name, IP, CNAME or owner',
                        prefixIcon: const Icon(Icons.search, size: 20),
                        suffixIcon: search.text.isEmpty
                            ? null
                            : IconButton(
                                icon: const Icon(Icons.clear, size: 18),
                                onPressed: () => setState(() => search.clear()),
                              ),
                        border: const OutlineInputBorder(),
                      ),
                    ),
                  )
                : const SizedBox.shrink(),
          ),
          for (final e in shown)
            Card(child: ListTile(
              dense: true,
              leading: Icon(
                e.vulnerable ? Icons.warning_amber
                    : (e.takeoverService.isNotEmpty ? Icons.help_outline
                    : (e.resolves ? Icons.check_circle_outline : Icons.remove_circle_outline)),
                color: e.vulnerable ? const Color(0xffff8b41)
                    : (e.resolves ? const Color(0xff49e7b7) : const Color(0xff8e99ab)),
              ),
              title: Row(children: [
                Expanded(child: SelectableText(e.subdomain)),
                if (e.httpStatus > 0) ...[_statusBadge(e.httpStatus), const SizedBox(width: 6)],
                if (e.provider.isNotEmpty && e.providerKind != IpOwnerKind.unknown) _ownerChip(e),
              ]),
              subtitle: Text([
                if (e.vulnerable) 'TAKEOVER: ${e.takeoverService} · ${e.takeoverEvidence}'
                else if (e.takeoverService.isNotEmpty) 'CNAME → ${e.takeoverService} (claimed)',
                if (e.httpStatus > 0) 'HTTP ${e.httpStatus} ${httpReason(e.httpStatus)}${e.httpScheme.isEmpty ? '' : ' (${e.httpScheme})'}'
                else if (e.resolves) 'HTTP: no response',
                if (e.ips.isNotEmpty) e.ips.join(', '),
                if (e.cname.isNotEmpty) '→ ${e.cname}',
                if (!e.resolves && e.takeoverService.isEmpty) 'does not resolve',
              ].where((s) => s.isNotEmpty).join('\n')),
              isThreeLine: e.ips.length > 1 || e.cname.isNotEmpty,
            )),
          if (savedFindings > 0) Padding(
            padding: const EdgeInsets.only(top: 8),
            child: Text('$savedFindings takeover finding(s) saved to the Findings list.',
                style: Theme.of(context).textTheme.bodySmall),
          ),
        ],
      ]),
    );
  }
}

// ===========================================================================
// WAF & tech fingerprint
// ===========================================================================
class FingerprintPage extends StatefulWidget {
  const FingerprintPage({super.key, required this.app});
  final AppState app;
  @override
  State<FingerprintPage> createState() => _FingerprintPageState();
}

class _FingerprintPageState extends State<FingerprintPage> {
  final target = TextEditingController();
  FpReport? report;
  WafResult? wafw00f; // dedicated wafw00f signature scan, run alongside
  String phase = '';
  String? error;
  bool busy = false;

  Future<void> run() async {
    FocusScope.of(context).unfocus();
    final t = target.text.trim();
    if (t.isEmpty) { setState(() => error = 'Enter a URL or host like example.com'); return; }
    setState(() { busy = true; error = null; report = null; wafw00f = null; phase = 'Starting…'; });
    final log = widget.app.logToolRun('WAF & tech fingerprint', t);
    try {
      final rep = await TechFingerprint.runFull(t, progress: (p) { if (mounted) setState(() => phase = p); });
      if (!mounted) return;
      setState(() => report = rep);
      // wafw00f signature pass — enriches the WAF verdict with vendor names.
      WafResult? waf;
      if (rep.reachable) {
        try {
          setState(() => phase = 'wafw00f: matching signatures…');
          waf = await Wafw00f.detect(t, onStep: (s) { if (mounted) setState(() => phase = 'wafw00f: $s'); });
          if (mounted) setState(() => wafw00f = waf);
        } catch (_) {/* fingerprint still stands if wafw00f can't run */}
      }
      final wafNames = waf?.hits.map((h) => h.name).toList() ?? const <String>[];
      widget.app.finishToolRun(log, rep.reachable
          ? '${(rep.wafActive || (waf?.detected ?? false)) ? 'WAF detected' : 'no WAF'} · ${rep.stack.length} tech · ${rep.missingSecurity} missing header(s)'
          : 'Unreachable',
          details: [
            rep.reachable ? 'Reachable · HTTP ${rep.status}' : 'Unreachable',
            if (rep.wafActive) 'WAF active${rep.wafNote.isEmpty ? '' : ' - ${rep.wafNote}'}',
            if (wafNames.isNotEmpty) 'wafw00f: ${wafNames.join(', ')}',
            if (waf != null && waf.hits.isEmpty && waf.generic) 'wafw00f: generic WAF present (not fingerprinted)',
            if (waf != null) ...[
              for (final h in waf.hits) '  ${h.name} (${h.vendor}) — ${h.evidence}',
            ],
            if (rep.wafCdn.isNotEmpty) ...[
              '',
              'WAF / CDN:',
              for (final t in rep.wafCdn) '  ${t.category}: ${t.name}',
            ],
            '',
            'Technology (${rep.stack.length}):',
            for (final t in rep.stack) '  ${t.category}: ${t.name}${t.version.isEmpty ? '' : ' ${t.version}'}',
            '',
            'Security headers:',
            for (final s in rep.security) '  ${s.$2 ? 'OK' : 'MISSING'}  ${s.$1}${s.$3.isEmpty ? '' : ' - ${s.$3}'}',
          ].join('\n'));
    } catch (e) {
      if (mounted) setState(() => error = _err(e));
      widget.app.finishToolRun(log, 'Failed: ${_err(e)}');
    } finally {
      if (mounted) setState(() { busy = false; phase = ''; });
    }
  }

  Future<void> _save() async {
    final rep = report;
    if (rep == null || rep.results.isEmpty) return;
    final f = TechFingerprint.finding(rep.target, rep.results);
    if (f == null) return;
    widget.app.mergeFindings([f]);
    await widget.app.saveFindings();
    widget.app.refresh();
    if (mounted) await _toast(context, 'Fingerprint saved as an Info finding.');
  }

  @override
  void dispose() { target.dispose(); super.dispose(); }

  Color _catColor(String c) => switch (c) {
        'WAF' => const Color(0xffff8b41),
        'CDN' => const Color(0xff5f9dff),
        'Server' => const Color(0xff49e7b7),
        'Language' || 'Framework' => const Color(0xffffc531),
        _ => const Color(0xff8e99ab),
      };

  Widget _sectionTitle(String t) => Padding(
        padding: const EdgeInsets.only(top: 14, bottom: 4),
        child: Text(t, style: const TextStyle(fontWeight: FontWeight.w700, color: Color(0xff8e99ab), fontSize: 13)),
      );

  @override
  Widget build(BuildContext context) {
    final r = report;
    return Scaffold(
      appBar: AppBar(title: const Text('WAF & tech fingerprint')),
      body: ListView(padding: const EdgeInsets.all(16), children: [
        _field(target, 'URL or host', 'example.com', !busy, onGo: run),
        const SizedBox(height: 12),
        ProgressButton(
          busy: busy,
          onPressed: run,
          icon: Icons.fingerprint,
          label: 'Fingerprint',
          busyLabel: phase.isEmpty ? 'Fingerprinting…' : phase,
          progress: phaseFraction(phase),
        ),
        Row(children: [
          if (r != null && r.results.isNotEmpty) ...[
            TextButton.icon(onPressed: busy ? null : _save, icon: const Icon(Icons.save_alt), label: const Text('Save')),
          ],
        ]),
        const SizedBox(height: 6),
        Text(
          'Fetches the site and identifies the WAF/CDN and full software stack (server, language, '
          'CMS, framework, frontend - with versions) from headers, cookies and body. It also sends a '
          'malicious-looking probe to actively detect a WAF even when headers are stripped, matches the '
          'responses against the built-in wafw00f signature database to name the firewall vendor, and '
          'grades the security response headers. Authorized testing only.',
          style: Theme.of(context).textTheme.bodySmall?.copyWith(color: const Color(0xff8e99ab)),
        ),
        if (error != null) Padding(padding: const EdgeInsets.only(top: 12),
            child: Text(error!, style: TextStyle(color: Theme.of(context).colorScheme.error))),
        if (r != null && !r.reachable) Padding(padding: const EdgeInsets.only(top: 12),
            child: Text(r.note, style: TextStyle(color: Theme.of(context).colorScheme.error))),
        if (r != null && r.reachable) ...[
          const SizedBox(height: 12),
          // WAF verdict banner (merges the active probe with the wafw00f signature pass).
          Builder(builder: (_) {
            final waf = wafw00f;
            final names = waf?.hits.map((h) => h.name).toList() ?? const <String>[];
            final anyWaf = r.wafActive || (waf?.detected ?? false);
            final title = names.isNotEmpty
                ? 'WAF: ${names.join(', ')}'
                : anyWaf ? 'WAF active' : 'No WAF detected';
            return Card(
              color: anyWaf ? const Color(0x33ff8b41) : const Color(0x338e99ab),
              child: ListTile(
                leading: Icon(anyWaf ? Icons.shield : Icons.shield_outlined,
                    color: anyWaf ? const Color(0xffff8b41) : const Color(0xff8e99ab)),
                title: Text(title),
                subtitle: Text('${r.note}${r.wafNote.isEmpty ? '' : ' · ${r.wafNote}'}'),
              ),
            );
          }),
          // wafw00f signature-match detail.
          if (wafw00f != null) ...[
            _sectionTitle('wafw00f (${Wafw00f.signatureCount} signatures)'),
            for (final h in wafw00f!.hits)
              Card(child: ListTile(
                dense: true,
                leading: const Icon(Icons.verified_user, color: Color(0xffff8b41), size: 20),
                title: Text(h.name, style: const TextStyle(fontWeight: FontWeight.w600)),
                subtitle: Text('${h.vendor}\n${h.evidence}'),
                isThreeLine: true,
              )),
            if (wafw00f!.hits.isEmpty)
              Card(child: ListTile(
                dense: true,
                leading: Icon(wafw00f!.generic ? Icons.shield : Icons.gpp_bad,
                    color: wafw00f!.generic ? const Color(0xffffb631) : const Color(0xff8e99ab), size: 20),
                title: Text(wafw00f!.generic ? 'Generic WAF present (not fingerprinted)' : 'No WAF signature matched'),
                subtitle: Text('Normal HTTP ${wafw00f!.baselineStatus} · '
                    'attack ${wafw00f!.attackStatus == -1 ? 'no response' : 'HTTP ${wafw00f!.attackStatus}'}'),
              )),
            if (wafw00f!.notes.isNotEmpty)
              Card(child: Padding(padding: const EdgeInsets.all(12),
                child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                  for (final note in wafw00f!.notes)
                    Padding(padding: const EdgeInsets.symmetric(vertical: 2),
                        child: Text('• $note', style: const TextStyle(fontSize: 12, color: Color(0xff8e99ab)))),
                ]),
              )),
          ],
          if (r.results.isEmpty)
            const Padding(padding: EdgeInsets.symmetric(vertical: 8),
                child: Text('No recognizable technologies detected (the host may strip banners).')),
          if (r.results.isNotEmpty) _sectionTitle('TECHNOLOGY STACK'),
          for (final t in r.results)
            Card(child: ListTile(
              dense: true,
              leading: Container(
                padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
                decoration: BoxDecoration(color: _catColor(t.category).withValues(alpha: 0.2), borderRadius: BorderRadius.circular(10)),
                child: Text(t.category, style: TextStyle(fontSize: 11, color: _catColor(t.category), fontWeight: FontWeight.w600)),
              ),
              title: Text(t.version.isEmpty ? t.name : '${t.name} ${t.version}'),
              subtitle: Text(t.evidence),
            )),
          _sectionTitle('SECURITY HEADERS (${r.missingSecurity} missing)'),
          Card(child: Column(children: [
            for (final (name, present, value) in r.security)
              ListTile(
                dense: true,
                leading: Icon(present ? Icons.check_circle : Icons.cancel,
                    color: present ? const Color(0xff49e7b7) : const Color(0xffff8b41), size: 20),
                title: Text(name),
                subtitle: present && value.isNotEmpty
                    ? Text(value, maxLines: 2, overflow: TextOverflow.ellipsis,
                        style: const TextStyle(fontSize: 11, color: Color(0xff8e99ab)))
                    : (present ? null : const Text('missing', style: TextStyle(fontSize: 11, color: Color(0xffff8b41)))),
              ),
          ])),
          if (r.banners.isNotEmpty) ...[
            _sectionTitle('LEAKED BANNERS'),
            Card(child: Padding(
              padding: const EdgeInsets.all(12),
              child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                for (final e in r.banners.entries)
                  Padding(padding: const EdgeInsets.symmetric(vertical: 2),
                      child: SelectableText('${e.key}: ${e.value}', style: const TextStyle(fontFamily: 'monospace', fontSize: 12))),
              ]),
            )),
          ],
        ],
      ]),
    );
  }
}

// ===========================================================================
// SQL injection detection
// ===========================================================================
class SqliScanPage extends StatefulWidget {
  const SqliScanPage({super.key, required this.app});
  final AppState app;
  @override
  State<SqliScanPage> createState() => _SqliScanPageState();
}

class _SqliScanPageState extends State<SqliScanPage> {
  final url = TextEditingController();
  SqliReport? report;
  SqliSiteReport? siteReport;
  String phase = '';
  String? error;
  bool busy = false;
  bool cancel = false;
  bool timeBased = true;
  bool siteMode = false; // false = single URL, true = whole-site deep scan
  bool bruteSubs = false; // use the bundled 20k subdomain wordlist
  bool deepDirs = false;  // use the bundled 4,751-path directory wordlist
  bool allMethods = true; // also test POST/PUT/header/cookie points
  int savedFindings = 0;

  static List<String> _parseList(String text) => const LineSplitter()
      .convert(text)
      .map((l) => l.trim())
      .where((l) => l.isNotEmpty && !l.startsWith('#'))
      .toList();

  Future<void> run() async {
    FocusScope.of(context).unfocus();
    final u = url.text.trim();
    setState(() { busy = true; cancel = false; error = null; report = null; siteReport = null; savedFindings = 0; phase = 'Starting…'; });
    final log = widget.app.logToolRun(siteMode ? 'SQLi deep scan' : 'SQL injection scanner', u);
    try {
      List<Finding> findings;
      if (siteMode) {
        final d = u.replaceFirst(RegExp(r'^[a-z]+://', caseSensitive: false), '').split('/').first;
        if (!RegExp(r'^[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$').hasMatch(d)) {
          throw const FormatException('Enter a domain like example.com for a site scan');
        }
        final subWords = bruteSubs
            ? _parseList(await rootBundle.loadString('assets/wordlists/subdomains-20k.txt'))
            : const <String>[];
        final pathWords = deepDirs
            ? _parseList(await rootBundle.loadString('assets/wordlists/content-common-4700.txt'))
            : const <String>[];
        final rep = await SqliSiteScan.run(
          d,
          options: SqliSiteOptions(
            includeTimeBased: timeBased,
            allMethods: allMethods,
            bruteSubdomains: bruteSubs,
            subdomainWords: subWords,
            pathWords: pathWords,
          ),
          isCancelled: () => cancel,
          progress: (p) { if (mounted) setState(() => phase = p); },
        );
        if (!mounted) return;
        findings = SqliSiteScan.findings(rep);
        setState(() => siteReport = rep);
        widget.app.finishToolRun(log,
            '${rep.confirmed.length} confirmed · ${rep.hosts.length} host(s) · ${rep.pointsTested} points',
            findingsAdded: findings.length,
            details: [
              '${rep.confirmed.length} confirmed · ${rep.hosts.length} host(s) · ${rep.pagesSeen} pages · ${rep.pointsTested} points tested',
              if (rep.hosts.isNotEmpty) 'Hosts: ${rep.hosts.join(', ')}',
              '',
              'Confirmed injections:',
              if (rep.confirmed.isEmpty) '  none',
              for (final p in rep.confirmed)
                '  ${p.entryPoint}  [${p.technique.name}${p.dbms.isEmpty ? '' : ' ${p.dbms}'}]  ${p.url}',
            ].join('\n'));
      } else {
        if (!RegExp(r'^https?://', caseSensitive: false).hasMatch(u)) {
          throw const FormatException('Enter a full URL with parameters, e.g. https://site/p?id=1');
        }
        final rep = await SqliScan.scan(
          u,
          includeTimeBased: timeBased,
          isCancelled: () => cancel,
          progress: (p) { if (mounted) setState(() => phase = p); },
        );
        if (!mounted) return;
        findings = SqliScan.findings(rep);
        setState(() => report = rep);
        widget.app.finishToolRun(log,
            rep.anyInjectable
                ? '${rep.params.where((p) => p.confirmed).length} confirmed of ${rep.params.length} param(s)'
                : 'No injection · ${rep.params.length} param(s) tested',
            findingsAdded: findings.length,
            details: [
              'URL: ${rep.url}',
              rep.anyInjectable
                  ? '${rep.params.where((p) => p.confirmed).length} confirmed of ${rep.params.length} param(s)'
                  : 'No injection · ${rep.params.length} param(s) tested',
              '',
              for (final p in rep.params)
                '${p.confirmed ? 'VULNERABLE' : 'ok        '}  ${p.entryPoint}  conf ${p.confidence}'
                    '${p.confirmed ? '  [${p.technique.name}${p.dbms.isEmpty ? '' : ' ${p.dbms}'}]' : ''}',
            ].join('\n'));
      }
      if (findings.isNotEmpty) {
        widget.app.mergeFindings(findings);
        await widget.app.saveFindings();
        widget.app.refresh();
      }
      setState(() => savedFindings = findings.length);
    } catch (e) {
      if (mounted) setState(() => error = _err(e));
      widget.app.finishToolRun(log, 'Failed: ${_err(e)}');
    } finally {
      if (mounted) setState(() { busy = false; phase = ''; });
    }
  }

  @override
  void dispose() { url.dispose(); super.dispose(); }

  Widget _pointTile(ParamResult p) {
    final endpoint = Uri.parse(p.url).host + Uri.parse(p.url).path;
    return Card(child: ExpansionTile(
      dense: true,
      shape: const Border(),
      collapsedShape: const Border(),
      leading: Icon(p.confirmed ? Icons.gpp_bad : Icons.check_circle_outline,
          color: p.confirmed ? const Color(0xffff3b5c) : const Color(0xff8e99ab)),
      title: Row(children: [
        Expanded(child: Text(p.confirmed ? '${p.entryPoint} - CONFIRMED' : p.entryPoint,
            style: const TextStyle(fontSize: 14))),
        if (p.confirmed)
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
            decoration: BoxDecoration(color: const Color(0x33ff3b5c), borderRadius: BorderRadius.circular(10)),
            child: Text('${p.confidence}%', style: const TextStyle(fontSize: 11, color: Color(0xffff3b5c), fontWeight: FontWeight.w700)),
          ),
      ]),
      subtitle: Text([
        endpoint,
        if (p.confirmed) '${p.technique.label}${p.dbms.isEmpty ? '' : ' · ${p.dbms}'}',
        '${p.trace.length} test(s) run · tap to view',
      ].join('\n'), style: const TextStyle(fontSize: 11, color: Color(0xff8e99ab))),
      childrenPadding: const EdgeInsets.fromLTRB(16, 0, 16, 12),
      children: [
        if (p.confirmed && p.proof.isNotEmpty) ...[
          Align(alignment: Alignment.centerLeft, child: Text('PROOF', style: _traceHeader)),
          Align(alignment: Alignment.centerLeft, child: SelectableText(p.evidence,
              style: const TextStyle(fontSize: 12, color: Color(0xffe8c7cd)))),
          const SizedBox(height: 10),
        ],
        Align(alignment: Alignment.centerLeft, child: Text('TESTS RUN (${p.trace.length})', style: _traceHeader)),
        for (final t in p.trace) Padding(
          padding: const EdgeInsets.only(top: 6),
          child: Container(
            width: double.infinity,
            padding: const EdgeInsets.all(8),
            decoration: BoxDecoration(color: const Color(0x14ffffff), borderRadius: BorderRadius.circular(6)),
            child: SelectableText.rich(TextSpan(children: [
              TextSpan(text: '${t.technique}\n', style: const TextStyle(fontSize: 11, color: Color(0xff8e99ab), fontWeight: FontWeight.w700)),
              TextSpan(text: '${t.request}\n', style: const TextStyle(fontFamily: 'monospace', fontSize: 11.5, color: Color(0xffd7e0ee))),
              TextSpan(text: '→ ${t.signalLine}', style: const TextStyle(fontSize: 11, color: Color(0xff7f8b9e))),
            ])),
          ),
        ),
      ],
    ));
  }

  static const _traceHeader = TextStyle(fontSize: 11, fontWeight: FontWeight.w700, color: Color(0xff8e99ab), letterSpacing: 0.5);

  @override
  Widget build(BuildContext context) {
    final r = report;
    return Scaffold(
      appBar: AppBar(title: const Text('SQL injection scanner')),
      body: ListView(padding: const EdgeInsets.all(16), children: [
        _field(url, siteMode ? 'Domain' : 'URL with parameters',
            siteMode ? 'example.com' : 'https://site/page?id=1&cat=2', !busy, onGo: run),
        const SizedBox(height: 8),
        Row(children: [
          const Text('Whole-site deep scan', style: TextStyle(fontSize: 13, color: Color(0xff8e99ab))),
          const Spacer(),
          Switch(value: siteMode, onChanged: busy ? null : (v) => setState(() => siteMode = v)),
        ]),
        Row(children: [
          const Text('Time-blind probes', style: TextStyle(fontSize: 13, color: Color(0xff8e99ab))),
          const Spacer(),
          Switch(value: timeBased, onChanged: busy ? null : (v) => setState(() => timeBased = v)),
        ]),
        if (siteMode) ...[
          Row(children: [
            const Expanded(child: Text('Brute subdomains (20k list)', style: TextStyle(fontSize: 13, color: Color(0xff8e99ab)))),
            Switch(value: bruteSubs, onChanged: busy ? null : (v) => setState(() => bruteSubs = v)),
          ]),
          Row(children: [
            const Expanded(child: Text('Deep directory list (4,751)', style: TextStyle(fontSize: 13, color: Color(0xff8e99ab)))),
            Switch(value: deepDirs, onChanged: busy ? null : (v) => setState(() => deepDirs = v)),
          ]),
          Row(children: [
            const Expanded(child: Text('All methods (POST/PUT/header/cookie)', style: TextStyle(fontSize: 13, color: Color(0xff8e99ab)))),
            Switch(value: allMethods, onChanged: busy ? null : (v) => setState(() => allMethods = v)),
          ]),
        ],
        ProgressButton(
          busy: busy,
          onPressed: run,
          icon: Icons.bug_report,
          label: siteMode ? 'Deep scan' : 'Scan',
          busyLabel: phase.isEmpty ? 'Scanning…' : phase,
          progress: phaseFraction(phase),
          onStop: () => setState(() => cancel = true),
        ),
        const SizedBox(height: 6),
        Text(
          siteMode
              ? 'Deep scan: enumerates subdomains (passive + optional 20k brute) and discovers pages (directory '
                'wordlist + crawl). With "All methods", information pages (links with parameters) are tested '
                'with GET, OPTIONS and HEAD, while forms (search fields and other inputs) are tested with POST '
                'and PUT - plus OPTIONS/HEAD - and header & cookie points are seeded on each page. Audits '
                'allowed HTTP methods per host. Confirmation only - no dumping/evasion. Authorized targets only.'
              : 'Confirms SQL injection on each query parameter with a reproducible proof - error (break then '
                'repair), boolean (TRUE/FALSE differentials), arithmetic-inline and time-blind. Only proven '
                'parameters are reported - never a "maybe". Confirmation only. Authorized targets only.',
          style: Theme.of(context).textTheme.bodySmall?.copyWith(color: const Color(0xff8e99ab)),
        ),
        if (error != null) Padding(padding: const EdgeInsets.only(top: 12),
            child: Text(error!, style: TextStyle(color: Theme.of(context).colorScheme.error))),

        // Single-URL report.
        if (r != null) ...[
          const SizedBox(height: 16),
          if (r.note.isNotEmpty)
            Padding(padding: const EdgeInsets.symmetric(vertical: 8), child: Text(r.note)),
          if (r.params.isNotEmpty)
            Card(
              color: r.anyInjectable ? const Color(0x33ff3b5c) : const Color(0x3349e7b7),
              child: ListTile(
                leading: Icon(r.anyInjectable ? Icons.gpp_bad : Icons.verified_user,
                    color: r.anyInjectable ? const Color(0xffff3b5c) : const Color(0xff49e7b7)),
                title: Text(r.anyInjectable
                    ? '${r.params.where((p) => p.confirmed).length} confirmed injectable parameter(s)'
                    : 'No injection confirmed'),
                subtitle: Text('Tested ${r.params.length} parameter(s) · proven, not tentative'),
              ),
            ),
          for (final p in r.params) _pointTile(p),
        ],

        // Site deep-scan report.
        if (siteReport != null) ...[
          const SizedBox(height: 16),
          Builder(builder: (_) {
            final s = siteReport!;
            final conf = s.confirmed.length;
            return Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
              Card(
                color: conf > 0 ? const Color(0x33ff3b5c) : const Color(0x3349e7b7),
                child: ListTile(
                  leading: Icon(conf > 0 ? Icons.gpp_bad : Icons.verified_user,
                      color: conf > 0 ? const Color(0xffff3b5c) : const Color(0xff49e7b7)),
                  title: Text(conf > 0 ? '$conf confirmed injection point(s)' : 'No injection confirmed'),
                  subtitle: Text('${s.hosts.length} host(s) · ${s.pagesSeen} pages · ${s.pointsTested} points tested'),
                ),
              ),
              if (s.note.isNotEmpty)
                Padding(padding: const EdgeInsets.symmetric(vertical: 8), child: Text(s.note)),
              if (s.methodFindings.isNotEmpty)
                for (final f in s.methodFindings)
                  Card(child: ListTile(
                    dense: true,
                    leading: Icon(Icons.http, color: f.severity.color),
                    title: Text(f.title),
                    subtitle: Text(f.detail, maxLines: 3, overflow: TextOverflow.ellipsis),
                  )),
              if (s.confirmed.isNotEmpty) ...[
                const Padding(padding: EdgeInsets.only(top: 10, bottom: 2),
                    child: Text('CONFIRMED', style: TextStyle(fontWeight: FontWeight.w700, color: Color(0xffff3b5c), fontSize: 13))),
                for (final p in s.confirmed) _pointTile(p),
              ],
              if (s.results.where((p) => !p.confirmed).isNotEmpty) ...[
                Padding(padding: const EdgeInsets.only(top: 10, bottom: 2),
                    child: Text('TESTED & CLEAN (${s.results.where((p) => !p.confirmed).length})',
                        style: const TextStyle(fontWeight: FontWeight.w700, color: Color(0xff8e99ab), fontSize: 13))),
                for (final p in s.results.where((p) => !p.confirmed).take(50)) _pointTile(p),
              ],
            ]);
          }),
        ],

        if (savedFindings > 0) Padding(
          padding: const EdgeInsets.only(top: 8),
          child: Text('$savedFindings finding(s) saved to the Findings list.',
              style: Theme.of(context).textTheme.bodySmall),
        ),
      ]),
    );
  }
}
