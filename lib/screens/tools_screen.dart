import 'dart:io';
import 'dart:math' as math;

import 'package:flutter/material.dart';

import '../app_state.dart';
import '../models.dart';
import '../net_tools.dart';
import '../widgets.dart';
import 'discover_screen.dart';
import 'fuzz_screen.dart';
import 'harvester_screen.dart';
import 'hydra_screen.dart';
import 'recon_screens.dart';
import 'rules_screen.dart';
import 'scripts_screen.dart';
import 'whois_screen.dart';

class ToolsScreen extends StatelessWidget {
  const ToolsScreen({super.key, required this.app, required this.go});
  final AppState app;

  /// Switches the main bottom-nav tab (0 Dashboard, 1 Scan, …), used by the
  /// LAN discovery card to send a chosen host over to the Scan tab.
  final void Function(int index) go;

  @override
  Widget build(BuildContext context) {
    void open(Widget page) =>
        Navigator.of(context).push(MaterialPageRoute(builder: (_) => page));
    Widget tool(IconData icon, Color color, String title, String sub, Widget page) => Card(
      child: ListTile(
        leading: CircleAvatar(
          backgroundColor: color.withValues(alpha: 0.18),
          child: Icon(icon, color: color),
        ),
        title: Text(title),
        subtitle: Text(sub),
        trailing: const Icon(Icons.chevron_right),
        onTap: () => open(page),
      ),
    );
    return ListView(padding: const EdgeInsets.fromLTRB(16, 8, 16, 24), children: [
      const SectionTitle('Detection engine'),
      tool(Icons.rule_folder_outlined, const Color(0xffff8b41), 'Detection rules',
          '${app.rules.services.length} service · ${app.rules.evidenceRules.length} evidence · '
              '${app.rules.deviceRules.length} device rules${app.customRules ? ' (edited)' : ''}',
          RulesScreen(app: app)),
      tool(Icons.terminal, const Color(0xffbea3ff), 'Script engine',
          '${app.rules.scripts.length} scripts · scanning, vulnerability assessment and offensive checks',
          ScriptsScreen(app: app)),
      const SectionTitle('Discovery'),
      Card(
        child: ListTile(
          leading: CircleAvatar(
            backgroundColor: const Color(0xff5f9dff).withValues(alpha: 0.18),
            child: const Icon(Icons.wifi_find, color: Color(0xff5f9dff)),
          ),
          title: const Text('LAN discovery'),
          subtitle: const Text('Sweep the local network for live hosts, then send one straight to Scan'),
          trailing: const Icon(Icons.chevron_right),
          onTap: () => open(DiscoverScreen(app: app, onScanHost: (ip) {
            app.targetController.text = ip;
            Navigator.of(context).popUntil((r) => r.isFirst);
            go(1);
          })),
        ),
      ),
      const SectionTitle('Network toolkit'),
      tool(Icons.http, const Color(0xff49e7b7), 'HTTP security headers',
          'Grade a website’s HSTS, CSP, framing and cookie protections', HeaderAuditPage(app: app)),
      tool(Icons.workspace_premium_outlined, const Color(0xffbea3ff), 'TLS certificate inspector',
          'Issuer, validity window, days until expiry and trust status', CertPage(app: app)),
      tool(Icons.timeline, const Color(0xff5f9dff), 'TCP ping',
          'Measure handshake latency and jitter without root', PingPage(app: app)),
      tool(Icons.dns_outlined, const Color(0xffffb631), 'DNS lookup',
          'A / AAAA records and reverse PTR names', DnsPage(app: app)),
      tool(Icons.monitor_heart_outlined, const Color(0xff8e99ab), 'Local HTTP demo',
          'Inspect a request to a temporary server on this phone', LocalHttpPage(app: app)),
      const SectionTitle('Recon & enumeration'),
      tool(Icons.security, const Color(0xffff3b5c), 'Web server audit',
          'One-pass Nikto-style scan: headers, methods, risky files, outdated server', WebAuditPage(app: app)),
      tool(Icons.travel_explore, const Color(0xff49e7b7), 'DNS enumeration',
          'Records (A/MX/NS/TXT/SOA) and a zone-transfer (AXFR) attempt', DnsEnumPage(app: app)),
      tool(Icons.manage_search, const Color(0xff5f9dff), 'Content & vhost discovery',
          'gobuster / ffuf / feroxbuster behaviour: recursive path discovery + vhost brute-force, full flag set',
          FuzzDiscoveryPage(app: app)),
      tool(Icons.account_tree_outlined, const Color(0xffffb631), 'SNMP walk',
          'Read device info over SNMP with a community string', SnmpWalkPage(app: app)),
      tool(Icons.cloud_off, const Color(0xfff6821f), 'Cloudflare origin audit',
          'Find the real IP behind Cloudflare and flag origin-leak misconfigurations', CloudflareAuditPage(app: app)),
      tool(Icons.travel_explore, const Color(0xffff8b41), 'Subdomain discovery',
          'Enumerate subdomains, resolve + attribute each IP, flag takeovers', SubdomainTakeoverPage(app: app)),
      tool(Icons.fingerprint, const Color(0xffb085f5), 'WAF & tech fingerprint',
          'Active WAF probe + wafw00f signatures, full tech stack, security-header grade',
          FingerprintPage(app: app)),
      tool(Icons.bug_report, const Color(0xffff3b5c), 'SQL injection scanner',
          'Confirm SQLi across GET/POST/PUT/header/cookie; single URL or whole-site crawl', SqliScanPage(app: app)),
      tool(Icons.travel_explore, const Color(0xff49e7b7), 'WhoisFreaks lookup',
          'Live domain WHOIS, IP ownership and reverse WHOIS — your own API key, 3 lookups/day',
          WhoisFreaksPage(app: app)),
      tool(Icons.alternate_email, const Color(0xff49e7b7), 'Harvester (OSINT)',
          'Harvest e-mails from the target site, dig any DNS record (A/MX/NS/TXT/SOA/-x/+trace), and WHOIS — all in one',
          HarvesterScreen(app: app)),
      const SectionTitle('Credential auditing'),
      tool(Icons.vpn_key, const Color(0xffff3b5c), 'Hydra',
          'Online login testing across SSH, FTP, Telnet, SMTP/POP3/IMAP, HTTP, MySQL, Postgres, LDAP, MQTT, Redis, VNC, SNMP - username/password lists, .txt loader',
          HydraPage(app: app)),
    ]);
  }
}

// ---------------------------------------------------------------- helpers
class _ToolScaffold extends StatelessWidget {
  const _ToolScaffold({required this.title, required this.children});
  final String title;
  final List<Widget> children;
  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(title: Text(title)),
    body: ListView(padding: const EdgeInsets.all(16), children: children),
  );
}

Widget _input(TextEditingController c, String label, String hint, bool enabled, VoidCallback go) =>
    TextField(
      controller: c,
      enabled: enabled,
      keyboardType: TextInputType.url,
      textInputAction: TextInputAction.go,
      onSubmitted: (_) => go(),
      decoration: InputDecoration(labelText: label, hintText: hint, prefixIcon: const Icon(Icons.public)),
    );

String _error(Object e) => switch (e) {
  FormatException(:final message) => message,
  SocketException(:final message) => 'Network error: $message',
  HandshakeException() => 'TLS handshake failed',
  _ => '$e',
};

// ---------------------------------------------------------- header audit
class HeaderAuditPage extends StatefulWidget {
  const HeaderAuditPage({super.key, required this.app});
  final AppState app;
  @override
  State<HeaderAuditPage> createState() => _HeaderAuditPageState();
}

class _HeaderAuditPageState extends State<HeaderAuditPage> {
  final url = TextEditingController();
  HeaderAudit? result;
  String? error;
  bool busy = false;

  Future<void> run() async {
    FocusScope.of(context).unfocus();
    setState(() {
      busy = true;
      error = null;
    });
    final log = widget.app.logToolRun('HTTP security headers', url.text);
    try {
      final r = await NetTools.auditHeaders(url.text, widget.app.rules);
      if (mounted) setState(() => result = r);
      widget.app.finishToolRun(log, 'Grade ${r.grade} · score ${r.score}/100 · HTTP ${r.status}',
          details: [
            'Grade ${r.grade} · ${r.score}/100 · HTTP ${r.status}',
            r.finalUrl,
            if (r.server.isNotEmpty) 'Server: ${r.server}',
            '',
            for (final c in r.checks)
              '${c.passed ? 'PASS' : 'FAIL'}  ${c.name}${c.detail.isEmpty ? '' : ' - ${c.detail}'}',
          ].join('\n'));
    } catch (e) {
      if (mounted) setState(() => error = _error(e));
      widget.app.finishToolRun(log, 'Failed: ${_error(e)}');
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  Future<void> saveFindings() async {
    final r = result!;
    final host = Uri.parse(r.finalUrl).host;
    final added = widget.app.mergeFindings([
      for (final c in r.checks.where((c) => !c.passed))
        Finding(
          id: 'headers:$host:${c.name}',
          title: 'Missing ${c.name} on $host',
          severity: c.rule.severity,
          fix: 'Configure the web server to send ${c.name}.',
          detail: c.detail,
          source: r.finalUrl,
        ),
    ]);
    await widget.app.saveFindings();
    widget.app.refresh();
    if (mounted) {
      ScaffoldMessenger.of(context)
          .showSnackBar(SnackBar(content: Text('$added findings added.')));
    }
  }

  @override
  void dispose() {
    url.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final r = result;
    final gradeColor = r == null
        ? Colors.grey
        : switch (r.grade) {
            'A' => const Color(0xff49e7b7),
            'B' => Severity.low.color,
            'C' => Severity.medium.color,
            'D' => Severity.high.color,
            _ => Severity.critical.color,
          };
    return _ToolScaffold(title: 'HTTP security headers', children: [
      _input(url, 'Website', 'example.com', !busy, run),
      const SizedBox(height: 10),
      ProgressButton(
        busy: busy,
        onPressed: run,
        icon: Icons.search,
        label: 'Audit headers',
        busyLabel: 'Auditing…',
      ),
      if (error != null)
        Padding(
          padding: const EdgeInsets.only(top: 12),
          child: Text(error!, style: TextStyle(color: Theme.of(context).colorScheme.error)),
        ),
      if (r != null) ...[
        const SizedBox(height: 16),
        Card(
          child: ListTile(
            leading: CircleAvatar(
              radius: 26,
              backgroundColor: gradeColor.withValues(alpha: 0.2),
              child: Text(r.grade,
                  style: TextStyle(fontSize: 26, fontWeight: FontWeight.w900, color: gradeColor)),
            ),
            title: Text('Score ${r.score}/100'),
            subtitle: Text('HTTP ${r.status} · ${r.finalUrl}'
                '${r.server.isEmpty ? '' : '\nServer: ${r.server}'}'),
            isThreeLine: r.server.isNotEmpty,
          ),
        ),
        if (r.redirects.isNotEmpty)
          Card(
            child: ExpansionTile(
              title: Text('${r.redirects.length} redirect(s)'),
              children: [for (final x in r.redirects) ListTile(dense: true, title: Text(x))],
            ),
          ),
        for (final c in r.checks)
          Card(
            child: ListTile(
              leading: Icon(c.passed ? Icons.check_circle : Icons.cancel,
                  color: c.passed ? const Color(0xff49e7b7) : Severity.critical.color),
              title: Text(c.name),
              subtitle: Text(c.detail, maxLines: 3, overflow: TextOverflow.ellipsis),
            ),
          ),
        if (r.checks.any((c) => !c.passed))
          OutlinedButton.icon(
            onPressed: saveFindings,
            icon: const Icon(Icons.playlist_add),
            label: const Text('Add failed checks to Findings'),
          ),
      ],
    ]);
  }
}

// ------------------------------------------------------------ certificate
class CertPage extends StatefulWidget {
  const CertPage({super.key, required this.app});
  final AppState app;
  @override
  State<CertPage> createState() => _CertPageState();
}

class _CertPageState extends State<CertPage> {
  final host = TextEditingController();
  final port = TextEditingController(text: '443');
  CertInfo? info;
  String? error;
  bool busy = false;

  Future<void> run() async {
    FocusScope.of(context).unfocus();
    setState(() {
      busy = true;
      error = null;
      info = null;
    });
    final log = widget.app.logToolRun('TLS certificate inspector', '${NetTools.cleanHost(host.text)}:${port.text.trim()}');
    try {
      final h = NetTools.cleanHost(host.text);
      final p = int.tryParse(port.text.trim());
      if (p == null || p < 1 || p > 65535) throw const FormatException('Port must be 1-65535');
      final i = await NetTools.inspectCert(h, p);
      if (mounted) setState(() => info = i);
      widget.app.finishToolRun(log, i.trusted
          ? 'Trusted · ${i.daysLeft} days left · ${i.protocol}'
          : 'Not trusted · ${i.daysLeft} days left',
          details: [
            i.trusted ? 'Trusted by this device' : 'NOT trusted by this device',
            'Subject: ${i.subject}',
            'Issuer: ${i.issuer}',
            if (i.keyInfo.isNotEmpty) 'Key: ${i.keyInfo}${i.weakKey ? ' (weak)' : ''}',
            'Valid: ${shortTime(i.validFrom.toLocal())} → ${shortTime(i.validTo.toLocal())} (${i.daysLeft} days left)',
            'HSTS: ${i.hsts.isEmpty ? 'not sent' : i.hsts}',
            'Handshake: ${i.latencyMs} ms · ${i.protocol}',
            if (i.sans.isNotEmpty) ...['', 'SANs:', for (final s in i.sans) '  $s'],
          ].join('\n'));
    } catch (e) {
      if (mounted) setState(() => error = _error(e));
      widget.app.finishToolRun(log, 'Failed: ${_error(e)}');
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  @override
  void dispose() {
    host.dispose();
    port.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final i = info;
    final Color status = i == null
        ? Colors.grey
        : !i.trusted || i.daysLeft < 0
            ? Severity.critical.color
            : i.daysLeft < 30
                ? Severity.medium.color
                : const Color(0xff49e7b7);
    double lifeUsed() {
      if (i == null) return 0;
      final total = i.validTo.difference(i.validFrom).inSeconds;
      final used = DateTime.now().difference(i.validFrom).inSeconds;
      return total <= 0 ? 1 : (used / total).clamp(0.0, 1.0);
    }

    return _ToolScaffold(title: 'TLS certificate inspector', children: [
      Row(children: [
        Expanded(flex: 3, child: _input(host, 'Host', 'example.com', !busy, run)),
        const SizedBox(width: 8),
        Expanded(
          child: TextField(
            controller: port,
            enabled: !busy,
            keyboardType: TextInputType.number,
            decoration: const InputDecoration(labelText: 'Port'),
          ),
        ),
      ]),
      const SizedBox(height: 10),
      ProgressButton(
        busy: busy,
        onPressed: run,
        icon: Icons.workspace_premium_outlined,
        label: 'Inspect certificate',
        busyLabel: 'Connecting…',
      ),
      if (error != null)
        Padding(
          padding: const EdgeInsets.only(top: 12),
          child: Text(error!, style: TextStyle(color: Theme.of(context).colorScheme.error)),
        ),
      if (i != null) ...[
        const SizedBox(height: 16),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              Row(children: [
                Icon(i.trusted ? Icons.verified : Icons.gpp_bad, color: status, size: 30),
                const SizedBox(width: 10),
                Expanded(
                  child: Text(
                    !i.trusted
                        ? 'Not trusted by this device'
                        : i.daysLeft < 0
                            ? 'Expired ${-i.daysLeft} days ago'
                            : 'Valid · ${i.daysLeft} days left',
                    style: Theme.of(context).textTheme.titleMedium?.copyWith(color: status),
                  ),
                ),
              ]),
              const SizedBox(height: 14),
              LinearProgressIndicator(
                value: lifeUsed(),
                color: status,
                minHeight: 8,
                borderRadius: BorderRadius.circular(4),
              ),
              const SizedBox(height: 4),
              Text('Lifetime used ${(lifeUsed() * 100).round()}%',
                  style: Theme.of(context).textTheme.bodySmall),
            ]),
          ),
        ),
        Card(
          child: Column(children: [
            ListTile(title: const Text('Subject'), subtitle: SelectableText(i.subject)),
            ListTile(title: const Text('Issuer'), subtitle: SelectableText(i.issuer)),
            if (i.keyInfo.isNotEmpty)
              ListTile(
                title: const Text('Public key'),
                subtitle: Text(i.keyInfo),
                trailing: i.weakKey ? Icon(Icons.warning_amber, color: Severity.high.color) : null,
              ),
            ListTile(title: const Text('Valid from'), trailing: Text(shortTime(i.validFrom.toLocal()))),
            ListTile(title: const Text('Valid to'), trailing: Text(shortTime(i.validTo.toLocal()))),
            ListTile(
              title: const Text('HSTS'),
              subtitle: Text(i.hsts.isEmpty ? 'Not sent - browsers may be downgraded to HTTP' : i.hsts),
              trailing: Icon(i.hsts.isEmpty ? Icons.cancel : Icons.check_circle,
                  color: i.hsts.isEmpty ? Severity.medium.color : const Color(0xff49e7b7)),
            ),
            ListTile(title: const Text('Handshake'), trailing: Text('${i.latencyMs} ms · ${i.protocol}')),
          ]),
        ),
        if (i.sans.isNotEmpty)
          Card(
            child: ExpansionTile(
              title: Text('Subject alternative names (${i.sans.length})'),
              children: [for (final s in i.sans) ListTile(dense: true, title: SelectableText(s))],
            ),
          ),
        if (!i.trusted || i.daysLeft < 30 || i.weakKey || i.hsts.isEmpty)
          OutlinedButton.icon(
            onPressed: () async {
              final h = NetTools.cleanHost(host.text);
              final src = '$h:${port.text.trim()}';
              final f = <Finding>[];
              if (!i.trusted || i.daysLeft < 30) {
                f.add(Finding(
                  id: 'cert:$src',
                  title: !i.trusted
                      ? 'Untrusted TLS certificate on $h'
                      : i.daysLeft < 0
                          ? 'Expired TLS certificate on $h'
                          : 'TLS certificate on $h expires in ${i.daysLeft} days',
                  severity: !i.trusted || i.daysLeft < 0 ? Severity.high : Severity.medium,
                  fix: 'Renew/replace the certificate with one from a trusted CA and automate renewal.',
                  detail: 'Subject: ${i.subject}\nIssuer: ${i.issuer}\nExpires: ${i.validTo}',
                  source: src,
                ));
              }
              if (i.weakKey) {
                f.add(Finding(
                  id: 'cert:$src:weak-key',
                  title: 'Weak TLS key on $h (${i.keyInfo})',
                  severity: Severity.high,
                  fix: 'Reissue the certificate with at least a 2048-bit RSA or an ECDSA P-256 key.',
                  detail: 'The certificate public key is ${i.keyInfo}.',
                  source: src,
                ));
              }
              if (i.hsts.isEmpty) {
                f.add(Finding(
                  id: 'cert:$src:hsts',
                  title: 'HSTS not enabled on $h',
                  severity: Severity.medium,
                  fix: 'Send Strict-Transport-Security with a long max-age to prevent HTTPS downgrade.',
                  detail: 'No Strict-Transport-Security header was returned over HTTPS.',
                  source: src,
                ));
              }
              final n = widget.app.mergeFindings(f);
              await widget.app.saveFindings();
              widget.app.refresh();
              if (context.mounted) {
                ScaffoldMessenger.of(context)
                    .showSnackBar(SnackBar(content: Text(n == 0 ? 'Already recorded.' : 'Finding added.')));
              }
            },
            icon: const Icon(Icons.playlist_add),
            label: const Text('Record as finding'),
          ),
      ],
    ]);
  }
}

// ------------------------------------------------------------------- ping
class PingPage extends StatefulWidget {
  const PingPage({super.key, required this.app});
  final AppState app;
  @override
  State<PingPage> createState() => _PingPageState();
}

class _PingPageState extends State<PingPage> {
  final host = TextEditingController();
  final port = TextEditingController(text: '443');
  final samples = <int?>[];
  String? error;
  bool busy = false;

  Future<void> run() async {
    FocusScope.of(context).unfocus();
    setState(() {
      busy = true;
      error = null;
      samples.clear();
    });
    final log = widget.app.logToolRun('TCP ping', '${NetTools.cleanHost(host.text)}:${port.text.trim()}');
    try {
      final h = NetTools.cleanHost(host.text);
      final p = int.tryParse(port.text.trim());
      if (p == null || p < 1 || p > 65535) throw const FormatException('Port must be 1-65535');
      await for (final s in NetTools.tcpPing(h, p, count: 15)) {
        if (!mounted) return;
        setState(() => samples.add(s));
      }
      final ok = samples.whereType<int>().length;
      widget.app.finishToolRun(log, '$ok/${samples.length} replies',
          details: [
            '$ok/${samples.length} replies received',
            'Round-trips (ms): ${samples.map((s) => s?.toString() ?? '×').join(', ')}',
          ].join('\n'));
    } catch (e) {
      if (mounted) setState(() => error = _error(e));
      widget.app.finishToolRun(log, 'Failed: ${_error(e)}');
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  @override
  void dispose() {
    host.dispose();
    port.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final ok = samples.whereType<int>().toList();
    final avg = ok.isEmpty ? 0 : ok.reduce((a, b) => a + b) / ok.length;
    final jitter = ok.length < 2
        ? 0.0
        : math.sqrt(ok.map((v) => (v - avg) * (v - avg)).reduce((a, b) => a + b) / ok.length);
    final loss = samples.isEmpty ? 0 : (samples.length - ok.length) * 100 ~/ samples.length;
    return _ToolScaffold(title: 'TCP ping', children: [
      Row(children: [
        Expanded(flex: 3, child: _input(host, 'Host', 'example.com', !busy, run)),
        const SizedBox(width: 8),
        Expanded(
          child: TextField(
            controller: port,
            enabled: !busy,
            keyboardType: TextInputType.number,
            decoration: const InputDecoration(labelText: 'Port'),
          ),
        ),
      ]),
      const SizedBox(height: 10),
      ProgressButton(
        busy: busy,
        onPressed: run,
        icon: Icons.play_arrow,
        label: 'Start 15 probes',
        busyLabel: 'Pinging… ${samples.length}/15',
        progress: samples.isEmpty ? null : samples.length / 15,
      ),
      if (error != null)
        Padding(
          padding: const EdgeInsets.only(top: 12),
          child: Text(error!, style: TextStyle(color: Theme.of(context).colorScheme.error)),
        ),
      if (samples.isNotEmpty) ...[
        const SizedBox(height: 16),
        Card(child: Padding(padding: const EdgeInsets.all(14), child: Sparkline(samples, height: 120))),
        const SizedBox(height: 8),
        GridView.count(
          crossAxisCount: 2,
          shrinkWrap: true,
          physics: const NeverScrollableScrollPhysics(),
          crossAxisSpacing: 10,
          mainAxisSpacing: 10,
          childAspectRatio: 2,
          children: [
            StatTile('Average', '${avg.toStringAsFixed(0)} ms', Icons.speed, const Color(0xff5f9dff)),
            StatTile('Jitter', '${jitter.toStringAsFixed(1)} ms', Icons.waves, const Color(0xffbea3ff)),
            StatTile('Min / Max', ok.isEmpty ? '-' : '${ok.reduce(math.min)} / ${ok.reduce(math.max)}',
                Icons.unfold_more, const Color(0xff49e7b7)),
            StatTile('Loss', '$loss%', Icons.signal_cellular_connected_no_internet_0_bar,
                Severity.critical.color),
          ],
        ),
      ],
    ]);
  }
}

// -------------------------------------------------------------------- DNS
class DnsPage extends StatefulWidget {
  const DnsPage({super.key, required this.app});
  final AppState app;
  @override
  State<DnsPage> createState() => _DnsPageState();
}

class _DnsPageState extends State<DnsPage> {
  final host = TextEditingController();
  List<(String, String)> records = [];
  String? error;
  bool busy = false;
  int ms = 0;

  Future<void> run() async {
    FocusScope.of(context).unfocus();
    setState(() {
      busy = true;
      error = null;
      records = [];
    });
    final w = Stopwatch()..start();
    final log = widget.app.logToolRun('DNS lookup', NetTools.cleanHost(host.text));
    try {
      final r = await NetTools.dnsLookup(NetTools.cleanHost(host.text));
      if (mounted) setState(() => records = r);
      widget.app.finishToolRun(log, '${r.length} record(s) in ${w.elapsedMilliseconds} ms',
          details: r.map((e) => '${e.$1}\t${e.$2}').join('\n'));
    } catch (e) {
      if (mounted) setState(() => error = _error(e));
      widget.app.finishToolRun(log, 'Failed: ${_error(e)}');
    } finally {
      ms = w.elapsedMilliseconds;
      if (mounted) setState(() => busy = false);
    }
  }

  @override
  void dispose() {
    host.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => _ToolScaffold(title: 'DNS lookup', children: [
    _input(host, 'Hostname', 'example.com', !busy, run),
    const SizedBox(height: 10),
    ProgressButton(
      busy: busy,
      onPressed: run,
      icon: Icons.search,
      label: 'Resolve',
      busyLabel: 'Resolving…',
    ),
    if (error != null)
      Padding(
        padding: const EdgeInsets.only(top: 12),
        child: Text(error!, style: TextStyle(color: Theme.of(context).colorScheme.error)),
      ),
    if (records.isNotEmpty) ...[
      const SizedBox(height: 12),
      Text('${records.length} records in $ms ms', style: Theme.of(context).textTheme.bodySmall),
      for (final (type, value) in records)
        Card(
          child: ListTile(
            leading: Chip(label: Text(type.split(' ').first)),
            title: SelectableText(value),
            subtitle: type.contains(' ') ? Text(type) : null,
          ),
        ),
    ],
  ]);
}

// --------------------------------------------------------- local HTTP demo
class LocalHttpPage extends StatefulWidget {
  const LocalHttpPage({super.key, required this.app});
  final AppState app;
  @override
  State<LocalHttpPage> createState() => _LocalHttpPageState();
}

class _LocalHttpPageState extends State<LocalHttpPage> {
  bool busy = false;

  Future<void> demo() async {
    setState(() => busy = true);
    final log = widget.app.logToolRun('Local HTTP demo', 'localhost');
    final client = HttpClient()..connectionTimeout = const Duration(seconds: 3);
    HttpServer? server;
    try {
      server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      server.listen((request) async {
        request.response
          ..headers.contentType = ContentType.json
          ..write('{"status":"ok"}');
        await request.response.close();
      });
      final timer = Stopwatch()..start();
      final request = await client.getUrl(Uri(scheme: 'http', host: '127.0.0.1', port: server.port, path: '/health'));
      final response = await request.close().timeout(const Duration(seconds: 3));
      final bytes = await response.fold<int>(0, (c, chunk) => c + chunk.length);
      final line = 'GET /health   •   ${response.statusCode}\n${timer.elapsedMilliseconds} ms   •   $bytes bytes';
      widget.app.activity.insert(0, line);
      widget.app.finishToolRun(log, 'HTTP ${response.statusCode} · ${timer.elapsedMilliseconds} ms · $bytes bytes',
          details: 'Request to a temporary server on this phone:\n\n$line');
    } catch (_) {
      widget.app.finishToolRun(log, 'Could not complete');
      if (mounted) {
        ScaffoldMessenger.of(context)
            .showSnackBar(const SnackBar(content: Text('The local HTTP demo could not complete.')));
      }
    } finally {
      client.close(force: true);
      await server?.close(force: true);
      if (mounted) setState(() => busy = false);
    }
  }

  @override
  Widget build(BuildContext context) => _ToolScaffold(title: 'Local HTTP demo', children: [
    const Text('Inspect a request the app makes to a temporary server on this phone.'),
    const SizedBox(height: 12),
    ProgressButton(
      busy: busy,
      onPressed: demo,
      icon: Icons.monitor_heart_outlined,
      label: 'Run local HTTP demo',
      busyLabel: 'Running…',
    ),
    if (widget.app.activity.isEmpty) const ListTile(title: Text('No requests recorded')),
    for (final item in widget.app.activity) Card(child: ListTile(title: Text(item))),
  ]);
}
