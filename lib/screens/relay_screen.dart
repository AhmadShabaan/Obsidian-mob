import 'dart:convert';

import 'package:flutter/material.dart';

import '../app_state.dart';
import '../burp_tools.dart';
import '../mitm_proxy.dart';
import 'basilisk_screen.dart';
import 'burp_screens.dart';
import 'proxy_screen.dart';

const _mono = TextStyle(fontFamily: 'monospace', fontSize: 12.5, height: 1.35);
const _muted = Color(0xff8e99ab);
const _accent = Color(0xff5f9dff);

Color _statusColor(int s) {
  if (s == 0) return _muted;
  if (s < 300) return const Color(0xff49e7b7);
  if (s < 400) return const Color(0xff5f9dff);
  if (s < 500) return const Color(0xffffb631);
  return const Color(0xffff3b5c);
}

/// "Relay" - Obsidian's Burp-style suite, gathered under one page with a top
/// tab bar. The individual tools are the same ones the rest of the app already
/// uses; this page just sequences them Proxy → HTTP history → Repeater →
/// Intruder → Decoder → Comparer, the way an operator moves through a web
/// assessment.
class RelayScreen extends StatelessWidget {
  const RelayScreen({super.key, required this.app});
  final AppState app;

  @override
  Widget build(BuildContext context) {
    return DefaultTabController(
      length: 9,
      child: Column(children: [
        DecoratedBox(
          decoration: const BoxDecoration(
            gradient: LinearGradient(
              colors: [Color(0xff120f1d), Color(0xff0b0a12)],
              begin: Alignment.topCenter,
              end: Alignment.bottomCenter,
            ),
            border: Border(bottom: BorderSide(color: Color(0xff262036))),
          ),
          child: TabBar(
            isScrollable: true,
            tabAlignment: TabAlignment.start,
            padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 6),
            indicatorSize: TabBarIndicatorSize.tab,
            indicatorPadding: const EdgeInsets.symmetric(vertical: 6),
            dividerColor: Colors.transparent,
            splashBorderRadius: BorderRadius.circular(11),
            overlayColor: const WidgetStatePropertyAll(Color(0x14ac8cff)),
            indicator: BoxDecoration(
              borderRadius: BorderRadius.circular(11),
              gradient: const LinearGradient(colors: [Color(0x3Fac8cff), Color(0x2749e7b7)]),
              border: Border.all(color: const Color(0x80ac8cff)),
            ),
            labelColor: const Color(0xfff0ecff),
            unselectedLabelColor: const Color(0xff8e99ab),
            labelStyle: const TextStyle(fontSize: 12.5, fontWeight: FontWeight.w700, letterSpacing: 0.3),
            unselectedLabelStyle: const TextStyle(fontSize: 12.5, fontWeight: FontWeight.w500),
            tabs: [
              _tab(Icons.wifi_tethering, 'Proxy'),
              _tab(Icons.history, 'HTTP history'),
              _tab(Icons.send, 'Repeater'),
              _tab(Icons.my_location, 'Intruder'),
              _tab(Icons.transform, 'Encode/Decode'),
              _tab(Icons.sensors, 'Live capture'),
              _tab(Icons.account_tree_outlined, 'Dissector'),
              _tab(Icons.compare_arrows, 'Comparer'),
              _tab(Icons.lock_open, 'Basilisk'),
            ],
          ),
        ),
        Expanded(
          child: TabBarView(children: [
            ProxyPage(app: app),
            HttpHistoryPage(app: app),
            RepeaterPage(app: app),
            IntruderPage(app: app),
            const _TabScaffold(title: 'Decoder / Encoder', child: DecoderTab()),
            const _TabScaffold(title: 'Live capture', child: CaptureTab()),
            const _TabScaffold(title: 'Dissector', child: DissectorTab()),
            const _TabScaffold(title: 'Comparer', child: ComparerTab()),
            BasiliskPage(app: app),
          ]),
        ),
      ]),
    );
  }
}

/// A compact icon+label tab for the Relay suite switcher. Icon colour is driven
/// by the TabBar's selected/unselected label colour (it wraps the child in an
/// IconTheme), so it brightens when the tab is active.
Tab _tab(IconData icon, String label) => Tab(
      height: 46,
      child: Row(mainAxisSize: MainAxisSize.min, children: [
        Icon(icon, size: 18),
        const SizedBox(width: 7),
        Text(label),
      ]),
    );

/// Wraps a bare tool body (Decoder / Comparer) in a titled scaffold so it sits
/// comfortably in the Relay navigator.
class _TabScaffold extends StatelessWidget {
  const _TabScaffold({required this.title, required this.child});
  final String title;
  final Widget child;
  @override
  Widget build(BuildContext context) =>
      Scaffold(appBar: AppBar(title: Text(title)), body: child);
}

/// Burp-style "HTTP history": the full list of requests the intercepting proxy
/// has relayed, newest first, each openable for its raw request/response and
/// re-sendable to Repeater or Intruder.
class HttpHistoryPage extends StatelessWidget {
  const HttpHistoryPage({super.key, required this.app});
  final AppState app;

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: app,
      builder: (context, _) {
        final history = app.proxyHistory;
        return Scaffold(
          appBar: AppBar(
            title: const Text('HTTP history'),
            actions: [
              if (history.isNotEmpty)
                IconButton(
                  tooltip: 'Clear history',
                  icon: const Icon(Icons.delete_sweep),
                  onPressed: app.clearProxyHistory,
                ),
            ],
          ),
          body: history.isEmpty
              ? const Center(
                  child: Padding(
                    padding: EdgeInsets.all(32),
                    child: Text(
                      'No traffic yet.\n\nStart the proxy on the Proxy tab and route a device '
                      'through it; every request it relays is logged here.',
                      textAlign: TextAlign.center,
                      style: TextStyle(color: _muted),
                    ),
                  ),
                )
              : ListView.builder(
                  padding: const EdgeInsets.all(12),
                  itemCount: history.length,
                  itemBuilder: (_, i) => _tile(context, history[i]),
                ),
        );
      },
    );
  }

  Widget _tile(BuildContext context, ProxyExchange ex) {
    final subtitle = ex.error != null
        ? 'error: ${ex.error}'
        : ex.dropped
            ? 'dropped'
            : '${ex.status} ${ex.reason} · ${ex.respBytes}B · ${ex.elapsedMs}ms';
    return Card(
      margin: const EdgeInsets.only(bottom: 6),
      child: ListTile(
        dense: true,
        leading: Icon(Icons.circle, size: 12, color: ex.dropped ? _muted : _statusColor(ex.status)),
        title: Text('${ex.method}  ${ex.url}', maxLines: 1, overflow: TextOverflow.ellipsis, style: _mono),
        subtitle: Text('${ex.scheme.toUpperCase()}${ex.edited ? ' · edited' : ''} · $subtitle',
            style: const TextStyle(fontSize: 11.5, color: _muted)),
        onTap: () => _show(context, ex),
      ),
    );
  }

  /// Reconstruct the raw HTTP request bytes for this exchange and return them
  /// as hex, so the Dissector can parse the request line, headers and body.
  String _rawRequestHex(ProxyExchange ex) {
    final uri = Uri.tryParse(ex.url);
    final path = uri == null ? ex.url : (uri.hasQuery ? '${uri.path}?${uri.query}' : (uri.path.isEmpty ? '/' : uri.path));
    final b = StringBuffer()..write('${ex.method} $path HTTP/1.1\r\n');
    for (final h in ex.reqHeaders) {
      b.write('${h.key}: ${h.value}\r\n');
    }
    b.write('\r\n');
    if (ex.reqBody.isNotEmpty) b.write(ex.reqBody);
    return latin1.encode(b.toString()).map((x) => x.toRadixString(16).padLeft(2, '0')).join();
  }

  HttpExchange _seedFrom(ProxyExchange ex) => HttpExchange(
        method: ex.method,
        url: ex.url,
        reqHeaders: {for (final h in ex.reqHeaders) h.key: h.value},
        reqBody: ex.reqBody,
        at: ex.at,
      );

  void _show(BuildContext context, ProxyExchange ex) {
    showModalBottomSheet<void>(
      context: context,
      showDragHandle: true,
      isScrollControlled: true,
      builder: (_) => DraggableScrollableSheet(
        expand: false,
        initialChildSize: 0.7,
        maxChildSize: 0.95,
        builder: (_, controller) => ListView(
          controller: controller,
          padding: const EdgeInsets.fromLTRB(16, 0, 16, 24),
          children: [
            Text('${ex.method} ${ex.url}', style: _mono.copyWith(fontWeight: FontWeight.w600)),
            const SizedBox(height: 6),
            Wrap(spacing: 8, children: [
              FilledButton.tonalIcon(
                onPressed: () {
                  Navigator.pop(context);
                  Navigator.of(context).push(MaterialPageRoute(
                      builder: (_) => RepeaterPage(app: app, seed: _seedFrom(ex))));
                },
                icon: const Icon(Icons.send, size: 18),
                label: const Text('Send to Repeater'),
              ),
              FilledButton.tonalIcon(
                onPressed: () {
                  Navigator.pop(context);
                  Navigator.of(context).push(MaterialPageRoute(
                      builder: (_) => IntruderPage(app: app, seed: _seedFrom(ex))));
                },
                icon: const Icon(Icons.my_location, size: 18),
                label: const Text('Send to Intruder'),
              ),
              FilledButton.tonalIcon(
                onPressed: () {
                  Navigator.pop(context);
                  Navigator.of(context).push(MaterialPageRoute(
                      builder: (_) => Scaffold(
                            appBar: AppBar(title: const Text('Dissector')),
                            body: DissectorTab(seedHex: _rawRequestHex(ex)),
                          )));
                },
                icon: const Icon(Icons.account_tree_outlined, size: 18),
                label: const Text('Send to Dissector'),
              ),
            ]),
            const Divider(height: 24),
            const Text('REQUEST', style: TextStyle(fontWeight: FontWeight.w700, color: _accent, fontSize: 12)),
            const SizedBox(height: 4),
            SelectableText(
              [
                '${ex.method} ${ex.url}',
                for (final h in ex.reqHeaders) '${h.key}: ${h.value}',
                if (ex.reqBody.isNotEmpty) '\n${ex.reqBody}',
              ].join('\n'),
              style: _mono,
            ),
            const Divider(height: 24),
            Text('RESPONSE', style: TextStyle(fontWeight: FontWeight.w700, color: _statusColor(ex.status), fontSize: 12)),
            const SizedBox(height: 4),
            if (ex.error != null)
              SelectableText(ex.error!, style: _mono.copyWith(color: const Color(0xffff3b5c)))
            else
              SelectableText(
                [
                  'HTTP ${ex.status} ${ex.reason}',
                  for (final h in ex.respHeaders) '${h.key}: ${h.value}',
                  '\n${ex.respBody.length > 20000 ? '${ex.respBody.substring(0, 20000)}\n…(truncated)' : ex.respBody}',
                ].join('\n'),
                style: _mono,
              ),
          ],
        ),
      ),
    );
  }
}
