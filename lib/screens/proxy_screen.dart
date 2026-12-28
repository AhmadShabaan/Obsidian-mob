import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../app_state.dart';

const _mono = TextStyle(fontFamily: 'monospace', fontSize: 12.5, height: 1.35);
const _muted = Color(0xff8e99ab);
const _accent = Color(0xff5f9dff);

/// The intercepting proxy, modelled on Burp's Proxy tool: it listens on a port,
/// relays HTTP and MITM-decrypts HTTPS (for devices that trust the exported
/// CA), and can hold each request for the tester to view, edit, forward or drop.
class ProxyPage extends StatefulWidget {
  const ProxyPage({super.key, required this.app});
  final AppState app;
  @override
  State<ProxyPage> createState() => _ProxyPageState();
}

class _ProxyPageState extends State<ProxyPage> {
  final _held = TextEditingController();
  int? _heldShownFor;

  AppState get app => widget.app;

  @override
  void dispose() {
    _held.dispose();
    super.dispose();
  }

  void _syncHeld() {
    final req = app.heldRequest;
    if (req == null) {
      _heldShownFor = null;
      return;
    }
    final id = identityHashCode(req);
    if (_heldShownFor != id) {
      _heldShownFor = id;
      _held.text = req.rawText;
    }
  }

  Future<void> _toggle() async {
    if (app.proxyRunning) {
      await app.stopProxy();
    } else {
      final err = await app.startProxy();
      if (err != null && mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(err)));
      }
    }
  }

  Future<void> _exportCa() async {
    try {
      final path = await app.exportCaCertificate();
      if (!mounted) return;
      showDialog<void>(
        context: context,
        builder: (_) => AlertDialog(
          title: const Text('CA certificate saved'),
          content: SingleChildScrollView(
            child: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.start, children: [
              const Text('Saved to:'),
              const SizedBox(height: 4),
              SelectableText(path, style: _mono),
              const SizedBox(height: 14),
              const Text('Install it so this device trusts intercepted HTTPS:', style: TextStyle(fontWeight: FontWeight.w600)),
              const SizedBox(height: 6),
              const Text(
                '1. Settings → Security → More security settings → '
                'Install from storage (or Encryption & credentials → Install a certificate → CA certificate).\n'
                '2. Pick obsidian-ca.crt from the path above (or your Downloads/Files app).\n'
                '3. Approve the "CA certificate" warning - it only affects this device.\n'
                '4. Set this device\'s Wi-Fi proxy (or your browser) to the address below.',
                style: TextStyle(height: 1.4),
              ),
              const SizedBox(height: 10),
              const Text(
                'Authorized testing only. A trusted MITM CA lets this app read HTTPS '
                'on devices that trust it - install it only on devices you control, '
                'and remove it when you are done.',
                style: TextStyle(color: _muted, fontSize: 12.5),
              ),
            ]),
          ),
          actions: [
            TextButton(
              onPressed: () async {
                final nav = Navigator.of(context);
                final ca = await app.ensureCa();
                await Clipboard.setData(ClipboardData(text: ca.certificatePem));
                nav.pop();
              },
              child: const Text('Copy PEM'),
            ),
            FilledButton(onPressed: () => Navigator.pop(context), child: const Text('Done')),
          ],
        ),
      );
    } catch (e) {
      if (mounted) ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Export failed: $e')));
    }
  }

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: app,
      builder: (context, _) {
        _syncHeld();
        final addr = '${app.proxyAddress ?? '0.0.0.0'}:${app.proxyPort}';
        return Scaffold(
          appBar: AppBar(
            title: const Text('Intercepting proxy'),
            actions: [
              if (app.proxyHistory.isNotEmpty)
                IconButton(
                  tooltip: 'Clear history',
                  icon: const Icon(Icons.delete_sweep),
                  onPressed: app.clearProxyHistory,
                ),
            ],
          ),
          body: ListView(padding: const EdgeInsets.all(14), children: [
            Container(
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: const Color(0xff2a2030),
                borderRadius: BorderRadius.circular(8),
                border: Border.all(color: const Color(0xff5a3a4a)),
              ),
              child: const Text('Authorized targets only. Route only devices and traffic you own or '
                  'have written permission to test.', style: TextStyle(fontSize: 12.5)),
            ),
            const SizedBox(height: 14),

            // ---- status + controls ----
            Card(
              child: Padding(
                padding: const EdgeInsets.all(14),
                child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                  Row(children: [
                    Icon(Icons.wifi_tethering, color: app.proxyRunning ? const Color(0xff49e7b7) : _muted),
                    const SizedBox(width: 8),
                    Expanded(child: Text(app.proxyStatus, style: const TextStyle(fontWeight: FontWeight.w600))),
                  ]),
                  const SizedBox(height: 12),
                  Row(children: [
                    SizedBox(
                      width: 110,
                      child: TextField(
                        controller: app.proxyPortController,
                        enabled: !app.proxyRunning,
                        keyboardType: TextInputType.number,
                        decoration: const InputDecoration(labelText: 'Port', isDense: true, border: OutlineInputBorder()),
                      ),
                    ),
                    const SizedBox(width: 12),
                    Expanded(
                      child: FilledButton.icon(
                        style: app.proxyRunning ? FilledButton.styleFrom(backgroundColor: const Color(0xffff3b5c)) : null,
                        onPressed: _toggle,
                        icon: Icon(app.proxyRunning ? Icons.stop : Icons.play_arrow),
                        label: Text(app.proxyRunning ? 'Stop proxy' : 'Start proxy'),
                      ),
                    ),
                  ]),
                  if (app.proxyRunning) ...[
                    const SizedBox(height: 12),
                    const Text('Point the device proxy here:', style: TextStyle(color: _muted, fontSize: 12.5)),
                    const SizedBox(height: 4),
                    Row(children: [
                      Expanded(child: SelectableText(addr, style: _mono.copyWith(color: _accent, fontSize: 15))),
                      IconButton(
                        tooltip: 'Copy',
                        icon: const Icon(Icons.copy, size: 18),
                        onPressed: () => Clipboard.setData(ClipboardData(text: addr)),
                      ),
                    ]),
                  ],
                ]),
              ),
            ),
            const SizedBox(height: 12),

            // ---- intercept ----
            Card(
              child: Padding(
                padding: const EdgeInsets.all(14),
                child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                  Row(children: [
                    const Expanded(child: Text('Intercept requests', style: TextStyle(fontWeight: FontWeight.w600))),
                    Switch(value: app.interceptOn, onChanged: app.proxyRunning ? app.setIntercept : null),
                  ]),
                  Text(
                    app.interceptOn
                        ? 'Each request is held so you can edit, forward or drop it.'
                        : 'Off - requests pass through and appear in history below.',
                    style: const TextStyle(color: _muted, fontSize: 12.5),
                  ),
                  if (app.heldRequest != null) ...[
                    const SizedBox(height: 10),
                    Text('HELD · ${app.heldRequest!.method} ${app.heldRequest!.url}',
                        style: _mono.copyWith(color: const Color(0xffffb631)), maxLines: 2, overflow: TextOverflow.ellipsis),
                    const SizedBox(height: 6),
                    TextField(
                      controller: _held,
                      maxLines: 10,
                      minLines: 5,
                      style: _mono,
                      decoration: const InputDecoration(border: OutlineInputBorder(), isDense: true),
                    ),
                    const SizedBox(height: 8),
                    Row(children: [
                      Expanded(
                        child: FilledButton.icon(
                          onPressed: () => app.forwardHeld(_held.text),
                          icon: const Icon(Icons.fast_forward),
                          label: const Text('Forward'),
                        ),
                      ),
                      const SizedBox(width: 10),
                      OutlinedButton.icon(
                        onPressed: app.dropHeld,
                        icon: const Icon(Icons.block),
                        label: const Text('Drop'),
                      ),
                    ]),
                  ],
                ]),
              ),
            ),
            const SizedBox(height: 12),

            // ---- CA ----
            Card(
              child: Padding(
                padding: const EdgeInsets.all(14),
                child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                  const Text('HTTPS decryption (CA certificate)', style: TextStyle(fontWeight: FontWeight.w600)),
                  const SizedBox(height: 4),
                  const Text(
                    'To read HTTPS, the device must trust Obsidian\'s CA. Export it, install it '
                    'on the device, then route traffic through the proxy. HTTP works without it.',
                    style: TextStyle(color: _muted, fontSize: 12.5),
                  ),
                  const SizedBox(height: 10),
                  Align(
                    alignment: Alignment.centerLeft,
                    child: OutlinedButton.icon(
                      onPressed: _exportCa,
                      icon: const Icon(Icons.verified_user),
                      label: const Text('Export CA certificate'),
                    ),
                  ),
                ]),
              ),
            ),
            const SizedBox(height: 16),

            // ---- history pointer (the full list lives on the HTTP history tab) ----
            Card(
              child: ListTile(
                leading: const Icon(Icons.history, color: _accent),
                title: Text('${app.proxyHistory.length} request(s) captured'),
                subtitle: const Text('Open the HTTP history tab to browse, inspect and replay traffic.'),
              ),
            ),
            const SizedBox(height: 6),

            if (app.proxyLog.isNotEmpty) ...[
              const SizedBox(height: 10),
              ExpansionTile(
                title: const Text('Proxy log'),
                childrenPadding: const EdgeInsets.fromLTRB(14, 0, 14, 12),
                children: [
                  for (final l in app.proxyLog) Padding(
                    padding: const EdgeInsets.only(bottom: 2),
                    child: Text(l, style: _mono.copyWith(fontSize: 11.5, color: _muted)),
                  ),
                ],
              ),
            ],
          ]),
        );
      },
    );
  }

}
