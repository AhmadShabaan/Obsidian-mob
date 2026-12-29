import 'dart:io' show Platform;

import 'package:flutter/material.dart';

import '../app_state.dart';
import '../lan_discovery.dart';
import '../widgets.dart';

class DiscoverScreen extends StatelessWidget {
  const DiscoverScreen({super.key, required this.app, required this.onScanHost});
  final AppState app;
  final void Function(String ip) onScanHost;

  @override
  Widget build(BuildContext context) {
    // This screen is pushed as its own route, so the main scaffold's
    // ListenableBuilder does not cover it. Listen to AppState here, otherwise
    // the sweep runs but the progress and host list never repaint (the screen
    // sat at "Scanning 0/254" while the engine was already done).
    return ListenableBuilder(
      listenable: app,
      builder: (context, _) => _build(context),
    );
  }

  Widget _build(BuildContext context) {
    final theme = Theme.of(context);
    // Fixed widgets above the results list, kept out of ListView.builder.
    final prefix = <Widget>[
      const SectionTitle('Your network'),
      Card(
        child: Column(children: [
          if (app.interfaces.isEmpty)
            const ListTile(
              leading: Icon(Icons.wifi_off),
              title: Text('No IPv4 network found'),
              subtitle: Text('Connect the phone to Wi-Fi, then refresh.'),
            ),
          for (final i in app.interfaces)
            ListTile(
              leading: Icon(i.name.startsWith('wlan') ? Icons.wifi : Icons.lan_outlined),
              title: Text(i.address),
              subtitle: Text('Interface ${i.name} · subnet ${i.subnetBase}.0/24'),
              onTap: app.sweeping ? null : () => app.subnetController.text = i.subnetBase,
            ),
          Align(
            alignment: Alignment.centerRight,
            child: TextButton.icon(
              onPressed: app.sweeping ? null : app.refreshInterfaces,
              icon: const Icon(Icons.refresh),
              label: const Text('Refresh'),
            ),
          ),
        ]),
      ),
      const SectionTitle('Host discovery sweep'),
      TextField(
        controller: app.subnetController,
        enabled: !app.sweeping,
        keyboardType: const TextInputType.numberWithOptions(decimal: true),
        decoration: const InputDecoration(
          labelText: 'Subnet (first three octets)',
          hintText: '192.168.1',
          suffixText: '.1 - .254',
          prefixIcon: Icon(Icons.hub_outlined),
        ),
      ),
      const SizedBox(height: 6),
      Text('Probes 254 addresses with TCP connects on the ${app.rules.probePorts.length} discovery ports from your rules'
          '${app.rules.icmpDiscovery && !Platform.isAndroid ? ', ICMP ping' : ''}${app.rules.multicastDiscovery ? ' and SSDP/mDNS multicast queries' : ''}. A refused connection '
          'also counts as a live host. Only sweep networks you are authorized to assess.',
          style: theme.textTheme.bodySmall),
      const SizedBox(height: 10),
      ProgressButton(
        busy: app.sweeping,
        onPressed: () async {
          FocusScope.of(context).unfocus();
          final err = await app.startSweep();
          if (err != null && context.mounted) {
            ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(err)));
          }
        },
        icon: Icons.wifi_find,
        label: 'Discover devices',
        busyLabel: 'Scanning ${app.sweepDone}/254 — tap to stop',
        progress: app.sweepDone / 254,
        onStop: app.cancelSweep ? null : app.stopSweep,
      ),
      if (app.sweeping || app.sweepDone > 0) ...[
        const SizedBox(height: 8),
        Text(app.sweepStatus, style: theme.textTheme.bodySmall),
      ],
      SectionTitle('Live hosts (${app.lanHosts.length})'),
    ];

    Widget hostTile(LanHost h) => Card(
          child: ListTile(
            leading: CircleAvatar(
              backgroundColor: theme.colorScheme.primaryContainer,
              child: Icon(_iconFor(app.rules.deviceIcon(h.kind)), size: 20),
            ),
            title: Text(h.hostname == null ? h.ip : '${h.hostname}'),
            subtitle: Text([
              if (h.hostname != null) h.ip,
              '${h.kind}${h.latencyMs > 0 ? ' · ${h.latencyMs} ms' : ''} · found by ${h.methods.join(', ')}',
              if (h.openPorts.isNotEmpty) 'Open: ${h.openPorts.join(', ')}',
              if (h.announce != null) 'Announces: ${h.announce}',
            ].join('\n')),
            isThreeLine: true,
            trailing: IconButton(
              tooltip: 'Scan this host',
              icon: const Icon(Icons.radar),
              onPressed: () => onScanHost(h.ip),
            ),
          ),
        );

    return Scaffold(
      appBar: AppBar(title: const Text('LAN discovery')),
      // Lazy list: with dozens of hosts found, rebuilding every card on each
      // progress tick froze the UI thread on the phone.
      body: ListView.builder(
        padding: const EdgeInsets.fromLTRB(16, 8, 16, 24),
        itemCount: prefix.length + (app.lanHosts.isEmpty ? 1 : app.lanHosts.length),
        itemBuilder: (context, i) {
          if (i < prefix.length) return prefix[i];
          if (app.lanHosts.isEmpty) {
            return Card(
              child: ListTile(
                leading: const Icon(Icons.devices_other),
                title: Text(app.sweeping ? 'Searching…' : 'No hosts yet'),
                subtitle: const Text('Run a sweep to map devices on this network.'),
              ),
            );
          }
          return hostTile(app.lanHosts[i - prefix.length]);
        },
      ),
    );
  }

  /// Icon names are chosen per device rule in the rules file.
  static IconData _iconFor(String name) => switch (name) {
    'phone' => Icons.phone_iphone,
    'print' => Icons.print_outlined,
    'camera' => Icons.videocam_outlined,
    'tv' => Icons.tv,
    'desktop' => Icons.desktop_windows_outlined,
    'router' => Icons.router_outlined,
    'server' => Icons.dns_outlined,
    'web' => Icons.language,
    'laptop' => Icons.laptop,
    'iot' => Icons.sensors,
    'storage' => Icons.storage,
    _ => Icons.device_unknown_outlined,
  };
}
