import 'package:flutter/material.dart';

import 'ai_screen.dart';
import 'app_state.dart';
import 'screens/cloud_screen.dart';
import 'screens/dashboard_screen.dart';
import 'screens/findings_screen.dart';
import 'screens/history_screen.dart';
import 'screens/login_screen.dart';
import 'screens/relay_screen.dart';
import 'screens/scan_screen.dart';
import 'screens/tools_screen.dart';

void main() => runApp(const ObsidianApp());

class ObsidianApp extends StatelessWidget {
  const ObsidianApp({super.key, this.state});

  /// Injected by integration tests; the app creates its own otherwise.
  final AppState? state;
  @override
  Widget build(BuildContext context) {
    final scheme = ColorScheme.fromSeed(
      seedColor: const Color(0xffac8cff),
      brightness: Brightness.dark,
      surface: const Color(0xff0e0c16),
    );
    return MaterialApp(
      debugShowCheckedModeBanner: false,
      title: 'Obsidian',
      theme: ThemeData(
        colorScheme: scheme,
        scaffoldBackgroundColor: const Color(0xff0b0a12),
        cardTheme: CardThemeData(
          color: const Color(0xff16131f),
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(12),
            side: const BorderSide(color: Color(0xff262036)),
          ),
        ),
        appBarTheme: const AppBarTheme(backgroundColor: Color(0xff0b0a12), centerTitle: false),
        inputDecorationTheme: const InputDecorationTheme(border: OutlineInputBorder()),
      ),
      home: Shell(state: state),
    );
  }
}

class Shell extends StatefulWidget {
  const Shell({super.key, this.state});
  final AppState? state;
  @override
  State<Shell> createState() => _ShellState();
}

class _ShellState extends State<Shell> {
  late final AppState app = widget.state ?? AppState();
  int tab = 0;

  @override
  void initState() {
    super.initState();
    // Integration tests inject a ready AppState and should skip the login gate.
    if (widget.state != null) app.enteredSession = true;
    if (!app.loaded) app.load();
  }

  @override
  void dispose() {
    if (widget.state == null) app.dispose();
    super.dispose();
  }

  void go(int index) => setState(() => tab = index);

  void openAssistant() => Navigator.of(context).push(
      MaterialPageRoute(builder: (_) => AiScreen(observations: app.observations())));

  void openHistory() => Navigator.of(context)
      .push(MaterialPageRoute(builder: (_) => HistoryScreen(app: app)));

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: app,
    builder: (context, _) {
      if (!app.loaded) {
        return const _BootSkeleton();
      }
      if (!app.enteredSession) return LoginScreen(app: app);
      return Scaffold(
      appBar: AppBar(
        title: Row(children: [
          Image.asset('assets/branding/obsidian_skull_icon.png', width: 26, height: 26,
              errorBuilder: (_, _, _) => const Icon(Icons.shield_moon_outlined)),
          const SizedBox(width: 10),
          const Text('Obsidian', style: TextStyle(fontWeight: FontWeight.w700, letterSpacing: 0.5)),
          if (app.scanning || app.sweeping) ...[
            const SizedBox(width: 10),
            const SizedBox(width: 14, height: 14, child: CircularProgressIndicator(strokeWidth: 2)),
          ],
        ]),
        actions: [
          IconButton(
            onPressed: () => Navigator.of(context)
                .push(MaterialPageRoute(builder: (_) => CloudScreen(app: app))),
            tooltip: 'Firebase cloud sync',
            icon: Icon(app.cloud.signedIn ? Icons.cloud_done_outlined : Icons.cloud_outlined),
          ),
          IconButton(onPressed: openHistory, tooltip: 'Scan history', icon: const Icon(Icons.history)),
          IconButton(
            onPressed: app.loaded && !app.scanning ? openAssistant : null,
            tooltip: 'Explain assessment with AI',
            icon: const Icon(Icons.auto_awesome),
          ),
          IconButton(
            onPressed: () => app.lockSession(),
            tooltip: app.fullAccess ? 'Lock / sign out' : 'Sign in',
            icon: Icon(app.fullAccess ? Icons.lock_outline : Icons.login),
          ),
        ],
      ),
      bottomNavigationBar: NavigationBar(
        selectedIndex: tab,
        onDestinationSelected: go,
        destinations: [
          const NavigationDestination(icon: Icon(Icons.space_dashboard_outlined), label: 'Dashboard'),
          const NavigationDestination(icon: Icon(Icons.radar), label: 'Scan'),
          const NavigationDestination(icon: Icon(Icons.hub_outlined), label: 'Relay'),
          NavigationDestination(
            icon: Icon(app.fullAccess ? Icons.handyman_outlined : Icons.lock_outline),
            label: 'Tools',
          ),
          NavigationDestination(
            icon: Badge(
              isLabelVisible: app.openFindings > 0,
              label: Text('${app.openFindings}'),
              child: const Icon(Icons.fact_check_outlined),
            ),
            label: 'Findings',
          ),
        ],
      ),
      body: IndexedStack(index: tab, children: [
              DashboardScreen(app: app, go: go, openAssistant: openAssistant, openHistory: openHistory),
              ScanScreen(app: app),
              RelayScreen(app: app),
              app.fullAccess ? ToolsScreen(app: app, go: go) : LockedPage(app: app, feature: 'Tools'),
              FindingsScreen(app: app),
            ]),
    );
    },
  );
}

/// Shown while [AppState.load] runs on a cold start. A branded, pulsing
/// placeholder reads as "loading fast" far better than a bare spinner — the
/// real speed win is the release build, but this keeps the first frame calm.
class _BootSkeleton extends StatefulWidget {
  const _BootSkeleton();
  @override
  State<_BootSkeleton> createState() => _BootSkeletonState();
}

class _BootSkeletonState extends State<_BootSkeleton> with SingleTickerProviderStateMixin {
  late final AnimationController _c =
      AnimationController(vsync: this, duration: const Duration(milliseconds: 1100))..repeat(reverse: true);

  @override
  void dispose() {
    _c.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    Widget bar(double w, double h) => FadeTransition(
          opacity: Tween(begin: 0.35, end: 0.75).animate(_c),
          child: Container(
            width: w,
            height: h,
            decoration: BoxDecoration(
              color: scheme.onSurface.withValues(alpha: 0.10),
              borderRadius: BorderRadius.circular(8),
            ),
          ),
        );
    return Scaffold(
      body: SafeArea(
        child: Center(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              const Spacer(flex: 3),
              Image.asset('assets/branding/obsidian_skull_icon.png', width: 72, height: 72,
                  errorBuilder: (_, _, _) => Icon(Icons.shield_moon_outlined, size: 72, color: scheme.primary)),
              const SizedBox(height: 18),
              Text('Obsidian', style: Theme.of(context).textTheme.headlineSmall?.copyWith(fontWeight: FontWeight.w700)),
              const SizedBox(height: 6),
              Text('Preparing your workspace…',
                  style: Theme.of(context).textTheme.bodySmall?.copyWith(color: scheme.onSurface.withValues(alpha: 0.6))),
              const Spacer(flex: 2),
              // Placeholder rows that echo the login card about to appear.
              Padding(
                padding: const EdgeInsets.symmetric(horizontal: 32),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    bar(140, 14),
                    const SizedBox(height: 14),
                    bar(double.infinity, 52),
                    const SizedBox(height: 12),
                    bar(double.infinity, 52),
                    const SizedBox(height: 20),
                    bar(double.infinity, 48),
                  ],
                ),
              ),
              const Spacer(flex: 3),
            ],
          ),
        ),
      ),
    );
  }
}
