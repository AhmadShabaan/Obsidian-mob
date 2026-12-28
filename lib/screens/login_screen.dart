import 'package:flutter/material.dart';

import '../app_state.dart';
import '../cloud_sync.dart';
import 'cloud_screen.dart';

/// Placeholder shown in place of a page that a guest/anonymous user may not
/// use. Offers a route back to the login screen to sign in.
class LockedPage extends StatelessWidget {
  const LockedPage({super.key, required this.app, required this.feature});
  final AppState app;
  final String feature;
  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Center(
      child: Padding(
        padding: const EdgeInsets.all(32),
        child: Column(mainAxisSize: MainAxisSize.min, children: [
          const Icon(Icons.lock_outline, size: 56, color: Color(0xff8e99ab)),
          const SizedBox(height: 16),
          Text('$feature is locked', style: theme.textTheme.titleLarge),
          const SizedBox(height: 8),
          Text(
            'The $feature page is available to signed-in accounts only. '
            'Guests can keep using the rest of the app.',
            textAlign: TextAlign.center,
            style: theme.textTheme.bodyMedium?.copyWith(color: const Color(0xff8e99ab)),
          ),
          const SizedBox(height: 20),
          FilledButton.icon(
            onPressed: () => app.lockSession(),
            icon: const Icon(Icons.login),
            label: const Text('Sign in to unlock'),
          ),
        ]),
      ),
    );
  }
}

/// Shown on every cold start before the app can be used. The user either signs
/// in with a real (email) account - which unlocks everything - or continues as
/// an anonymous guest, who may use the app but not the Tools or Subdomain pages.
class LoginScreen extends StatefulWidget {
  const LoginScreen({super.key, required this.app});
  final AppState app;
  @override
  State<LoginScreen> createState() => _LoginScreenState();
}

class _LoginScreenState extends State<LoginScreen> {
  AppState get app => widget.app;
  CloudSync get cloud => app.cloud;
  final email = TextEditingController();
  final password = TextEditingController();

  @override
  void dispose() {
    email.dispose();
    password.dispose();
    super.dispose();
  }

  void _message(String t) =>
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(t)));

  Future<void> _signIn({required bool create}) async {
    FocusScope.of(context).unfocus();
    if (email.text.trim().isEmpty || password.text.isEmpty) {
      _message('Enter an email and password.');
      return;
    }
    final err = await app.cloudAction(create ? 'Creating account' : 'Signing in', () async {
      await cloud.signIn(email.text.trim(), password.text, create: create);
      password.clear();
      await cloud.audit('sign-in', create ? 'account created' : 'email sign-in');
      return 'Signed in as ${cloud.email}';
    });
    if (!mounted) return;
    if (err != null) {
      _message(err);
      return;
    }
    app.enterSession();
  }

  Future<void> _guest() async {
    FocusScope.of(context).unfocus();
    await app.continueAsGuest();
  }

  Future<void> _switchAccount() async {
    cloud.signOut();
    app.cloudStatus = 'Signed out';
    await app.saveCloud();
    app.refresh();
  }

  void _openFirebaseSetup() => Navigator.of(context)
      .push(MaterialPageRoute(builder: (_) => CloudScreen(app: app)));

  @override
  Widget build(BuildContext context) => ListenableBuilder(
        listenable: app,
        builder: (context, _) {
          final theme = Theme.of(context);
          final busy = app.cloudBusy;
          final returning = cloud.signedIn && !cloud.anonymous; // remembered email session
          return Scaffold(
            body: SafeArea(
              child: Center(
                child: SingleChildScrollView(
                  padding: const EdgeInsets.all(24),
                  child: ConstrainedBox(
                    constraints: const BoxConstraints(maxWidth: 420),
                    child: Column(mainAxisSize: MainAxisSize.min, children: [
                      Image.asset('assets/branding/obsidian_skull_icon.png', width: 64, height: 64,
                          errorBuilder: (_, _, _) => const Icon(Icons.shield_moon_outlined, size: 64)),
                      const SizedBox(height: 14),
                      Text('Obsidian',
                          style: theme.textTheme.headlineSmall
                              ?.copyWith(fontWeight: FontWeight.w800, letterSpacing: 0.5)),
                      const SizedBox(height: 4),
                      Text('Sign in to continue', style: theme.textTheme.bodyMedium
                          ?.copyWith(color: const Color(0xff8e99ab))),
                      const SizedBox(height: 24),

                      if (returning) ...[
                        Card(
                          child: ListTile(
                            leading: const Icon(Icons.account_circle, color: Color(0xff49e7b7)),
                            title: Text(cloud.email ?? 'Signed in'),
                            subtitle: const Text('Signed in on this device'),
                          ),
                        ),
                        const SizedBox(height: 12),
                        SizedBox(
                          width: double.infinity,
                          child: FilledButton.icon(
                            onPressed: busy ? null : app.enterSession,
                            icon: const Icon(Icons.login),
                            label: Text('Continue as ${cloud.email}'),
                          ),
                        ),
                        const SizedBox(height: 8),
                        TextButton(
                          onPressed: busy ? null : _switchAccount,
                          child: const Text('Use a different account'),
                        ),
                      ] else ...[
                        if (!cloud.configured)
                          Card(
                            color: const Color(0x335f9dff),
                            child: ListTile(
                              leading: const Icon(Icons.info_outline, color: Color(0xff5f9dff)),
                              title: const Text('Firebase not configured'),
                              subtitle: const Text('Set it up to use accounts, or continue as a guest below.'),
                              trailing: TextButton(onPressed: busy ? null : _openFirebaseSetup, child: const Text('Set up')),
                            ),
                          ),
                        TextField(
                          controller: email,
                          enabled: !busy && cloud.configured,
                          keyboardType: TextInputType.emailAddress,
                          decoration: const InputDecoration(labelText: 'Email', prefixIcon: Icon(Icons.mail_outline)),
                        ),
                        const SizedBox(height: 12),
                        TextField(
                          controller: password,
                          enabled: !busy && cloud.configured,
                          obscureText: true,
                          onSubmitted: (_) => cloud.configured ? _signIn(create: false) : null,
                          decoration: const InputDecoration(
                              labelText: 'Password (6+ characters)', prefixIcon: Icon(Icons.lock_outline)),
                        ),
                        const SizedBox(height: 12),
                        Row(children: [
                          Expanded(
                            child: FilledButton(
                              onPressed: busy || !cloud.configured ? null : () => _signIn(create: false),
                              child: const Text('Sign in'),
                            ),
                          ),
                          const SizedBox(width: 8),
                          Expanded(
                            child: FilledButton.tonal(
                              onPressed: busy || !cloud.configured ? null : () => _signIn(create: true),
                              child: const Text('Create account'),
                            ),
                          ),
                        ]),
                      ],

                      const SizedBox(height: 16),
                      Row(children: [
                        const Expanded(child: Divider()),
                        Padding(
                          padding: const EdgeInsets.symmetric(horizontal: 10),
                          child: Text('or', style: theme.textTheme.bodySmall),
                        ),
                        const Expanded(child: Divider()),
                      ]),
                      const SizedBox(height: 16),

                      SizedBox(
                        width: double.infinity,
                        child: OutlinedButton.icon(
                          onPressed: busy ? null : _guest,
                          icon: const Icon(Icons.person_outline),
                          label: const Text('Continue as guest'),
                        ),
                      ),
                      const SizedBox(height: 8),
                      Text(
                        'Guests can browse, scan and view findings, but the Tools and Subdomain '
                        'pages need a signed-in account.',
                        textAlign: TextAlign.center,
                        style: theme.textTheme.bodySmall?.copyWith(color: const Color(0xff8e99ab)),
                      ),

                      if (busy) const Padding(
                        padding: EdgeInsets.only(top: 20),
                        child: SizedBox(width: 22, height: 22, child: CircularProgressIndicator(strokeWidth: 2)),
                      ),

                      const SizedBox(height: 24),
                      Text('Authorized security testing only.',
                          textAlign: TextAlign.center,
                          style: theme.textTheme.labelSmall?.copyWith(color: const Color(0xff5c6473))),
                    ]),
                  ),
                ),
              ),
            ),
          );
        },
      );
}
