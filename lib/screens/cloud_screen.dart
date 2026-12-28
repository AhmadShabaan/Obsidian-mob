import 'package:flutter/material.dart';

import '../app_state.dart';
import '../cloud_sync.dart';
import '../models.dart';
import '../widgets.dart';

/// Firebase-backed SOC features: evidence vault, findings sync, shared
/// team detection rules and an audit trail.
class CloudScreen extends StatefulWidget {
  const CloudScreen({super.key, required this.app});
  final AppState app;
  @override
  State<CloudScreen> createState() => _CloudScreenState();
}

class _CloudScreenState extends State<CloudScreen> {
  AppState get app => widget.app;
  CloudSync get cloud => app.cloud;
  late final apiKey = TextEditingController(text: cloud.apiKey);
  late final projectId = TextEditingController(text: cloud.projectId);
  final email = TextEditingController();
  final password = TextEditingController();
  final rulesName = TextEditingController(text: 'team-default');
  List<CloudDoc>? audit;
  List<CloudDoc>? rulesets;

  @override
  void dispose() {
    for (final c in [apiKey, projectId, email, password, rulesName]) {
      c.dispose();
    }
    super.dispose();
  }

  void message(String t) => ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(t)));

  Future<void> run(String label, Future<String> Function() action) async {
    FocusScope.of(context).unfocus();
    final err = await app.cloudAction(label, action);
    if (mounted) message(err ?? app.cloudStatus);
  }

  Future<void> saveConfig() async {
    cloud.apiKey = apiKey.text.trim();
    cloud.projectId = projectId.text.trim();
    if (!cloud.configured) {
      message('Enter both the Web API key and project ID.');
      return;
    }
    await app.saveCloud();
    app.cloudStatus = 'Configured for ${cloud.projectId}';
    app.refresh();
    message('Firebase project saved.');
  }

  Future<void> signIn({required bool create}) => run(create ? 'Creating account' : 'Signing in', () async {
    await cloud.signIn(email.text.trim(), password.text, create: create);
    password.clear();
    await cloud.audit('sign-in', create ? 'account created' : 'email sign-in');
    return 'Signed in as ${cloud.email}';
  });

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: app,
    builder: (context, _) {
      final theme = Theme.of(context);
      return Scaffold(
        appBar: AppBar(title: const Text('Firebase cloud · SOC sync')),
        body: ListView(padding: const EdgeInsets.all(16), children: [
          Card(
            child: ListTile(
              leading: Icon(
                cloud.signedIn ? Icons.cloud_done : Icons.cloud_off,
                color: cloud.signedIn ? const Color(0xff49e7b7) : theme.colorScheme.outline,
              ),
              title: Text(cloud.signedIn
                  ? 'Connected · ${cloud.email ?? 'anonymous analyst'}'
                  : cloud.configured
                      ? 'Project ${cloud.projectId} · not signed in'
                      : 'Not configured'),
              subtitle: Text(app.cloudStatus),
              trailing: app.cloudBusy
                  ? const SizedBox(width: 20, height: 20, child: CircularProgressIndicator(strokeWidth: 2))
                  : null,
            ),
          ),
          const SectionTitle('1 · Firebase project'),
          TextField(
            controller: apiKey,
            enabled: !cloud.signedIn,
            decoration: const InputDecoration(
              labelText: 'Web API key',
              helperText: 'Firebase console → Project settings → General',
            ),
          ),
          const SizedBox(height: 10),
          TextField(
            controller: projectId,
            enabled: !cloud.signedIn,
            decoration: const InputDecoration(labelText: 'Project ID', hintText: 'obsidian-soc-1234'),
          ),
          const SizedBox(height: 8),
          if (!cloud.signedIn)
            OutlinedButton.icon(onPressed: saveConfig, icon: const Icon(Icons.save), label: const Text('Save project')),
          const SectionTitle('2 · Analyst sign-in'),
          if (cloud.signedIn)
            OutlinedButton.icon(
              onPressed: app.cloudBusy
                  ? null
                  : () async {
                      cloud.signOut();
                      app.cloudStatus = 'Signed out';
                      await app.saveCloud();
                      app.refresh();
                    },
              icon: const Icon(Icons.logout),
              label: const Text('Sign out'),
            )
          else ...[
            TextField(
              controller: email,
              keyboardType: TextInputType.emailAddress,
              decoration: const InputDecoration(labelText: 'Email'),
            ),
            const SizedBox(height: 10),
            TextField(
              controller: password,
              obscureText: true,
              decoration: const InputDecoration(labelText: 'Password (6+ characters)'),
            ),
            const SizedBox(height: 8),
            Wrap(spacing: 8, runSpacing: 8, children: [
              FilledButton(
                  onPressed: app.cloudBusy || !cloud.configured ? null : () => signIn(create: false),
                  child: const Text('Sign in')),
              FilledButton.tonal(
                  onPressed: app.cloudBusy || !cloud.configured ? null : () => signIn(create: true),
                  child: const Text('Create account')),
              OutlinedButton(
                onPressed: app.cloudBusy || !cloud.configured
                    ? null
                    : () => run('Signing in', () async {
                          await cloud.signInAnonymously();
                          await cloud.audit('sign-in', 'anonymous');
                          return 'Signed in anonymously';
                        }),
                child: const Text('Anonymous'),
              ),
            ]),
          ],
          if (cloud.signedIn) ...[
            const SectionTitle('3 · Evidence vault'),
            SwitchListTile(
              contentPadding: EdgeInsets.zero,
              value: app.autoSync,
              onChanged: app.setAutoSync,
              title: const Text('Auto-upload every finished scan'),
              subtitle: const Text('Reports are sealed with a SHA-256 hash for tamper detection'),
            ),
            Wrap(spacing: 8, runSpacing: 8, children: [
              FilledButton.icon(
                onPressed: app.cloudBusy ? null : () => run('Uploading', app.cloudUploadAll),
                icon: const Icon(Icons.cloud_upload_outlined),
                label: Text('Upload ${app.history.length} scans'),
              ),
              FilledButton.tonalIcon(
                onPressed: app.cloudBusy ? null : () => run('Downloading', app.cloudDownload),
                icon: const Icon(Icons.verified_user_outlined),
                label: const Text('Download & verify'),
              ),
            ]),
            const SectionTitle('4 · Team detection rules'),
            Text('Share your detection rules with your team, or pull theirs. Rule sets are '
                'integrity-checked and fully validated before they are applied.',
                style: theme.textTheme.bodySmall),
            const SizedBox(height: 8),
            Row(children: [
              Expanded(child: TextField(controller: rulesName, decoration: const InputDecoration(labelText: 'Rule set name'))),
              const SizedBox(width: 8),
              FilledButton(
                onPressed: app.cloudBusy
                    ? null
                    : () => run('Publishing rules', () {
                          final name = rulesName.text.trim();
                          if (!RegExp(r'^[A-Za-z0-9_\-]{1,60}$').hasMatch(name)) {
                            throw CloudException('Use letters, digits, - or _ for the rule set name.');
                          }
                          return app.publishRules(name);
                        }),
                child: const Text('Publish'),
              ),
            ]),
            const SizedBox(height: 8),
            OutlinedButton.icon(
              onPressed: app.cloudBusy
                  ? null
                  : () => run('Loading rule sets', () async {
                        final list = await cloud.rulesets();
                        setState(() => rulesets = list);
                        return '${list.length} team rule sets';
                      }),
              icon: const Icon(Icons.download),
              label: const Text('Browse team rule sets'),
            ),
            for (final d in rulesets ?? const <CloudDoc>[])
              Card(
                child: ListTile(
                  leading: Icon(CloudSync.verify(d) ? Icons.verified : Icons.gpp_bad,
                      color: CloudSync.verify(d) ? const Color(0xff49e7b7) : Severity.critical.color),
                  title: Text(d.id),
                  subtitle: Text('${d.fields['services']} services · ${d.fields['evidenceRules']} evidence rules\n'
                      'by ${d.fields['publishedBy']} · ${d.updated == null ? '' : shortTime(d.updated!.toLocal())}'),
                  isThreeLine: true,
                  trailing: TextButton(
                    onPressed: app.cloudBusy ? null : () => run('Applying rules', () => app.pullRules(d)),
                    child: const Text('Apply'),
                  ),
                ),
              ),
            const SectionTitle('5 · Audit trail'),
            OutlinedButton.icon(
              onPressed: app.cloudBusy
                  ? null
                  : () => run('Loading audit log', () async {
                        final list = await cloud.auditLog()
                          ..sort((a, b) => (b.fields['at'] as DateTime? ?? DateTime(0))
                              .compareTo(a.fields['at'] as DateTime? ?? DateTime(0)));
                        setState(() => audit = list);
                        return '${list.length} audit events';
                      }),
              icon: const Icon(Icons.policy_outlined),
              label: const Text('Show audit log'),
            ),
            for (final e in (audit ?? const <CloudDoc>[]).take(60))
              ListTile(
                dense: true,
                leading: const Icon(Icons.history_edu, size: 20),
                title: Text('${e.fields['action']} · ${e.fields['detail']}'),
                subtitle: Text(e.fields['at'] is DateTime ? shortTime((e.fields['at'] as DateTime).toLocal()) : ''),
              ),
          ],
          const SizedBox(height: 16),
          Text('Setup: create a free Firebase project, enable Authentication (Email/Password and Anonymous) '
              'and Cloud Firestore, then publish the security rules in firestore.rules from this project. '
              'See FIREBASE_SETUP.md.', style: theme.textTheme.bodySmall),
        ]),
      );
    },
  );
}
