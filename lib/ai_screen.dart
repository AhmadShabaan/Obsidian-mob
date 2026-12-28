import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:path_provider/path_provider.dart';

import 'ai_client.dart';
import 'markdown_text.dart';

/// One chat turn. Replies always come from the model; nothing is canned.
class ChatMessage {
  ChatMessage(this.role, this.content, {DateTime? at, this.model}) : at = at ?? DateTime.now();
  final String role; // 'user' | 'assistant'
  final String content;
  final DateTime at;
  final String? model;

  Map<String, dynamic> toJson() => {
    'role': role, 'content': content, 'at': at.toIso8601String(), 'model': ?model,
  };

  static ChatMessage? fromJson(Object? j) {
    if (j is! Map || !(j['role'] == 'user' || j['role'] == 'assistant') || j['content'] is! String) return null;
    return ChatMessage(j['role'] as String, j['content'] as String,
        at: DateTime.tryParse('${j['at']}'), model: j['model'] as String?);
  }
}

/// Multi-turn chat with the assessment assistant. The scan evidence is sent as
/// separate context with each message (after consent); the user's own words
/// and the conversation so far go as normal chat turns, so the model can
/// answer "hello" naturally and give structured explanations when asked.
class AiScreen extends StatefulWidget {
  const AiScreen({super.key, required this.observations, this.client});
  final List<String> observations;
  final AiClient? client;
  @override
  State<AiScreen> createState() => _AiScreenState();
}

class _AiScreenState extends State<AiScreen> {
  late final AiClient ai = widget.client ?? AiClient();
  bool hasKey = false;
  final input = TextEditingController();
  final scroll = ScrollController();
  final messages = <ChatMessage>[];
  bool busy = false, consent = false, loading = true;
  String? error, storageWarning, lastFailed;

  List<String> get evidence => widget.observations.take(100).toList();

  @override
  void initState() {
    super.initState();
    load();
    refreshSettings();
  }

  Future<void> refreshSettings() async {
    try {
      final k = await ai.hasKey();
      if (mounted) setState(() => hasKey = k);
    } catch (_) {}
  }

  Future<File> _file(String name) async =>
      File('${(await getApplicationDocumentsDirectory()).path}/$name');

  Future<void> load() async {
    try {
      final chat = await _file('ai_chat.json');
      if (await chat.exists()) {
        final j = jsonDecode(await chat.readAsString()) as Map<String, dynamic>;
        messages.addAll((j['messages'] as List? ?? const []).map(ChatMessage.fromJson).whereType<ChatMessage>());
      } else {
        // Bring over the single explanation saved by earlier versions.
        final old = await _file('ai_explanation.json');
        if (await old.exists()) {
          final j = jsonDecode(await old.readAsString()) as Map<String, dynamic>;
          if (j['question'] is String && j['answer'] is String) {
            messages.add(ChatMessage('user', j['question'] as String));
            messages.add(ChatMessage('assistant', j['answer'] as String,
                at: DateTime.tryParse('${j['generatedAt']}'), model: j['model'] as String?));
          }
        }
      }
    } catch (_) {
      storageWarning = 'The previous conversation could not be loaded.';
    }
    if (mounted) setState(() => loading = false);
    _toBottom();
  }

  Future<void> save() async {
    try {
      final f = await _file('ai_chat.json');
      final tmp = File('${f.path}.tmp');
      await tmp.writeAsString(jsonEncode({'messages': [for (final m in messages) m.toJson()]}), flush: true);
      await tmp.rename(f.path);
    } catch (_) {
      if (mounted) setState(() => storageWarning = 'The conversation is shown but could not be saved.');
    }
  }

  void _toBottom() => WidgetsBinding.instance.addPostFrameCallback((_) {
    if (scroll.hasClients) {
      scroll.animateTo(scroll.position.maxScrollExtent,
          duration: const Duration(milliseconds: 250), curve: Curves.easeOut);
    }
  });

  Future<void> send([String? retryText]) async {
    final text = (retryText ?? input.text).trim();
    if (busy || loading || !consent || text.isEmpty) return;
    // History = earlier turns only (up to 20).
    final history = <Map<String, String>>[
      for (final m in messages.length > 20 ? messages.sublist(messages.length - 20) : messages)
        {'role': m.role, 'content': m.content.length > 6000 ? m.content.substring(0, 6000) : m.content},
    ];
    setState(() {
      busy = true;
      error = null;
      lastFailed = null;
      if (retryText == null) {
        messages.add(ChatMessage('user', text));
        input.clear();
      }
    });
    _toBottom();
    try {
      final reply = await ai.send(text, evidence, retryText == null ? history : history.sublist(0, history.length - 1));
      if (!mounted) return;
      setState(() => messages.add(ChatMessage('assistant', reply.answer, at: reply.at, model: reply.model)));
      await save();
    } on AiException catch (e) {
      if (mounted) {
        setState(() {
          error = e.message;
          lastFailed = text;
        });
      }
    } catch (_) {
      if (mounted) {
        setState(() {
          error = 'Something went wrong while contacting the AI. Please retry.';
          lastFailed = text;
        });
      }
    } finally {
      if (mounted) setState(() => busy = false);
      _toBottom();
    }
  }

  Future<void> openSettings() async {
    await showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      showDragHandle: true,
      builder: (_) => AiSettingsSheet(client: ai),
    );
    await refreshSettings();
  }

  Future<void> clearChat() async {
    setState(() {
      messages.clear();
      error = null;
    });
    await save();
  }

  @override
  void dispose() {
    input.dispose();
    scroll.dispose();
    super.dispose();
  }

  Widget bubble(ChatMessage m) {
    final theme = Theme.of(context);
    final mine = m.role == 'user';
    String two(int v) => v.toString().padLeft(2, '0');
    final time = '${two(m.at.toLocal().hour)}:${two(m.at.toLocal().minute)}';
    return Align(
      alignment: mine ? Alignment.centerRight : Alignment.centerLeft,
      child: GestureDetector(
        onLongPress: () {
          Clipboard.setData(ClipboardData(text: m.content));
          ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('Message copied.')));
        },
        child: Container(
          constraints: BoxConstraints(maxWidth: MediaQuery.sizeOf(context).width * (mine ? 0.8 : 0.92)),
          margin: const EdgeInsets.symmetric(vertical: 5),
          padding: const EdgeInsets.fromLTRB(14, 10, 14, 8),
          decoration: BoxDecoration(
            color: mine ? theme.colorScheme.primary.withValues(alpha: 0.22) : const Color(0xff16131f),
            border: mine ? null : Border.all(color: const Color(0xff262036)),
            borderRadius: BorderRadius.only(
              topLeft: const Radius.circular(16),
              topRight: const Radius.circular(16),
              bottomLeft: Radius.circular(mine ? 16 : 4),
              bottomRight: Radius.circular(mine ? 4 : 16),
            ),
          ),
          child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            if (mine) SelectableText(m.content) else MarkdownText(m.content),
            const SizedBox(height: 4),
            Text(mine ? time : '$time · ${m.model ?? 'assistant'}',
                style: theme.textTheme.labelSmall?.copyWith(color: theme.colorScheme.outline)),
          ]),
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(title: const Text('Assessment assistant'), actions: [
        IconButton(tooltip: 'AI settings', onPressed: busy ? null : openSettings, icon: const Icon(Icons.settings_outlined)),
        if (messages.isNotEmpty)
          IconButton(
            tooltip: 'Clear conversation',
            onPressed: busy ? null : clearChat,
            icon: const Icon(Icons.delete_sweep_outlined),
          ),
      ]),
      body: Column(children: [
        Expanded(
          child: ListView(controller: scroll, padding: const EdgeInsets.fromLTRB(16, 8, 16, 12), children: [
            Text('Ask Obsidian', style: theme.textTheme.headlineSmall),
            const SizedBox(height: 6),
            const Text('Chat with NVIDIA Nemotron 3.5 Lightning. Say hello, ask a security question, '
                'or ask about your results; it uses your assessment evidence when it is relevant.'),
            const SizedBox(height: 8),
            ActionChip(
              avatar: Icon(hasKey ? Icons.cloud_outlined : Icons.key_outlined, size: 18),
              label: Text(hasKey ? 'Connected to NVIDIA from this phone' : 'Add your NVIDIA API key'),
              onPressed: busy ? null : openSettings,
            ),
            ExpansionTile(
              tilePadding: EdgeInsets.zero,
              title: Text('Review data to send (${evidence.length} observations)'),
              children: [
                for (final (i, t) in evidence.indexed)
                  ListTile(dense: true, title: Text('E${i + 1}'), subtitle: Text(t)),
              ],
            ),
            CheckboxListTile(
              contentPadding: EdgeInsets.zero,
              value: consent,
              onChanged: busy ? null : (v) => setState(() => consent = v ?? false),
              title: const Text('Send these observations and my messages to NVIDIA for AI replies.'),
            ),
            if (storageWarning != null) Text(storageWarning!, style: theme.textTheme.bodySmall),
            const Divider(),
            if (messages.isEmpty && !loading)
              Padding(
                padding: const EdgeInsets.symmetric(vertical: 16),
                child: Text('No messages yet. Try "hello" or "What needs attention first?"',
                    textAlign: TextAlign.center, style: theme.textTheme.bodySmall),
              ),
            for (final m in messages) bubble(m),
            if (busy)
              const Align(
                alignment: Alignment.centerLeft,
                child: Padding(
                  padding: EdgeInsets.symmetric(vertical: 8),
                  child: Row(mainAxisSize: MainAxisSize.min, children: [
                    SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2)),
                    SizedBox(width: 10),
                    Text('Replying…'),
                  ]),
                ),
              ),
            if (error != null)
              Card(
                color: theme.colorScheme.errorContainer,
                child: ListTile(
                  leading: const Icon(Icons.error_outline),
                  title: Text(error!),
                  trailing: lastFailed == null
                      ? null
                      : TextButton(onPressed: () => send(lastFailed), child: const Text('Retry')),
                ),
              ),
            if (messages.any((m) => m.role == 'assistant'))
              Padding(
                padding: const EdgeInsets.only(top: 8),
                child: Text('AI replies can contain mistakes. Check the cited observations (E1, E2, …) '
                    'before acting. Long-press a message to copy it.', style: theme.textTheme.bodySmall),
              ),
          ]),
        ),
        SafeArea(
          top: false,
          child: Padding(
            padding: const EdgeInsets.fromLTRB(12, 6, 12, 10),
            child: Row(crossAxisAlignment: CrossAxisAlignment.end, children: [
              Expanded(
                child: TextField(
                  controller: input,
                  enabled: !busy,
                  onChanged: (_) => setState(() {}),
                  maxLength: 1000,
                  minLines: 1,
                  maxLines: 4,
                  textInputAction: TextInputAction.send,
                  onSubmitted: (_) => send(),
                  decoration: InputDecoration(
                    hintText: consent ? 'Message the assistant' : 'Tick consent above to chat',
                    counterText: '',
                    isDense: true,
                  ),
                ),
              ),
              const SizedBox(width: 8),
              FilledButton(
                onPressed: busy || loading || !consent || input.text.trim().isEmpty ? null : () => send(),
                style: FilledButton.styleFrom(minimumSize: const Size(52, 48), padding: EdgeInsets.zero),
                child: busy
                    ? const SizedBox(width: 18, height: 18, child: CircularProgressIndicator(strokeWidth: 2))
                    : const Icon(Icons.send_rounded),
              ),
            ]),
          ),
        ),
      ]),
    );
  }
}

/// Manages the NVIDIA API key. The key is stored
/// only in Android Keystore-backed secure storage and is never shown again.
class AiSettingsSheet extends StatefulWidget {
  const AiSettingsSheet({super.key, required this.client});
  final AiClient client;
  @override
  State<AiSettingsSheet> createState() => _AiSettingsSheetState();
}

class _AiSettingsSheetState extends State<AiSettingsSheet> {
  final key = TextEditingController();
  bool hasKey = false, hidden = true, loading = true;
  String? message;

  @override
  void initState() {
    super.initState();
    () async {
      hasKey = await widget.client.hasKey();
      if (mounted) setState(() => loading = false);
    }();
  }

  @override
  void dispose() {
    key.dispose();
    super.dispose();
  }

  Future<void> saveKey() async {
    try {
      await widget.client.saveKey(key.text);
      key.clear();
      setState(() {
        hasKey = true;
        message = 'Key saved securely on this phone.';
      });
    } on AiException catch (e) {
      setState(() => message = e.message);
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Padding(
      padding: EdgeInsets.fromLTRB(20, 0, 20, 20 + MediaQuery.viewInsetsOf(context).bottom),
      child: loading
          ? const SizedBox(height: 120, child: Center(child: CircularProgressIndicator()))
          : Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.start, children: [
              Text('AI settings', style: theme.textTheme.titleLarge),
              const SizedBox(height: 12),
              Text('This phone talks to NVIDIA directly over Wi-Fi or mobile data.', style: theme.textTheme.bodySmall),
              const SizedBox(height: 12),
              Text('NVIDIA API key', style: theme.textTheme.titleSmall),
              const SizedBox(height: 4),
              Text(hasKey
                  ? 'A key is saved (encrypted in Android Keystore). Paste a new one to replace it.'
                  : 'Paste your key from build.nvidia.com. It is stored encrypted on this phone only.',
                  style: theme.textTheme.bodySmall),
              const SizedBox(height: 8),
              TextField(
                controller: key,
                obscureText: hidden,
                autocorrect: false,
                enableSuggestions: false,
                onChanged: (_) => setState(() {}),
                decoration: InputDecoration(
                  labelText: hasKey ? 'Replace API key' : 'API key',
                  hintText: 'nvapi-…',
                  suffixIcon: IconButton(
                    tooltip: hidden ? 'Show key' : 'Hide key',
                    icon: Icon(hidden ? Icons.visibility_outlined : Icons.visibility_off_outlined),
                    onPressed: () => setState(() => hidden = !hidden),
                  ),
                ),
              ),
              const SizedBox(height: 10),
              Row(children: [
                FilledButton.icon(
                  onPressed: key.text.trim().isEmpty ? null : saveKey,
                  icon: const Icon(Icons.lock_outline),
                  label: const Text('Save key'),
                ),
                const SizedBox(width: 8),
                if (hasKey)
                  TextButton(
                    onPressed: () async {
                      await widget.client.deleteKey();
                      setState(() {
                        hasKey = false;
                        message = 'Key removed from this phone.';
                      });
                    },
                    child: const Text('Remove key'),
                  ),
              ]),
              if (message != null)
                Padding(padding: const EdgeInsets.only(top: 8), child: Text(message!, style: theme.textTheme.bodySmall)),
            ]),
    );
  }
}
