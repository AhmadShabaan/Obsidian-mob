import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:obsidian_audit/markdown_text.dart';

void main() {
  testWidgets('AI reply Markdown renders without raw symbols', (tester) async {
    const reply = '# Assessment Summary\n\n**Overall Risk Score**: 0/100 — Minimal\n'
        '| Metric | Value |\n|--------|-------|\n| Risk Score | 0 / 100 |\n| Ports Tested | 43 |\n'
        '- Port `22` is *open*\n1. Close Telnet\n\n### Immediate Attention\n> Verify scope\n```\nnmap -sT\n```';
    await tester.pumpWidget(const MaterialApp(home: Scaffold(body: SingleChildScrollView(child: MarkdownText(reply)))));
    final all = tester.widgetList<RichText>(find.byType(RichText))
        .map((r) => r.text.toPlainText()).join('\n');
    expect(all, contains('Assessment Summary'));
    expect(all, contains('Overall Risk Score: 0/100'));
    expect(all, contains('Port 22 is open'));
    expect(all, contains('Immediate Attention'));
    expect(all, contains('nmap -sT'));
    expect(find.byType(Table), findsOneWidget);
    expect(all, contains('Ports Tested'));
    for (final raw in ['# ', '**', '`', '### ', '```', '|', '---']) {
      expect(all.contains(raw), isFalse, reason: 'raw "$raw" still shown');
    }
    expect(find.text('•'), findsOneWidget);
    expect(find.text('1.'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });
}
