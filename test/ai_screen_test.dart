import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:obsidian_audit/ai_screen.dart';
import 'package:path_provider_platform_interface/path_provider_platform_interface.dart';

class TestPaths extends PathProviderPlatform {
  @override
  Future<String?> getApplicationDocumentsPath() async => null;
}

void main() {
  testWidgets('requires consent and previews the actual observations', (
    tester,
  ) async {
    PathProviderPlatform.instance = TestPaths();
    await tester.pumpWidget(
      const MaterialApp(
        home: AiScreen(
          observations: ['No diagnostic scan has been completed.'],
        ),
      ),
    );
    await tester.pumpAndSettle();
    FilledButton button() =>
        tester.widget<FilledButton>(find.byType(FilledButton));
    expect(button().onPressed, isNull); // no consent, no text
    await tester.enterText(find.byType(TextField), 'hello');
    await tester.pumpAndSettle();
    expect(button().onPressed, isNull); // text but no consent
    await tester.tap(find.byType(CheckboxListTile));
    await tester.pumpAndSettle();
    expect(button().onPressed, isNotNull); // consent + text
    expect(find.textContaining('No messages yet'), findsOneWidget);
    await tester.tap(find.byType(ExpansionTile).first);
    await tester.pumpAndSettle();
    expect(find.text('E1'), findsOneWidget);
    expect(find.text('No diagnostic scan has been completed.'), findsOneWidget);
  });
}
