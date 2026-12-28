import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:obsidian_audit/app_state.dart';
import 'package:obsidian_audit/models.dart';
import 'package:path_provider_platform_interface/path_provider_platform_interface.dart';

class _Paths extends PathProviderPlatform {
  _Paths(this.dir);
  final String dir;
  @override
  Future<String?> getApplicationDocumentsPath() async => dir;
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  test('loading twice does not duplicate, and saved duplicates are cleaned', () async {
    final dir = await Directory.systemTemp.createTemp('obsidian_load');
    PathProviderPlatform.instance = _Paths(dir.path);
    final f = Finding(id: 'a', title: 't', severity: Severity.low, fix: 'x', detail: 'd', source: 'h:1').toJson();
    await File('${dir.path}/findings.json').writeAsString(jsonEncode([f, f, {...f, 'id': 'b'}, f]));
    final app = AppState();
    await Future.wait([app.load(), app.load()]);
    expect([for (final x in app.findings) x.id], ['a', 'b']);
    await dir.delete(recursive: true);
  });
}
