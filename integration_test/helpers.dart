// Shared helpers for on-device integration tests.
import 'dart:io';
import 'dart:ui' as ui;

import 'package:flutter/material.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path_provider/path_provider.dart';

/// The agent orbs animate forever, so pumpAndSettle would never return.
Future<void> settle(WidgetTester t) async {
  for (var i = 0; i < 8; i++) {
    await t.pump(const Duration(milliseconds: 120));
  }
}

/// Screenshot numbering; set a prefix per test file.
var shotPrefix = '';
var _shot = 0;

/// Renders the current screen to PNG in the app's external files folder
/// (Android/data/edu.mad.obsidian_audit/files/screenshots) for the report.
Future<void> shot(WidgetTester t, String name) async {
  await settle(t);
  final view = t.binding.renderViews.first;
  final layer = view.debugLayer! as OffsetLayer;
  final ratio = view.configuration.devicePixelRatio;
  await t.runAsync(() async {
    // The root layer is already scaled by the device pixel ratio.
    final image = await layer.toImage(Offset.zero & (view.size * ratio));
    final data = await image.toByteData(format: ui.ImageByteFormat.png);
    final dir = Directory('${(await getExternalStorageDirectory())!.path}/screenshots');
    await dir.create(recursive: true);
    _shot++;
    final file = File('${dir.path}/$shotPrefix${_shot.toString().padLeft(2, '0')}_$name.png');
    await file.writeAsBytes(data!.buffer.asUint8List());
    // ignore: avoid_print
    print('SHOT ${file.path}');
  });
}

/// Appends a line to screenshots/results.txt (and prints it).
Future<void> report(WidgetTester t, String line) async {
  // ignore: avoid_print
  print(line);
  await t.runAsync(() async {
    final dir = Directory('${(await getExternalStorageDirectory())!.path}/screenshots');
    await dir.create(recursive: true);
    await File('${dir.path}/results.txt').writeAsString('$line\n', mode: FileMode.append);
  });
}

Finder navTab(String label) =>
    find.descendant(of: find.byType(NavigationBar), matching: find.text(label));


/// Pumps real time until [done] is true (network calls need real time).
Future<void> waitUntil(WidgetTester t, bool Function() done, {int seconds = 40}) async {
  for (var i = 0; i < seconds * 4 && !done(); i++) {
    await t.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 250)));
    await t.pump();
  }
  await settle(t);
}

Future<void> clearShots(WidgetTester t, String prefix) async {
  await t.runAsync(() async {
    final dir = Directory('${(await getExternalStorageDirectory())!.path}/screenshots');
    if (!await dir.exists()) return;
    await for (final f in dir.list()) {
      final name = f.uri.pathSegments.last;
      if (prefix.isEmpty ? !name.startsWith('cloud_') : name.startsWith(prefix)) await f.delete();
    }
  });
}
