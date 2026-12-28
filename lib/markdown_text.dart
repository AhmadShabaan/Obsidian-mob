import 'package:flutter/material.dart';

/// Minimal Markdown renderer for AI replies (no extra package):
/// headings (#, ##, ###), bullet and numbered lists, block quotes,
/// fenced code blocks, pipe tables, horizontal rules, **bold**, *italic*, `code`.
/// Text stays selectable.
class MarkdownText extends StatelessWidget {
  const MarkdownText(this.source, {super.key});
  final String source;

  static final _inline = RegExp(r'(\*\*[^*]+\*\*|__[^_]+__|`[^`]+`|\*[^*\s][^*]*\*|_[^_\s][^_]*_)');

  /// Splits one line into styled spans.
  static List<InlineSpan> spans(String text, TextStyle base) {
    final out = <InlineSpan>[];
    var last = 0;
    for (final m in _inline.allMatches(text)) {
      if (m.start > last) out.add(TextSpan(text: text.substring(last, m.start)));
      final t = m.group(0)!;
      if (t.startsWith('**') || t.startsWith('__')) {
        out.add(TextSpan(text: t.substring(2, t.length - 2), style: const TextStyle(fontWeight: FontWeight.w700)));
      } else if (t.startsWith('`')) {
        out.add(TextSpan(
          text: t.substring(1, t.length - 1),
          style: TextStyle(fontFamily: 'monospace', backgroundColor: base.color?.withValues(alpha: 0.10)),
        ));
      } else {
        out.add(TextSpan(text: t.substring(1, t.length - 1), style: const TextStyle(fontStyle: FontStyle.italic)));
      }
      last = m.end;
    }
    if (last < text.length) out.add(TextSpan(text: text.substring(last)));
    return out;
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final body = theme.textTheme.bodyMedium!;
    final blocks = <Widget>[];
    final lines = source.replaceAll('\r\n', '\n').split('\n');
    Widget rich(String text, TextStyle style) => Text.rich(TextSpan(style: style, children: spans(text, style)));

    for (var i = 0; i < lines.length; i++) {
      final raw = lines[i];
      final line = raw.trimRight();
      final trimmed = line.trimLeft();
      if (trimmed.isEmpty) {
        blocks.add(const SizedBox(height: 6));
        continue;
      }
      // Fenced code block.
      if (trimmed.startsWith('```')) {
        final code = <String>[];
        while (++i < lines.length && !lines[i].trimLeft().startsWith('```')) {
          code.add(lines[i]);
        }
        blocks.add(Container(
          width: double.infinity,
          margin: const EdgeInsets.symmetric(vertical: 4),
          padding: const EdgeInsets.all(10),
          decoration: BoxDecoration(
            color: theme.colorScheme.surfaceContainerHighest,
            borderRadius: BorderRadius.circular(8),
          ),
          child: Text(code.join('\n'), style: body.copyWith(fontFamily: 'monospace', fontSize: 12.5)),
        ));
        continue;
      }
      // Pipe table: consecutive lines starting with "|".
      if (trimmed.startsWith('|')) {
        final rows = <List<String>>[];
        var hasHeader = false;
        while (i < lines.length && lines[i].trim().startsWith('|')) {
          final cells = lines[i].trim().replaceAll(RegExp(r'^\||\|$'), '').split('|').map((c) => c.trim()).toList();
          if (cells.every((c) => RegExp(r'^:?-{2,}:?$').hasMatch(c))) {
            hasHeader = rows.length == 1;
          } else {
            rows.add(cells);
          }
          i++;
        }
        i--;
        final cols = rows.fold<int>(0, (m, r) => r.length > m ? r.length : m);
        blocks.add(Padding(
          padding: const EdgeInsets.symmetric(vertical: 6),
          child: Table(
            border: TableBorder.all(color: theme.dividerColor, borderRadius: BorderRadius.circular(6)),
            defaultColumnWidth: const IntrinsicColumnWidth(flex: 1),
            children: [
              for (final (r, row) in rows.indexed)
                TableRow(
                  decoration: r == 0 && hasHeader
                      ? BoxDecoration(color: theme.colorScheme.primary.withValues(alpha: 0.12))
                      : null,
                  children: [
                    for (var c = 0; c < cols; c++)
                      Padding(
                        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 6),
                        child: rich(c < row.length ? row[c] : '',
                            r == 0 && hasHeader ? body.copyWith(fontWeight: FontWeight.w700) : body),
                      ),
                  ],
                ),
            ],
          ),
        ));
        continue;
      }
      final heading = RegExp(r'^(#{1,6})\s+(.*)$').firstMatch(trimmed);
      if (heading != null) {
        final level = heading.group(1)!.length;
        final style = (level == 1
                ? theme.textTheme.titleLarge
                : level == 2
                    ? theme.textTheme.titleMedium
                    : theme.textTheme.titleSmall)!
            .copyWith(fontWeight: FontWeight.w700, color: theme.colorScheme.primary);
        blocks.add(Padding(
          padding: const EdgeInsets.only(top: 10, bottom: 4),
          child: rich(heading.group(2)!.replaceAll(RegExp(r'#+$'), '').trim(), style),
        ));
        continue;
      }
      if (RegExp(r'^(-{3,}|\*{3,}|_{3,})$').hasMatch(trimmed)) {
        blocks.add(const Divider(height: 16));
        continue;
      }
      final indent = (line.length - trimmed.length) ~/ 2;
      final bullet = RegExp(r'^[-*+]\s+(.*)$').firstMatch(trimmed);
      final numbered = RegExp(r'^(\d+)[.)]\s+(.*)$').firstMatch(trimmed);
      if (bullet != null || numbered != null) {
        final marker = bullet != null ? '•' : '${numbered!.group(1)}.';
        final text = bullet != null ? bullet.group(1)! : numbered!.group(2)!;
        blocks.add(Padding(
          padding: EdgeInsets.only(left: 4.0 + indent * 16, top: 2, bottom: 2),
          child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
            SizedBox(width: 22, child: Text(marker, style: body.copyWith(color: theme.colorScheme.primary))),
            Expanded(child: rich(text, body)),
          ]),
        ));
        continue;
      }
      if (trimmed.startsWith('>')) {
        blocks.add(Container(
          margin: const EdgeInsets.symmetric(vertical: 4),
          padding: const EdgeInsets.only(left: 10),
          decoration: BoxDecoration(border: Border(left: BorderSide(color: theme.colorScheme.primary, width: 3))),
          child: rich(trimmed.replaceFirst(RegExp(r'^>\s?'), ''), body.copyWith(fontStyle: FontStyle.italic)),
        ));
        continue;
      }
      blocks.add(Padding(padding: const EdgeInsets.symmetric(vertical: 2), child: rich(trimmed, body)));
    }
    return SelectionArea(
      child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: blocks),
    );
  }
}
