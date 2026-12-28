import 'dart:math' as math;

import 'package:flutter/material.dart';

import 'models.dart';
import 'network_scanner.dart';
import 'rules.dart';

const agentStyle = <ScanProfile, (IconData, Color)>{
  ScanProfile.vision: (Icons.visibility_outlined, Color(0xffbea3ff)),
  ScanProfile.edith: (Icons.fact_check_outlined, Color(0xffffb631)),
  ScanProfile.jarvis: (Icons.dashboard_outlined, Color(0xffffaf2e)),
  ScanProfile.friday: (Icons.language_outlined, Color(0xff49e7b7)),
  ScanProfile.ultron: (Icons.bolt_outlined, Color(0xffff5362)),
  ScanProfile.dume: (Icons.inventory_2_outlined, Color(0xffff8b41)),
  ScanProfile.u: (Icons.manage_search, Color(0xff5f9dff)),
  ScanProfile.scribe: (Icons.security_outlined, Color(0xffbed5ed)),
};

const _scale = [Color(0xff49e7b7), Color(0xff5f9dff), Color(0xffffc531), Color(0xffff8b41), Color(0xffff3b5c)];

/// Colour for a score, based on which rule-defined grade band it falls in.
Color riskColor(RuleSet rules, int score) {
  final i = rules.grades.indexWhere((g) => score <= g.bound);
  final idx = i < 0 ? rules.grades.length - 1 : i;
  final t = rules.grades.length <= 1 ? 1.0 : idx / (rules.grades.length - 1);
  final pos = t * (_scale.length - 1);
  final lo = pos.floor().clamp(0, _scale.length - 1);
  final hi = pos.ceil().clamp(0, _scale.length - 1);
  return Color.lerp(_scale[lo], _scale[hi], pos - lo)!;
}

class SectionTitle extends StatelessWidget {
  const SectionTitle(this.text, {super.key, this.trailing});
  final String text;
  final Widget? trailing;
  @override
  Widget build(BuildContext context) => Padding(
    padding: const EdgeInsets.only(top: 18, bottom: 8),
    child: Row(children: [
      Expanded(
        child: Text(text.toUpperCase(),
            style: Theme.of(context).textTheme.labelLarge?.copyWith(
                letterSpacing: 1.4, color: Theme.of(context).colorScheme.primary)),
      ),
      ?trailing,
    ]),
  );
}

class SeverityChip extends StatelessWidget {
  const SeverityChip(this.severity, {super.key});
  final Severity severity;
  @override
  Widget build(BuildContext context) => Container(
    padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
    decoration: BoxDecoration(
      color: severity.color.withValues(alpha: 0.18),
      borderRadius: BorderRadius.circular(20),
      border: Border.all(color: severity.color.withValues(alpha: 0.7)),
    ),
    child: Text(severity.label,
        style: TextStyle(color: severity.color, fontSize: 11, fontWeight: FontWeight.w600)),
  );
}

class StatTile extends StatelessWidget {
  const StatTile(this.label, this.value, this.icon, this.color, {super.key, this.onTap});
  final String label, value;
  final IconData icon;
  final Color color;
  final VoidCallback? onTap;
  @override
  Widget build(BuildContext context) => Card(
    margin: EdgeInsets.zero,
    child: InkWell(
      borderRadius: BorderRadius.circular(12),
      onTap: onTap,
      child: Padding(
        padding: const EdgeInsets.all(12),
        // Scales down instead of overflowing with large system fonts.
        child: FittedBox(
          fit: BoxFit.scaleDown,
          alignment: Alignment.topLeft,
          child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Icon(icon, color: color, size: 20),
            const SizedBox(height: 8),
            Text(value, style: Theme.of(context).textTheme.headlineSmall?.copyWith(fontWeight: FontWeight.w700)),
            Text(label, style: Theme.of(context).textTheme.bodySmall),
          ]),
        ),
      ),
    ),
  );
}

/// Animated semicircular gauge for a 0-100 risk score.
class RiskGauge extends StatelessWidget {
  const RiskGauge({super.key, required this.rules, required this.score, this.label = 'Risk score'});
  final RuleSet rules;
  final int score;
  final String label;
  @override
  Widget build(BuildContext context) => TweenAnimationBuilder<double>(
    tween: Tween(begin: 0, end: score.toDouble()),
    duration: const Duration(milliseconds: 1100),
    curve: Curves.easeOutCubic,
    builder: (context, value, _) => SizedBox(
      width: 220,
      height: 130,
      child: CustomPaint(
        painter: _GaugePainter(value / 100, riskColor(rules, value.round()),
            Theme.of(context).colorScheme.surfaceContainerHighest),
        child: Align(
          alignment: const Alignment(0, 0.75),
          child: Column(mainAxisSize: MainAxisSize.min, children: [
            Text('${value.round()}',
                style: Theme.of(context).textTheme.displaySmall?.copyWith(
                    fontWeight: FontWeight.w800, color: riskColor(rules, value.round()))),
            Text('$label · ${rules.grade(value.round())}',
                style: Theme.of(context).textTheme.labelMedium),
          ]),
        ),
      ),
    ),
  );
}

class _GaugePainter extends CustomPainter {
  _GaugePainter(this.fraction, this.color, this.track);
  final double fraction;
  final Color color, track;
  @override
  void paint(Canvas canvas, Size size) {
    final rect = Rect.fromCircle(
        center: Offset(size.width / 2, size.height - 8), radius: size.width / 2 - 12);
    final base = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 14
      ..strokeCap = StrokeCap.round
      ..color = track;
    canvas.drawArc(rect, math.pi, math.pi, false, base);
    final arc = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 14
      ..strokeCap = StrokeCap.round
      ..shader = SweepGradient(
        startAngle: math.pi,
        endAngle: math.pi * 2,
        colors: [const Color(0xff49e7b7), Severity.medium.color, Severity.critical.color],
      ).createShader(rect);
    canvas.drawArc(rect, math.pi, math.pi * fraction.clamp(0.0, 1.0), false, arc);
    final tip = Paint()..color = color;
    final angle = math.pi + math.pi * fraction.clamp(0.0, 1.0);
    canvas.drawCircle(
        rect.center + Offset(math.cos(angle), math.sin(angle)) * rect.width / 2, 5, tip);
  }

  @override
  bool shouldRepaint(_GaugePainter old) => old.fraction != fraction || old.color != color;
}

/// Horizontal bars, one per severity.
class SeverityBars extends StatelessWidget {
  const SeverityBars({super.key, required this.counts});
  final Map<Severity, int> counts;
  @override
  Widget build(BuildContext context) {
    final max = counts.values.fold<int>(1, (a, b) => math.max(a, b));
    return Column(children: [
      for (final s in Severity.values)
        Padding(
          padding: const EdgeInsets.symmetric(vertical: 4),
          child: Row(children: [
            SizedBox(width: 64, child: Text(s.label, style: Theme.of(context).textTheme.bodySmall)),
            Expanded(
              child: TweenAnimationBuilder<double>(
                tween: Tween(begin: 0, end: (counts[s] ?? 0) / max),
                duration: const Duration(milliseconds: 800),
                builder: (context, v, _) => ClipRRect(
                  borderRadius: BorderRadius.circular(6),
                  child: LinearProgressIndicator(
                    value: v,
                    minHeight: 10,
                    color: s.color,
                    backgroundColor: s.color.withValues(alpha: 0.12),
                  ),
                ),
              ),
            ),
            SizedBox(width: 30, child: Text('${counts[s] ?? 0}', textAlign: TextAlign.right)),
          ]),
        ),
    ]);
  }
}

/// Small line chart. Null samples (failures) are drawn as red ticks.
class Sparkline extends StatelessWidget {
  const Sparkline(this.samples, {super.key, this.height = 90});
  final List<int?> samples;
  final double height;
  @override
  Widget build(BuildContext context) => SizedBox(
    height: height,
    width: double.infinity,
    child: CustomPaint(painter: _SparkPainter(samples, Theme.of(context).colorScheme.primary)),
  );
}

class _SparkPainter extends CustomPainter {
  _SparkPainter(this.samples, this.color);
  final List<int?> samples;
  final Color color;
  @override
  void paint(Canvas canvas, Size size) {
    if (samples.isEmpty) return;
    final values = samples.whereType<int>();
    final maxV = values.isEmpty ? 1 : math.max(1, values.reduce(math.max));
    final step = samples.length == 1 ? 0.0 : size.width / (samples.length - 1);
    final path = Path();
    var started = false;
    for (var i = 0; i < samples.length; i++) {
      final x = i * step;
      final v = samples[i];
      if (v == null) {
        canvas.drawLine(Offset(x, size.height - 10), Offset(x, size.height),
            Paint()..color = Severity.critical.color..strokeWidth = 2);
        continue;
      }
      final y = size.height - 6 - (v / maxV) * (size.height - 14);
      if (!started) {
        path.moveTo(x, y);
        started = true;
      } else {
        path.lineTo(x, y);
      }
      canvas.drawCircle(Offset(x, y), 3, Paint()..color = color);
    }
    canvas.drawPath(path, Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 2
      ..color = color);
  }

  @override
  bool shouldRepaint(_SparkPainter old) => true;
}

/// Terminal-style live log.
class ConsoleView extends StatelessWidget {
  const ConsoleView(this.lines, {super.key, this.height = 180});
  final List<String> lines;
  final double height;
  @override
  Widget build(BuildContext context) => Container(
    height: height,
    decoration: BoxDecoration(
      color: const Color(0xff07070c),
      borderRadius: BorderRadius.circular(10),
      border: Border.all(color: const Color(0xff2b2440)),
    ),
    padding: const EdgeInsets.all(10),
    child: lines.isEmpty
        ? const Text('\$ waiting for scan…',
            style: TextStyle(fontFamily: 'monospace', color: Color(0xff5c5675), fontSize: 12))
        : ListView.builder(
            reverse: true,
            itemCount: lines.length,
            itemBuilder: (_, i) {
              final line = lines[lines.length - 1 - i];
              final color = line.contains('OPEN')
                  ? const Color(0xff49e7b7)
                  : line.contains('ERROR')
                      ? Severity.critical.color
                      : line.contains('Done')
                          ? const Color(0xffbea3ff)
                          : const Color(0xffa9a4bd);
              return Text(line,
                  style: TextStyle(fontFamily: 'monospace', fontSize: 11.5, color: color, height: 1.35));
            },
          ),
  );
}

/// Pulls a 0..1 completion fraction out of a progress label that ends with an
/// "N/total" counter (e.g. "Resolving grafana.example.com (75/122)…" → 0.61),
/// so a ProgressButton can FILL to real progress instead of only spinning.
/// Returns null when the label carries no counter yet.
double? phaseFraction(String phase) {
  final m = RegExp(r'(\d+)\s*/\s*(\d+)').allMatches(phase).lastOrNull;
  if (m == null) return null;
  final done = int.parse(m.group(1)!), total = int.parse(m.group(2)!);
  if (total <= 0) return null;
  return (done / total).clamp(0.0, 1.0);
}

/// Short reason phrase for an HTTP status code, e.g. 200 -> "OK", 403 ->
/// "Forbidden". 0 means no HTTP response was received.
String httpReason(int code) => switch (code) {
      0 => 'no response',
      200 => 'OK',
      201 => 'Created',
      204 => 'No Content',
      301 => 'Moved Permanently',
      302 => 'Found',
      303 => 'See Other',
      304 => 'Not Modified',
      307 => 'Temporary Redirect',
      308 => 'Permanent Redirect',
      400 => 'Bad Request',
      401 => 'Unauthorized',
      403 => 'Forbidden',
      404 => 'Not Found',
      405 => 'Method Not Allowed',
      408 => 'Request Timeout',
      429 => 'Too Many Requests',
      500 => 'Server Error',
      502 => 'Bad Gateway',
      503 => 'Service Unavailable',
      504 => 'Gateway Timeout',
      _ => switch (code ~/ 100) {
          1 => 'Informational',
          2 => 'Success',
          3 => 'Redirect',
          4 => 'Client Error',
          5 => 'Server Error',
          _ => '',
        },
    };

/// Colour for an HTTP status code, shared by the discovery tools.
Color httpStatusColor(int code) => switch (code) {
      0 => const Color(0xff8e99ab),
      >= 200 && < 300 => const Color(0xff49e7b7),
      >= 300 && < 400 => const Color(0xff5f9dff),
      401 || 403 => const Color(0xffffb631),
      >= 400 && < 500 => const Color(0xffff8b41),
      _ => const Color(0xffff3b5c),
    };

/// A primary action button that, while [busy], morphs in place into a progress
/// bar of the same size: a determinate fill when [progress] (0..1) is given,
/// otherwise an indeterminate sweep. Tapping it while busy calls [onStop].
class ProgressButton extends StatelessWidget {
  const ProgressButton({
    super.key,
    required this.busy,
    required this.onPressed,
    required this.icon,
    required this.label,
    this.busyLabel,
    this.progress,
    this.onStop,
    this.color,
    this.height = 48,
  });

  final bool busy;
  final VoidCallback? onPressed;
  final IconData icon;
  final String label;
  final String? busyLabel;
  final double? progress; // 0..1 determinate; null = indeterminate
  final VoidCallback? onStop;
  final Color? color;
  final double height;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final c = color ?? scheme.primary;
    return SizedBox(
      height: height,
      width: double.infinity,
      child: AnimatedSwitcher(
        duration: const Duration(milliseconds: 300),
        switchInCurve: Curves.easeOutCubic,
        switchOutCurve: Curves.easeInCubic,
        transitionBuilder: (child, anim) => FadeTransition(
          opacity: anim,
          child: ScaleTransition(scale: Tween(begin: 0.97, end: 1.0).animate(anim), child: child),
        ),
        child: busy ? _bar(context, c) : _button(context),
      ),
    );
  }

  Widget _button(BuildContext context) => FilledButton.icon(
        key: const ValueKey('pb-idle'),
        style: FilledButton.styleFrom(
          minimumSize: Size.fromHeight(height),
          backgroundColor: color,
        ),
        onPressed: onPressed,
        icon: Icon(icon),
        label: Text(label),
      );

  Widget _bar(BuildContext context, Color c) {
    final scheme = Theme.of(context).colorScheme;
    final pct = progress == null ? null : (progress!.clamp(0.0, 1.0) * 100).round();
    final radius = BorderRadius.circular(12);
    return Material(
      key: const ValueKey('pb-busy'),
      color: Colors.transparent,
      child: InkWell(
        borderRadius: radius,
        onTap: onStop,
        child: Container(
          decoration: BoxDecoration(
            color: c.withValues(alpha: 0.14),
            borderRadius: radius,
            border: Border.all(color: c.withValues(alpha: 0.55)),
          ),
          clipBehavior: Clip.antiAlias,
          child: Stack(fit: StackFit.expand, children: [
            if (progress != null)
              Align(
                alignment: Alignment.centerLeft,
                child: TweenAnimationBuilder<double>(
                  tween: Tween(begin: 0, end: progress!.clamp(0.0, 1.0)),
                  duration: const Duration(milliseconds: 250),
                  curve: Curves.easeOut,
                  builder: (_, v, _) => FractionallySizedBox(
                    widthFactor: v == 0 ? 0.0001 : v,
                    child: DecoratedBox(decoration: BoxDecoration(color: c.withValues(alpha: 0.38))),
                  ),
                ),
              )
            else
              LinearProgressIndicator(
                minHeight: height,
                color: c.withValues(alpha: 0.32),
                backgroundColor: Colors.transparent,
              ),
            Center(
              child: Row(mainAxisSize: MainAxisSize.min, children: [
                if (onStop != null)
                  Icon(Icons.stop_rounded, size: 19, color: scheme.onSurface)
                else
                  SizedBox(
                    width: 16, height: 16,
                    child: CircularProgressIndicator(strokeWidth: 2, color: scheme.onSurface),
                  ),
                const SizedBox(width: 10),
                Text(busyLabel ?? label,
                    style: TextStyle(fontWeight: FontWeight.w700, color: scheme.onSurface)),
                if (pct != null) ...[
                  const SizedBox(width: 8),
                  Text('$pct%',
                      style: TextStyle(
                          fontWeight: FontWeight.w700,
                          color: scheme.onSurface.withValues(alpha: 0.75),
                          fontFeatures: const [FontFeature.tabularFigures()])),
                ],
              ]),
            ),
          ]),
        ),
      ),
    );
  }
}

class AgentOrb extends StatefulWidget {
  const AgentOrb({
    super.key,
    required this.label,
    required this.icon,
    required this.color,
    required this.onTap,
    this.selected = false,
  });
  final String label;
  final IconData icon;
  final Color color;
  final VoidCallback onTap;
  final bool selected;

  @override
  State<AgentOrb> createState() => _AgentOrbState();
}

class _AgentOrbState extends State<AgentOrb> with SingleTickerProviderStateMixin {
  late final AnimationController motion = AnimationController(
    vsync: this,
    duration: Duration(milliseconds: 2400 + widget.label.codeUnits.reduce((a, b) => a + b) % 1300),
  )..repeat();

  @override
  void dispose() {
    motion.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final AgentOrb(:label, :icon, :color, :onTap, :selected) = widget;
    return Semantics(
      button: true,
      selected: selected,
      label: '$label scanner agent',
      child: InkWell(
        borderRadius: BorderRadius.circular(16),
        onTap: onTap,
        child: AnimatedContainer(
          duration: const Duration(milliseconds: 250),
          padding: const EdgeInsets.symmetric(vertical: 8, horizontal: 6),
          decoration: BoxDecoration(
            borderRadius: BorderRadius.circular(16),
            color: selected ? color.withValues(alpha: 0.10) : null,
            border: Border.all(color: selected ? color : Colors.transparent, width: 1.5),
          ),
          child: Column(mainAxisSize: MainAxisSize.min, children: [
            Container(
              width: 58,
              height: 58,
              decoration: BoxDecoration(
                shape: BoxShape.circle,
                gradient: RadialGradient(
                  center: const Alignment(-0.35, -0.4),
                  colors: [color.withValues(alpha: 0.50), color.withValues(alpha: 0.14)],
                ),
                border: Border.all(color: color.withValues(alpha: 0.75)),
                boxShadow: selected
                    ? [BoxShadow(color: color.withValues(alpha: 0.45), blurRadius: 16)]
                    : null,
              ),
              child: AnimatedBuilder(
                animation: motion,
                builder: (context, child) => CustomPaint(
                  painter: OrbRings(color, MediaQuery.disableAnimationsOf(context) ? 0 : motion.value),
                  child: child,
                ),
                child: Center(child: Icon(icon, color: color, size: 19)),
              ),
            ),
            const SizedBox(height: 6),
            Text(label, maxLines: 1, style: Theme.of(context).textTheme.labelMedium),
          ]),
        ),
      ),
    );
  }
}

class OrbRings extends CustomPainter {
  const OrbRings(this.color, this.phase);
  final Color color;
  final double phase;

  @override
  void paint(Canvas canvas, Size size) {
    final center = size.center(Offset.zero);
    for (var ring = 0; ring < 3; ring++) {
      final radius = size.width * (0.30 + ring * 0.055);
      final paint = Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.4
        ..color = color.withValues(alpha: 0.85 - ring * 0.18);
      canvas.drawArc(Rect.fromCircle(center: center, radius: radius),
          phase * math.pi * 2 + ring * 2.1, math.pi * 1.35, false, paint);
    }
  }

  @override
  bool shouldRepaint(OrbRings oldDelegate) =>
      color != oldDelegate.color || phase != oldDelegate.phase;
}
