# Obsidian: Eight scanner agents (no AI)

This Flutter Android source preserves the original animated **agent orbs** and routes each orb to a distinct **real, deterministic active TCP scanning workflow**. There is no external backend, AI model, Nmap binary, shell invocation, or root requirement.

| Orb | Mode | What actually runs |
| --- | --- | --- |
| Vision | Reachability | TCP connect attempts to ports 22, 53, 80, 443, 445, 3389; reports positive reachability when a port accepts a connection |
| EDITH | Banner grab | TCP connect and passive text banners, where available, on banner-oriented ports |
| JARVIS | Quick TCP | 43 common TCP ports |
| FRIDAY | HTTP inspect | TCP connect plus HEAD `/` probes on common HTTP endpoints, reporting status and Server header |
| Ultron | Aggressive inspect | First 128 plus common TCP ports, TCP connect followed by available banner, web and TLS checks |
| Dume | Broad TCP | Ports 1–1024 plus common high-value ports |
| U | Service version | Common TCP ports, reading banners, HTTP Server headers and TLS handshakes; versions shown only when observed |
| Scribe | TLS inspect | TLS handshake and peer subject on common TLS ports; requires a valid peer certificate |

## Usage

1. In the **Overview**, tap **Add target**, or open **Scan** and type exactly one IPv4 address or DNS hostname. The target must be accessible to your Android phone from its current network.
2. Tap one of the eight animated agent orbs. The selected agent appears highlighted on the Scan screen.
3. Optionally enter comma-separated TCP ports or ranges (for EDITH, FRIDAY, U, and Scribe). Leave the box empty to use each agent's defaults.
4. Confirm you are authorized to scan the selected target.
5. Tap **Run [Agent] scan**, observe progress/open ports and copy the scan report.
6. Tap **Stop** to cancel after the current batch finishes.

## Build with Flutter on Windows

Open `obsidian_audit` (the directory containing `pubspec.yaml`) in Android Studio or a PowerShell terminal:

```powershell
flutter doctor
flutter pub get
flutter analyze
flutter run
flutter build apk --release
```

APK path: `build\\app\\outputs\\flutter-apk\\app-release.apk`.

If `flutter` is not recognized, install the Flutter SDK and add its `bin` directory to PATH. Install Android SDK command-line tools and accept licenses with `flutter doctor --android-licenses`.

## Technical limitations

- Port scans use standard TCP `Socket.connect`, not Nmap's raw SYN probes. No ICMP, UDP, OS fingerprints, detection of firewalled ports as definitively closed, or NSE scripts.
- Host reachability is **positive-only**: an accepted TCP connection confirms reachability, but a negative result does **not** confirm the host is offline.
- Port-based service names are heuristics. Real version strings are displayed only when disclosed by banners or HTTP headers. Some services require protocol-specific exchanges not implemented here.
- HTTP inspection sends a HEAD request to `/`. TLS checks validate peer certificates; self-signed or invalid certificates will show a failure rather than falsely displaying a valid TLS session.
- Each scan targets exactly one hostname or IPv4, max 2,048 custom ports, maximum 16 concurrent TCP connections (12 default), and 1.1s connect timeout (with longer limited application-probe timeouts).
- This is an active network scanner. Scan only assets for which you have permission. It has no exploitation functionality.

## Files

- `lib/main.dart`: original UI, original animated orb widget, target input, agent selector, scan progress and report export.
- `lib/network_scanner.dart`: eight scan profiles, bounded TCP-connect scan engine, banner/HTTP/TLS inspections.
- `android/app/src/main/AndroidManifest.xml`: Android INTERNET permission.

**Build status:** Source inspected and packaged; an APK was not compiled in this environment, which has no Flutter or Dart SDK. The old `Obsidian.apk` shipped with the original upload remains an old build without these changes.
