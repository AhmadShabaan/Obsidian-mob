import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';

/// Firebase (Auth + Cloud Firestore) over Google's official REST APIs.
/// The project is configured at runtime with its Web API key and project ID,
/// so no google-services.json has to be compiled into the APK.
///
/// Firestore layout (see firestore.rules):
///   users/{uid}/scans/{scanId}      evidence vault: report JSON + SHA-256
///   users/{uid}/findings/{id}       findings with remediation status
///   users/{uid}/audit/{autoId}      security audit trail of app actions
///   rulesets/{name}                 team-shared detection rules + SHA-256
class CloudException implements Exception {
  CloudException(this.message);
  final String message;
  @override
  String toString() => message;
}

class CloudDoc {
  CloudDoc(this.id, this.fields, this.updated);
  final String id;
  final Map<String, Object?> fields;
  final DateTime? updated;
}

class CloudSync {
  String apiKey = '';
  String projectId = '';
  String? uid, email, idToken, refreshToken;
  DateTime? expires;

  bool get configured => apiKey.isNotEmpty && projectId.isNotEmpty;
  bool get signedIn => uid != null && refreshToken != null;
  bool get anonymous => signedIn && (email == null || email!.isEmpty);

  static String sha256Of(String text) => sha256.convert(utf8.encode(text)).toString();

  Map<String, dynamic> toJson() => {
    'apiKey': apiKey, 'projectId': projectId, 'uid': uid, 'email': email,
    'refreshToken': refreshToken,
  };

  void restore(Map<String, dynamic> j) {
    apiKey = j['apiKey'] as String? ?? '';
    projectId = j['projectId'] as String? ?? '';
    uid = j['uid'] as String?;
    email = j['email'] as String?;
    refreshToken = j['refreshToken'] as String?;
  }

  void signOut() {
    uid = email = idToken = refreshToken = null;
    expires = null;
  }

  // ----------------------------------------------------------------- HTTP
  Future<Map<String, dynamic>> _request(
    String method,
    Uri uri, {
    Object? body,
    String? token,
    bool form = false,
  }) async {
    final client = HttpClient()..connectionTimeout = const Duration(seconds: 10);
    try {
      final req = await client.openUrl(method, uri).timeout(const Duration(seconds: 12));
      if (token != null) req.headers.set(HttpHeaders.authorizationHeader, 'Bearer $token');
      if (body != null) {
        if (form) {
          req.headers.contentType = ContentType('application', 'x-www-form-urlencoded', charset: 'utf-8');
          req.write(body);
        } else {
          req.headers.contentType = ContentType.json;
          req.write(jsonEncode(body));
        }
      }
      final res = await req.close().timeout(const Duration(seconds: 20));
      final text = await res.transform(utf8.decoder).join();
      final data = text.isEmpty ? <String, dynamic>{} : jsonDecode(text);
      if (res.statusCode >= 400) {
        final err = data is Map ? data['error'] : null;
        final msg = err is Map ? '${err['message'] ?? err['status']}' : 'HTTP ${res.statusCode}';
        throw CloudException(_friendly(msg));
      }
      return data is Map<String, dynamic> ? data : <String, dynamic>{};
    } on SocketException {
      throw CloudException('No internet connection.');
    } on TimeoutException {
      throw CloudException('Firebase did not respond in time.');
    } on FormatException {
      throw CloudException('Unexpected response from Firebase.');
    } finally {
      client.close(force: true);
    }
  }

  static String _friendly(String code) => switch (code) {
    'EMAIL_EXISTS' => 'An account with this email already exists.',
    'EMAIL_NOT_FOUND' || 'INVALID_PASSWORD' || 'INVALID_LOGIN_CREDENTIALS' => 'Wrong email or password.',
    'ADMIN_ONLY_OPERATION' => 'Anonymous sign-in is disabled in Firebase Authentication.',
    'OPERATION_NOT_ALLOWED' => 'This sign-in method is disabled in Firebase Authentication.',
    'WEAK_PASSWORD : Password should be at least 6 characters' => 'Password must be at least 6 characters.',
    'PERMISSION_DENIED' => 'Firestore denied access - publish the security rules from firestore.rules.',
    _ when code.startsWith('API key not valid') => 'The Web API key is not valid.',
    _ when code.contains('Cloud Firestore API has not been used') => 'Create a Firestore database in the Firebase console first.',
    _ => code,
  };

  // ----------------------------------------------------------------- Auth
  Uri _auth(String op) => Uri.parse('https://identitytoolkit.googleapis.com/v1/accounts:$op?key=$apiKey');

  void _session(Map<String, dynamic> d) {
    idToken = (d['idToken'] ?? d['id_token']) as String?;
    refreshToken = (d['refreshToken'] ?? d['refresh_token']) as String?;
    uid = (d['localId'] ?? d['user_id']) as String? ?? uid;
    if (d.containsKey('email')) email = d['email'] as String?;
    final secs = int.tryParse('${d['expiresIn'] ?? d['expires_in'] ?? 3600}') ?? 3600;
    expires = DateTime.now().add(Duration(seconds: secs - 60));
  }

  void _requireConfig() {
    if (!configured) throw CloudException('Enter the Firebase Web API key and project ID first.');
  }

  Future<void> signInAnonymously() async {
    _requireConfig();
    _session(await _request('POST', _auth('signUp'), body: {'returnSecureToken': true}));
    email = null;
  }

  Future<void> signIn(String mail, String password, {bool create = false}) async {
    _requireConfig();
    _session(await _request('POST', _auth(create ? 'signUp' : 'signInWithPassword'),
        body: {'email': mail, 'password': password, 'returnSecureToken': true}));
    email = mail;
  }

  Future<String> token() async {
    _requireConfig();
    if (!signedIn) throw CloudException('Sign in to Firebase first.');
    if (idToken != null && expires != null && DateTime.now().isBefore(expires!)) return idToken!;
    _session(await _request(
      'POST',
      Uri.parse('https://securetoken.googleapis.com/v1/token?key=$apiKey'),
      body: 'grant_type=refresh_token&refresh_token=${Uri.encodeQueryComponent(refreshToken!)}',
      form: true,
    ));
    return idToken!;
  }

  // ------------------------------------------------------------ Firestore
  String get _base => 'https://firestore.googleapis.com/v1/projects/$projectId/databases/(default)/documents';

  static Map<String, dynamic> _encode(Object? v) => switch (v) {
    null => {'nullValue': null},
    bool b => {'booleanValue': b},
    int i => {'integerValue': '$i'},
    double d => {'doubleValue': d},
    DateTime t => {'timestampValue': t.toUtc().toIso8601String()},
    _ => {'stringValue': '$v'},
  };

  static Object? _decode(Map<String, dynamic> v) {
    if (v.containsKey('stringValue')) return v['stringValue'];
    if (v.containsKey('integerValue')) return int.tryParse('${v['integerValue']}');
    if (v.containsKey('doubleValue')) return (v['doubleValue'] as num).toDouble();
    if (v.containsKey('booleanValue')) return v['booleanValue'];
    if (v.containsKey('timestampValue')) return DateTime.tryParse('${v['timestampValue']}');
    return null;
  }

  static String _segment(String id) => Uri.encodeComponent(id.replaceAll('/', '_'));

  Future<void> put(String path, Map<String, Object?> fields) async {
    final t = await token();
    await _request('PATCH', Uri.parse('$_base/$path'),
        token: t, body: {'fields': {for (final e in fields.entries) e.key: _encode(e.value)}});
  }

  Future<void> add(String collection, Map<String, Object?> fields) async {
    final t = await token();
    await _request('POST', Uri.parse('$_base/$collection'),
        token: t, body: {'fields': {for (final e in fields.entries) e.key: _encode(e.value)}});
  }

  Future<void> delete(String path) async {
    final t = await token();
    await _request('DELETE', Uri.parse('$_base/$path'), token: t);
  }

  String scanPath(String id) => '${_user('scans')}/${_segment(id)}';

  Future<List<CloudDoc>> list(String collection, {int max = 300}) async {
    final t = await token();
    final out = <CloudDoc>[];
    String? page;
    do {
      final uri = Uri.parse('$_base/$collection').replace(queryParameters: {
        'pageSize': '100',
        'pageToken': ?page,
      });
      final d = await _request('GET', uri, token: t);
      for (final doc in (d['documents'] as List? ?? const [])) {
        final m = Map<String, dynamic>.from(doc as Map);
        final f = Map<String, dynamic>.from(m['fields'] as Map? ?? const {});
        out.add(CloudDoc(
          Uri.decodeComponent('${m['name']}'.split('/').last),
          {for (final e in f.entries) e.key: _decode(Map<String, dynamic>.from(e.value as Map))},
          DateTime.tryParse('${m['updateTime']}'),
        ));
      }
      page = d['nextPageToken'] as String?;
    } while (page != null && out.length < max);
    return out;
  }

  // ------------------------------------------------------ Cyber features
  String _user(String sub) => 'users/$uid/$sub';

  /// Stores a scan report with a SHA-256 of its exact JSON for tamper evidence.
  Future<void> uploadScan(String id, String json, Map<String, Object?> meta) =>
      put('${_user('scans')}/${_segment(id)}', {
        ...meta,
        'json': json,
        'sha256': sha256Of(json),
        'uploadedAt': DateTime.now(),
        'device': Platform.operatingSystem,
      });

  Future<void> uploadFinding(String id, String json, Map<String, Object?> meta) =>
      put('${_user('findings')}/${_segment(id)}', {...meta, 'json': json, 'updatedAt': DateTime.now()});

  Future<List<CloudDoc>> scans() => list(_user('scans'));
  Future<List<CloudDoc>> findings() => list(_user('findings'));
  Future<List<CloudDoc>> auditLog() => list(_user('audit'));

  Future<void> audit(String action, String detail) => add(_user('audit'), {
    'action': action,
    'detail': detail,
    'at': DateTime.now(),
    'device': Platform.operatingSystem,
  });

  Future<void> publishRules(String name, String json, int services, int evidence) =>
      put('rulesets/${_segment(name)}', {
        'json': json,
        'sha256': sha256Of(json),
        'publishedBy': email ?? uid,
        'publishedAt': DateTime.now(),
        'services': services,
        'evidenceRules': evidence,
      });

  Future<List<CloudDoc>> rulesets() => list('rulesets');

  /// True when the stored hash matches the stored content.
  static bool verify(CloudDoc d) {
    final json = d.fields['json'];
    final hash = d.fields['sha256'];
    return json is String && hash is String && sha256Of(json) == hash;
  }
}
