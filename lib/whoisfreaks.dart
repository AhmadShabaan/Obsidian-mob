import 'dart:convert';
import 'dart:io';

import 'package:flutter_secure_storage/flutter_secure_storage.dart';

/// WhoisFreaks (whoisfreaks.com) lookup engine: live domain WHOIS, IP WHOIS and
/// reverse WHOIS. The app ships NO key - the user supplies their own (prompted
/// on first use, stored only on this device). A hard client-side budget of
/// [dailyLimit] successful lookups per day protects the user's paid credits.
///
/// Authorized reconnaissance only.
class WhoisFreaks {
  WhoisFreaks._();

  static const String base = 'https://api.whoisfreaks.com';

  /// Max successful lookups per calendar day, shared across every mode.
  static const int dailyLimit = 3;

  static const _keyName = 'whoisfreaks_api_key';
  static const _usageName = 'whoisfreaks_usage'; // stored as "yyyy-mm-dd|count"
  static const FlutterSecureStorage _storage = FlutterSecureStorage();

  // --------------------------------------------------------------- API key
  static Future<String?> apiKey() async {
    final k = await _storage.read(key: _keyName);
    return (k != null && k.isNotEmpty) ? k : null;
  }

  static Future<bool> hasKey() async => (await apiKey()) != null;

  static Future<void> saveKey(String key) =>
      _storage.write(key: _keyName, value: key.trim());

  static Future<void> deleteKey() => _storage.delete(key: _keyName);

  // ----------------------------------------------------------- daily budget
  static String _today() {
    final n = DateTime.now();
    return '${n.year.toString().padLeft(4, '0')}-'
        '${n.month.toString().padLeft(2, '0')}-'
        '${n.day.toString().padLeft(2, '0')}';
  }

  /// Lookups already made today (resets automatically at local midnight).
  static Future<int> usedToday() async {
    final raw = await _storage.read(key: _usageName);
    if (raw == null) return 0;
    final parts = raw.split('|');
    if (parts.length != 2 || parts[0] != _today()) return 0;
    return int.tryParse(parts[1]) ?? 0;
  }

  static Future<int> remainingToday() async => dailyLimit - await usedToday();

  static Future<void> _recordUse() async {
    final used = await usedToday();
    await _storage.write(key: _usageName, value: '${_today()}|${used + 1}');
  }

  /// Thrown when the daily budget is exhausted or the key is missing.
  static Future<void> _guardBudget() async {
    if (await remainingToday() <= 0) {
      throw WhoisFreaksException(
          'Daily limit reached ($dailyLimit lookups/day). Try again tomorrow.');
    }
  }

  // --------------------------------------------------------------- requests
  static Future<Map<String, dynamic>> _get(Uri uri) async {
    final client = HttpClient()..connectionTimeout = const Duration(seconds: 15);
    try {
      final req = await client.getUrl(uri).timeout(const Duration(seconds: 20));
      req.headers.set(HttpHeaders.acceptHeader, 'application/json');
      final resp = await req.close().timeout(const Duration(seconds: 25));
      final body = await resp.transform(utf8.decoder).join();
      switch (resp.statusCode) {
        case 200:
          // A real result was returned - this consumes one daily slot.
          await _recordUse();
          final data = jsonDecode(body);
          if (data is Map<String, dynamic>) return data;
          throw WhoisFreaksException('Unexpected response from WhoisFreaks.');
        case 400:
          throw WhoisFreaksException('Bad request - check the value you entered.');
        case 401:
        case 403:
          throw WhoisFreaksException('API key rejected (${resp.statusCode}). Check your WhoisFreaks key.');
        case 402:
          throw WhoisFreaksException('Out of WhoisFreaks credits (402). Top up at whoisfreaks.com.');
        case 404:
          throw WhoisFreaksException('No WHOIS record found.');
        case 429:
          throw WhoisFreaksException('WhoisFreaks rate limit hit (429). Slow down.');
        default:
          throw WhoisFreaksException('WhoisFreaks HTTP ${resp.statusCode}.');
      }
    } on SocketException catch (e) {
      throw WhoisFreaksException('Network error: ${e.message}');
    } on HttpException {
      throw WhoisFreaksException('Request to WhoisFreaks failed.');
    } finally {
      client.close(force: true);
    }
  }

  // ----------------------------------------------------------- live domain
  static Future<WhoisDomain> liveWhois(String domain) async {
    final d = _cleanDomain(domain);
    final key = await apiKey();
    if (key == null) throw WhoisFreaksException('Set your WhoisFreaks API key first.');
    await _guardBudget();
    final uri = Uri.parse('$base/v2.0/whois/live')
        .replace(queryParameters: {'domainName': d, 'apiKey': key, 'format': 'json'});
    final m = await _get(uri);
    return WhoisDomain.fromJson(m);
  }

  // -------------------------------------------------------------- IP whois
  static Future<IpWhois> ipWhois(String ip) async {
    final v = ip.trim();
    if (!_isIp(v)) throw WhoisFreaksException('Enter an IPv4 or IPv6 address.');
    final key = await apiKey();
    if (key == null) throw WhoisFreaksException('Set your WhoisFreaks API key first.');
    await _guardBudget();
    final uri = Uri.parse('$base/v1.0/ip-whois')
        .replace(queryParameters: {'ip': v, 'apiKey': key});
    final m = await _get(uri);
    return IpWhois.fromJson(m);
  }

  // ---------------------------------------------------------- reverse whois
  static Future<ReverseWhois> reverseWhois(
      {required ReverseField field, required String value, int page = 1}) async {
    final v = value.trim();
    if (v.isEmpty) throw WhoisFreaksException('Enter a value to search for.');
    final key = await apiKey();
    if (key == null) throw WhoisFreaksException('Set your WhoisFreaks API key first.');
    await _guardBudget();
    final uri = Uri.parse('$base/v2.0/whois/reverse').replace(queryParameters: {
      field.param: v,
      'mode': 'mini',
      'page': '$page',
      'apiKey': key,
      'format': 'json',
    });
    final m = await _get(uri);
    return ReverseWhois.fromJson(m);
  }

  // ----------------------------------------------------------------- utils
  static String _cleanDomain(String input) {
    final d = input
        .trim()
        .replaceFirst(RegExp(r'^[a-z]+://', caseSensitive: false), '')
        .split('/')
        .first
        .toLowerCase();
    if (!RegExp(r'^[a-z0-9]([a-z0-9\-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]*[a-z0-9])?)+$')
        .hasMatch(d)) {
      throw WhoisFreaksException('Enter a domain like example.com');
    }
    return d;
  }

  static bool _isIp(String v) {
    final ipv4 = RegExp(r'^(\d{1,3})(\.\d{1,3}){3}$');
    if (ipv4.hasMatch(v)) {
      return v.split('.').every((o) {
        final n = int.tryParse(o);
        return n != null && n >= 0 && n <= 255;
      });
    }
    try {
      return InternetAddress.tryParse(v)?.type == InternetAddressType.IPv6;
    } catch (_) {
      return false;
    }
  }
}

class WhoisFreaksException implements Exception {
  WhoisFreaksException(this.message);
  final String message;
  @override
  String toString() => message;
}

enum ReverseField {
  email('email', 'Email'),
  company('company', 'Company'),
  owner('owner', 'Registrant name'),
  keyword('keyword', 'Keyword');

  const ReverseField(this.param, this.label);
  final String param;
  final String label;
}

// ===========================================================================
// JSON-safe extraction helpers
// ===========================================================================
String _s(Map m, String key) {
  final v = m[key];
  return v == null ? '' : v.toString();
}

Map<String, dynamic> _m(Map m, String key) {
  final v = m[key];
  return v is Map ? v.cast<String, dynamic>() : <String, dynamic>{};
}

List<String> _list(Map m, String key) {
  final v = m[key];
  if (v is List) return v.map((e) => e.toString()).where((e) => e.isNotEmpty).toList();
  return const [];
}

// ===========================================================================
// Models
// ===========================================================================
class WhoisDomain {
  WhoisDomain({
    required this.domainName,
    required this.registered,
    required this.createDate,
    required this.updateDate,
    required this.expiryDate,
    required this.registrarName,
    required this.registrarUrl,
    required this.registrarEmail,
    required this.registrarPhone,
    required this.registrantName,
    required this.registrantCompany,
    required this.registrantEmail,
    required this.registrantCountry,
    required this.nameServers,
    required this.domainStatus,
    required this.secureDns,
    required this.raw,
  });

  final String domainName, registered, createDate, updateDate, expiryDate;
  final String registrarName, registrarUrl, registrarEmail, registrarPhone;
  final String registrantName, registrantCompany, registrantEmail, registrantCountry;
  final List<String> nameServers, domainStatus;
  final bool secureDns;
  final String raw;

  /// Days until expiry, or null if the date is missing/unparseable.
  int? get daysToExpiry {
    final d = DateTime.tryParse(expiryDate);
    if (d == null) return null;
    return d.difference(DateTime.now()).inDays;
  }

  factory WhoisDomain.fromJson(Map<String, dynamic> m) {
    final reg = _m(m, 'domain_registrar');
    final rc = _m(m, 'registrant_contact');
    return WhoisDomain(
      domainName: _s(m, 'domain_name'),
      registered: _s(m, 'domain_registered'),
      createDate: _s(m, 'create_date'),
      updateDate: _s(m, 'update_date'),
      expiryDate: _s(m, 'expiry_date'),
      registrarName: _s(reg, 'registrar_name'),
      registrarUrl: _s(reg, 'website_url'),
      registrarEmail: _s(reg, 'email_address'),
      registrarPhone: _s(reg, 'phone_number'),
      registrantName: _s(rc, 'name'),
      registrantCompany: _s(rc, 'company'),
      registrantEmail: _s(rc, 'email_address'),
      registrantCountry: _s(rc, 'country_name'),
      nameServers: _list(m, 'name_servers'),
      domainStatus: _list(m, 'domain_status'),
      secureDns: m['secure_dns'] == true,
      raw: _s(m, 'whois_raw_domain'),
    );
  }
}

class IpNet {
  IpNet({
    required this.startIp,
    required this.endIp,
    required this.cidr,
    required this.netName,
    required this.organization,
    required this.status,
  });
  final String startIp, endIp, cidr, netName, organization, status;

  factory IpNet.fromJson(Map m) => IpNet(
        startIp: _s(m, 'start_ip'),
        endIp: _s(m, 'end_ip'),
        cidr: _list(m, 'cidr').join(', '),
        netName: _s(m, 'net_name'),
        organization: _s(m, 'organization'),
        status: _s(m, 'status'),
      );
}

class IpWhois {
  IpWhois({
    required this.ip,
    required this.whoisServer,
    required this.nets,
    required this.orgName,
    required this.orgCountry,
    required this.orgCity,
    required this.abuseEmails,
    required this.abusePhones,
    required this.raw,
  });

  final String ip, whoisServer, orgName, orgCountry, orgCity;
  final List<IpNet> nets;
  final List<String> abuseEmails, abusePhones;
  final String raw;

  factory IpWhois.fromJson(Map<String, dynamic> m) {
    final org = _m(m, 'organization');
    final nets = <IpNet>[];
    final rawNets = m['inet_nums'];
    if (rawNets is List) {
      for (final n in rawNets) {
        if (n is Map) nets.add(IpNet.fromJson(n));
      }
    }
    final abuseEmails = <String>{};
    final abusePhones = <String>{};
    final ac = m['abuse_contacts'];
    if (ac is List) {
      for (final c in ac) {
        if (c is Map) {
          abuseEmails.addAll(_list(c, 'email'));
          abusePhones.addAll(_list(c, 'phone'));
        }
      }
    }
    return IpWhois(
      ip: _s(m, 'ip_address'),
      whoisServer: _s(m, 'whois_server'),
      nets: nets,
      orgName: _s(org, 'name'),
      orgCountry: _list(org, 'country').join(', '),
      orgCity: _s(org, 'city'),
      abuseEmails: abuseEmails.toList(),
      abusePhones: abusePhones.toList(),
      raw: _s(m, 'whois_raw_response'),
    );
  }
}

class ReverseItem {
  ReverseItem({
    required this.domainName,
    required this.createDate,
    required this.expiryDate,
    required this.registrantName,
    required this.registrantEmail,
    required this.registrantCompany,
  });
  final String domainName, createDate, expiryDate;
  final String registrantName, registrantEmail, registrantCompany;

  factory ReverseItem.fromJson(Map m) {
    final rc = _m(m, 'registrant_contact');
    return ReverseItem(
      domainName: _s(m, 'domain_name'),
      createDate: _s(m, 'create_date'),
      expiryDate: _s(m, 'expiry_date'),
      registrantName: _s(rc, 'name'),
      registrantEmail: _s(rc, 'email_address'),
      registrantCompany: _s(rc, 'company'),
    );
  }
}

class ReverseWhois {
  ReverseWhois({
    required this.total,
    required this.totalPages,
    required this.currentPage,
    required this.domains,
  });
  final int total, totalPages, currentPage;
  final List<ReverseItem> domains;

  factory ReverseWhois.fromJson(Map<String, dynamic> m) {
    final items = <ReverseItem>[];
    final raw = m['whois_domains_historical'];
    if (raw is List) {
      for (final d in raw) {
        if (d is Map) items.add(ReverseItem.fromJson(d));
      }
    }
    int asInt(dynamic v) => v is int ? v : int.tryParse('$v') ?? 0;
    return ReverseWhois(
      total: asInt(m['total_Result']),
      totalPages: asInt(m['total_Pages']),
      currentPage: asInt(m['current_Page']),
      domains: items,
    );
  }
}
