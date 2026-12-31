import 'dart:convert';

import 'package:crypto/crypto.dart' show md5;

/// Pure-Dart protocol dissectors — the engine behind Obsidian's Wireshark-style
/// Dissector. Give it a blob of bytes (decoded from hex / Base64 / raw) and it
/// walks the layers (Ethernet → IP → TCP/UDP/ICMP → DNS / TLS / HTTP) and
/// returns a tree of [DissectNode]s, each tagged with the byte range it covers
/// so the UI can highlight it in the hex view.
///
/// This parses structure only; it never decrypts. TLS application data stays
/// opaque, but the ClientHello/ServerHello handshake — SNI, cipher suites,
/// extensions, a JA3 fingerprint — is all in cleartext and gets dissected.
/// No root, no native code: it reads bytes the proxy, a capture or a paste
/// already hold. Authorized testing only.

// ---------------------------------------------------------------------------
// Input decoding
// ---------------------------------------------------------------------------

/// How to turn the pasted text into raw bytes before dissection.
enum PayloadEncoding { auto, hex, base64, rawLatin1 }

extension PayloadEncodingLabel on PayloadEncoding {
  String get label => switch (this) {
        PayloadEncoding.auto => 'Auto-detect',
        PayloadEncoding.hex => 'Hex',
        PayloadEncoding.base64 => 'Base64',
        PayloadEncoding.rawLatin1 => 'Raw text',
      };
}

/// The protocol layer to start parsing from. [TopLayer.auto] sniffs it.
enum TopLayer { auto, ethernet, ipv4, ipv6, tcp, udp, tls, dns, http }

extension TopLayerLabel on TopLayer {
  String get label => switch (this) {
        TopLayer.auto => 'Auto',
        TopLayer.ethernet => 'Ethernet',
        TopLayer.ipv4 => 'IPv4',
        TopLayer.ipv6 => 'IPv6',
        TopLayer.tcp => 'TCP',
        TopLayer.udp => 'UDP',
        TopLayer.tls => 'TLS',
        TopLayer.dns => 'DNS',
        TopLayer.http => 'HTTP',
      };
}

/// Decode the pasted text into bytes using the chosen [encoding].
/// Throws [FormatException] with a human message when it can't.
List<int> decodePayload(String input, PayloadEncoding encoding) {
  final s = input.trim();
  if (s.isEmpty) throw const FormatException('Nothing to decode.');
  switch (encoding) {
    case PayloadEncoding.hex:
      return _fromHex(s);
    case PayloadEncoding.base64:
      return _fromBase64(s);
    case PayloadEncoding.rawLatin1:
      return latin1.encode(input);
    case PayloadEncoding.auto:
      // Prefer hex when the text is hex-shaped, then Base64, else raw bytes.
      final compact = s.replaceAll(RegExp(r'[\s:,.\-]'), '');
      if (compact.isNotEmpty &&
          compact.length.isEven &&
          RegExp(r'^[0-9a-fA-F]+$').hasMatch(compact)) {
        return _fromHex(s);
      }
      if (compact.length >= 8 &&
          compact.length % 4 == 0 &&
          RegExp(r'^[A-Za-z0-9+/]+={0,2}$').hasMatch(compact)) {
        try {
          return _fromBase64(s);
        } catch (_) {/* fall through to raw */}
      }
      return latin1.encode(input);
  }
}

List<int> _fromHex(String s) {
  // Accept "0x"-prefixed, space/colon/comma separated, or continuous hex.
  var h = s.replaceAll(RegExp(r'0[xX]'), '').replaceAll(RegExp(r'[\s:,.\-]'), '');
  if (h.isEmpty) throw const FormatException('No hex digits found.');
  if (h.length.isOdd) throw const FormatException('Hex has an odd number of digits.');
  final out = <int>[];
  for (var i = 0; i < h.length; i += 2) {
    final b = int.tryParse(h.substring(i, i + 2), radix: 16);
    if (b == null) throw FormatException('"${h.substring(i, i + 2)}" is not valid hex.');
    out.add(b);
  }
  return out;
}

List<int> _fromBase64(String s) {
  var b = s.replaceAll(RegExp(r'\s'), '').replaceAll('-', '+').replaceAll('_', '/');
  final pad = b.length % 4;
  if (pad != 0) b = b.padRight(b.length + (4 - pad), '=');
  try {
    return base64.decode(b);
  } catch (e) {
    throw const FormatException('Not valid Base64.');
  }
}

// ---------------------------------------------------------------------------
// Dissection tree
// ---------------------------------------------------------------------------

/// One node in the protocol tree. [offset]/[length] index into the original
/// byte blob so the hex view can highlight exactly the field this node covers.
class DissectNode {
  DissectNode(this.label, {this.detail = '', this.offset = 0, this.length = 0, List<DissectNode>? children})
      : children = children ?? [];
  final String label;
  String detail;
  final int offset;
  final int length;
  final List<DissectNode> children;

  DissectNode add(String label, {String detail = '', int offset = 0, int length = 0}) {
    final n = DissectNode(label, detail: detail, offset: offset, length: length);
    children.add(n);
    return n;
  }
}

class Dissector {
  /// Dissect [bytes], starting from [hint] (or sniffing when auto). Never
  /// throws — truncated or unrecognised data yields a node saying so.
  static List<DissectNode> dissect(List<int> bytes, {TopLayer hint = TopLayer.auto}) {
    if (bytes.isEmpty) return [DissectNode('Empty', detail: 'No bytes to dissect.')];
    final layer = hint == TopLayer.auto ? _sniff(bytes) : hint;
    final roots = <DissectNode>[];
    try {
      switch (layer) {
        case TopLayer.ethernet:
          roots.add(_ethernet(bytes, 0));
        case TopLayer.ipv4:
          roots.add(_ipv4(bytes, 0));
        case TopLayer.ipv6:
          roots.add(_ipv6(bytes, 0));
        case TopLayer.tcp:
          roots.add(_tcp(bytes, 0, bytes.length, null, null));
        case TopLayer.udp:
          roots.add(_udp(bytes, 0, bytes.length, null, null));
        case TopLayer.tls:
          roots.addAll(_tlsRecords(bytes, 0, bytes.length));
        case TopLayer.dns:
          roots.add(_dns(bytes, 0, bytes.length));
        case TopLayer.http:
          roots.add(_http(bytes, 0, bytes.length));
        case TopLayer.auto:
          roots.add(DissectNode('Unrecognised', detail: 'Could not identify a protocol. See the hex view.'));
      }
    } catch (e) {
      roots.add(DissectNode('Parse error', detail: '$e — the data may be truncated or malformed.'));
    }
    return roots;
  }

  /// A compact one-line description of a packet for a live capture list, e.g.
  /// "TCP 10.0.0.2:51514 → 140.82.121.4:443 SYN" or "DNS query example.com".
  static String summarize(List<int> b) {
    try {
      if (b.isNotEmpty && (b[0] >> 4) == 4 && b.length >= 20) {
        final ihl = (b[0] & 0x0f) * 4;
        final proto = b[9];
        final src = _ipv4Str(b, 12);
        final dst = _ipv4Str(b, 16);
        if (proto == 6 && b.length >= ihl + 14) {
          final sp = _u16(b, ihl), dp = _u16(b, ihl + 2);
          final fb = b[ihl + 13];
          final flags = [
            if ((fb & 0x02) != 0) 'SYN',
            if ((fb & 0x01) != 0) 'FIN',
            if ((fb & 0x04) != 0) 'RST',
            if ((fb & 0x10) != 0) 'ACK',
            if ((fb & 0x08) != 0) 'PSH',
          ].join(' ');
          return 'TCP $src:$sp → $dst:$dp${flags.isEmpty ? '' : '  $flags'}';
        }
        if (proto == 17 && b.length >= ihl + 8) {
          final sp = _u16(b, ihl), dp = _u16(b, ihl + 2);
          if (sp == 53 || dp == 53) {
            final q = _dns(b, ihl + 8, b.length);
            final name = q.children.firstWhere((c) => c.label.startsWith('Query:'), orElse: () => DissectNode('')).label;
            return name.isEmpty ? 'DNS $src:$sp → $dst:$dp' : 'DNS $src → $dst  ${name.replaceFirst('Query: ', '')}';
          }
          return 'UDP $src:$sp → $dst:$dp';
        }
        return '${_ipProto(proto)} $src → $dst';
      }
    } catch (_) {}
    return '${b.length} bytes';
  }

  /// Extract host hints from a captured IP packet so a live view can label
  /// flows by domain: DNS A/AAAA answers (answer IP → queried name) and a TLS
  /// ClientHello's SNI (destination IP → server name). Returns ip→host pairs.
  static List<MapEntry<String, String>> hostHints(List<int> b) {
    final out = <MapEntry<String, String>>[];
    try {
      if (b.length < 20 || (b[0] >> 4) != 4) return out;
      final ihl = (b[0] & 0x0f) * 4;
      final proto = b[9];
      final dst = _ipv4Str(b, 16);
      if (proto == 17 && b.length >= ihl + 8) {
        final sp = _u16(b, ihl), dp = _u16(b, ihl + 2);
        if (sp == 53 || dp == 53) {
          final dns = _dns(b, ihl + 8, b.length);
          String? q;
          for (final n in dns.children) {
            if (n.label.startsWith('Query:')) { q = n.label.substring(6).trim(); break; }
          }
          if (q != null && q.isNotEmpty) {
            for (final n in dns.children) {
              if (n.label.startsWith('RR:') && (n.detail.startsWith('A ') || n.detail.startsWith('AAAA '))) {
                final ip = n.detail.split('·').last.trim();
                if (ip.isNotEmpty && ip.contains(RegExp(r'[.:]'))) out.add(MapEntry(ip, q));
              }
            }
          }
        }
      } else if (proto == 6) {
        final dataOff = ((b[ihl + 12] & 0xf0) >> 4) * 4;
        final payOff = ihl + dataOff;
        if (payOff < b.length && b[payOff] == 0x16) {
          for (final rec in _tlsRecords(b, payOff, b.length)) {
            final sni = _findSni(rec);
            if (sni != null) { out.add(MapEntry(dst, sni)); break; }
          }
        }
      }
    } catch (_) {}
    return out;
  }

  static String? _findSni(DissectNode n) {
    if (n.label == 'Server Name (SNI)') return n.detail;
    for (final c in n.children) {
      final r = _findSni(c);
      if (r != null) return r;
    }
    return null;
  }

  static TopLayer _sniff(List<int> b) {
    // IPv4: version nibble 4, sane IHL, total length not larger than the blob.
    if (b.isNotEmpty && (b[0] >> 4) == 4 && b.length >= 20) {
      final ihl = (b[0] & 0x0f) * 4;
      if (ihl >= 20 && ihl <= b.length) {
        final total = _u16(b, 2);
        if (total >= ihl && total <= b.length + 4) return TopLayer.ipv4;
      }
    }
    if (b.isNotEmpty && (b[0] >> 4) == 6 && b.length >= 40) return TopLayer.ipv6;
    // Ethernet II: ethertype at offset 12.
    if (b.length >= 14) {
      final et = _u16(b, 12);
      if (et == 0x0800 || et == 0x86dd || et == 0x0806 || et == 0x8100) return TopLayer.ethernet;
    }
    // TLS record: content type 20-24, major version 3.
    if (b.length >= 5 && b[0] >= 20 && b[0] <= 24 && b[1] == 3 && b[2] <= 4) return TopLayer.tls;
    // HTTP: ASCII request line or status line.
    if (_looksHttp(b)) return TopLayer.http;
    // DNS over a bare blob (e.g. a captured UDP payload): 12-byte header, one
    // question, low opcode. Weak, so only as a last structured guess.
    if (b.length >= 12 && (b[2] & 0x78) == 0 && _u16(b, 4) >= 1 && _u16(b, 4) <= 20) {
      return TopLayer.dns;
    }
    return TopLayer.auto;
  }

  static bool _looksHttp(List<int> b) {
    const methods = ['GET ', 'POST', 'PUT ', 'HEAD', 'DELE', 'OPTI', 'PATC', 'HTTP', 'CONN', 'TRAC'];
    if (b.length < 4) return false;
    final head = latin1.decode(b.sublist(0, b.length < 4 ? b.length : 4));
    return methods.contains(head);
  }

  // ---- link / network layers ----------------------------------------------

  static DissectNode _ethernet(List<int> b, int off) {
    final n = DissectNode('Ethernet II', offset: off, length: b.length - off);
    if (b.length - off < 14) {
      n.detail = 'Truncated (need 14 bytes).';
      return n;
    }
    n.add('Destination', detail: _mac(b, off), offset: off, length: 6);
    n.add('Source', detail: _mac(b, off + 6), offset: off + 6, length: 6);
    final et = _u16(b, off + 12);
    n.add('EtherType', detail: '0x${et.toRadixString(16).padLeft(4, '0')} (${_etherName(et)})', offset: off + 12, length: 2);
    final payOff = off + 14;
    if (et == 0x0800) {
      n.children.add(_ipv4(b, payOff));
    } else if (et == 0x86dd) {
      n.children.add(_ipv6(b, payOff));
    } else if (et == 0x0806) {
      n.children.add(_arp(b, payOff));
    }
    return n;
  }

  static DissectNode _arp(List<int> b, int off) {
    final n = DissectNode('ARP', offset: off, length: b.length - off);
    if (b.length - off < 28) {
      n.detail = 'Truncated.';
      return n;
    }
    final op = _u16(b, off + 6);
    n.add('Opcode', detail: '$op (${op == 1 ? 'request' : op == 2 ? 'reply' : 'other'})', offset: off + 6, length: 2);
    n.add('Sender MAC', detail: _mac(b, off + 8), offset: off + 8, length: 6);
    n.add('Sender IP', detail: _ipv4Str(b, off + 14), offset: off + 14, length: 4);
    n.add('Target MAC', detail: _mac(b, off + 18), offset: off + 18, length: 6);
    n.add('Target IP', detail: _ipv4Str(b, off + 24), offset: off + 24, length: 4);
    return n;
  }

  static DissectNode _ipv4(List<int> b, int off) {
    final n = DissectNode('Internet Protocol v4', offset: off, length: b.length - off);
    if (b.length - off < 20) {
      n.detail = 'Truncated (need 20 bytes).';
      return n;
    }
    final ihl = (b[off] & 0x0f) * 4;
    final total = _u16(b, off + 2);
    final proto = b[off + 9];
    n.add('Version / IHL', detail: '4 · header $ihl bytes', offset: off, length: 1);
    n.add('DSCP / ECN', detail: '0x${b[off + 1].toRadixString(16).padLeft(2, '0')}', offset: off + 1, length: 1);
    n.add('Total length', detail: '$total bytes', offset: off + 2, length: 2);
    n.add('Identification', detail: '0x${_u16(b, off + 4).toRadixString(16).padLeft(4, '0')}', offset: off + 4, length: 2);
    final flags = b[off + 6] >> 5;
    final fragOff = (_u16(b, off + 6) & 0x1fff) * 8;
    n.add('Flags / fragment',
        detail: '${(flags & 0x2) != 0 ? 'DF ' : ''}${(flags & 0x1) != 0 ? 'MF ' : ''}offset $fragOff',
        offset: off + 6, length: 2);
    n.add('TTL', detail: '${b[off + 8]}', offset: off + 8, length: 1);
    n.add('Protocol', detail: '$proto (${_ipProto(proto)})', offset: off + 9, length: 1);
    n.add('Header checksum', detail: '0x${_u16(b, off + 10).toRadixString(16).padLeft(4, '0')}', offset: off + 10, length: 2);
    n.add('Source', detail: _ipv4Str(b, off + 12), offset: off + 12, length: 4);
    n.add('Destination', detail: _ipv4Str(b, off + 16), offset: off + 16, length: 4);
    final payOff = off + ihl;
    final payEnd = (total >= ihl && off + total <= b.length) ? off + total : b.length;
    _l4(n, b, proto, payOff, payEnd);
    return n;
  }

  static DissectNode _ipv6(List<int> b, int off) {
    final n = DissectNode('Internet Protocol v6', offset: off, length: b.length - off);
    if (b.length - off < 40) {
      n.detail = 'Truncated (need 40 bytes).';
      return n;
    }
    final payLen = _u16(b, off + 4);
    final next = b[off + 6];
    n.add('Version / class / flow', detail: '6', offset: off, length: 4);
    n.add('Payload length', detail: '$payLen bytes', offset: off + 4, length: 2);
    n.add('Next header', detail: '$next (${_ipProto(next)})', offset: off + 6, length: 1);
    n.add('Hop limit', detail: '${b[off + 7]}', offset: off + 7, length: 1);
    n.add('Source', detail: _ipv6Str(b, off + 8), offset: off + 8, length: 16);
    n.add('Destination', detail: _ipv6Str(b, off + 24), offset: off + 24, length: 16);
    final payOff = off + 40;
    final payEnd = (off + 40 + payLen <= b.length) ? off + 40 + payLen : b.length;
    _l4(n, b, next, payOff, payEnd);
    return n;
  }

  static void _l4(DissectNode parent, List<int> b, int proto, int off, int end) {
    if (off >= end || off >= b.length) return;
    switch (proto) {
      case 6:
        parent.children.add(_tcp(b, off, end, null, null));
      case 17:
        parent.children.add(_udp(b, off, end, null, null));
      case 1:
        parent.children.add(_icmp(b, off, end, false));
      case 58:
        parent.children.add(_icmp(b, off, end, true));
    }
  }

  // ---- transport layers ----------------------------------------------------

  static DissectNode _tcp(List<int> b, int off, int end, int? sport0, int? dport0) {
    final n = DissectNode('Transmission Control Protocol', offset: off, length: end - off);
    if (end - off < 20) {
      n.detail = 'Truncated (need 20 bytes).';
      return n;
    }
    final sport = _u16(b, off);
    final dport = _u16(b, off + 2);
    final dataOff = (b[off + 12] >> 4) * 4;
    final fb = b[off + 13];
    final flags = [
      if ((fb & 0x01) != 0) 'FIN',
      if ((fb & 0x02) != 0) 'SYN',
      if ((fb & 0x04) != 0) 'RST',
      if ((fb & 0x08) != 0) 'PSH',
      if ((fb & 0x10) != 0) 'ACK',
      if ((fb & 0x20) != 0) 'URG',
      if ((fb & 0x40) != 0) 'ECE',
      if ((fb & 0x80) != 0) 'CWR',
    ].join(' ');
    n.add('Source port', detail: '$sport${_portName(sport)}', offset: off, length: 2);
    n.add('Destination port', detail: '$dport${_portName(dport)}', offset: off + 2, length: 2);
    n.add('Sequence', detail: '${_u32(b, off + 4)}', offset: off + 4, length: 4);
    n.add('Acknowledgement', detail: '${_u32(b, off + 8)}', offset: off + 8, length: 4);
    n.add('Data offset', detail: '$dataOff bytes', offset: off + 12, length: 1);
    n.add('Flags', detail: flags.isEmpty ? '(none)' : flags, offset: off + 13, length: 1);
    n.add('Window', detail: '${_u16(b, off + 14)}', offset: off + 14, length: 2);
    n.add('Checksum', detail: '0x${_u16(b, off + 16).toRadixString(16).padLeft(4, '0')}', offset: off + 16, length: 2);
    final payOff = off + dataOff;
    if (payOff < end) {
      n.add('Payload', detail: '${end - payOff} bytes', offset: payOff, length: end - payOff);
      _appLayer(n, b, payOff, end, sport, dport);
    }
    return n;
  }

  static DissectNode _udp(List<int> b, int off, int end, int? sport0, int? dport0) {
    final n = DissectNode('User Datagram Protocol', offset: off, length: end - off);
    if (end - off < 8) {
      n.detail = 'Truncated (need 8 bytes).';
      return n;
    }
    final sport = _u16(b, off);
    final dport = _u16(b, off + 2);
    final len = _u16(b, off + 4);
    n.add('Source port', detail: '$sport${_portName(sport)}', offset: off, length: 2);
    n.add('Destination port', detail: '$dport${_portName(dport)}', offset: off + 2, length: 2);
    n.add('Length', detail: '$len bytes', offset: off + 4, length: 2);
    n.add('Checksum', detail: '0x${_u16(b, off + 6).toRadixString(16).padLeft(4, '0')}', offset: off + 6, length: 2);
    final payOff = off + 8;
    final payEnd = (off + len <= end && len >= 8) ? off + len : end;
    if (payOff < payEnd) {
      if (sport == 53 || dport == 53 || sport == 5353 || dport == 5353) {
        n.children.add(_dns(b, payOff, payEnd));
      } else {
        n.add('Payload', detail: '${payEnd - payOff} bytes', offset: payOff, length: payEnd - payOff);
      }
    }
    return n;
  }

  static DissectNode _icmp(List<int> b, int off, int end, bool v6) {
    final n = DissectNode(v6 ? 'ICMPv6' : 'ICMP', offset: off, length: end - off);
    if (end - off < 4) {
      n.detail = 'Truncated.';
      return n;
    }
    n.add('Type', detail: '${b[off]}', offset: off, length: 1);
    n.add('Code', detail: '${b[off + 1]}', offset: off + 1, length: 1);
    n.add('Checksum', detail: '0x${_u16(b, off + 2).toRadixString(16).padLeft(4, '0')}', offset: off + 2, length: 2);
    return n;
  }

  static void _appLayer(DissectNode parent, List<int> b, int off, int end, int sport, int dport) {
    if (off >= end) return;
    final first = b[off];
    if (first >= 20 && first <= 24 && off + 2 < end && b[off + 1] == 3) {
      parent.children.addAll(_tlsRecords(b, off, end));
      return;
    }
    if (sport == 53 || dport == 53) {
      parent.children.add(_dns(b, off, end));
      return;
    }
    final slice = b.sublist(off, end < b.length ? end : b.length);
    if (_looksHttp(slice)) {
      parent.children.add(_http(b, off, end));
    }
  }

  // ---- DNS -----------------------------------------------------------------

  static DissectNode _dns(List<int> b, int off, int end) {
    final n = DissectNode('Domain Name System', offset: off, length: end - off);
    if (end - off < 12) {
      n.detail = 'Truncated (need 12-byte header).';
      return n;
    }
    final id = _u16(b, off);
    final f1 = b[off + 2];
    final f2 = b[off + 3];
    final qr = (f1 & 0x80) != 0;
    final opcode = (f1 >> 3) & 0x0f;
    final rcode = f2 & 0x0f;
    final qd = _u16(b, off + 4);
    final an = _u16(b, off + 6);
    final ns = _u16(b, off + 8);
    final ar = _u16(b, off + 10);
    n.add('Transaction ID', detail: '0x${id.toRadixString(16).padLeft(4, '0')}', offset: off, length: 2);
    n.add('Flags',
        detail: '${qr ? 'response' : 'query'} · opcode $opcode'
            '${(f1 & 0x04) != 0 ? ' · AA' : ''}${(f1 & 0x02) != 0 ? ' · TC' : ''}'
            '${(f1 & 0x01) != 0 ? ' · RD' : ''}${(f2 & 0x80) != 0 ? ' · RA' : ''} · rcode $rcode (${_rcode(rcode)})',
        offset: off + 2, length: 2);
    n.add('Questions', detail: '$qd', offset: off + 4, length: 2);
    n.add('Answer RRs', detail: '$an', offset: off + 6, length: 2);
    n.add('Authority RRs', detail: '$ns', offset: off + 8, length: 2);
    n.add('Additional RRs', detail: '$ar', offset: off + 10, length: 2);
    var p = off + 12;
    for (var i = 0; i < qd && p < end; i++) {
      final start = p;
      final (name, np) = _dnsName(b, p, off, end);
      p = np;
      if (p + 4 > end) break;
      final type = _u16(b, p);
      p += 4;
      n.add('Query: $name', detail: _dnsType(type), offset: start, length: p - start);
    }
    for (var i = 0; i < an + ns + ar && p < end; i++) {
      final start = p;
      final (name, np) = _dnsName(b, p, off, end);
      p = np;
      if (p + 10 > end) break;
      final type = _u16(b, p);
      final ttl = _u32(b, p + 4);
      final rdlen = _u16(b, p + 8);
      p += 10;
      final rdStart = p;
      final rdEnd = (p + rdlen <= end) ? p + rdlen : end;
      final rdata = _dnsRdata(b, type, rdStart, rdEnd, off, end);
      p = rdEnd;
      n.add('RR: $name', detail: '${_dnsType(type)} · ttl $ttl · $rdata', offset: start, length: p - start);
    }
    return n;
  }

  static String _dnsRdata(List<int> b, int type, int off, int end, int msgStart, int msgEnd) {
    switch (type) {
      case 1: // A
        return end - off >= 4 ? _ipv4Str(b, off) : '(short)';
      case 28: // AAAA
        return end - off >= 16 ? _ipv6Str(b, off) : '(short)';
      case 2: // NS
      case 5: // CNAME
      case 12: // PTR
        return _dnsName(b, off, msgStart, msgEnd).$1;
      case 15: // MX
        if (end - off < 3) return '(short)';
        return 'pref ${_u16(b, off)} ${_dnsName(b, off + 2, msgStart, msgEnd).$1}';
      case 16: // TXT
        final parts = <String>[];
        var p = off;
        while (p < end) {
          final l = b[p];
          p++;
          if (p + l > end) break;
          parts.add(latin1.decode(b.sublist(p, p + l)));
          p += l;
        }
        return '"${parts.join('')}"';
      default:
        return _hex(b, off, end - off, max: 16);
    }
  }

  /// Parse a DNS name with compression pointers. Returns (name, nextOffset).
  static (String, int) _dnsName(List<int> b, int off, int msgStart, int msgEnd) {
    final labels = <String>[];
    var p = off;
    var jumped = false;
    var next = off;
    var guard = 0;
    while (p < msgEnd && guard++ < 128) {
      final len = b[p];
      if (len == 0) {
        p++;
        if (!jumped) next = p;
        break;
      }
      if ((len & 0xc0) == 0xc0) {
        if (p + 1 >= msgEnd) break;
        final ptr = ((len & 0x3f) << 8) | b[p + 1];
        if (!jumped) next = p + 2;
        jumped = true;
        p = msgStart + ptr;
        continue;
      }
      if (p + 1 + len > msgEnd) break;
      labels.add(latin1.decode(b.sublist(p + 1, p + 1 + len)));
      p += 1 + len;
    }
    if (!jumped) next = p;
    return (labels.isEmpty ? '<root>' : labels.join('.'), next);
  }

  // ---- TLS ------------------------------------------------------------------

  static List<DissectNode> _tlsRecords(List<int> b, int off, int end) {
    final out = <DissectNode>[];
    var p = off;
    var guard = 0;
    while (p + 5 <= end && guard++ < 64) {
      final ct = b[p];
      final ver = _u16(b, p + 1);
      final len = _u16(b, p + 3);
      final recEnd = (p + 5 + len <= end) ? p + 5 + len : end;
      final n = DissectNode('TLS record · ${_tlsContent(ct)}', offset: p, length: recEnd - p);
      n.add('Content type', detail: '$ct (${_tlsContent(ct)})', offset: p, length: 1);
      n.add('Version', detail: _tlsVer(ver), offset: p + 1, length: 2);
      n.add('Length', detail: '$len bytes', offset: p + 3, length: 2);
      if (ct == 22) {
        _tlsHandshake(n, b, p + 5, recEnd);
      } else if (ct == 23) {
        n.add('Encrypted application data', detail: '$len bytes — opaque, cannot be decrypted here', offset: p + 5, length: recEnd - p - 5);
      } else if (ct == 21 && recEnd - (p + 5) >= 2) {
        n.add('Alert', detail: 'level ${b[p + 5]}, description ${b[p + 6]}', offset: p + 5, length: 2);
      }
      out.add(n);
      if (recEnd <= p) break;
      p = recEnd;
    }
    if (out.isEmpty) out.add(DissectNode('TLS', detail: 'No complete record found.'));
    return out;
  }

  static void _tlsHandshake(DissectNode parent, List<int> b, int off, int end) {
    if (off >= end) return;
    final type = b[off];
    final hsName = switch (type) {
      1 => 'ClientHello',
      2 => 'ServerHello',
      11 => 'Certificate',
      12 => 'ServerKeyExchange',
      14 => 'ServerHelloDone',
      16 => 'ClientKeyExchange',
      4 => 'NewSessionTicket',
      _ => 'Handshake type $type',
    };
    final hs = parent.add('Handshake · $hsName', offset: off, length: end - off);
    if (type == 1) {
      _clientHello(hs, b, off, end);
    } else if (type == 2) {
      _serverHello(hs, b, off, end);
    }
  }

  static void _clientHello(DissectNode hs, List<int> b, int off, int end) {
    // 1 type + 3 length + 2 version + 32 random + 1 sidLen ...
    var p = off + 4;
    if (p + 2 > end) return;
    final ver = _u16(b, p);
    hs.add('Client version', detail: _tlsVer(ver), offset: p, length: 2);
    p += 2 + 32; // skip random
    if (p >= end) return;
    final sidLen = b[p];
    p += 1 + sidLen;
    if (p + 2 > end) return;
    final csLen = _u16(b, p);
    p += 2;
    final suites = <int>[];
    for (var i = 0; i + 1 < csLen && p + 1 < end; i += 2) {
      suites.add(_u16(b, p));
      p += 2;
    }
    hs.add('Cipher suites', detail: '${suites.length}: ${suites.map((s) => '0x${s.toRadixString(16).padLeft(4, '0')}').take(12).join(' ')}${suites.length > 12 ? ' …' : ''}',
        offset: off, length: 0);
    if (p >= end) return;
    final compLen = b[p];
    p += 1 + compLen;
    // Extensions
    final exts = <int>[];
    String? sni;
    String? alpn;
    final curves = <int>[];
    if (p + 2 <= end) {
      final extTotal = _u16(b, p);
      p += 2;
      final extEnd = (p + extTotal <= end) ? p + extTotal : end;
      while (p + 4 <= extEnd) {
        final etype = _u16(b, p);
        final elen = _u16(b, p + 2);
        final ebody = p + 4;
        final ebodyEnd = (ebody + elen <= extEnd) ? ebody + elen : extEnd;
        exts.add(etype);
        if (etype == 0 && ebodyEnd - ebody >= 5) {
          // server_name: list(2) + type(1) + len(2) + host
          final nameLen = _u16(b, ebody + 3);
          final s = ebody + 5;
          if (s + nameLen <= ebodyEnd) sni = latin1.decode(b.sublist(s, s + nameLen));
        } else if (etype == 16) {
          // ALPN: list(2) then len(1)+proto entries
          final names = <String>[];
          var q = ebody + 2;
          while (q < ebodyEnd) {
            final l = b[q];
            q++;
            if (q + l > ebodyEnd) break;
            names.add(latin1.decode(b.sublist(q, q + l)));
            q += l;
          }
          alpn = names.join(', ');
        } else if (etype == 10) {
          // supported_groups
          var q = ebody + 2;
          while (q + 1 < ebodyEnd) {
            curves.add(_u16(b, q));
            q += 2;
          }
        }
        p = ebodyEnd;
      }
    }
    if (sni != null) hs.add('Server Name (SNI)', detail: sni, offset: off, length: 0);
    if (alpn != null) hs.add('ALPN', detail: alpn, offset: off, length: 0);
    if (exts.isNotEmpty) {
      hs.add('Extensions', detail: exts.map((e) => '$e').join(', '), offset: off, length: 0);
    }
    hs.add('JA3', detail: _ja3(ver, suites, exts, curves), offset: off, length: 0);
  }

  static void _serverHello(DissectNode hs, List<int> b, int off, int end) {
    var p = off + 4;
    if (p + 2 > end) return;
    final ver = _u16(b, p);
    hs.add('Server version', detail: _tlsVer(ver), offset: p, length: 2);
    p += 2 + 32;
    if (p >= end) return;
    final sidLen = b[p];
    p += 1 + sidLen;
    if (p + 2 > end) return;
    final suite = _u16(b, p);
    hs.add('Chosen cipher suite', detail: '0x${suite.toRadixString(16).padLeft(4, '0')}', offset: p, length: 2);
  }

  /// JA3: md5 of "version,ciphers,extensions,curves,pointformats" with the
  /// GREASE values stripped — the standard TLS-client fingerprint.
  static String _ja3(int ver, List<int> suites, List<int> exts, List<int> curves) {
    bool grease(int v) => (v & 0x0f0f) == 0x0a0a;
    final s = [
      '$ver',
      suites.where((v) => !grease(v)).join('-'),
      exts.where((v) => !grease(v)).join('-'),
      curves.where((v) => !grease(v)).join('-'),
      '',
    ].join(',');
    final digest = md5.convert(latin1.encode(s)).toString();
    return '$digest  ($s)';
  }

  // ---- HTTP -----------------------------------------------------------------

  static DissectNode _http(List<int> b, int off, int end) {
    final text = latin1.decode(b.sublist(off, end < b.length ? end : b.length));
    final n = DissectNode('Hypertext Transfer Protocol', offset: off, length: end - off);
    final headerEnd = text.indexOf('\r\n\r\n');
    final head = headerEnd >= 0 ? text.substring(0, headerEnd) : text;
    final lines = head.split('\r\n');
    if (lines.isEmpty) return n;
    n.add(lines.first.startsWith('HTTP/') ? 'Status line' : 'Request line', detail: lines.first, offset: off, length: lines.first.length);
    for (final line in lines.skip(1)) {
      if (line.isEmpty) continue;
      final i = line.indexOf(':');
      if (i > 0) {
        n.add(line.substring(0, i).trim(), detail: line.substring(i + 1).trim());
      }
    }
    if (headerEnd >= 0 && headerEnd + 4 < text.length) {
      final body = text.substring(headerEnd + 4);
      n.add('Body', detail: '${body.length} bytes');
    }
    return n;
  }

  // ---- byte helpers ---------------------------------------------------------

  static int _u16(List<int> b, int i) => (b[i] << 8) | b[i + 1];
  static int _u32(List<int> b, int i) => (b[i] << 24) | (b[i + 1] << 16) | (b[i + 2] << 8) | b[i + 3];

  static String _ipv4Str(List<int> b, int i) => '${b[i]}.${b[i + 1]}.${b[i + 2]}.${b[i + 3]}';

  static String _ipv6Str(List<int> b, int i) {
    final parts = <String>[];
    for (var k = 0; k < 16; k += 2) {
      parts.add(_u16(b, i + k).toRadixString(16));
    }
    return parts.join(':');
  }

  static String _mac(List<int> b, int i) =>
      [for (var k = 0; k < 6; k++) b[i + k].toRadixString(16).padLeft(2, '0')].join(':');

  static String _hex(List<int> b, int off, int len, {int max = 32}) {
    final n = len < max ? len : max;
    final s = [for (var k = 0; k < n && off + k < b.length; k++) b[off + k].toRadixString(16).padLeft(2, '0')].join(' ');
    return len > max ? '$s …' : s;
  }

  static String _etherName(int et) => switch (et) {
        0x0800 => 'IPv4',
        0x86dd => 'IPv6',
        0x0806 => 'ARP',
        0x8100 => 'VLAN',
        _ => 'unknown',
      };

  static String _ipProto(int p) => switch (p) {
        1 => 'ICMP',
        2 => 'IGMP',
        6 => 'TCP',
        17 => 'UDP',
        41 => 'IPv6',
        47 => 'GRE',
        50 => 'ESP',
        51 => 'AH',
        58 => 'ICMPv6',
        132 => 'SCTP',
        _ => 'proto $p',
      };

  static String _portName(int p) => switch (p) {
        20 || 21 => ' (FTP)',
        22 => ' (SSH)',
        23 => ' (Telnet)',
        25 => ' (SMTP)',
        53 => ' (DNS)',
        80 => ' (HTTP)',
        110 => ' (POP3)',
        143 => ' (IMAP)',
        443 => ' (HTTPS)',
        445 => ' (SMB)',
        3306 => ' (MySQL)',
        3389 => ' (RDP)',
        5353 => ' (mDNS)',
        8080 => ' (HTTP-alt)',
        _ => '',
      };

  static String _tlsContent(int ct) => switch (ct) {
        20 => 'ChangeCipherSpec',
        21 => 'Alert',
        22 => 'Handshake',
        23 => 'Application Data',
        24 => 'Heartbeat',
        _ => 'type $ct',
      };

  static String _tlsVer(int v) => switch (v) {
        0x0300 => 'SSL 3.0',
        0x0301 => 'TLS 1.0',
        0x0302 => 'TLS 1.1',
        0x0303 => 'TLS 1.2',
        0x0304 => 'TLS 1.3',
        _ => '0x${v.toRadixString(16).padLeft(4, '0')}',
      };

  static String _dnsType(int t) => switch (t) {
        1 => 'A',
        2 => 'NS',
        5 => 'CNAME',
        6 => 'SOA',
        12 => 'PTR',
        15 => 'MX',
        16 => 'TXT',
        28 => 'AAAA',
        33 => 'SRV',
        41 => 'OPT',
        257 => 'CAA',
        _ => 'type $t',
      };

  static String _rcode(int r) => switch (r) {
        0 => 'NOERROR',
        1 => 'FORMERR',
        2 => 'SERVFAIL',
        3 => 'NXDOMAIN',
        5 => 'REFUSED',
        _ => '$r',
      };
}
