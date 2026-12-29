// Trudido - A privacy-focused todo and notes app
// Copyright (C) 2026 Dominik Müller
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

/// Clock protocol v5 transport client (spec §4, §5, §8.2, §9, §10).
///
/// REST via package:http (Bearer hex64 on every request, §4) and the
/// /ws radar via web_socket_channel's IO channel (Authorization header on
/// the upgrade; the sub-protocol hack of §4a is browser-only and NOT used
/// here). Binary WS frames per §10 with AAD "ws"||kind||u32be(ts), a 120 s
/// replay window, jittered 300±60 s pings and 30->600 s reconnect backoff.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:web_socket_channel/io.dart';

import 'crypto.dart';

/// Error mapping for the wire (spec §5). The unauthenticated 404 (silent
/// drop, empty body) is deliberately distinguishable from the
/// authenticated 404 {"error":"not_found"}.
class V5Exception implements Exception {
  final String message;

  /// Silent-drop 404: missing/unknown/disabled bearer (spec §4).
  final bool authRejected;

  /// 400 {"error":"stale_epoch"} (spec §9): caller must refetch /config.
  final bool staleEpoch;

  /// 429 {"error":"rate"} with Retry-After (spec §16): the client paces
  /// retries internally (see [V5Client]); seeing this exception means the
  /// per-session retry budget was already exhausted.
  final bool rateLimited;

  const V5Exception(
    this.message, {
    this.authRejected = false,
    this.staleEpoch = false,
    this.rateLimited = false,
  });

  @override
  String toString() => 'V5Exception: $message';
}

/// GET /config response (spec §8.2), shape-validated per §9a R4.
class V5Config {
  final String kdf;
  final Map<String, dynamic> kdfParams;
  final List<int> salt; // 16 bytes
  final List<int> wrapped; // 60 bytes
  final int ep;
  final int ver;

  const V5Config({
    required this.kdf,
    required this.kdfParams,
    required this.salt,
    required this.wrapped,
    required this.ep,
    required this.ver,
  });
}

/// GET /rows manifest entry (spec §9).
class V5ManifestEntry {
  final String id;
  final int ver;
  final int ep;
  const V5ManifestEntry({required this.id, required this.ver, required this.ep});
}

/// Full row envelope (spec §6).
class V5Envelope {
  final String id;
  final int ver;
  final int ep;
  final List<int> nonce; // 12 bytes
  final List<int> ct; // ciphertext incl. trailing 16B tag

  const V5Envelope({
    required this.id,
    required this.ver,
    required this.ep,
    required this.nonce,
    required this.ct,
  });
}

/// Result of PUT /rows/{id} (spec §9): exactly one branch.
class V5PutResult {
  /// true: our envelope was stored (ver > maxver).
  /// false: silent rebase — the server returned the current state in
  /// [envelope] (live) or [deletedVer] (row absent, value = maxver floor).
  final bool accepted;
  final V5Envelope? envelope;
  final int? deletedVer;

  const V5PutResult.accepted(this.envelope)
    : accepted = true,
      deletedVer = null;

  const V5PutResult.rebaseLive(this.envelope)
    : accepted = false,
      deletedVer = null;

  const V5PutResult.rebaseDeleted(this.deletedVer)
    : accepted = false,
      envelope = null;
}

/// /ws frame kinds (spec §10): 0x01 status (presence/state change),
/// 0x02 event (ring/silenced/snoozed).
const int kWsKindStatus = 0x01;
const int kWsKindEvent = 0x02;

/// REST client for the clock server (spec §8.2, §9).
class V5Client {
  final Uri baseUri;
  final String bearerHex;
  final http.Client _http;
  final Duration _requestTimeout;
  final int _max429Retries;
  final Duration _retry429Budget;
  final Future<void> Function(Duration) _sleep;

  V5Client({
    required Uri baseUri,
    required this.bearerHex,
    http.Client? httpClient,
    Duration requestTimeout = const Duration(seconds: 20),
    int max429Retries = 5,
    Duration retry429Budget = const Duration(seconds: 30),
    Future<void> Function(Duration delay)? sleep,
  }) : baseUri = baseUri,
       _http = httpClient ?? http.Client(),
       _requestTimeout = requestTimeout,
       _max429Retries = max429Retries,
       _retry429Budget = retry429Budget,
       _sleep = sleep ?? Future.delayed;

  Map<String, String> get _headers => {
    'Authorization': 'Bearer $bearerHex',
    'Accept': 'application/json',
  };

  /// Sends one request applying the §5/§16 paced-retry policy for 429:
  /// read Retry-After (default 1 s), PAUSE the session for that delay
  /// (this await — the caller never sees the intermediate 429), then
  /// re-send the same request. The budget is bounded per client, i.e. per
  /// sync session (5 retries / 30 s total by default, whichever hits
  /// first); once exhausted the 429 surfaces as a rateLimited
  /// [V5Exception] for the engine to report as a session status.
  Future<http.Response> _send(Future<http.Response> Function() run) async {
    var retries = 0;
    var waitedMs = 0;
    while (true) {
      final resp = await run().timeout(_requestTimeout);
      if (resp.statusCode != 429) return resp;
      final remainingMs = _retry429Budget.inMilliseconds - waitedMs;
      if (retries >= _max429Retries || remainingMs <= 0) {
        throw const V5Exception(
          'rate limited: paced-retry budget exhausted',
          rateLimited: true,
        );
      }
      var delayMs = _retryAfterMs(resp);
      if (delayMs > remainingMs) delayMs = remainingMs; // stay in budget
      waitedMs += delayMs;
      retries++;
      await _sleep(Duration(milliseconds: delayMs));
    }
  }

  /// Retry-After (§16) in ms — seconds form only, default 1 s. HTTP-date
  /// or garbage values fall back to the default (a conservative pace).
  int _retryAfterMs(http.Response resp) {
    String? raw;
    resp.headers.forEach((k, v) {
      if (k.toLowerCase() == 'retry-after') raw = v;
    });
    final seconds = raw == null ? null : int.tryParse(raw!.trim());
    if (seconds != null && seconds >= 0) return seconds * 1000;
    return 1000;
  }

  Future<Map<String, dynamic>> _getJson(Uri uri) async {
    final resp = await _send(() => _http.get(uri, headers: _headers));
    return _decode(resp);
  }

  /// Decodes a response applying the §5 error policy.
  Map<String, dynamic> _decode(http.Response resp) {
    switch (resp.statusCode) {
      case 200:
        final body = resp.body.trim();
        if (body.isEmpty) return const {};
        final dynamic decoded = jsonDecode(body);
        if (decoded is Map<String, dynamic>) return decoded;
        throw const V5Exception('expected a JSON object');
      case 400:
        final msg = _errorField(resp);
        if (msg == 'stale_epoch') {
          throw const V5Exception('stale_epoch', staleEpoch: true);
        }
        throw V5Exception('bad request${msg == null ? '' : ': $msg'}');
      case 403:
        // Capability violation, empty body (spec §5).
        throw const V5Exception('forbidden (capability violation)');
      case 404:
        if (resp.body.trim().isEmpty) {
          throw const V5Exception(
            'unauthenticated (silent drop)',
            authRejected: true,
          );
        }
        throw const V5Exception('not_found');
      case 429:
        throw const V5Exception('rate limited', rateLimited: true);
      default:
        throw V5Exception('unexpected status ${resp.statusCode}');
    }
  }

  String? _errorField(http.Response resp) {
    try {
      final dynamic decoded = jsonDecode(resp.body);
      if (decoded is Map<String, dynamic> && decoded['error'] is String) {
        return decoded['error'] as String;
      }
    } catch (_) {
      // Not JSON or no "error" string: fall through.
    }
    return null;
  }

  /// GET /config (spec §8.2). Clients MUST fetch this at every sync-session
  /// start; [V5Config.ep] is the write authority.
  Future<V5Config> getConfig() async {
    final json = await _getJson(baseUri.resolve('config'));
    final ep = json['ep'];
    final ver = json['ver'];
    if (ep is! int || ep < 1) {
      throw const V5Exception('config: invalid ep (must be u32 >= 1)');
    }
    if (ver is! int) {
      throw const V5Exception('config: invalid ver');
    }
    final kdf = json['kdf'];
    if (kdf is! String) {
      throw const V5Exception('config: invalid kdf');
    }
    final params = json['kdf_params'];
    if (params is! Map<String, dynamic>) {
      throw const V5Exception('config: invalid kdf_params');
    }
    return V5Config(
      kdf: kdf,
      kdfParams: params,
      salt: _hexBytes(json['salt'], 16, 'config salt'),
      wrapped: _b64Bytes(json['wrapped'], 60, 'config wrapped'),
      ep: ep,
      ver: ver,
    );
  }

  /// GET /rows — the manifest, which is the live set (spec §9, §9a R2).
  Future<List<V5ManifestEntry>> getRowsManifest() async {
    final json = await _getJson(baseUri.resolve('rows'));
    final rows = json['rows'];
    if (rows is! List) {
      throw const V5Exception('manifest: expected {"rows":[...]}');
    }
    return rows.map((dynamic e) {
      if (e is! Map<String, dynamic>) {
        throw const V5Exception('manifest: bad entry');
      }
      return V5ManifestEntry(
        id: e['id'] as String,
        ver: e['ver'] as int,
        ep: e['ep'] as int,
      );
    }).toList();
  }

  /// GET /rows/{id} (spec §9). Returns null on authenticated 404.
  Future<V5Envelope?> getRow(String id) async {
    try {
      final json = await _getJson(
        baseUri.resolve('rows/${Uri.encodeComponent(id)}'),
      );
      return V5Envelope(
        id: json['id'] as String,
        ver: json['ver'] as int,
        ep: json['ep'] as int,
        nonce: _b64Bytes(json['nonce'], 12, 'row nonce'),
        ct: _b64Bytes(json['ct'], -1, 'row ct'),
      );
    } on V5Exception catch (e) {
      if (e.message == 'not_found') return null;
      rethrow;
    }
  }

  /// PUT /rows/{id} (spec §9, AUTH_UI only). The returned [V5PutResult]
  /// distinguishes accept from the silent rebase (live vs deleted).
  Future<V5PutResult> putRow(V5Envelope envelope) async {
    final uri = baseUri.resolve(
      'rows/${Uri.encodeComponent(envelope.id)}',
    );
    final resp = await _send(
      () => _http.put(
        uri,
        headers: {..._headers, 'Content-Type': 'application/json'},
        body: jsonEncode({
          'ver': envelope.ver,
          'ep': envelope.ep,
          'nonce': base64Encode(envelope.nonce),
          'ct': base64Encode(envelope.ct),
        }),
      ),
    );
    final json = _decode(resp);
    if (!json.containsKey('ct')) {
      // 200 + {"id":..., "ver":maxver, "deleted":true} (rebase, row absent).
      return V5PutResult.rebaseDeleted(json['ver'] as int);
    }
    final stored = V5Envelope(
      id: json['id'] as String,
      ver: json['ver'] as int,
      ep: json['ep'] as int,
      nonce: _b64Bytes(json['nonce'], 12, 'row nonce'),
      ct: _b64Bytes(json['ct'], -1, 'row ct'),
    );
    if (stored.ver == envelope.ver &&
        stored.ct.length == envelope.ct.length) {
      // The server echoes our own envelope on accept.
      return V5PutResult.accepted(stored);
    }
    return V5PutResult.rebaseLive(stored);
  }

  /// DELETE /rows/{id}?ver=N (spec §9, ver REQUIRED — writer's last-seen).
  /// Idempotent; on ver mismatch the current envelope is returned for a
  /// re-read/re-decide/re-delete cycle.
  Future<V5Envelope?> deleteRow(String id, int ver) async {
    final uri = baseUri
        .resolve('rows/${Uri.encodeComponent(id)}')
        .replace(queryParameters: {'ver': '$ver'});
    final resp = await _send(() => _http.delete(uri, headers: _headers));
    final json = _decode(resp);
    if (json.isEmpty || !json.containsKey('ct')) return null;
    return V5Envelope(
      id: json['id'] as String,
      ver: json['ver'] as int,
      ep: json['ep'] as int,
      nonce: _b64Bytes(json['nonce'], 12, 'row nonce'),
      ct: _b64Bytes(json['ct'], -1, 'row ct'),
    );
  }

  void close() => _http.close();
}

/// The /ws radar (spec §10). WS is a nudge, never a source of truth; the
/// engine keeps rows authoritative and only uses a frame as a "sync now"
/// hint. Auth is the Authorization header on the upgrade (§4) — Flutter is
/// not a browser, the §4a sub-protocol hack is not needed.
class V5Radar {
  final Uri wsUri;
  final String bearerHex;
  final Uint8List kC2u;
  final ClockRadarCodec _codec;

  IOWebSocketChannel? _channel;
  StreamSubscription? _sub;
  Timer? _pingTimer;
  bool _stopped = false;
  Duration _backoff = const Duration(seconds: 30);
  Timer? _reconnectTimer;

  /// Invoked when an authenticated event/status frame arrives (the "nudge").
  final void Function(int kind, Map<String, dynamic> payload)? onFrame;

  /// Invoked on every (re)connect; useful to trigger a full sync.
  final void Function()? onConnected;

  V5Radar({
    required Uri baseUri,
    required this.bearerHex,
    required this.kC2u,
    this.onFrame,
    this.onConnected,
  }) : wsUri = baseUri.replace(
         scheme: baseUri.scheme == 'https' ? 'wss' : 'ws',
         path: baseUri.path.isEmpty ? '/ws' : '${baseUri.path}/ws',
       ),
        _codec = ClockRadarCodec(kC2u: kC2u);

  /// Starts the connect/ping/reconnect loop. Reconnect backoff grows
  /// 30 s -> 600 s (spec §10) and resets on a successful connection.
  Future<void> start() async {
    _stopped = false;
    _connect();
  }

  void stop() {
    _stopped = true;
    _reconnectTimer?.cancel();
    _pingTimer?.cancel();
    _sub?.cancel();
    _channel?.sink.close();
    _channel = null;
  }

  void _connect() {
    if (_stopped) return;
    final channel = IOWebSocketChannel.connect(wsUri, headers: {
      'Authorization': 'Bearer $bearerHex',
    });
    channel.ready.then((_) {
      if (_stopped) {
        channel.sink.close();
        return;
      }
      _channel = channel;
      _backoff = const Duration(seconds: 30);
      onConnected?.call();
      _schedulePing();
      _sub = channel.stream.listen(
        (data) => _handleFrame(data),
        onDone: () => _reconnect(),
        onError: (_) => _reconnect(),
        cancelOnError: true,
      );
    }).catchError((_) => _reconnect());
  }

  Future<void> _handleFrame(dynamic data) async {
    if (data is! List<int>) return;
    try {
      final frame = await _codec.open(data);
      final payload = jsonDecode(utf8.decode(frame.payload));
      if (payload is Map<String, dynamic>) {
        onFrame?.call(frame.kind, payload);
      }
    } on ClockCryptoException {
      // Unauthenticated/stale frame: drop silently (spec §10 replay rules).
    } on FormatException {
      // Non-JSON payload: ignore.
    }
  }

  /// Sends a status frame (kind 0x01, §10). Advisory, both directions.
  Future<void> sendStatus(Map<String, dynamic> status) async {
    final channel = _channel;
    if (channel == null) return;
    final frame = await _codec.build(
      kWsKindStatus,
      utf8.encode(jsonEncode(status)),
    );
    channel.sink.add(frame);
  }

  /// Jittered keepalive: every 300 s ± 60 s (spec §10 WS_PING_INTERVAL).
  /// We send an authenticated status frame (§10 allows optional/null
  /// fields); the server closes idle connections after 600 s otherwise.
  void _schedulePing() {
    _pingTimer?.cancel();
    final jitter = _rng.nextInt(121) - 60; // -60..+60 s
    final interval = Duration(seconds: 300 + jitter);
    _pingTimer = Timer(interval, () async {
      await sendStatus({'src': 'ui'});
      _schedulePing();
    });
  }

  void _reconnect() {
    _pingTimer?.cancel();
    _sub?.cancel();
    _channel = null;
    if (_stopped) return;
    final jitterMs = _rng.nextInt(5000);
    _reconnectTimer?.cancel();
    _reconnectTimer = Timer(_backoff + Duration(milliseconds: jitterMs), () {
      _backoff = Duration(
        seconds: math.min(600, _backoff.inSeconds * 2),
      );
      _connect();
    });
  }

  static final math.Random _rng = math.Random.secure();
}

/// Extracts the clock event name ('ring'/'silenced'/'snoozed'/…) from an
/// authenticated radar frame (§10 kind 0x02). Status frames (presence or
/// state change) and unrecognized payload shapes return null — the caller
/// then treats the frame purely as a "sync now" nudge. Tolerant by
/// design: the radar is never a source of truth, so unknown shapes must
/// not break the nudge path.
String? clockEventFromFrame(int kind, Map<String, dynamic> payload) {
  if (kind != kWsKindEvent) return null;
  for (final key in const ['type', 'ev', 'event']) {
    final value = payload[key];
    if (value is String && value.isNotEmpty) return value;
  }
  return null;
}

/// Frame codec shared by radar instances (§10 layout, §6 keys).
class ClockRadarCodec {
  final Uint8List kC2u;
  const ClockRadarCodec({required this.kC2u});

  Future<List<int>> build(int kind, List<int> payloadJsonBytes) {
    final ts = DateTime.now().toUtc().millisecondsSinceEpoch ~/ 1000;
    return buildWsFrame(
      kC2u: kC2u,
      kind: kind,
      ts: ts,
      payload: payloadJsonBytes,
    );
  }

  Future<({int kind, int ts, List<int> payload})> open(List<int> frame) {
    final nowTs = DateTime.now().toUtc().millisecondsSinceEpoch ~/ 1000;
    return openWsFrame(kC2u: kC2u, frame: frame, nowTs: nowTs);
  }
}

List<int> _hexBytes(dynamic hex, int expectedLen, String what) {
  if (hex is! String ||
      !RegExp('^[0-9a-f]{${expectedLen * 2}}\$').hasMatch(hex)) {
    throw V5Exception('$what: expected $expectedLen-byte hex');
  }
  final out = <int>[];
  for (var i = 0; i < hex.length; i += 2) {
    out.add(int.parse(hex.substring(i, i + 2), radix: 16));
  }
  return out;
}

List<int> _b64Bytes(dynamic b64, int expectedLen, String what) {
  if (b64 is! String) {
    throw V5Exception('$what: expected base64');
  }
  final bytes = base64Decode(b64);
  if (expectedLen >= 0 && bytes.length != expectedLen) {
    throw V5Exception('$what: expected $expectedLen bytes');
  }
  return bytes;
}
