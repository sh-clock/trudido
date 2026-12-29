// Tests for the clock v5 sync layer (crypto, wire client, todo mapping).
// Pure Dart: no plugins, no network (HTTP via MockClient).

import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:trudido/models/todo.dart';
import 'package:trudido/sync/crypto.dart';
import 'package:trudido/sync/sync_service.dart';
import 'package:trudido/sync/todo_sync.dart';
import 'package:trudido/sync/v5_client.dart';

void main() {
  group('spec §6 row AAD layout', () {
    test('u8(len(id)) || id || u32be(ver) || u32be(ep)', () {
      final aad = rowAad('todo:abc', 1, 2);
      expect(aad.length, 1 + 8 + 4 + 4);
      expect(aad[0], 8); // len('todo:abc')
      expect(utf8.decode(aad.sublist(1, 9)), 'todo:abc');
      expect(aad.sublist(9, 13), [0, 0, 0, 1]); // ver
      expect(aad.sublist(13, 17), [0, 0, 0, 2]); // ep
    });
  });

  group('spec §10 ws frame AAD', () {
    test('ASCII("ws") || u8(kind) || u32be(ts)', () {
      final aad = wsFrameAad(0x02, 0x11223344);
      expect(aad.length, 7);
      expect(utf8.decode(aad.sublist(0, 2)), 'ws');
      expect(aad[2], 0x02);
      expect(aad.sublist(3, 7), [0x11, 0x22, 0x33, 0x44]);
    });
  });

  group('row seal/open round trip', () {
    final kData = Uint8List.fromList(List<int>.generate(32, (i) => i));

    test('round trips the payload', () async {
      const payload = '{"text":"milk","done":false,"done_at":null,"pri":1}';
      final sealed = await sealRowPayload(
        kData: kData,
        id: 'todo:abc',
        ver: 3,
        ep: 1,
        payload: utf8.encode(payload),
      );
      expect(sealed.nonce.length, 12);
      final plain = await openRowPayload(
        kData: kData,
        id: 'todo:abc',
        ver: 3,
        ep: 1,
        nonce: sealed.nonce,
        ct: sealed.ct,
      );
      expect(utf8.decode(plain), payload);
    });

    test('tampered ciphertext fails authentication', () async {
      final sealed = await sealRowPayload(
        kData: kData,
        id: 'todo:abc',
        ver: 3,
        ep: 1,
        payload: utf8.encode('{"a":1}'),
      );
      final ct = Uint8List.fromList(sealed.ct);
      ct[0] ^= 0xFF;
      expect(
        () => openRowPayload(
          kData: kData,
          id: 'todo:abc',
          ver: 3,
          ep: 1,
          nonce: sealed.nonce,
          ct: ct,
        ),
        throwsA(isA<ClockCryptoException>()),
      );
    });
  });

  group('priority mapping (spec §12 convention: 0 = highest)', () {
    test('high=0 medium=1 low=2 none=3, round trips', () {
      expect(priorityToU8('high'), 0);
      expect(priorityToU8('medium'), 1);
      expect(priorityToU8('low'), 2);
      expect(priorityToU8('none'), 3);
      expect(priorityToU8('unknown'), 3);
      for (final p in ['high', 'medium', 'low', 'none']) {
        expect(priorityFromU8(priorityToU8(p)), p);
      }
    });
  });

  group('row id mapping (spec §13)', () {
    test('uuid4 task ids map to todo:{uuid4}', () {
      const id = 'c1a0f4e8-9b3d-4c2a-8e1f-2b3c4d5e6f70';
      expect(rowIdForTask(Todo(id: id, text: 'x')), 'todo:$id');
    });

    test('non-uuid4 ids are skipped (null)', () {
      expect(rowIdForTask(Todo(id: 'legacy-1', text: 'x')), isNull);
      expect(rowIdForTask(Todo(id: 'ABC', text: 'x')), isNull);
    });
  });

  group('working set (spec §13)', () {
    final now = DateTime(2026, 12, 29, 12);

    test('open tasks in, 7-day done in, older done out, deleted out', () {
      final tasks = [
        Todo(id: 'a', text: 'open', createdAt: now.subtract(const Duration(days: 1))),
        Todo(id: 'b', text: 'recently done', isCompleted: true, completedAt: now.subtract(const Duration(days: 3))),
        Todo(id: 'c', text: 'old done', isCompleted: true, completedAt: now.subtract(const Duration(days: 8))),
        Todo(id: 'd', text: 'binned', isDeleted: true),
      ];
      final ids = selectWorkingSet(tasks, now).map((t) => t.id).toSet();
      expect(ids, {'a', 'b'});
    });

    test('caps at 64 with open tasks first', () {
      final tasks = [
        for (var i = 0; i < 70; i++)
          Todo(
            id: 'open-$i',
            text: 'open $i',
            createdAt: now.subtract(Duration(hours: i)),
          ),
      ];
      final selected = selectWorkingSet(tasks, now);
      expect(selected.length, kTodoRowCap);
      // Oldest open tasks are kept first (stable ordering).
      expect(selected.first.id, 'open-69');
    });
  });

  group('invite parse (spec §8.6)', () {
    final saltHex = '00' * 16;
    final wrappedB64 = base64Encode(List<int>.filled(60, 1));
    final authUi = 'ab' * 32;

    test('passwordless variant parses', () {
      final invite = parseClockInvite(
        jsonEncode({'v': 1, 'ep': 1, 'aes1': base64Encode(List.filled(32, 2)), 'auth_ui': authUi}),
      );
      expect(invite.isPasswordless, isTrue);
      expect(invite.ep, 1);
      expect(invite.aes1!.length, 32);
      expect(invite.authUiHex, authUi);
    });

    test('password variant parses', () {
      final invite = parseClockInvite(
        jsonEncode({
          'v': 1,
          'ep': 2,
          'kdf': 'argon2id',
          'kdf_params': {'m_kib': 65536, 't': 3, 'p': 1},
          'salt': saltHex,
          'wrapped': wrappedB64,
          'auth_ui': authUi,
        }),
      );
      expect(invite.isPasswordless, isFalse);
      expect(invite.salt!.length, 16);
      expect(invite.wrapped!.length, 60);
    });

    test('bad auth_ui rejected', () {
      expect(
        () => parseClockInvite(jsonEncode({'v': 1, 'ep': 1, 'aes1': base64Encode(List.filled(32, 2)), 'auth_ui': 'xyz'})),
        throwsA(isA<ClockCryptoException>()),
      );
    });

    test('password gate: under 40 chars rejected before KDF (§2)', () {
      final invite = ClockInvite(
        ep: 1,
        kdf: 'argon2id',
        kdfParams: const {'m_kib': 65536, 't': 3, 'p': 1},
        salt: List<int>.filled(16, 3),
        wrapped: List<int>.filled(60, 4),
        authUiHex: authUi,
      );
      expect(
        () => unlockClockKeys(invite, password: 'short'),
        throwsA(isA<ClockCryptoException>()),
      );
    });
  });

  group('V5Client error mapping (spec §5)', () {
    V5Client clientFor(http.Response response) => V5Client(
      baseUri: Uri.parse('https://clock.test'),
      bearerHex: 'ab' * 32,
      httpClient: MockClient((_) async => response),
    );

    test('empty 404 = silent drop (auth rejected)', () async {
      final client = clientFor(http.Response('', 404));
      expect(
        () => client.getConfig(),
        throwsA(
          isA<V5Exception>()
              .having((e) => e.authRejected, 'authRejected', isTrue),
        ),
      );
    });

    test('400 stale_epoch maps to staleEpoch', () async {
      final client = clientFor(
        http.Response('{"error":"stale_epoch"}', 400),
      );
      expect(
        () => client.getConfig(),
        throwsA(
          isA<V5Exception>().having((e) => e.staleEpoch, 'staleEpoch', isTrue),
        ),
      );
    });

    test('429 maps to rateLimited', () async {
      final client = clientFor(http.Response('{"error":"rate"}', 429));
      expect(
        () => client.getConfig(),
        throwsA(
          isA<V5Exception>().having((e) => e.rateLimited, 'rateLimited', isTrue),
        ),
      );
    });

    test('authenticated 404 with body = not_found', () async {
      final client = clientFor(http.Response('{"error":"not_found"}', 404));
      expect(await client.getRow('todo:x'), isNull);
    });

    test('config parses and validates shape (§9a R4)', () async {
      final client = clientFor(
        http.Response(
          jsonEncode({
            'kdf': 'argon2id',
            'kdf_params': {'m_kib': 65536, 't': 3, 'p': 1},
            'salt': '00' * 16,
            'wrapped': base64Encode(List<int>.filled(60, 1)),
            'ep': 1,
            'ver': 2,
          }),
          200,
        ),
      );
      final config = await client.getConfig();
      expect(config.ep, 1);
      expect(config.ver, 2);
      expect(config.salt.length, 16);
      expect(config.wrapped.length, 60);
    });

    test('config with ep 0 rejected (§9a R4)', () async {
      final client = clientFor(
        http.Response(
          jsonEncode({
            'kdf': 'argon2id',
            'kdf_params': {},
            'salt': '00' * 16,
            'wrapped': base64Encode(List<int>.filled(60, 1)),
            'ep': 0,
            'ver': 1,
          }),
          200,
        ),
      );
      expect(() => client.getConfig(), throwsA(isA<V5Exception>()));
    });

    test('manifest parses (§9)', () async {
      final client = clientFor(
        http.Response(
          jsonEncode({
            'rows': [
              {'id': 'todo:a', 'ver': 3, 'ep': 1},
              {'id': 'alm:b', 'ver': 1, 'ep': 1},
            ],
          }),
          200,
        ),
      );
      final manifest = await client.getRowsManifest();
      expect(manifest.length, 2);
      expect(manifest.first.id, 'todo:a');
      expect(manifest.first.ver, 3);
    });

    test('PUT accept: server echoes our envelope (§9)', () async {
      final env = V5Envelope(
        id: 'todo:x',
        ver: 2,
        ep: 1,
        nonce: List<int>.filled(12, 7),
        ct: List<int>.filled(48, 9),
      );
      final client = clientFor(
        http.Response(
          jsonEncode({
            'id': env.id,
            'ver': env.ver,
            'ep': env.ep,
            'nonce': base64Encode(env.nonce),
            'ct': base64Encode(env.ct),
          }),
          200,
        ),
      );
      final result = await client.putRow(env);
      expect(result.accepted, isTrue);
    });

    test('PUT silent rebase onto deleted row returns maxver (§9)', () async {
      final env = V5Envelope(
        id: 'todo:x',
        ver: 2,
        ep: 1,
        nonce: List<int>.filled(12, 7),
        ct: List<int>.filled(48, 9),
      );
      final client = clientFor(
        http.Response(
          jsonEncode({'id': 'todo:x', 'ver': 5, 'deleted': true}),
          200,
        ),
      );
      final result = await client.putRow(env);
      expect(result.accepted, isFalse);
      expect(result.deletedVer, 5);
    });

    test('PUT silent rebase onto live row returns envelope (§9)', () async {
      final env = V5Envelope(
        id: 'todo:x',
        ver: 2,
        ep: 1,
        nonce: List<int>.filled(12, 7),
        ct: List<int>.filled(48, 9),
      );
      final client = clientFor(
        http.Response(
          jsonEncode({
            'id': 'todo:x',
            'ver': 7,
            'ep': 1,
            'nonce': base64Encode(List<int>.filled(12, 1)),
            'ct': base64Encode(List<int>.filled(30, 2)),
          }),
          200,
        ),
      );
      final result = await client.putRow(env);
      expect(result.accepted, isFalse);
      expect(result.envelope!.ver, 7);
    });
  });

  group('429 paced retry (spec §5/§16)', () {
    final configJson = jsonEncode({
      'kdf': 'argon2id',
      'kdf_params': {'m_kib': 65536, 't': 3, 'p': 1},
      'salt': '00' * 16,
      'wrapped': base64Encode(List<int>.filled(60, 1)),
      'ep': 1,
      'ver': 1,
    });

    V5Client clientFor(
      Future<http.Response> Function(http.Request) handler, {
      int max429Retries = 5,
      Duration retry429Budget = const Duration(seconds: 30),
      required List<Duration> sleeps,
    }) => V5Client(
      baseUri: Uri.parse('https://clock.test'),
      bearerHex: 'ab' * 32,
      httpClient: MockClient(handler),
      max429Retries: max429Retries,
      retry429Budget: retry429Budget,
      sleep: (d) async => sleeps.add(d),
    );

    test('429 then success: session pauses, retries, then completes', () async {
      var configCalls = 0;
      final sleeps = <Duration>[];
      final client = clientFor(
        (req) async {
          if (req.url.path.endsWith('config')) {
            configCalls++;
            if (configCalls == 1) {
              return http.Response(
                '{"error":"rate"}',
                429,
                headers: {'Retry-After': '1'},
              );
            }
            return http.Response(configJson, 200);
          }
          return http.Response('{"rows":[]}', 200);
        },
        sleeps: sleeps,
      );
      final engine = TodoSyncEngine(
        client: client,
        kData: Uint8List(32),
        keyEpoch: 1,
      );
      final state = TodoSyncState();
      final report = await engine.fullSync(
        localTasks: [],
        state: state,
        store: _NoopStore(),
      );
      expect(report.status, TodoSyncStatus.ok);
      expect(configCalls, 2); // exactly one paced retry, then success
      expect(sleeps, [const Duration(seconds: 1)]);
    });

    test('missing Retry-After header defaults to a 1 s pause', () async {
      var calls = 0;
      final sleeps = <Duration>[];
      final client = clientFor(
        (req) async {
          calls++;
          if (calls == 1) {
            return http.Response('{"error":"rate"}', 429);
          }
          return http.Response(configJson, 200);
        },
        sleeps: sleeps,
      );
      await client.getConfig();
      expect(calls, 2);
      expect(sleeps, [const Duration(seconds: 1)]);
    });

    test('retry cap bounds attempts before the time budget does', () async {
      var calls = 0;
      final sleeps = <Duration>[];
      final client = clientFor(
        (req) async {
          calls++;
          return http.Response(
            '{"error":"rate"}',
            429,
            headers: const {'Retry-After': '1'},
          );
        },
        max429Retries: 2,
        sleeps: sleeps,
      );
      await expectLater(
        client.getConfig(),
        throwsA(
          isA<V5Exception>()
              .having((e) => e.rateLimited, 'rateLimited', isTrue),
        ),
      );
      expect(calls, 3); // initial attempt + 2 paced retries
      expect(sleeps.length, 2);
    });

    test('429 always: budget exhausted -> clean rateLimited status', () async {
      var calls = 0;
      final sleeps = <Duration>[];
      final client = clientFor(
        (req) async {
          calls++;
          return http.Response(
            '{"error":"rate"}',
            429,
            headers: const {'Retry-After': '60'},
          );
        },
        max429Retries: 5,
        retry429Budget: const Duration(seconds: 5),
        sleeps: sleeps,
      );
      final engine = TodoSyncEngine(
        client: client,
        kData: Uint8List(32),
        keyEpoch: 1,
      );
      final state = TodoSyncState();
      final report = await engine.fullSync(
        localTasks: [],
        state: state,
        store: _NoopStore(),
      );
      expect(report.status, TodoSyncStatus.rateLimited);
      expect(report.isOk, isFalse);
      // Session state stays consistent: nothing half-applied.
      expect(state.rows, isEmpty);
      // The paced pause never outlives the session budget.
      expect(sleeps, [const Duration(seconds: 5)]);
      expect(calls, 2); // the second 429 leaves no budget to retry with
    });
  });

  group('radar frame routing (spec §10)', () {
    test('status frames (0x01) are sync nudges only, no event', () {
      expect(clockEventFromFrame(kWsKindStatus, {'src': 'clock'}), isNull);
    });

    test('event frames (0x02) carry the clock event name', () {
      expect(clockEventFromFrame(kWsKindEvent, {'type': 'ring'}), 'ring');
      expect(
        clockEventFromFrame(kWsKindEvent, {'ev': 'silenced'}),
        'silenced',
      );
      expect(
        clockEventFromFrame(kWsKindEvent, {'event': 'snoozed'}),
        'snoozed',
      );
    });

    test('unrecognized event shapes fall back to sync-only', () {
      expect(clockEventFromFrame(kWsKindEvent, {}), isNull);
      expect(clockEventFromFrame(kWsKindEvent, {'type': 7}), isNull);
      expect(clockEventFromFrame(kWsKindEvent, {'other': 'ring'}), isNull);
    });
  });

  group('radar lifecycle gating', () {
    tearDown(() async {
      await ClockSyncService.instance.stopRadar();
    });

    test('no host registered: the radar stays down', () async {
      SharedPreferences.setMockInitialValues({});
      await ClockSyncService.instance.stopRadar();
      await ClockSyncService.instance.syncRadarState();
      expect(ClockSyncService.instance.isRadarRunning, isFalse);
    });

    test('sync disabled: the radar stays down even with a host', () async {
      SharedPreferences.setMockInitialValues({}); // enabled flag unset
      await ClockSyncService.instance.stopRadar();
      final host = ClockSyncRefs(
        () => throw StateError('no repository in tests'),
        () async {},
      );
      ClockSyncService.instance.registerRadarHost(host);
      await ClockSyncService.instance.syncRadarState();
      expect(ClockSyncService.instance.isRadarRunning, isFalse);
    });
  });
}

/// Do-nothing local store for engine-level session tests.
class _NoopStore implements TodoSyncLocalStore {
  @override
  Future<void> upsertFromCloud(Todo todo) async {}

  @override
  Future<void> deleteFromCloud(String taskId) async {}
}
