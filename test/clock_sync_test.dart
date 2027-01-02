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
      expect(manifest.rows.length, 2);
      expect(manifest.rows.first.id, 'todo:a');
      expect(manifest.rows.first.ver, 3);
      expect(manifest.skippedBad, 0);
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

  group('PUT equal-ver disambiguation (S52 parity)', () {
    V5Client clientFor(http.Response response) => V5Client(
      baseUri: Uri.parse('https://clock.test'),
      bearerHex: 'ab' * 32,
      httpClient: MockClient((_) async => response),
    );

    final env = V5Envelope(
      id: 'todo:x',
      ver: 2,
      ep: 1,
      nonce: List<int>.filled(12, 7),
      ct: List<int>.filled(48, 9),
    );

    test('identical echo (ver+nonce+ct) at equal ver is stored', () async {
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
      expect(result.envelope!.ver, env.ver);
    });

    test('equal ver with same-length but different ct is a rebase, not an accept', () async {
      // The old length-only heuristic recorded this as accepted (silent
      // permanent divergence); the byte-exact rule must classify it as a
      // rebase: another writer won this ver.
      final otherCt = List<int>.filled(48, 1); // same length, different bytes
      final otherNonce = List<int>.filled(12, 3);
      final client = clientFor(
        http.Response(
          jsonEncode({
            'id': env.id,
            'ver': env.ver, // SAME ver as submitted
            'ep': env.ep,
            'nonce': base64Encode(otherNonce),
            'ct': base64Encode(otherCt),
          }),
          200,
        ),
      );
      final result = await client.putRow(env);
      expect(result.accepted, isFalse);
      expect(result.deletedVer, isNull);
      expect(result.envelope, isNotNull);
      expect(result.envelope!.ver, env.ver);
      expect(result.envelope!.ct, otherCt); // the server row wins (LWW)
    });

    test('equal ver with same ct but different nonce is a rebase too', () async {
      final otherNonce = List<int>.filled(12, 3);
      final client = clientFor(
        http.Response(
          jsonEncode({
            'id': env.id,
            'ver': env.ver,
            'ep': env.ep,
            'nonce': base64Encode(otherNonce),
            'ct': base64Encode(env.ct), // identical ct…
          }),
          200,
        ),
      );
      final result = await client.putRow(env);
      expect(result.accepted, isFalse);
      expect(result.envelope!.nonce, otherNonce);
    });

    test('200 with an unrecognized body throws (never a cast error)', () async {
      for (final body in [
        '{}', // empty object: not a legal PUT 200 body
        '{"error":"boom"}', // error object at 200
        '{"id":"todo:x","ver":"5","ep":1,"nonce":"AAAAAAAAAAAAAAAA","ct":"AA=="}', // string ver
        '{"id":"todo:x","ver":"5","deleted":true}', // deleted floor, string ver
        '{"id":"todo:x","ver":5,"ep":1,"nonce":"!!!","ct":"AA=="}', // invalid base64
      ]) {
        final client = clientFor(http.Response(body, 200));
        await expectLater(
          client.putRow(env),
          throwsA(isA<V5Exception>()),
        );
      }
    });
  });

  group('DELETE response hardening (S52 parity)', () {
    V5Client clientFor(http.Response response) => V5Client(
      baseUri: Uri.parse('https://clock.test'),
      bearerHex: 'ab' * 32,
      httpClient: MockClient((_) async => response),
    );

    test('200 {} reports deleted-ok', () async {
      final client = clientFor(http.Response('{}', 200));
      expect(await client.deleteRow('todo:x', 3), isNull);
    });

    test('200 envelope (optionally deleted-flagged) returns rebase/floor info', () async {
      final body = jsonEncode({
        'id': 'todo:x',
        'ver': 9,
        'ep': 1,
        'nonce': base64Encode(List<int>.filled(12, 1)),
        'ct': base64Encode(List<int>.filled(30, 2)),
        'deleted': true,
      });
      final current = await clientFor(http.Response(body, 200)).deleteRow(
        'todo:x',
        3,
      );
      expect(current, isNotNull);
      expect(current!.ver, 9);
    });

    test('200 garbage throws — never a phantom delete', () async {
      for (final body in [
        '{"ver":"9"}', // string ver
        '{"error":"boom"}', // error object
        '{"id":"todo:x","ver":9}', // missing ep/nonce/ct
        '[1,2]', // array
        'garbage', // not even JSON
      ]) {
        final client = clientFor(http.Response(body, 200));
        await expectLater(
          client.deleteRow('todo:x', 3),
          throwsA(isA<V5Exception>()),
        );
      }
    });
  });

  group('manifest hardening (§9a R4: one bad entry is not session-fatal)', () {
    V5Client clientFor(http.Response response) => V5Client(
      baseUri: Uri.parse('https://clock.test'),
      bearerHex: 'ab' * 32,
      httpClient: MockClient((_) async => response),
    );

    test('bad entries are skipped and counted, good rows survive', () async {
      final client = clientFor(
        http.Response(
          jsonEncode({
            'rows': [
              {'id': 'todo:a', 'ver': 3, 'ep': 1}, // good
              42, // not a map
              {'id': 7, 'ver': 1, 'ep': 1}, // id not a string
              {'id': 'todo:b', 'ver': '3', 'ep': 1}, // ver not an int
              {'id': 'todo:c', 'ver': 1}, // ep missing
            ],
          }),
          200,
        ),
      );
      final manifest = await client.getRowsManifest();
      expect(manifest.rows.length, 1);
      expect(manifest.rows.single.id, 'todo:a');
      expect(manifest.skippedBad, 4);
    });

    test('non-array rows is still a hard error', () async {
      final client = clientFor(http.Response('{"rows":{}}', 200));
      expect(
        () => client.getRowsManifest(),
        throwsA(isA<V5Exception>()),
      );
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

  group('engine session hardening (S52 parity)', () {
    const uuid = 'c1a0f4e8-9b3d-4c2a-8e1f-2b3c4d5e6f70';
    final rowId = 'todo:$uuid';
    final kData = Uint8List.fromList(List<int>.generate(32, (i) => i + 1));
    final configJson = jsonEncode({
      'kdf': 'argon2id',
      'kdf_params': {'m_kib': 65536, 't': 3, 'p': 1},
      'salt': '00' * 16,
      'wrapped': base64Encode(List<int>.filled(60, 1)),
      'ep': 1,
      'ver': 1,
    });
    final manifestJson = jsonEncode({
      'rows': [
        {'id': rowId, 'ver': 4, 'ep': 1},
      ],
    });

    V5Client clientFor(
      Future<http.Response> Function(http.Request) handler,
    ) => V5Client(
      baseUri: Uri.parse('https://clock.test'),
      bearerHex: 'ab' * 32,
      httpClient: MockClient(handler),
    );

    test('equal-ver-stored: identical echo accepted, no re-fetch', () async {
      var rowGets = 0;
      var puts = 0;
      final task = Todo(id: uuid, text: 'mine');
      final basePayload = jsonEncode({
        'text': 'base',
        'done': false,
        'done_at': null,
        'pri': 3,
      });
      final client = clientFor((req) async {
        if (req.url.path.endsWith('config')) {
          return http.Response(configJson, 200);
        }
        if (req.url.path == '/rows') {
          return http.Response(manifestJson, 200);
        }
        if (req.method == 'PUT') {
          puts++;
          // Verbatim echo of our submitted envelope (accept).
          final body = jsonDecode(req.body) as Map<String, dynamic>;
          return http.Response(
            jsonEncode({
              'id': rowId,
              'ver': body['ver'],
              'ep': body['ep'],
              'nonce': body['nonce'],
              'ct': body['ct'],
            }),
            200,
          );
        }
        rowGets++;
        return http.Response('{}', 200);
      });
      final engine = TodoSyncEngine(
        client: client,
        kData: kData,
        keyEpoch: 1,
      );
      final state = TodoSyncState();
      state.rows[rowId] = TodoRowSyncState(ver: 4, payload: basePayload);
      final report = await engine.fullSync(
        localTasks: [task],
        state: state,
        store: _RecordingStore(),
      );
      expect(report.status, TodoSyncStatus.ok);
      expect(report.pushed, 1);
      expect(report.rebased, 0);
      expect(report.failures, 0);
      expect(puts, 1);
      expect(rowGets, 0); // stored: the engine must not re-fetch
      expect(state.rows[rowId]!.ver, 5);
      expect(state.rows[rowId]!.payload, canonicalPayload(task));
    });

    test('equal-ver rebase-live: same ver, different ct -> server row wins, no corruption', () async {
      var puts = 0;
      final task = Todo(id: uuid, text: 'mine');
      final basePayload = jsonEncode({
        'text': 'base',
        'done': false,
        'done_at': null,
        'pri': 3,
      });
      final otherPayload = {
        'text': 'other writer',
        'done': false,
        'done_at': null,
        'pri': 3,
      };
      final sealedOther = await sealRowPayload(
        kData: kData,
        id: rowId,
        ver: 5,
        ep: 1,
        payload: utf8.encode(jsonEncode(otherPayload)),
      );
      final client = clientFor((req) async {
        if (req.url.path.endsWith('config')) {
          return http.Response(configJson, 200);
        }
        if (req.url.path == '/rows') {
          return http.Response(manifestJson, 200);
        }
        if (req.method == 'PUT') {
          puts++;
          // Same ver we submitted, but a DIFFERENT envelope: another
          // writer won this ver — a rebase, never an accept.
          return http.Response(
            jsonEncode({
              'id': rowId,
              'ver': 5,
              'ep': 1,
              'nonce': base64Encode(sealedOther.nonce),
              'ct': base64Encode(sealedOther.ct),
            }),
            200,
          );
        }
        return http.Response('{}', 200);
      });
      final engine = TodoSyncEngine(
        client: client,
        kData: kData,
        keyEpoch: 1,
      );
      final state = TodoSyncState();
      state.rows[rowId] = TodoRowSyncState(ver: 4, payload: basePayload);
      final store = _RecordingStore();
      final report = await engine.fullSync(
        localTasks: [task],
        state: state,
        store: store,
      );
      expect(report.status, TodoSyncStatus.ok);
      expect(report.pushed, 0);
      expect(report.rebased, 1);
      expect(report.failures, 0);
      expect(puts, 1); // no flip-flop re-send
      // The server row won (LWW via ver): adopted verbatim, no corruption.
      expect(store.upserts.single.text, 'other writer');
      expect(state.rows[rowId]!.ver, 5);
      expect(jsonDecode(state.rows[rowId]!.payload), otherPayload);
    });

    test('one bad manifest entry is skipped and surfaced, not session-fatal', () async {
      final payload = {
        'text': 'from cloud',
        'done': false,
        'done_at': null,
        'pri': 3,
      };
      final sealed = await sealRowPayload(
        kData: kData,
        id: rowId,
        ver: 3,
        ep: 1,
        payload: utf8.encode(jsonEncode(payload)),
      );
      final client = clientFor((req) async {
        if (req.url.path.endsWith('config')) {
          return http.Response(configJson, 200);
        }
        if (req.url.path == '/rows') {
          return http.Response(
            jsonEncode({
              'rows': [
                {'id': rowId, 'ver': 3, 'ep': 1}, // good
                {'id': 7, 'ver': 1, 'ep': 1}, // malformed: id not a string
              ],
            }),
            200,
          );
        }
        return http.Response(
          jsonEncode({
            'id': rowId,
            'ver': 3,
            'ep': 1,
            'nonce': base64Encode(sealed.nonce),
            'ct': base64Encode(sealed.ct),
          }),
          200,
        );
      });
      final engine = TodoSyncEngine(
        client: client,
        kData: kData,
        keyEpoch: 1,
      );
      final state = TodoSyncState();
      final store = _RecordingStore();
      final report = await engine.fullSync(
        localTasks: [Todo(id: uuid, text: 'from cloud')],
        state: state,
        store: store,
      );
      expect(report.status, TodoSyncStatus.ok);
      expect(report.failures, 0);
      expect(report.pulled, 1);
      expect(report.badManifestEntries, 1); // surfaced like "(+N bad)"
      expect(state.rows[rowId]!.ver, 3);
      expect(store.upserts.single.text, 'from cloud');
    });

    test('DELETE garbage 200 is an error: local state kept, no phantom delete', () async {
      final client = clientFor((req) async {
        if (req.url.path.endsWith('config')) {
          return http.Response(configJson, 200);
        }
        if (req.url.path == '/rows') {
          return http.Response(manifestJson, 200);
        }
        if (req.method == 'DELETE') {
          return http.Response('{"ver":"9"}', 200); // garbage body
        }
        return http.Response('{}', 200);
      });
      final engine = TodoSyncEngine(
        client: client,
        kData: kData,
        keyEpoch: 1,
      );
      final state = TodoSyncState();
      state.rows[rowId] = TodoRowSyncState(
        ver: 4,
        payload: '{"text":"gone","done":true,"done_at":1,"pri":3}',
      );
      final report = await engine.fullSync(
        localTasks: [], // task deleted locally -> propagate via DELETE
        state: state,
        store: _RecordingStore(),
      );
      expect(report.status, TodoSyncStatus.okWithErrors);
      expect(report.failures, 1);
      expect(report.message, contains('DELETE'));
      // The row must NOT be treated as deleted (it would resurrect next
      // session): local state and floor are kept.
      expect(state.rows.containsKey(rowId), isTrue);
      expect(state.rows[rowId]!.ver, 4);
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

/// Records cloud-won mutations for engine-level assertions.
class _RecordingStore implements TodoSyncLocalStore {
  final List<Todo> upserts = [];
  final List<String> deletions = [];

  @override
  Future<void> upsertFromCloud(Todo todo) async => upserts.add(todo);

  @override
  Future<void> deleteFromCloud(String taskId) async => deletions.add(taskId);
}
