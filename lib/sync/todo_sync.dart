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

/// Clock protocol v5 todo mapping + sync engine (spec §9, §9a, §13, §16).
///
/// trudido is the `todo:{uuid4}` writer (spec §13). Hive is the local
/// truth; cloud rows are a mirror. The v5 todo payload is exactly
/// {"text","done","done_at","pri"} — every other Todo field (dueDate,
/// notes, tags, folderId, reminders, recurrence) is LOCAL-ONLY and does
/// not survive the round trip by protocol design.
///
/// Client-enforced discipline implemented here:
///   - working set = done=false, plus done=true with done_at within the
///     last 7 days; older completed todos roll off via ver-conditioned
///     DELETEs while Hive retains them            (spec §13)
///   - cap 64 live todo rows                       (spec §13/§16)
///   - LWW per row id via ver; re-read before local mutation; rebase on
///     ver <= maxver                               (spec §9/§13)
///   - reader obligations R1 (ver floor on ingest) and R2 (manifest is
///     the live set)                               (spec §9a)
///   - /config fetched every session; ep is the write authority (§8.2/§9a R3)
library;

import 'dart:convert';
import 'dart:typed_data';

import '../models/todo.dart';
import 'crypto.dart';
import 'v5_client.dart';

/// Maximum number of live todo rows (spec §13/§16).
const int kTodoRowCap = 64;

/// Completed todos stay in the working set this long (spec §13).
const Duration kTodoDoneWindow = Duration(days: 7);

/// Row id namespace prefix (spec §13).
const String kTodoRowPrefix = 'todo:';

final RegExp _uuid4Pattern = RegExp(
  r'^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$',
);

/// Priority String -> u8 rank. Lower u8 = higher priority, matching the
/// calendar bucket convention "priority: u8, 0 = highest" (spec §12):
///   'high' -> 0, 'medium' -> 1, 'low' -> 2, 'none'/unknown -> 3.
int priorityToU8(String priority) {
  switch (priority) {
    case 'high':
      return 0;
    case 'medium':
      return 1;
    case 'low':
      return 2;
    default:
      return 3;
  }
}

/// u8 rank -> priority String (inverse of [priorityToU8]; unknown -> none).
String priorityFromU8(int pri) {
  switch (pri) {
    case 0:
      return 'high';
    case 1:
      return 'medium';
    case 2:
      return 'low';
    default:
      return 'none';
  }
}

/// Full row id for a local task ("todo:" + uuid4). Returns null when the
/// local id is not a uuid4 (imported/legacy ids) — such tasks cannot be
/// synced without changing their local identity, so they are skipped.
String? rowIdForTask(Todo task) {
  if (!_uuid4Pattern.hasMatch(task.id)) return null;
  return '$kTodoRowPrefix${task.id}';
}

/// The local task id encoded in a row id (null if not a todo row).
String? taskIdForRow(String rowId) {
  if (!rowId.startsWith(kTodoRowPrefix)) return null;
  return rowId.substring(kTodoRowPrefix.length);
}

/// Builds the wire payload map for a task (spec §13).
Map<String, dynamic> todoPayload(Todo task) {
  final doneAt = task.completedAt;
  return {
    'text': task.text,
    'done': task.isCompleted,
    'done_at': task.isCompleted && doneAt != null
        ? doneAt.toUtc().millisecondsSinceEpoch ~/ 1000
        : null,
    'pri': priorityToU8(task.priority),
  };
}

/// Canonical payload string used for change detection between sessions.
String canonicalPayload(Todo task) => jsonEncode(todoPayload(task));

/// Applies a decrypted payload to a local task snapshot. Returns a new
/// [Todo] carrying the synced id/text/done/completedAt/priority, or null
/// when the payload shape is invalid.
Todo? taskFromPayload(String taskId, Map<String, dynamic> payload) {
  final text = payload['text'];
  final done = payload['done'];
  if (text is! String || done is! bool) return null;
  final pri = payload['pri'];
  final doneAt = payload['done_at'];
  if (doneAt != null && doneAt is! int) return null;
  return Todo(
    id: taskId,
    text: text,
    isCompleted: done,
    completedAt: done && doneAt != null
        ? DateTime.fromMillisecondsSinceEpoch(doneAt * 1000, isUtc: false)
        : null,
    priority: pri is int ? priorityFromU8(pri) : 'none',
  );
}

/// Whether a task belongs to the sync working set (spec §13): open tasks,
/// plus tasks completed within the last 7 days. Deleted (binned) tasks
/// never sync.
bool inWorkingSet(Todo task, DateTime now) {
  if (task.isDeleted) return false;
  if (!task.isCompleted) return true;
  final doneAt = task.completedAt;
  if (doneAt == null) return true; // completed without timestamp: keep
  return now.difference(doneAt) < kTodoDoneWindow;
}

/// Selects the working set, ordered and capped at [kTodoRowCap].
///
/// Ordering under cap pressure (client-enforced, documented choice):
/// open tasks first (oldest createdAt first — a stable ordering), then
/// recently-completed tasks (newest done first). Excess rows are skipped
/// and reported, never silently dropped.
List<Todo> selectWorkingSet(List<Todo> tasks, DateTime now) {
  final open = <Todo>[];
  final done = <Todo>[];
  for (final t in tasks) {
    if (!inWorkingSet(t, now)) continue;
    (t.isCompleted ? done : open).add(t);
  }
  open.sort((a, b) => a.createdAt.compareTo(b.createdAt));
  done.sort((a, b) => b.completedAt!.compareTo(a.completedAt!));
  return [...open, ...done].take(kTodoRowCap).toList();
}

/// Per-row sync bookkeeping (last server ver seen + last payload pushed).
class TodoRowSyncState {
  int ver;
  String payload; // canonical payload last known on the server

  TodoRowSyncState({required this.ver, required this.payload});

  Map<String, dynamic> toJson() => {'ver': ver, 'payload': payload};

  static TodoRowSyncState fromJson(Map<String, dynamic> json) =>
      TodoRowSyncState(ver: json['ver'] as int, payload: json['payload'] as String);
}

/// Whole-engine sync state, serializable by the host service.
class TodoSyncState {
  final Map<String, TodoRowSyncState> rows;

  TodoSyncState({Map<String, TodoRowSyncState>? rows}) : rows = rows ?? {};

  Map<String, dynamic> toJson() => {
    'rows': rows.map((k, v) => MapEntry(k, v.toJson())),
  };

  static TodoSyncState fromJson(Map<String, dynamic> json) {
    final rows = <String, TodoRowSyncState>{};
    final raw = json['rows'];
    if (raw is Map<String, dynamic>) {
      raw.forEach((k, v) {
        if (v is Map<String, dynamic>) {
          rows[k] = TodoRowSyncState.fromJson(v);
        }
      });
    }
    return TodoSyncState(rows: rows);
  }
}

enum TodoSyncStatus {
  ok,
  okWithErrors,
  epochMismatch,
  authRejected,
  rateLimited,
  networkError,
}

/// Outcome of one full sync session.
class TodoSyncReport {
  final TodoSyncStatus status;
  final String message;
  final int pulled;
  final int pushed;
  final int rebased;
  final int rolledOff;
  final int deletedRemote; // local deletions propagated
  final int deletedLocal; // server deletions applied locally (R2)
  final int skippedInvalidId;
  final int overCap;

  /// Malformed manifest entries skipped (not session-fatal; surfaced like
  /// the JS client's "(+N bad)").
  final int badManifestEntries;
  final int failures;

  const TodoSyncReport({
    this.status = TodoSyncStatus.ok,
    this.message = '',
    this.pulled = 0,
    this.pushed = 0,
    this.rebased = 0,
    this.rolledOff = 0,
    this.deletedRemote = 0,
    this.deletedLocal = 0,
    this.skippedInvalidId = 0,
    this.overCap = 0,
    this.badManifestEntries = 0,
    this.failures = 0,
  });

  bool get isOk =>
      status == TodoSyncStatus.ok || status == TodoSyncStatus.okWithErrors;

  @override
  String toString() =>
      'TodoSyncReport($status: pulled=$pulled pushed=$pushed '
      'rebased=$rebased rolledOff=$rolledOff deletedRemote=$deletedRemote '
      'deletedLocal=$deletedLocal overCap=$overCap '
      'badManifest=$badManifestEntries failures=$failures) '
      '${message.isEmpty ? '' : message}';
}

/// Local-storage adapter the engine mutates Hive through.
abstract class TodoSyncLocalStore {
  /// Applies a pulled (cloud-won, LWW) task: add or update by id.
  Future<void> upsertFromCloud(Todo todo);

  /// Propagates a server-side deletion (§9a R2) to local storage.
  Future<void> deleteFromCloud(String taskId);
}

/// The todo sync engine. One instance per sync session; [state] is owned
/// by the caller and persisted after a successful run.
class TodoSyncEngine {
  final V5Client client;
  final Uint8List kData;
  final int keyEpoch;

  TodoSyncEngine({
    required this.client,
    required this.kData,
    required this.keyEpoch,
  });

  /// Runs one full sync session (pull, then push, then roll-off).
  Future<TodoSyncReport> fullSync({
    required List<Todo> localTasks,
    required TodoSyncState state,
    required TodoSyncLocalStore store,
  }) async {
    final now = DateTime.now();
    var pulled = 0, pushed = 0, rebased = 0, rolledOff = 0,
        deletedRemote = 0, deletedLocal = 0, skippedInvalidId = 0,
        overCap = 0, failures = 0;
    final errors = <String>[];

    final V5Config config;
    try {
      // §8.2: fetch /config at every sync-session start (ep is the write
      // authority). §9a R3: on an ep move we keep all caches and bail.
      config = await client.getConfig();
    } on V5Exception catch (e) {
      return _sessionError(e, 'fetching /config');
    }
    if (config.ep != keyEpoch) {
      return TodoSyncReport(
        status: TodoSyncStatus.epochMismatch,
        message:
            'Server epoch moved to ${config.ep} (keys are epoch $keyEpoch). '
            'Re-paste a fresh invite to re-unlock.',
      );
    }

    final V5Manifest manifest;
    try {
      manifest = await client.getRowsManifest();
    } on V5Exception catch (e) {
      return _sessionError(e, 'fetching manifest');
    }

    /// §9a R4: malformed manifest entries were already skipped (and
    /// counted) by the client — one bad entry is not session-fatal.
    final badManifestEntries = manifest.skippedBad;
    final todoManifest = manifest.rows
        .where((e) => e.id.startsWith(kTodoRowPrefix))
        .toList();
    final liveIds = todoManifest.map((e) => e.id).toSet();
    final localById = {
      for (final t in localTasks) if (rowIdForTask(t) != null) t.id: t,
    };

    // ---- PULL (§9a R1: ver floor; R2: manifest is the live set) ----
    for (final entry in todoManifest) {
      final taskId = taskIdForRow(entry.id);
      if (taskId == null) continue;
      final cached = state.rows[entry.id];
      if (cached != null && entry.ver <= cached.ver) continue; // R1 floor
      // Skip rows pending a local-deletion push (would resurrect binned
      // tasks); the push phase below deletes them server-side.
      if (cached != null && !localById.containsKey(taskId)) continue;

      final V5Envelope? env;
      try {
        env = await client.getRow(entry.id);
      } on V5Exception catch (e) {
        failures++;
        errors.add('GET ${entry.id}: ${e.message}');
        continue;
      }
      if (env == null) continue; // deleted between manifest and GET
      if (cached != null && env.ver <= cached.ver) continue; // R1 on arrival
      final Map<String, dynamic> payload;
      try {
        final plain = await openRowPayload(
          kData: kData,
          id: env.id,
          ver: env.ver,
          ep: env.ep,
          nonce: env.nonce,
          ct: env.ct,
        );
        final dynamic decoded = jsonDecode(utf8.decode(plain));
        if (decoded is! Map<String, dynamic>) {
          throw const ClockCryptoException('payload is not a JSON object');
        }
        payload = decoded;
      } on ClockCryptoException {
        // §9a R3: keep the local cache, retry next session.
        failures++;
        errors.add('decrypt ${entry.id} failed (epoch move?)');
        continue;
      }
      final task = taskFromPayload(taskId, payload);
      if (task == null) {
        failures++;
        errors.add('payload ${entry.id} has invalid shape');
        continue;
      }
      try {
        await store.upsertFromCloud(task);
      } catch (e) {
        failures++;
        errors.add('apply ${entry.id} locally: $e');
        continue;
      }
      state.rows[entry.id] = TodoRowSyncState(
        ver: env.ver,
        payload: jsonEncode(payload),
      );
      pulled++;
    }

    // R2: rows we synced before, absent from the manifest now, were
    // deleted server-side (another device's delete or roll-off). If the
    // local task is still in the working set, propagate the deletion;
    // aged-out local tasks are simply unsynced (Hive retains them, §13).
    for (final entry in state.rows.keys.toList()) {
      final taskId = taskIdForRow(entry);
      if (taskId == null || liveIds.contains(entry)) continue;
      final local = localById[taskId];
      if (local != null && inWorkingSet(local, now)) {
        try {
          await store.deleteFromCloud(taskId);
          deletedLocal++;
        } catch (e) {
          failures++;
          errors.add('local delete $taskId: $e');
          continue;
        }
      }
      state.rows.remove(entry);
    }

    // ---- PUSH (LWW via ver; silent-rebase handling per §9) ----
    final workingSet = selectWorkingSet(localTasks, now);
    // Count working-set candidates that were excluded by the cap.
    final allCandidates = localTasks.where((t) => inWorkingSet(t, now)).length;
    overCap = allCandidates - workingSet.length;

    for (final task in workingSet) {
      final rowId = rowIdForTask(task);
      if (rowId == null) {
        skippedInvalidId++;
        continue;
      }
      final canonical = canonicalPayload(task);
      final st = state.rows[rowId];
      if (st != null && st.payload == canonical) continue; // in sync
      final ver = (st?.ver ?? 0) + 1;
      try {
        var result = await _put(rowId, ver, canonical, config.ep);
        if (result.accepted) {
          state.rows[rowId] = TodoRowSyncState(ver: ver, payload: canonical);
          pushed++;
          continue;
        }
        if (result.deletedVer != null) {
          // Rebase onto a deleted row (§9): the row is gone server-side but
          // is live local truth — re-send once with ver = maxver + 1.
          final retryVer = result.deletedVer! + 1;
          result = await _put(rowId, retryVer, canonical, config.ep);
          if (result.accepted) {
            state.rows[rowId] = TodoRowSyncState(
              ver: retryVer,
              payload: canonical,
            );
            pushed++;
          } else {
            failures++;
            errors.add('PUT $rowId lost the rebase race');
          }
          continue;
        }
        // Rebase onto a live row (§9): the server version wins (LWW via
        // ver); re-read, re-apply locally, no flip-flop re-send.
        final env = result.envelope!;
        rebased++;
        try {
          final plain = await openRowPayload(
            kData: kData,
            id: env.id,
            ver: env.ver,
            ep: env.ep,
            nonce: env.nonce,
            ct: env.ct,
          );
          final dynamic decoded = jsonDecode(utf8.decode(plain));
          final taskId = taskIdForRow(rowId)!;
          if (decoded is Map<String, dynamic>) {
            final winner = taskFromPayload(taskId, decoded);
            if (winner != null) await store.upsertFromCloud(winner);
            state.rows[rowId] = TodoRowSyncState(
              ver: env.ver,
              payload: jsonEncode(decoded),
            );
          }
        } on ClockCryptoException {
          failures++;
          errors.add('rebase $rowId: envelope does not decrypt');
        }
      } on V5Exception catch (e) {
        if (e.staleEpoch) {
          return TodoSyncReport(
            status: TodoSyncStatus.epochMismatch,
            message: 'Epoch moved mid-session; sync aborted.',
            pulled: pulled,
            pushed: pushed,
            rebased: rebased,
            rolledOff: rolledOff,
            deletedRemote: deletedRemote,
            deletedLocal: deletedLocal,
            skippedInvalidId: skippedInvalidId,
            overCap: overCap,
            badManifestEntries: badManifestEntries,
            failures: failures,
          );
        }
        if (e.authRejected) {
          return TodoSyncReport(
            status: TodoSyncStatus.authRejected,
            message: 'Bearer rejected (silent 404). Re-unlock with an invite.',
          );
        }
        if (e.rateLimited) {
          return TodoSyncReport(
            status: TodoSyncStatus.rateLimited,
            message: 'Rate limited (429) even after paced retries; the '
                'session paused safely. Try again shortly.',
            pulled: pulled,
            pushed: pushed,
            failures: failures,
          );
        }
        failures++;
        errors.add('PUT $rowId: ${e.message}');
      }
    }

    // ---- ROLL-OFF + local deletion propagation (§13, §9) ----
    for (final rowId in state.rows.keys.toList()) {
      final taskId = taskIdForRow(rowId);
      if (taskId == null) continue;
      final st = state.rows[rowId]!;
      final local = localById[taskId];
      final agedOut = local != null &&
          local.isCompleted &&
          local.completedAt != null &&
          now.difference(local.completedAt!) >= kTodoDoneWindow;

      // Deleted locally (absent from the live task list): propagate.
      // Aged out of the working set: roll off (§13). Hive retains both.
      final shouldDelete = local == null || agedOut;
      if (!shouldDelete) continue;
      if (!liveIds.contains(rowId)) {
        state.rows.remove(rowId); // already gone server-side
        continue;
      }
      try {
        final current = await client.deleteRow(rowId, st.ver);
        if (current == null) {
          // 200 {} — idempotent or deleted at our ver (§9).
          state.rows.remove(rowId);
          if (local == null) {
            deletedRemote++;
          } else {
            rolledOff++;
          }
        } else {
          // Ver mismatch: rebase (§9) — update the floor, retry next session.
          state.rows[rowId] = TodoRowSyncState(
            ver: current.ver,
            payload: st.payload,
          );
        }
      } on V5Exception catch (e) {
        if (e.authRejected) {
          return TodoSyncReport(
            status: TodoSyncStatus.authRejected,
            message: 'Bearer rejected (silent 404). Re-unlock with an invite.',
          );
        }
        failures++;
        errors.add('DELETE $rowId: ${e.message}');
      }
    }

    return TodoSyncReport(
      status: failures == 0
          ? TodoSyncStatus.ok
          : TodoSyncStatus.okWithErrors,
      message: errors.take(3).join('; '),
      pulled: pulled,
      pushed: pushed,
      rebased: rebased,
      rolledOff: rolledOff,
      deletedRemote: deletedRemote,
      deletedLocal: deletedLocal,
      skippedInvalidId: skippedInvalidId,
      overCap: overCap,
      badManifestEntries: badManifestEntries,
      failures: failures,
    );
  }

  Future<V5PutResult> _put(
    String rowId,
    int ver,
    String canonical,
    int ep,
  ) async {
    final sealed = await sealRowPayload(
      kData: kData,
      id: rowId,
      ver: ver,
      ep: ep,
      payload: utf8.encode(canonical),
    );
    return client.putRow(
      V5Envelope(
        id: rowId,
        ver: ver,
        ep: ep,
        nonce: sealed.nonce,
        ct: sealed.ct,
      ),
    );
  }

  TodoSyncReport _sessionError(V5Exception e, String what) {
    if (e.authRejected) {
      return TodoSyncReport(
        status: TodoSyncStatus.authRejected,
        message: 'Bearer rejected while $what (silent 404). '
            'Re-unlock with an invite.',
      );
    }
    if (e.rateLimited) {
      return TodoSyncReport(
        status: TodoSyncStatus.rateLimited,
        message: 'Rate limited while $what, even after paced retries; '
            'try again shortly.',
      );
    }
    return TodoSyncReport(
      status: TodoSyncStatus.networkError,
      message: 'Error while $what: ${e.message}',
    );
  }
}
