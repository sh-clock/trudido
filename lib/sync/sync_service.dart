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

/// Host service for the optional clock sync: settings persistence
/// (server URL + enabled flag in SharedPreferences, derived keys in
/// flutter_secure_storage), invite unlock (§8.6), sync sessions run
/// through the task repository choke point, and the /ws radar nudge
/// loop (§10) maintained while the sync is enabled + unlocked.
///
/// The feature is strictly OPT-IN: it does nothing until the user pastes
/// an invite in Settings > Clock Sync and enables the switch.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter/foundation.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:shared_preferences/shared_preferences.dart';

import '../models/todo.dart';
import '../providers/app_providers.dart';
import '../repositories/task_repository.dart';
import '../services/storage_service.dart';
import 'crypto.dart';
import 'todo_sync.dart';
import 'v5_client.dart';

/// Handle bundle so the service can run against either a provider Ref
/// (lifecycle observer) or a WidgetRef (settings screen).
class ClockSyncRefs {
  final TaskRepository Function() repository;
  final Future<void> Function() refreshTasks;

  const ClockSyncRefs(this.repository, this.refreshTasks);

  factory ClockSyncRefs.fromRef(Ref ref) => ClockSyncRefs(
    () => ref.read(taskRepositoryProvider),
    () => ref.read(tasksProvider.notifier).refresh(),
  );

  factory ClockSyncRefs.fromWidgetRef(WidgetRef ref) => ClockSyncRefs(
    () => ref.read(taskRepositoryProvider),
    () => ref.read(tasksProvider.notifier).refresh(),
  );
}

class ClockSyncService {
  ClockSyncService._();

  static final ClockSyncService instance = ClockSyncService._();

  static const _enabledKey = 'clock_sync_enabled';
  static const _serverUrlKey = 'clock_sync_server_url';
  static const _stateKey = 'clock_sync_state';
  static const _lastSyncKey = 'clock_sync_last_sync_at';
  static const _secureKeysKey = 'clock_sync_keys';

  static const _secure = FlutterSecureStorage();

  bool _syncing = false;
  Timer? _debounce;
  DateTime? _lastAutoAt;
  TodoSyncReport? _lastReport;

  V5Radar? _radar;
  ClockSyncRefs? _radarHost;
  String _radarUrl = '';
  Future<void>? _radarSyncInFlight;

  /// UI hook for clock event frames (spec §10 kind 0x02: ring/silenced/
  /// snoozed). The host app wires this to its snackbar/notification path;
  /// while null, events are only logged (the sync nudge always fires).
  void Function(String event)? onClockEvent;

  TodoSyncReport? get lastReport => _lastReport;

  /// Whether the /ws radar is currently being maintained.
  bool get isRadarRunning => _radar != null;

  Future<SharedPreferences> _prefs() => SharedPreferences.getInstance();

  // ---- settings ----

  Future<bool> isEnabled() async =>
      (await _prefs()).getBool(_enabledKey) ?? false;

  Future<void> setEnabled(bool value) async =>
      (await _prefs()).setBool(_enabledKey, value);

  Future<String> getServerUrl() async =>
      (await _prefs()).getString(_serverUrlKey) ?? '';

  Future<void> setServerUrl(String url) async =>
      (await _prefs()).setString(_serverUrlKey, url.trim());

  Future<DateTime?> lastSyncAt() async {
    final ms = (await _prefs()).getInt(_lastSyncKey);
    return ms == null ? null : DateTime.fromMillisecondsSinceEpoch(ms);
  }

  Future<bool> hasKeys() async =>
      await _secure.read(key: _secureKeysKey) != null;

  // ---- invite unlock (§8.6) ----

  /// Unlocks phone-class keys from a pasted invite and verifies the
  /// server's epoch against the invite's. Returns '' on success,
  /// otherwise a human-readable problem description. Throws
  /// [ClockCryptoException]/[V5Exception] on malformed input.
  Future<String> unlock({
    required String serverUrl,
    required String inviteJson,
    String? password,
  }) async {
    final invite = parseClockInvite(inviteJson);
    final keys = await unlockClockKeys(
      invite,
      password: (password == null || password.isEmpty) ? null : password,
    );
    final client = V5Client(
      baseUri: Uri.parse(serverUrl.trim()),
      bearerHex: keys.authUiHex,
    );
    try {
      final config = await client.getConfig();
      if (config.ep != invite.ep) {
        return 'Invite is stale: server epoch is ${config.ep}, invite '
            'epoch is ${invite.ep}. Ask for a fresh invite.';
      }
    } finally {
      client.close();
    }
    await _secure.write(
      key: _secureKeysKey,
      value: jsonEncode({
        'k_data': _hexEncode(keys.kData),
        'k_c2u': _hexEncode(keys.kC2u),
        'auth_ui': keys.authUiHex,
        'ep': keys.ep,
      }),
    );
    await setServerUrl(serverUrl);
    return '';
  }

  Future<ClockKeys?> _loadKeys() async {
    final raw = await _secure.read(key: _secureKeysKey);
    if (raw == null) return null;
    try {
      final json = jsonDecode(raw) as Map<String, dynamic>;
      return ClockKeys(
        kData: _hexDecode(json['k_data'] as String),
        kC2u: _hexDecode(json['k_c2u'] as String),
        authUiHex: json['auth_ui'] as String,
        ep: json['ep'] as int,
      );
    } catch (_) {
      return null;
    }
  }

  static String _hexEncode(List<int> bytes) {
    final sb = StringBuffer();
    for (final b in bytes) {
      sb.write(b.toRadixString(16).padLeft(2, '0'));
    }
    return sb.toString();
  }

  static Uint8List _hexDecode(String hex) {
    final out = Uint8List(hex.length ~/ 2);
    for (var i = 0; i < out.length; i++) {
      out[i] = int.parse(hex.substring(i * 2, i * 2 + 2), radix: 16);
    }
    return out;
  }

  // ---- sync sessions ----

  /// Runs one full sync session (pull, push, roll-off). Hive stays the
  /// local truth; the cloud is a mirror (spec §13).
  Future<TodoSyncReport> syncNow(ClockSyncRefs refs) async {
    if (_syncing) {
      return const TodoSyncReport(
        status: TodoSyncStatus.networkError,
        message: 'A sync session is already running.',
      );
    }
    _syncing = true;
    try {
      final keys = await _loadKeys();
      if (keys == null) {
        return const TodoSyncReport(
          status: TodoSyncStatus.authRejected,
          message: 'Not unlocked yet — paste an invite first.',
        );
      }
      final url = (await getServerUrl()).trim();
      if (url.isEmpty) {
        return const TodoSyncReport(
          status: TodoSyncStatus.networkError,
          message: 'No server URL configured.',
        );
      }

      final repo = refs.repository();
      await repo.load();

      final prefs = await _prefs();
      final stateRaw = prefs.getString(_stateKey);
      var state = TodoSyncState();
      if (stateRaw != null && stateRaw.isNotEmpty) {
        try {
          state = TodoSyncState.fromJson(
            jsonDecode(stateRaw) as Map<String, dynamic>,
          );
        } catch (_) {
          state = TodoSyncState();
        }
      }

      final client = V5Client(
        baseUri: Uri.parse(url),
        bearerHex: keys.authUiHex,
      );
      final engine = TodoSyncEngine(
        client: client,
        kData: keys.kData,
        keyEpoch: keys.ep,
      );
      TodoSyncReport report;
      try {
        report = await engine.fullSync(
          localTasks: repo.tasks,
          state: state,
          store: const _RepositorySyncStore(),
        );
      } finally {
        client.close();
      }

      await prefs.setString(_stateKey, jsonEncode(state.toJson()));
      await prefs.setInt(
        _lastSyncKey,
        DateTime.now().millisecondsSinceEpoch,
      );
      _lastReport = report;
      await refs.refreshTasks();
      return report;
    } finally {
      _syncing = false;
    }
  }

  /// Pull-on-start / pull-on-resume hook. Throttled to one auto session
  /// per minute; manual "Sync now" always runs.
  Future<void> maybeAutoSync(ClockSyncRefs refs) async {
    final now = DateTime.now();
    if (_lastAutoAt != null &&
        now.difference(_lastAutoAt!) < const Duration(seconds: 60)) {
      return;
    }
    _lastAutoAt = now;
    if (!await isEnabled() || !await hasKeys() || _syncing) {
      return;
    }
    try {
      final report = await syncNow(refs);
      if (!report.isOk) {
        debugPrint('[ClockSync] auto-sync: $report');
      }
    } catch (e) {
      debugPrint('[ClockSync] auto-sync failed: $e');
    }
  }

  /// Push-on-change hook (repository choke point listeners land here):
  /// debounced so bursts of local edits produce one sync session.
  void onLocalTasksChanged(ClockSyncRefs refs) {
    _debounce?.cancel();
    _debounce = Timer(const Duration(seconds: 5), () {
      unawaited(maybeAutoSync(refs));
    });
  }

  // ---- /ws radar (spec §10) ----

  /// Registers the app-lifetime host (the lifecycle observer's Ref) used
  /// by radar-triggered syncs, then matches the radar to the current
  /// enabled + unlocked state. Without a registered host the radar stays
  /// down — a settings-screen WidgetRef would go stale, so only the
  /// observer may supply refs.
  void registerRadarHost(ClockSyncRefs refs) {
    _radarHost = refs;
    unawaited(syncRadarState());
  }

  /// Starts/stops the /ws radar to match the current state: maintained
  /// while sync is enabled AND an invite is unlocked (connect on unlock,
  /// 30->600 s reconnect backoff inside [V5Radar]), down otherwise. Safe
  /// to call from anywhere (app start, resume, settings toggles); no-op
  /// while already running against the same server URL. Concurrent calls
  /// are serialized onto the in-flight sync.
  Future<void> syncRadarState() {
    final inFlight = _radarSyncInFlight;
    if (inFlight != null) return inFlight;
    return _radarSyncInFlight = _syncRadarState().whenComplete(
      () => _radarSyncInFlight = null,
    );
  }

  Future<void> _syncRadarState() async {
    final host = _radarHost;
    if (host == null || !await isEnabled()) {
      await stopRadar();
      return;
    }
    final keys = await _loadKeys();
    final url = (await getServerUrl()).trim();
    if (keys == null || url.isEmpty) {
      await stopRadar(); // locked or unconfigured
      return;
    }
    if (_radar != null && url == _radarUrl) return; // already running
    await stopRadar();
    _radar = V5Radar(
      baseUri: Uri.parse(url),
      bearerHex: keys.authUiHex,
      kC2u: keys.kC2u,
      onConnected: () => unawaited(maybeAutoSync(host)),
      onFrame: (kind, payload) => _handleRadarFrame(kind, payload),
    );
    _radarUrl = url;
    unawaited(_radar!.start());
  }

  /// Stops the /ws radar (sync disabled, locked, or app teardown).
  Future<void> stopRadar() async {
    _radarUrl = '';
    final radar = _radar;
    _radar = null;
    radar?.stop();
  }

  /// Inbound authenticated radar frame: every frame is a "sync now"
  /// nudge (spec §10 — the radar is never a source of truth); status
  /// frames end there, event frames (ring/silenced/snoozed) additionally
  /// go to the [onClockEvent] hook.
  void _handleRadarFrame(int kind, Map<String, dynamic> payload) {
    final host = _radarHost;
    if (host != null) {
      // maybeAutoSync is throttled to one auto session per minute, so a
      // chatty radar cannot hammer the server.
      unawaited(maybeAutoSync(host));
    }
    final event = clockEventFromFrame(kind, payload);
    if (event == null) return;
    final hook = onClockEvent;
    if (hook != null) {
      hook(event);
    } else {
      debugPrint('[ClockSync] clock event: $event');
    }
  }
}

/// Applies cloud-won (LWW) rows to Hive. The v5 payload carries only
/// text/done/done_at/pri (spec §13); every other local field is preserved.
class _RepositorySyncStore implements TodoSyncLocalStore {
  const _RepositorySyncStore();

  @override
  Future<void> upsertFromCloud(Todo todo) async {
    final existing = await StorageService.getTodoAsync(todo.id);
    if (existing == null) {
      await StorageService.saveTodo(todo);
      return;
    }
    await StorageService.updateTodo(
      Todo(
        id: existing.id,
        text: todo.text,
        isCompleted: todo.isCompleted,
        createdAt: existing.createdAt,
        dueDate: existing.dueDate,
        startDate: existing.startDate,
        priority: todo.priority,
        tags: existing.tags,
        completedAt: todo.completedAt,
        notes: existing.notes,
        folderId: existing.folderId,
        reminderOffsetsMinutes: existing.reminderOffsetsMinutes,
        repeatType: existing.repeatType,
        repeatInterval: existing.repeatInterval,
        repeatDays: existing.repeatDays,
        repeatEndDate: existing.repeatEndDate,
        parentRecurringTaskId: existing.parentRecurringTaskId,
        sourceCalendarColor: existing.sourceCalendarColor,
        sourceCalendarName: existing.sourceCalendarName,
        isDeleted: existing.isDeleted,
        durationMinutes: existing.durationMinutes,
        deletedAt: existing.deletedAt,
      ),
    );
  }

  @override
  Future<void> deleteFromCloud(String taskId) async {
    // Server-side deletion (§9a R2 — another device's delete or a §13
    // roll-off): goes to the recycle bin, NOT a hard delete. This is
    // intentional and matches what a local delete does —
    // StorageService.deleteTodo only sets isDeleted/deletedAt, so the
    // task stays recoverable in the app's recycle bin until it is
    // restored or the bin's retention purge runs (permanentlyDeleteTodo
    // is the separate, explicit hard delete).
    await StorageService.deleteTodo(taskId);
  }
}
