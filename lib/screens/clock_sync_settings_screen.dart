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

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import '../sync/crypto.dart';
import '../sync/sync_service.dart';

/// Minimal settings surface for the optional clock sync: server URL,
/// invite paste, password, enable switch, sync-now and status.
class ClockSyncSettingsScreen extends ConsumerStatefulWidget {
  const ClockSyncSettingsScreen({super.key});

  @override
  ConsumerState<ClockSyncSettingsScreen> createState() =>
      _ClockSyncSettingsScreenState();
}

class _ClockSyncSettingsScreenState
    extends ConsumerState<ClockSyncSettingsScreen> {
  final _serverUrlController = TextEditingController();
  final _inviteController = TextEditingController();
  final _passwordController = TextEditingController();
  bool _enabled = false;
  bool _busy = false;
  String _status = '';

  @override
  void initState() {
    super.initState();
    _loadState();
  }

  @override
  void dispose() {
    _serverUrlController.dispose();
    _inviteController.dispose();
    _passwordController.dispose();
    super.dispose();
  }

  Future<void> _loadState() async {
    final svc = ClockSyncService.instance;
    _serverUrlController.text = await svc.getServerUrl();
    _enabled = await svc.isEnabled();
    final unlocked = await svc.hasKeys();
    final lastAt = await svc.lastSyncAt();
    if (!mounted) return;
    setState(() {
      _status = unlocked
          ? 'Unlocked.${lastAt == null ? '' : ' Last sync: ${lastAt.toLocal()}'}'
          : 'Paste an invite from your clock CLI to connect.';
    });
  }

  Future<void> _toggleEnabled(bool value) async {
    await ClockSyncService.instance.setEnabled(value);
    // Match the /ws radar (§10) to the new state: maintained while
    // enabled + unlocked, down otherwise.
    await ClockSyncService.instance.syncRadarState();
    if (!mounted) return;
    setState(() => _enabled = value);
  }

  Future<void> _unlock() async {
    setState(() {
      _busy = true;
      _status = 'Deriving keys (argon2id)…';
    });
    try {
      final error = await ClockSyncService.instance.unlock(
        serverUrl: _serverUrlController.text,
        inviteJson: _inviteController.text.trim(),
        password: _passwordController.text,
      );
      if (!mounted) return;
      setState(() => _status = error.isEmpty ? 'Connected.' : error);
      if (error.isEmpty) {
        _inviteController.clear();
        _passwordController.clear();
        // Fresh unlock: bring the /ws radar up (if sync is enabled).
        await ClockSyncService.instance.syncRadarState();
      }
    } on ClockCryptoException catch (e) {
      if (mounted) setState(() => _status = e.message);
    } catch (e) {
      if (mounted) setState(() => _status = 'Unlock failed: $e');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _syncNow() async {
    setState(() {
      _busy = true;
      _status = 'Syncing…';
    });
    try {
      final report = await ClockSyncService.instance.syncNow(
        ClockSyncRefs.fromWidgetRef(ref),
      );
      if (!mounted) return;
      setState(() {
        _status = report.isOk
            ? 'Synced: ${report.pulled} pulled, ${report.pushed} pushed, '
                  '${report.rolledOff} rolled off.'
            : 'Sync problem: ${report.message}';
      });
    } catch (e) {
      if (mounted) setState(() => _status = 'Sync failed: $e');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('Clock Sync')),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          SwitchListTile(
            title: const Text('Enable clock sync'),
            subtitle: const Text(
              'Off by default. Mirrors todos to your clock server.',
            ),
            value: _enabled,
            onChanged: _busy ? null : _toggleEnabled,
          ),
          const SizedBox(height: 8),
          TextField(
            controller: _serverUrlController,
            decoration: const InputDecoration(
              labelText: 'Server URL',
              hintText: 'https://clock.example.com',
              border: OutlineInputBorder(),
            ),
            keyboardType: TextInputType.url,
            autocorrect: false,
          ),
          const SizedBox(height: 12),
          TextField(
            controller: _inviteController,
            decoration: const InputDecoration(
              labelText: 'Invite (paste from your clock CLI)',
              border: OutlineInputBorder(),
            ),
            maxLines: 4,
            autocorrect: false,
          ),
          const SizedBox(height: 12),
          TextField(
            controller: _passwordController,
            decoration: const InputDecoration(
              labelText: 'Password (password invites only)',
              helperText:
                  'At least 40 characters. Leave empty for passwordless '
                  'invites.',
              border: OutlineInputBorder(),
            ),
            obscureText: true,
            autocorrect: false,
          ),
          const SizedBox(height: 16),
          FilledButton(
            onPressed: _busy ? null : _unlock,
            child: const Text('Unlock with invite'),
          ),
          const SizedBox(height: 8),
          OutlinedButton(
            onPressed: _busy ? null : _syncNow,
            child: const Text('Sync now'),
          ),
          const SizedBox(height: 16),
          Text(_status),
        ],
      ),
    );
  }
}
