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

/// Clock protocol v5 crypto layer (spec §2, §3, §6, §8.6, §10).
///
/// Implements, byte-exact per PROTOCOL_v5.0.txt (v5.1):
///   - KEK  = argon2id(password, salt, m=65536 KiB, t=3, p=1, 32B)   §2/§3
///   - AES1 = AES-256-GCM-open(KEK, wrapped), wrapped = 60B =
///            12B nonce || 32B ct || 16B tag, AAD = ASCII("boot")    §3/§8.1
///   - subkeys = HKDF-SHA256(ikm = AES1, salt = "", info = "clock-v5/<domain>")
///     derived here (phone class): K_data, K_c2u, AUTH_UI              §3
///   - row AAD = u8(len(id)) || ASCII(id) || u32be(ver) || u32be(ep)  §6
///   - ws frame AAD = ASCII("ws") || u8(kind) || u32be(ts)            §10
///   - phone invite parse + unlock (password and passwordless paths)  §8.6
library;

import 'dart:convert';
import 'dart:math' show Random;
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:hashlib/hashlib.dart';

/// Errors raised by the clock crypto layer.
class ClockCryptoException implements Exception {
  final String message;
  const ClockCryptoException(this.message);

  @override
  String toString() => 'ClockCryptoException: $message';
}

/// Minimum password length (spec §2 PASSWORD_LEN_MIN).
const int kClockPasswordMinLength = 40;

/// Argon2id KDF defaults (spec §2 KDF_DEFAULT: m=65536 KiB, t=3, p=1).
const int kClockArgon2MemoryKiB = 65536;
const int kClockArgon2Iterations = 3;
const int kClockArgon2Parallelism = 1;

/// HKDF domain strings (spec §3, "clock-v5/<domain>").
const String kDomainKData = 'clock-v5/K_data';
const String kDomainKC2u = 'clock-v5/K_c2u';
const String kDomainAuthUi = 'clock-v5/AUTH_UI';

final AesGcm _aesGcm = AesGcm.with256bits();
final Hkdf _hkdf = Hkdf(hmac: Hmac.sha256(), outputLength: 32);

/// Derives a 32-byte subkey: HKDF-SHA256(ikm = AES1, salt = "", info = domain).
Future<Uint8List> deriveSubkey({
  required List<int> aes1,
  required String domain,
}) async {
  final key = await _hkdf.deriveKey(
    secretKey: SecretKey(aes1),
    nonce: const [],
    info: utf8.encode(domain),
  );
  final bytes = await key.extractBytes();
  return Uint8List.fromList(bytes);
}

/// Unwrapped phone-class key bundle (spec §3 ledger: phone Keystore holds
/// K_data, K_c2u, AUTH_UI; AES1 is discarded after derivation).
class ClockKeys {
  final Uint8List kData;
  final Uint8List kC2u;
  final String authUiHex; // 64 lowercase hex chars
  final int ep; // epoch the keys are bound to (from invite / config)

  const ClockKeys({
    required this.kData,
    required this.kC2u,
    required this.authUiHex,
    required this.ep,
  });
}

/// Parsed phone invite (spec §8.6, invite JSON v1).
class ClockInvite {
  final int ep;
  final String? kdf; // "argon2id" (or null on the passwordless variant)
  final Map<String, dynamic>? kdfParams;
  final List<int>? salt; // 16 bytes
  final List<int>? wrapped; // 60 bytes (password path only)
  final String authUiHex; // 64 lowercase hex chars
  final List<int>? aes1; // 32 bytes (passwordless path only)

  const ClockInvite({
    required this.ep,
    this.kdf,
    this.kdfParams,
    this.salt,
    this.wrapped,
    required this.authUiHex,
    this.aes1,
  });

  bool get isPasswordless => aes1 != null;

  /// JSON serialization for caching the invite before first unlock.
  Map<String, dynamic> toJson() => {
    'v': 1,
    'ep': ep,
    if (kdf != null) 'kdf': kdf,
    if (kdfParams != null) 'kdf_params': kdfParams,
    if (salt != null) 'salt': _hexEncode(salt!),
    if (wrapped != null) 'wrapped': base64Encode(wrapped!),
    'auth_ui': authUiHex,
    if (aes1 != null) 'aes1': base64Encode(aes1!),
  };
}

/// Parses and shape-validates an invite JSON string (spec §8.6, §9a R4).
ClockInvite parseClockInvite(String jsonText) {
  final dynamic decoded;
  try {
    decoded = jsonDecode(jsonText);
  } catch (_) {
    throw const ClockCryptoException('invite is not valid JSON');
  }
  if (decoded is! Map<String, dynamic> || decoded['v'] != 1) {
    throw const ClockCryptoException('invite: expected {"v":1,...}');
  }
  final ep = decoded['ep'];
  if (ep is! int || ep < 1) {
    throw const ClockCryptoException('invite: invalid ep');
  }
  final authUi = decoded['auth_ui'];
  if (authUi is! String || !RegExp(r'^[0-9a-f]{64}$').hasMatch(authUi)) {
    throw const ClockCryptoException('invite: auth_ui must be hex64');
  }
  final aes1B64 = decoded['aes1'];
  if (aes1B64 is String) {
    // Passwordless variant: {v, ep, aes1, auth_ui}.
    final aes1 = _b64Bytes(aes1B64, 32, 'invite aes1');
    return ClockInvite(ep: ep, authUiHex: authUi, aes1: aes1);
  }
  // Password variant: {v, ep, kdf, kdf_params, salt, wrapped, auth_ui}.
  final kdf = decoded['kdf'];
  if (kdf is! String || (kdf != 'argon2id' && kdf != 'pbkdf2')) {
    throw const ClockCryptoException('invite: unsupported kdf');
  }
  final params = decoded['kdf_params'];
  if (params is! Map<String, dynamic>) {
    throw const ClockCryptoException('invite: missing kdf_params');
  }
  final salt = _hexBytes(decoded['salt'] as String?, 16, 'invite salt');
  final wrapped = _b64Bytes(
    decoded['wrapped'] as String?,
    60,
    'invite wrapped',
  );
  return ClockInvite(
    ep: ep,
    kdf: kdf,
    kdfParams: params,
    salt: salt,
    wrapped: wrapped,
    authUiHex: authUi,
  );
}

/// Unlocks phone-class keys from an invite (spec §8.6).
///
/// Password path: KEK = argon2id(password, salt), unwrap AES1 from `wrapped`
/// with AAD "boot", then HKDF subkeys; AUTH_UI is cross-checked against the
/// invite's. Passwordless path: AES1 arrives directly, HKDF subkeys, same
/// cross-check. The password must be >= 40 chars (spec §2).
Future<ClockKeys> unlockClockKeys(ClockInvite invite, {String? password}) async {
  final Uint8List aes1;
  if (invite.isPasswordless) {
    if (password != null && password.isNotEmpty) {
      throw const ClockCryptoException(
        'passwordless invite: do not pass a password',
      );
    }
    aes1 = Uint8List.fromList(invite.aes1!);
  } else {
    if (password == null || password.isEmpty) {
      throw const ClockCryptoException('this invite requires a password');
    }
    if (password.length < kClockPasswordMinLength) {
      throw const ClockCryptoException(
        'password too short (minimum $kClockPasswordMinLength characters)',
      );
    }
    if (invite.kdf == 'pbkdf2') {
      // Read-compat only (spec §2 KDF_LEGACY); new bootstraps must not emit
      // it, and this client does not implement it.
      throw const ClockCryptoException(
        'pbkdf2 invites are legacy read-compat and unsupported here',
      );
    }
    if (invite.salt == null || invite.wrapped == null) {
      throw const ClockCryptoException('invite: missing salt or wrapped');
    }
    final mKiB = _intParam(invite.kdfParams, 'm_kib', kClockArgon2MemoryKiB);
    final t = _intParam(invite.kdfParams, 't', kClockArgon2Iterations);
    final p = _intParam(invite.kdfParams, 'p', kClockArgon2Parallelism);
    final kek = Argon2(
      type: Argon2Type.argon2id,
      parallelism: p,
      memorySizeKB: mKiB,
      iterations: t,
      hashLength: 32,
      salt: invite.salt,
    ).convert(utf8.encode(password));
    aes1 = await _unwrapAes1(Uint8List.fromList(kek.bytes), invite.wrapped!);
  }

  final kData = await deriveSubkey(aes1: aes1, domain: kDomainKData);
  final kC2u = await deriveSubkey(aes1: aes1, domain: kDomainKC2u);
  final authUi = await deriveSubkey(aes1: aes1, domain: kDomainAuthUi);
  final authUiHex = _hexEncode(authUi);
  if (authUiHex != invite.authUiHex) {
    throw const ClockCryptoException(
      'AUTH_UI cross-check failed: invite is corrupt or mistyped',
    );
  }
  return ClockKeys(
    kData: kData,
    kC2u: kC2u,
    authUiHex: authUiHex,
    ep: invite.ep,
  );
}

/// AES-256-GCM unwrap of the 60B bootstrap wrap, AAD = ASCII("boot") (§3).
Future<Uint8List> _unwrapAes1(
  Uint8List kek,
  List<int> wrapped,
) async {
  if (wrapped.length != 60) {
    throw const ClockCryptoException('wrapped blob must be 60 bytes');
  }
  final w = Uint8List.fromList(wrapped);
  final nonce = Uint8List.sublistView(w, 0, 12);
  final ct = Uint8List.sublistView(w, 12, 44);
  final tag = Uint8List.sublistView(w, 44, 60);
  try {
    final clear = await _aesGcm.decrypt(
      SecretBox(ct, nonce: nonce, mac: Mac(tag)),
      secretKey: SecretKey(kek),
      aad: utf8.encode('boot'),
    );
    if (clear.length != 32) {
      throw const ClockCryptoException('unwrapped AES1 is not 32 bytes');
    }
    return Uint8List.fromList(clear);
  } on SecretBoxAuthenticationError {
    throw const ClockCryptoException(
      'wrong password (GCM authentication failed)',
    );
  }
}

/// Row envelope AAD (spec §6): u8(len(id)) || id || u32be(ver) || u32be(ep).
Uint8List rowAad(String id, int ver, int ep) {
  final idBytes = ascii.encode(id);
  if (idBytes.isEmpty || idBytes.length > 255) {
    throw const ClockCryptoException('row id length out of range');
  }
  final out = Uint8List(1 + idBytes.length + 8);
  out[0] = idBytes.length;
  out.setAll(1, idBytes);
  out.setAll(1 + idBytes.length, _u32be(ver));
  out.setAll(5 + idBytes.length, _u32be(ep));
  return out;
}

/// Seals a row payload (§6): returns a fresh 12B nonce and the ciphertext
/// (ct includes the trailing 16B GCM tag).
Future<({Uint8List nonce, Uint8List ct})> sealRowPayload({
  required Uint8List kData,
  required String id,
  required int ver,
  required int ep,
  required List<int> payload,
}) async {
  final nonce = _randomBytes(12);
  final box = await _aesGcm.encrypt(
    payload,
    secretKey: SecretKey(kData),
    nonce: nonce,
    aad: rowAad(id, ver, ep),
  );
  final ct = Uint8List(box.cipherText.length + box.mac.bytes.length);
  ct.setAll(0, box.cipherText);
  ct.setAll(box.cipherText.length, box.mac.bytes);
  return (nonce: nonce, ct: ct);
}

/// Opens a row envelope (§6). Throws [ClockCryptoException] on any
/// authentication or shape failure (wrong key, wrong ep, corrupted row).
Future<List<int>> openRowPayload({
  required Uint8List kData,
  required String id,
  required int ver,
  required int ep,
  required List<int> nonce,
  required List<int> ct,
}) async {
  if (nonce.length != 12) {
    throw const ClockCryptoException('row nonce must be 12 bytes');
  }
  if (ct.length < 16) {
    throw const ClockCryptoException('row ct too short');
  }
  final data = Uint8List.fromList(ct);
  final body = Uint8List.sublistView(data, 0, data.length - 16);
  final tag = Uint8List.sublistView(data, data.length - 16);
  try {
    return await _aesGcm.decrypt(
      SecretBox(body, nonce: Uint8List.fromList(nonce), mac: Mac(tag)),
      secretKey: SecretKey(kData),
      aad: rowAad(id, ver, ep),
    );
  } on SecretBoxAuthenticationError {
    throw const ClockCryptoException(
      'row failed to authenticate (wrong key or epoch)',
    );
  }
}

/// WS frame AAD (spec §10): ASCII("ws") || u8(kind) || u32be(ts).
Uint8List wsFrameAad(int kind, int ts) {
  final ws = ascii.encode('ws');
  final out = Uint8List(ws.length + 1 + 4);
  out.setAll(0, ws);
  out[ws.length] = kind;
  out.setAll(ws.length + 1, _u32be(ts));
  return out;
}

/// Builds a WS radar frame (§10): kind u8 || ts u32be || nonce 12B || ct.
Future<Uint8List> buildWsFrame({
  required Uint8List kC2u,
  required int kind,
  required int ts,
  required List<int> payload,
}) async {
  final nonce = _randomBytes(12);
  final box = await _aesGcm.encrypt(
    payload,
    secretKey: SecretKey(kC2u),
    nonce: nonce,
    aad: wsFrameAad(kind, ts),
  );
  final ct = Uint8List(box.cipherText.length + box.mac.bytes.length);
  ct.setAll(0, box.cipherText);
  ct.setAll(box.cipherText.length, box.mac.bytes);
  final frame = Uint8List(1 + 4 + 12 + ct.length);
  frame[0] = kind;
  frame.setAll(1, _u32be(ts));
  frame.setAll(5, nonce);
  frame.setAll(17, ct);
  return frame;
}

/// Opens a WS radar frame (§10). Returns (kind, ts, payload).
/// The 120 s replay window (spec §10) is enforced against the
/// authenticated ts when [nowTs] is provided.
Future<({int kind, int ts, List<int> payload})> openWsFrame({
  required Uint8List kC2u,
  required List<int> frame,
  int? nowTs,
}) async {
  if (frame.length < 1 + 4 + 12 + 16) {
    throw const ClockCryptoException('ws frame too short');
  }
  final data = Uint8List.fromList(frame);
  final kind = data[0];
  final ts = _readU32be(data, 1);
  final nonce = Uint8List.sublistView(data, 5, 17);
  final ct = Uint8List.sublistView(data, 17);
  if (nowTs != null && (nowTs - ts).abs() > 120) {
    throw const ClockCryptoException('ws frame outside replay window');
  }
  final body = Uint8List.sublistView(ct, 0, ct.length - 16);
  final tag = Uint8List.sublistView(ct, ct.length - 16);
  try {
    final payload = await _aesGcm.decrypt(
      SecretBox(body, nonce: nonce, mac: Mac(tag)),
      secretKey: SecretKey(kC2u),
      aad: wsFrameAad(kind, ts),
    );
    return (kind: kind, ts: ts, payload: payload);
  } on SecretBoxAuthenticationError {
    throw const ClockCryptoException('ws frame failed to authenticate');
  }
}

Uint8List _u32be(int v) {
  if (v < 0 || v > 0xFFFFFFFF) {
    throw const ClockCryptoException('u32 out of range');
  }
  final out = Uint8List(4);
  out[0] = (v >> 24) & 0xFF;
  out[1] = (v >> 16) & 0xFF;
  out[2] = (v >> 8) & 0xFF;
  out[3] = v & 0xFF;
  return out;
}

int _readU32be(Uint8List b, int off) =>
    (b[off] << 24) | (b[off + 1] << 16) | (b[off + 2] << 8) | b[off + 3];

Uint8List _randomBytes(int n) {
  // OS entropy (Random.secure); nonces must be fresh per write (spec §6).
  final rng = Random.secure();
  return Uint8List.fromList(
    List<int>.generate(n, (_) => rng.nextInt(256)),
  );
}

String _hexEncode(List<int> bytes) {
  final sb = StringBuffer();
  for (final b in bytes) {
    sb.write(b.toRadixString(16).padLeft(2, '0'));
  }
  return sb.toString();
}

/// Strict lowercase-hex decode of exactly [expectedLen] bytes (§9a R4).
List<int> _hexBytes(String? hex, int expectedLen, String what) {
  if (hex is! String ||
      !RegExp('^[0-9a-f]{${expectedLen * 2}}\$').hasMatch(hex)) {
    throw ClockCryptoException('$what: expected $expectedLen-byte hex');
  }
  final out = <int>[];
  for (var i = 0; i < hex.length; i += 2) {
    out.add(int.parse(hex.substring(i, i + 2), radix: 16));
  }
  return out;
}

/// Strict base64 decode of exactly [expectedLen] bytes (§9a R4);
/// expectedLen < 0 means any length.
List<int> _b64Bytes(String? b64, int expectedLen, String what) {
  if (b64 is! String) {
    throw ClockCryptoException('$what: expected base64');
  }
  final Uint8List bytes;
  try {
    bytes = base64Decode(b64);
  } on FormatException {
    throw ClockCryptoException('$what: invalid base64');
  }
  if (expectedLen >= 0 && bytes.length != expectedLen) {
    throw ClockCryptoException('$what: expected $expectedLen bytes');
  }
  return bytes;
}

int _intParam(Map<String, dynamic>? params, String key, int fallback) {
  final v = params?[key];
  return v is int ? v : fallback;
}
