import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart'
    show ExternalLibrary;
import 'package:krippgc_flutter/krippgc_flutter.dart';

Uint8List bytes(String value) => Uint8List.fromList(utf8.encode(value));

void check(bool condition, String message) {
  if (!condition) throw StateError(message);
}

bool equalBytes(List<int> a, List<int> b) =>
    a.length == b.length &&
    Iterable<int>.generate(a.length).every((i) => a[i] == b[i]);

Future<void> rejects(Future<void> Function() run, BridgeError expected) async {
  try {
    await run();
  } on BridgeError catch (error) {
    check(error == expected, 'Expected $expected, got $error');
    return;
  }
  throw StateError('Expected $expected');
}

Future<void> main(List<String> args) async {
  const help = '''Uji enkripsi, berbagi dan pemulihan dengan data sementara.
Dari folder bindings/flutter, jalankan salah satu perintah berikut.
Windows  dart run bin/smoke.dart rust/target/release/krippgc_flutter.dll
Linux    dart run bin/smoke.dart rust/target/release/libkrippgc_flutter.so''';
  if (args.contains('--help') || args.contains('-h')) {
    stdout.writeln(help);
    return;
  }
  if (args.length != 1) {
    stderr.writeln(help);
    exitCode = 2;
    return;
  }
  if (!await File(args.first).exists()) {
    stderr.writeln(
        'Library tidak ditemukan. Jalankan cargo build --release --locked --manifest-path rust/Cargo.toml dari bindings/flutter.');
    exitCode = 2;
    return;
  }
  await KripPgcBridge.init(
      externalLibrary: ExternalLibrary.open(File(args.single).absolute.path));
  final directory = await Directory.systemTemp.createTemp('krippgc-frb-');
  String file(String name) => '${directory.path}${Platform.pathSeparator}$name';
  try {
    final password = bytes('temporary test password');
    final alice = await createIdentity(password: password);
    final bob = await createIdentity(password: password);
    check(
        equalBytes(
            await fingerprint(publicKey: bob.publicKey), bob.fingerprint),
        'Public fingerprint mismatch');
    check(
        equalBytes(
            await identityPublicKey(
                encryptedIdentity: bob.encryptedIdentity, password: password),
            bob.publicKey),
        'Authenticated public key mismatch');
    final data = Uint8List.fromList(List<int>.generate(150000, (i) => i % 251));
    await File(file('media.bin')).writeAsBytes(data);
    final envelopes = await encrypt(
        inputPath: file('media.bin'),
        payloadPath: file('shared.kpgf'),
        recipients: [alice.publicKey, bob.publicKey]);
    check(envelopes.length == 2, 'Expected two envelopes');

    Future<void> open(IdentityBundle id, Uint8List envelope, String out,
            {String payload = 'shared.kpgf'}) =>
        decrypt(
            payloadPath: file(payload),
            outputPath: file(out),
            envelope: envelope,
            encryptedIdentity: id.encryptedIdentity,
            password: password);

    await rejects(() => open(bob, envelopes.first, 'wrong.bin'),
        BridgeError.authentication);
    check(!await File(file('wrong.bin')).exists(),
        'Unauthorized file was published');
    await open(bob, envelopes[1], 'bob.bin');
    check(equalBytes(await File(file('bob.bin')).readAsBytes(), data),
        'Media changed');
    await rejects(() => open(bob, envelopes[1], 'bob.bin'),
        BridgeError.destinationExists);
    final damaged = await File(file('shared.kpgf')).readAsBytes();
    damaged[damaged.length - 1] ^= 1;
    await File(file('damaged.kpgf')).writeAsBytes(damaged);
    await rejects(
        () => open(bob, envelopes[1], 'damaged.bin', payload: 'damaged.kpgf'),
        BridgeError.authentication);
    check(!await File(file('damaged.bin')).exists(),
        'Tampered file was published');

    final wrapped = await rewrap(
        payloadPath: file('shared.kpgf'),
        envelope: envelopes.first,
        encryptedIdentity: alice.encryptedIdentity,
        password: password,
        recipient: bob.publicKey);
    final original = await exportRecovery(
        encryptedIdentity: bob.encryptedIdentity, password: password);
    final next = await rotateRecovery(
        encryptedBackup: original.encryptedBackup,
        recoveryKey: original.recoveryKey);
    final restored = await restoreRecovery(
        encryptedBackup: next.encryptedBackup,
        recoveryKey: next.recoveryKey,
        newPassword: password);
    check(equalBytes(restored.fingerprint, bob.fingerprint),
        'Recovered identity changed');
    await verify(
        payloadPath: file('shared.kpgf'),
        envelope: wrapped,
        encryptedIdentity: restored.encryptedIdentity,
        password: password);
    await open(restored, wrapped, 'restored.bin');
    check(equalBytes(await File(file('restored.bin')).readAsBytes(), data),
        'Restored media changed');
    stdout.writeln(
        'Lulus — identitas, fingerprint, berbagi, verifikasi, rewrap, pemulihan dan penanganan error.');
  } finally {
    await directory.delete(recursive: true);
    KripPgcBridge.dispose();
  }
}
