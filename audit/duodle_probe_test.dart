// Run in an isolated Duodle checkout. These tests document current mock behavior.
import 'dart:io';

import 'package:duodle/core/data/mock_backend.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  final backend = MockBackend();
  const password = 'synthetic-test-only';
  const alice = 'alice@example.invalid';
  if (const bool.fromEnvironment('FRESH_DEVICE')) {
    test(
      'fresh mock cannot log into a previously registered account',
      () async {
        await expectLater(
          backend.login(email: alice, password: password),
          throwsA(isA<AuthException>()),
        );
      },
    );
    return;
  }
  test('mock login and pairing retain original JPEG bytes', () async {
    for (final name in ['alice', 'bob']) {
      final email = '$name@example.invalid';
      final user = await backend.register(
        email: email,
        password: password,
        displayName: name,
      );
      final session = await backend.login(email: email, password: password);
      expect(session.id, user.id);
    }
    final a = await backend.login(email: alice, password: password);
    final b = await backend.login(
      email: 'bob@example.invalid',
      password: password,
    );
    final invite = await backend.createInvite(a);
    final couple = await backend.acceptInvite(acceptor: b, code: invite.code);
    final jpeg = await File('audit.jpg').readAsBytes();
    final memory = await backend.addMemory(
      author: a,
      couple: couple,
      memoryDate: DateTime.now(),
      photos: [jpeg],
    );
    final stored = backend
        .memoriesOf(couple)
        .singleWhere((m) => m.id == memory.id);
    expect(
      stored.photos.single,
      orderedEquals(await File('audit.jpg').readAsBytes()),
    );
  });
}
