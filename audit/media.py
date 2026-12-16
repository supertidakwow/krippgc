"""Linux CLI integration audit. Temporary folders model endpoints, not a network."""
import hashlib
import secrets
import shutil
import subprocess
import tempfile
from pathlib import Path

import pexpect

BIN = str(Path(__file__).resolve().parents[1] / 'target/release/krippgc')
if not __debug__:
    raise RuntimeError('Assertions must be enabled')


def run(device, *args, passwords=(), reject=False):
    child = pexpect.spawn(BIN, list(map(str, args)), cwd=str(device),
                          encoding='utf-8', timeout=30)
    transcript = []
    for password in passwords:
        child.expect_exact(': ')
        transcript.append(child.before)
        child.sendline(password)
    child.expect(pexpect.EOF)
    result = ''.join(transcript) + child.before
    child.close()
    assert child.exitstatus == (1 if reject else 0), (args[0], result)
    if reject:
        assert 'Gagal' in result
    return result


def media(path, source, *args):
    subprocess.run(['ffmpeg', '-loglevel', 'error', '-f', 'lavfi', '-i', source,
                    '-threads', '1', *args, str(path)], check=True)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def audit(root):
    alice, bob, server, offline, new = [root / n for n in
                                        ('alice', 'bob', 'server', 'offline', 'new')]
    for folder in (alice, bob, server, offline, new):
        folder.mkdir()
    passwords = {d: secrets.token_hex(16) for d in (alice, bob, new)}
    pins = {}
    for d in (alice, bob):
        pub = d.name + '.kpgp'
        result = run(d, 'keygen', pub, 'id.kpgr', passwords=[passwords[d]] * 2)
        pins[d] = digest(d / pub)
        assert pins[d] in result
        shutil.copy(d / pub, server)
    assert pins[alice] != pins[bob]
    assert digest(server / 'alice.kpgp') != pins[bob]
    print('1  Distinct identities, local encrypted backups and public directory OK')

    def upload(owner, name, recipients):
        keys = []
        for d in recipients:
            pk = server / (d.name + '.kpgp')
            assert digest(pk) == pins[d]
            keys.extend(['--recipient', str(pk)])
        payload = name + '.kpgf'
        run(owner, 'multi', '--input', name, '--payload', payload, *keys)
        for file in owner.glob(payload + '*'):
            shutil.copy(file, server)
        assert len(list(server.glob(payload + '.*.kpge'))) == len(recipients)
        assert (server / payload).read_bytes()[:5] == b'KPGF\x01'
        print(name, (owner / name).stat().st_size, (server / payload).stat().st_size,
              len(recipients), digest(owner / name))

    def restore(d, name, index, expected=None, payload=None):
        out = d / ('out-' + secrets.token_hex(5))
        env = server / f'{name}.kpgf.{index}.kpge'
        run(d, 'decrypt', 'id.kpgr', payload or server / (name + '.kpgf'), env,
            out, passwords=[passwords[d]], reject=expected is None)
        if expected is None:
            assert not out.exists()
        else:
            assert digest(out) == expected

    hashes = {}
    for owner, other in ((alice, bob), (bob, alice)):
        for shared in (False, True):
            name = owner.name + ('-shared.jpg' if shared else '-private.jpg')
            width = 640 + len(hashes) * 16
            media(owner / name, f'testsrc2=s={width}x480', '-frames:v', '1')
            hashes[name] = digest(owner / name)
            upload(owner, name, [owner, other] if shared else [owner])
            restore(owner, name, 1, hashes[name])
            restore(other, name, 1)
            if shared:
                restore(other, name, 2, hashes[name])
    print('2  Private and shared JPEGs both ways OK. Wrong envelopes rejected')

    media(alice / 'clip.mp4', 'testsrc2=s=640x360:r=25', '-t', '5', '-c:v', 'mpeg4')
    media(alice / 'sound.wav', 'sine=frequency=440:sample_rate=48000', '-t', '3')
    for name in ('clip.mp4', 'sound.wav'):
        assert (alice / name).stat().st_size > 65536
        hashes[name] = digest(alice / name)
        upload(alice, name, [bob])
        restore(bob, name, 1, hashes[name])
        restore(alice, name, 1)
        data = bytearray((server / (name + '.kpgf')).read_bytes())
        changed = root / 'damaged'
        changed.write_bytes(data[:-1])
        restore(bob, name, 1, payload=changed)
        data[-1] ^= 1
        changed.write_bytes(data)
        restore(bob, name, 1, payload=changed)
    restore(bob, 'clip.mp4', 1, payload=server / 'sound.wav.kpgf')
    print('3  MP4 + WAV OK. Truncation, modified tag and payload mismatch rejected')

    # A separate uploader with only Bob's public key can make a valid pair.
    # This is a protocol limitation, not a tag forgery.
    other = root / 'other'
    other.mkdir()
    (other / 'message').write_bytes(b'unauthenticated test sender')
    run(other, 'encrypt', server / 'bob.kpgp', 'message', 'p', 'e')
    run(bob, 'verify', 'id.kpgr', other / 'p', other / 'e', passwords=[passwords[bob]])
    print('LIMIT  Valid pair from unknown sender passes integrity verification')

    key = offline / 'recovery.kpgk'
    run(alice, 'recovery-key', key)
    run(alice, 'export', 'id.kpgr', key, 'backup.kpgr', passwords=[passwords[alice]])
    shutil.copy(alice / 'backup.kpgr', server)
    assert all(p.suffix in {'.kpgp', '.kpgf', '.kpge', '.kpgr'} for p in server.iterdir())
    assert len(list(server.iterdir())) == 17
    print('Server inventory', sorted(p.name for p in server.iterdir()))
    # Remove only the disposable test endpoint before recovery.
    shutil.rmtree(alice)
    bad = offline / 'wrong.kpgk'
    run(new, 'recovery-key', bad)
    run(new, 'import', server / 'backup.kpgr', bad, 'id.kpgr', reject=True)
    assert not (new / 'id.kpgr').exists()
    result = run(new, 'import', server / 'backup.kpgr', key, 'id.kpgr',
                 passwords=[passwords[new]] * 2)
    assert pins[alice] in result
    for name, index in [('alice-private.jpg', 1), ('alice-shared.jpg', 1),
                        ('bob-shared.jpg', 2)]:
        restore(new, name, index, hashes[name])
    restore(new, 'bob-private.jpg', 1)
    restore(new, 'clip.mp4', 1)
    print('4  Recovery OK. Fingerprint and original access preserved')


with tempfile.TemporaryDirectory() as directory:
    audit(Path(directory))
