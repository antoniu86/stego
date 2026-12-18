"""Hiding and showing stream: memory does not grow with the size of the files.

Measured 18 Dec 2026 on a 128 MiB secret: the version 1 code peaked at
670 MiB, this code at 105 MiB, 64 MiB of which is Argon2id itself. The
limits below sit far enough under "one whole copy of the secret in memory"
that keeping one would fail the test.
"""

import subprocess
import sys
import textwrap

import pytest

resource = pytest.importorskip('resource')  # POSIX only

from .conftest import ROOT

SIZE_MIB = 96

PRELUDE = textwrap.dedent('''
    import hashlib, os, resource, struct, sys, tarfile
    from pathlib import Path
    sys.path.insert(0, sys.argv[1])
    from cli.core import StegoCore
    work = Path(sys.argv[2])
    secret, carrier = work / 'secret.bin', work / 'carrier.jpg'
    with open(secret, 'wb') as f:
        for _ in range(SIZE_MIB):
            f.write(os.urandom(1 << 20))
    carrier.write_bytes(os.urandom(1 << 20))
    core = StegoCore()

    def peak_mib():
        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return peak / (1 << 20) if sys.platform == 'darwin' else peak / 1024
''')

V2 = PRELUDE + textwrap.dedent('''
    core.hide_data(secret, carrier, work / 'out.jpg', 'pw')
    core.show_data(work / 'out.jpg', work / 'shown', 'pw')
    assert (work / 'shown/data/secret.bin').stat().st_size == SIZE_MIB << 20
    print(peak_mib())
''')

# Writes a large version 1 file in blocks (stego 2 only writes version 2),
# then measures only the reading.
V1 = PRELUDE + textwrap.dedent('''
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    archive = work / 'a.tar.gz'
    with tarfile.open(archive, 'w:gz', compresslevel=1) as tar:
        tar.add(secret, arcname='data/secret.bin')
    salt, iv = os.urandom(16), os.urandom(16)
    enc = Cipher(algorithms.AES(core.derive_key('pw', salt)), modes.CBC(iv)).encryptor()
    body = work / 'body'
    with open(archive, 'rb') as src, open(body, 'wb') as dst:
        dst.write(salt + iv)
        size = archive.stat().st_size
        while True:
            block = src.read(1 << 20)
            if len(block) < 1 << 20:
                pad = 16 - (size % 16)
                dst.write(enc.update(block + bytes([pad]) * pad) + enc.finalize())
                break
            dst.write(enc.update(block))
    digest = hashlib.sha256()
    with open(body, 'rb') as b:
        for block in iter(lambda: b.read(1 << 20), b''):
            digest.update(block)
    name = b'carrier.jpg'
    with open(work / 'v1.jpg', 'wb') as out, open(body, 'rb') as b:
        out.write(carrier.read_bytes() + b'STEG0DATA' + bytes([1]) + digest.digest()
                  + struct.pack('<H', len(name)) + name + struct.pack('<Q', body.stat().st_size))
        for block in iter(lambda: b.read(1 << 20), b''):
            out.write(block)
    for p in (archive, body, secret):
        p.unlink()
    before = peak_mib()
    core.show_data(work / 'v1.jpg', work / 'shown', 'pw')
    assert (work / 'shown/data/secret.bin').stat().st_size == SIZE_MIB << 20
    print(before, peak_mib())
''')


def run(script, tmp_path):
    script = script.replace('SIZE_MIB', str(SIZE_MIB))
    result = subprocess.run([sys.executable, '-c', script, str(ROOT), str(tmp_path)],
                            capture_output=True, text=True, timeout=600)
    assert result.returncode == 0, result.stderr
    return [float(x) for x in result.stdout.split()]


def test_v2_hide_and_show_stay_flat(tmp_path):
    (peak,) = run(V2, tmp_path)
    # Argon2id 64 MiB + about 40 MiB of Python; a whole 96 MiB copy would
    # take this past 200.
    assert peak < 135, f'peak {peak:.0f} MiB'


def test_v1_show_stays_flat(tmp_path):
    before, peak = run(V1, tmp_path)
    # Making the file costs a few MiB above the baseline; reading must add
    # far less than one 96 MiB copy.
    assert peak - before < 40, f'reading a v1 file added {peak - before:.0f} MiB'
