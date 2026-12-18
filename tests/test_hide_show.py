"""Hiding and showing whole files: v2 round trips, v1 files, damage, safety."""

import hashlib
import io
import os
import struct
import tarfile

import pytest

from cli import core as core_module
from cli.core import (CHUNK_SIZE, MAGIC_MARKER, TAG_SIZE, V2_HEADER, DamagedFile,
                      NeedsNewerCryptography, StegoCore, StegoError, WrongPassword)

from .conftest import FIXTURE_PASSWORD, FIXTURES


@pytest.fixture
def carrier(tmp_path):
    path = tmp_path / 'unique-carrier-name.jpg'
    path.write_bytes(b'\xff\xd8' + os.urandom(5000) + b'\xff\xd9')
    return path


def hide(core, tmp_path, carrier, content=b'top secret', password='pw', name='secret.txt'):
    secret = tmp_path / name
    secret.write_bytes(content)
    out = tmp_path / 'hidden.jpg'
    core.hide_data(secret, carrier, out, password)
    return out


# ----------------------------------------------------------------- round trips

def test_file_round_trip(fast_core, tmp_path, carrier):
    out = hide(fast_core, tmp_path, carrier)
    assert out.read_bytes().startswith(carrier.read_bytes())
    stats = fast_core.show_data(out, tmp_path / 'shown', 'pw')
    assert (tmp_path / 'shown/data/secret.txt').read_bytes() == b'top secret'
    assert (tmp_path / 'shown/original/unique-carrier-name.jpg').read_bytes() == carrier.read_bytes()
    assert stats['original_filename'] == 'unique-carrier-name.jpg'
    assert stats['original_size'] == carrier.stat().st_size
    assert stats['files_count'] == 1


def test_new_files_are_version_2(fast_core, tmp_path, carrier):
    out = hide(fast_core, tmp_path, carrier).read_bytes()
    at = out.rfind(MAGIC_MARKER)
    assert out[at + 9] == 2


def test_defaults_match_the_plan(core):
    assert core.KDF_DEFAULTS == {'memory_kib': 65536, 'passes': 3, 'lanes': 4}


def test_folder_round_trip(fast_core, tmp_path, carrier):
    folder = tmp_path / 'notes'
    (folder / 'sub').mkdir(parents=True)
    (folder / 'a.txt').write_text('first')
    (folder / 'sub' / 'b.txt').write_text('second')
    out = tmp_path / 'hidden.jpg'
    stats = fast_core.hide_data(folder, carrier, out, 'pw')
    assert stats['files_count'] == 2
    fast_core.show_data(out, tmp_path / 'shown', 'pw')
    assert (tmp_path / 'shown/data/a.txt').read_text() == 'first'
    assert (tmp_path / 'shown/data/sub/b.txt').read_text() == 'second'


def test_empty_secret_round_trip(fast_core, tmp_path, carrier):
    out = hide(fast_core, tmp_path, carrier, content=b'')
    fast_core.show_data(out, tmp_path / 'shown', 'pw')
    assert (tmp_path / 'shown/data/secret.txt').read_bytes() == b''


def test_many_chunk_round_trip(fast_core, tmp_path, carrier):
    content = os.urandom(5 * CHUNK_SIZE + 123)   # random: gzip cannot shrink it
    out = hide(fast_core, tmp_path, carrier, content=content)
    fast_core.show_data(out, tmp_path / 'shown', 'pw')
    assert (tmp_path / 'shown/data/secret.txt').read_bytes() == content


def test_the_carrier_can_be_its_own_output(fast_core, tmp_path, carrier):
    before = carrier.read_bytes()
    secret = tmp_path / 's.txt'
    secret.write_text('in place')
    fast_core.hide_data(secret, carrier, carrier, 'pw')
    assert carrier.read_bytes().startswith(before)
    fast_core.show_data(carrier, tmp_path / 'shown', 'pw')
    assert (tmp_path / 'shown/data/s.txt').read_text() == 'in place'


def test_nothing_is_left_behind_when_hiding_fails(fast_core, tmp_path, carrier, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError('disk full')
    monkeypatch.setattr(fast_core, 'encrypt_stream', boom)
    with pytest.raises(RuntimeError):
        hide(fast_core, tmp_path, carrier)
    assert not (tmp_path / 'hidden.jpg').exists()
    assert not list(tmp_path.glob('.stego_out_*'))


def test_the_carrier_name_is_not_stored_in_clear(fast_core, tmp_path, carrier):
    out = hide(fast_core, tmp_path, carrier).read_bytes()
    hidden = out[len(carrier.read_bytes()):]
    assert b'unique-carrier-name' not in hidden


def test_a_password_typed_composed_opens_with_decomposed(fast_core, tmp_path, carrier):
    out = hide(fast_core, tmp_path, carrier, password='café')
    fast_core.show_data(out, tmp_path / 'shown', 'café')
    assert (tmp_path / 'shown/data/secret.txt').read_bytes() == b'top secret'


# --------------------------------------------------------------- damage

def test_wrong_password(fast_core, tmp_path, carrier):
    out = hide(fast_core, tmp_path, carrier)
    with pytest.raises(WrongPassword):
        fast_core.show_data(out, tmp_path / 'shown', 'not it')
    assert not (tmp_path / 'shown').exists()      # nothing written


def big_hidden(fast_core, tmp_path, carrier):
    out = hide(fast_core, tmp_path, carrier, content=os.urandom(3 * CHUNK_SIZE))
    data = bytearray(out.read_bytes())
    return out, data, data.rfind(MAGIC_MARKER) + V2_HEADER.size


@pytest.mark.parametrize('where, error', [
    ('salt', WrongPassword),
    ('first chunk', WrongPassword),
    ('middle chunk', DamagedFile),
    ('last byte', DamagedFile),
])
def test_one_flipped_byte_is_refused(fast_core, tmp_path, carrier, where, error):
    out, data, payload = big_hidden(fast_core, tmp_path, carrier)
    at = {'salt': payload - 20, 'first chunk': payload + 5,
          'middle chunk': payload + CHUNK_SIZE + TAG_SIZE + 5, 'last byte': len(data) - 1}[where]
    data[at] ^= 0x01
    out.write_bytes(bytes(data))
    with pytest.raises(error):
        fast_core.show_data(out, tmp_path / 'shown', 'pw')
    assert not (tmp_path / 'shown').exists()


def test_a_cut_short_file_is_refused(fast_core, tmp_path, carrier):
    out, data, _ = big_hidden(fast_core, tmp_path, carrier)
    out.write_bytes(bytes(data[:-100]))
    with pytest.raises(DamagedFile):
        fast_core.show_data(out, tmp_path / 'shown', 'pw')


def test_a_cut_short_file_with_its_length_fixed_is_refused(fast_core, tmp_path, carrier):
    out, data, payload = big_hidden(fast_core, tmp_path, carrier)
    cut = CHUNK_SIZE + TAG_SIZE
    data = data[:-cut]
    length_at = payload - 8
    old = struct.unpack('<Q', data[length_at:payload])[0]
    data[length_at:payload] = struct.pack('<Q', old - cut)
    out.write_bytes(bytes(data))
    with pytest.raises(StegoError):
        fast_core.show_data(out, tmp_path / 'shown', 'pw')


def test_bytes_added_after_the_end_are_refused(fast_core, tmp_path, carrier):
    out, data, _ = big_hidden(fast_core, tmp_path, carrier)
    out.write_bytes(bytes(data) + b'extra')
    with pytest.raises(DamagedFile):
        fast_core.show_data(out, tmp_path / 'shown', 'pw')


def test_file_with_nothing_hidden(fast_core, tmp_path, carrier):
    with pytest.raises(StegoError, match='No hidden data'):
        fast_core.show_data(carrier, tmp_path / 'shown', 'pw')


def test_unknown_version(fast_core, tmp_path, carrier):
    out, data, _ = big_hidden(fast_core, tmp_path, carrier)
    data[data.rfind(MAGIC_MARKER) + 9] = 3
    out.write_bytes(bytes(data))
    with pytest.raises(StegoError, match='Unsupported version: 3'):
        fast_core.show_data(out, tmp_path / 'shown', 'pw')


# ----------------------------------------------------------------- version 1

def test_v1_file_fixture_still_opens(core, tmp_path):
    stats = core.show_data(FIXTURES / 'v1-file.jpg', tmp_path / 'shown', FIXTURE_PASSWORD)
    assert (tmp_path / 'shown/data/secret.txt').read_text() == 'The v1 fixture opens.\n'
    assert (tmp_path / 'shown/original/café carrier.jpg').read_bytes() == (FIXTURES / 'carrier.jpg').read_bytes()
    assert stats['original_filename'] == 'café carrier.jpg'


def test_v1_folder_fixture_still_opens(core, tmp_path):
    stats = core.show_data(FIXTURES / 'v1-folder.jpg', tmp_path / 'shown', FIXTURE_PASSWORD)
    assert stats['files_count'] == 2
    assert (tmp_path / 'shown/data/sub/b.txt').read_text() == 'second\n'


def test_v1_wrong_password(core, tmp_path):
    with pytest.raises(StegoError):
        core.show_data(FIXTURES / 'v1-file.jpg', tmp_path / 'shown', 'not it')


def test_v1_opens_without_argon2(core, tmp_path, monkeypatch):
    """With cryptography older than 44, old files open and hiding says what to do."""
    monkeypatch.setattr(core_module, 'Argon2id', None)
    core.show_data(FIXTURES / 'v1-file.jpg', tmp_path / 'shown', FIXTURE_PASSWORD)
    with pytest.raises(NeedsNewerCryptography):
        hide(core, tmp_path, FIXTURES / 'carrier.jpg')


# --------------------------------------------------------- stored names

def v1_with_name(core, name: bytes, password='pw', archive=None):
    if archive is None:
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode='w:gz') as tar:
            info = tarfile.TarInfo('data/x.txt')
            info.size = 2
            tar.addfile(info, io.BytesIO(b'hi'))
        archive = buf.getvalue()
    # v1's own encryption, written out here because hiding now makes v2.
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    salt, iv = os.urandom(16), os.urandom(16)
    pad = 16 - len(archive) % 16
    enc = Cipher(algorithms.AES(core.derive_key(password, salt)), modes.CBC(iv)).encryptor()
    encrypted = salt + iv + enc.update(archive + bytes([pad]) * pad) + enc.finalize()
    return (b'CARRIER' + MAGIC_MARKER + bytes([1]) + hashlib.sha256(encrypted).digest()
            + struct.pack('<H', len(name)) + name + struct.pack('<Q', len(encrypted)) + encrypted)


@pytest.mark.parametrize('name, lands_as', [
    (b'../../escaped.txt', 'escaped.txt'),
    (b'/tmp/stego-absolute.txt', 'stego-absolute.txt'),
    (b'..\\..\\win.txt', 'win.txt'),
    (b'..', 'carrier'),
    (b'', 'carrier'),
])
def test_a_v1_stored_name_cannot_leave_the_output_folder(core, tmp_path, name, lands_as):
    evil = tmp_path / 'evil.bin'
    evil.write_bytes(v1_with_name(core, name))
    out = tmp_path / 'a' / 'b' / 'out'
    core.show_data(evil, out, 'pw')
    assert (out / 'original' / lands_as).read_bytes() == b'CARRIER'
    written = {p for p in tmp_path.rglob('*') if p.is_file()}
    assert written == {evil, out / 'original' / lands_as, out / 'data' / 'x.txt'}


def test_a_v2_stored_name_cannot_leave_the_output_folder(fast_core, tmp_path):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w:gz') as tar:
        info = tarfile.TarInfo('data/x.txt')
        info.size = 2
        tar.addfile(info, io.BytesIO(b'hi'))
    archive = buf.getvalue()
    block = io.BytesIO()
    fast_core.write_v2(block, 'pw', '../../escaped.txt', io.BytesIO(archive), len(archive))
    evil = tmp_path / 'evil.bin'
    evil.write_bytes(b'CARRIER' + block.getvalue())
    out = tmp_path / 'a' / 'b' / 'out'
    fast_core.show_data(evil, out, 'pw')
    assert (out / 'original' / 'escaped.txt').read_bytes() == b'CARRIER'
    assert not (tmp_path / 'a' / 'escaped.txt').exists()


# ---------------------------------------------------------------------- scan

def test_scan_v2(fast_core, tmp_path, carrier):
    out = hide(fast_core, tmp_path, carrier)
    result = fast_core.scan_file(out)
    assert result['has_hidden_data'] and result['version'] == 2
    assert result['name_encrypted'] and result['original_filename'] is None
    assert result['kdf'] == {'id': 1, 'memory_kib': 64, 'passes': 1, 'lanes': 1}
    assert result['marker_position'] == carrier.stat().st_size


def test_scan_v1(core):
    result = core.scan_file(FIXTURES / 'v1-file.jpg')
    assert result['version'] == 1 and result['original_filename'] == 'café carrier.jpg'
    assert not result['name_encrypted']


def test_scan_clean_file(core, carrier):
    assert not core.scan_file(carrier)['has_hidden_data']


def test_the_marker_is_found_across_read_blocks(tmp_path):
    from cli.core import find_last
    data = b'x' * 100 + MAGIC_MARKER + b'y' * 50
    with open(tmp_path / 'f', 'wb') as f:
        f.write(data)
    with open(tmp_path / 'f', 'rb') as f:
        for block in (1, 4, 8, 9, 10, 64, 1000):
            assert find_last(f, MAGIC_MARKER, len(data), block=block) == 100


# ------------------------------------------------- archives that will not open

def test_v1_that_decrypts_to_junk_is_a_wrong_password(core, tmp_path):
    """About 1 wrong v1 password in 256 leaves valid-looking padding."""
    evil = tmp_path / 'junk.bin'
    evil.write_bytes(v1_with_name(core, b'c.jpg', archive=b'not a tar.gz at all'))
    with pytest.raises(WrongPassword):
        core.show_data(evil, tmp_path / 'out', 'pw')


def test_v2_with_a_broken_archive_is_damaged(fast_core, tmp_path):
    block = io.BytesIO()
    fast_core.write_v2(block, 'pw', 'c.jpg', io.BytesIO(b'not a tar.gz'), 12)
    evil = tmp_path / 'junk.bin'
    evil.write_bytes(b'CARRIER' + block.getvalue())
    with pytest.raises(DamagedFile):
        fast_core.show_data(evil, tmp_path / 'out', 'pw')


def test_errors_raised_by_a_subclass_while_extracting_pass_through(tmp_path, carrier):
    """The web app's size guard raises its own StegoError from extract_tarball."""
    class TooLarge(StegoError):
        pass

    class Guarded(StegoCore):
        KDF_DEFAULTS = {'memory_kib': 64, 'passes': 1, 'lanes': 1}

        def extract_tarball(self, tarball_path, extract_to):
            raise TooLarge()

    out = hide(Guarded(), tmp_path, carrier)
    with pytest.raises(TooLarge):
        Guarded().show_data(out, tmp_path / 'shown', 'pw')


# ------------------------------------------------------- fixes after review

def test_a_v1_length_past_the_end_is_damaged(core, tmp_path):
    data = bytearray(v1_with_name(core, b'c.jpg'))
    at = data.rfind(MAGIC_MARKER) + 9 + 1 + 32 + 2 + len(b'c.jpg')
    for length in (2 ** 63, 2 ** 40, len(data)):
        data[at:at + 8] = struct.pack('<Q', length)
        evil = tmp_path / 'long.bin'
        evil.write_bytes(bytes(data))
        with pytest.raises(DamagedFile):
            core.show_data(evil, tmp_path / 'out', 'pw')


def test_v1_bytes_after_the_data_are_still_ignored(core, tmp_path):
    """Version 1 never checked for them, so existing files may have them."""
    evil = tmp_path / 'extra.bin'
    evil.write_bytes(v1_with_name(core, b'c.jpg') + b'trailing')
    core.show_data(evil, tmp_path / 'out', 'pw')
    assert (tmp_path / 'out/data/x.txt').read_bytes() == b'hi'


def test_a_failed_v1_leaves_no_folders_behind(core, tmp_path):
    evil = tmp_path / 'junk.bin'
    evil.write_bytes(v1_with_name(core, b'c.jpg', archive=b'not a tar.gz at all'))
    with pytest.raises(WrongPassword):
        core.show_data(evil, tmp_path / 'new' / 'out', 'pw')
    assert not (tmp_path / 'new' / 'out').exists()


def test_a_failed_show_keeps_what_was_already_there(core, tmp_path):
    out = tmp_path / 'out'
    (out / 'original').mkdir(parents=True)
    (out / 'mine.txt').write_text('keep')
    (out / 'original' / 'c.jpg').write_text('keep too')
    evil = tmp_path / 'junk.bin'
    evil.write_bytes(v1_with_name(core, b'c.jpg', archive=b'not a tar.gz at all'))
    with pytest.raises(WrongPassword):
        core.show_data(evil, out, 'pw')
    assert (out / 'mine.txt').read_text() == 'keep'
    # The carrier was written over it; that file is not restored, but nothing
    # else that was there goes.
    assert (out / 'original').is_dir()
    assert not (out / 'data').exists()


def test_a_very_long_stored_name_is_shortened(fast_core, tmp_path):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w:gz') as tar:
        info = tarfile.TarInfo('data/x.txt')
        info.size = 2
        tar.addfile(info, io.BytesIO(b'hi'))
    archive = buf.getvalue()
    block = io.BytesIO()
    fast_core.write_v2(block, 'pw', 'é' * 300 + '.jpg', io.BytesIO(archive), len(archive))
    evil = tmp_path / 'long.bin'
    evil.write_bytes(b'CARRIER' + block.getvalue())
    stats = fast_core.show_data(evil, tmp_path / 'out', 'pw')
    assert len(stats['original_filename'].encode()) <= 255
    assert (tmp_path / 'out' / 'original' / stats['original_filename']).read_bytes() == b'CARRIER'


def test_a_subclass_may_override_only_some_limits(tmp_path, carrier):
    class Tight(StegoCore):
        KDF_DEFAULTS = {'memory_kib': 64, 'passes': 1, 'lanes': 1}
        KDF_LIMITS = {'memory_kib': (8, 256 * 1024)}

    out = hide(Tight(), tmp_path, carrier)
    Tight().show_data(out, tmp_path / 'shown', 'pw')
    from cli.core import UnsupportedSettings
    with pytest.raises(UnsupportedSettings):
        Tight().check_kdf(512 * 1024, 3, 4)


def test_the_output_never_gets_setuid(fast_core, tmp_path, carrier):
    carrier.chmod(0o4755)
    out = hide(fast_core, tmp_path, carrier)
    assert out.stat().st_mode & 0o7777 == 0o755


def test_old_python_fallback_refuses_links(core, tmp_path, monkeypatch):
    """Before Python 3.11.4 there is no filter='data' (Debian 12 has 3.11.2)."""
    real = tarfile.TarFile.extractall

    def old_extractall(self, path='.', members=None, *, numeric_owner=False, **kwargs):
        if 'filter' in kwargs:
            raise TypeError("extractall() got an unexpected keyword argument 'filter'")
        return real(self, path, members, numeric_owner=numeric_owner, filter='fully_trusted')

    monkeypatch.setattr(tarfile.TarFile, 'extractall', old_extractall)
    archive = tmp_path / 'a.tar.gz'
    with tarfile.open(archive, 'w:gz') as tar:
        link = tarfile.TarInfo('data/link')
        link.type = tarfile.SYMTYPE
        link.linkname = '/etc/passwd'
        tar.addfile(link)
    with pytest.raises(StegoError, match='Unsafe member'):
        core.extract_tarball(archive, tmp_path / 'out')
    assert not (tmp_path / 'out' / 'data' / 'link').exists()
