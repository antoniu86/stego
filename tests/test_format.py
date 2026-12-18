"""The v2 format, byte for byte, against the vectors in FORMAT.md.

The vectors were made by a separate implementation that does not import
stego (Argon2id from argon2-cffi, AES-GCM from cryptography), so these tests
check the layout and the key derivation, not just that stego agrees with
itself.
"""

import hashlib
import io

import pytest

from cli.core import (CHUNK_SIZE, TAG_SIZE, V2_HEADER, DamagedFile, StegoCore,
                      UnsupportedSettings, WrongPassword)

PASSWORD = 'correct horse battery staple'
SALT = bytes(range(16))

VECTOR_1_KEY = '853b272a44db1421c02962669a55eb0994f3cab385ed1c4c79253eee19bab49e'
VECTOR_1_BLOCK = (
    '5354454730444154410201000001000304000102030405060708090a0b0c0d0e0f102b00000000000000'
    'c263e3efa4cbcf176ba93d455dd4eae39bfd8a617e150141d38a02ca2e31d21c7e8d6c4066e11e4b9921dd'
)
VECTOR_2_SHA256 = 'ad432c7e34ee2de271672b4467dadd1f9f8df87591acd71db55eaaf2dd572371'
NFC_KEY = '4caea402ab0c9e0590cdef1a1cb2c5b1533a95bbb5a407adb52df872f57d7a49'


def write(core, archive, name='photo.jpg'):
    out = io.BytesIO()
    core.write_v2(out, PASSWORD, name, io.BytesIO(archive), len(archive), salt=SALT)
    return out.getvalue()


def test_header_is_42_bytes():
    assert V2_HEADER.size == 42


def test_vector_1_key(core):
    key = core.derive_key_v2(PASSWORD, SALT, memory_kib=65536, passes=3, lanes=4)
    assert key.hex() == VECTOR_1_KEY


def test_vector_1_block(core):
    assert write(core, b'hello stego v2\n').hex() == VECTOR_1_BLOCK


def test_vector_2_two_chunks(core):
    block = write(core, bytes(i % 251 for i in range(CHUNK_SIZE + 100)))
    assert len(block) == 65722
    assert hashlib.sha256(block).hexdigest() == VECTOR_2_SHA256


def test_vector_1_reads_back(core):
    block = bytes.fromhex(VECTOR_1_BLOCK)
    sink = io.BytesIO()
    name, _ = core._read_v2(io.BytesIO(block), 0, len(block), PASSWORD, sink, None)
    assert name == 'photo.jpg'
    assert sink.getvalue() == b'hello stego v2\n'


def test_composed_and_decomposed_passwords_give_one_key(core):
    composed = core.derive_key_v2('café', SALT, 65536, 3, 4)
    decomposed = core.derive_key_v2('café', SALT, 65536, 3, 4)
    assert composed == decomposed
    assert composed.hex() == NFC_KEY


@pytest.mark.parametrize('length', [0, 1, CHUNK_SIZE - 1, CHUNK_SIZE, CHUNK_SIZE + 1,
                                    2 * CHUNK_SIZE, 3 * CHUNK_SIZE + 7])
def test_stream_round_trip_at_chunk_edges(core, length):
    key = bytes(32)
    header = b'h' * 42
    plain = bytes(i % 256 for i in range(length))
    out = io.BytesIO()
    core.encrypt_stream(key, header, io.BytesIO(plain), length, out)
    assert len(out.getvalue()) == StegoCore.payload_length(length)
    back = io.BytesIO()
    out.seek(0)
    core.decrypt_stream(key, header, out, len(out.getvalue()), back)
    assert back.getvalue() == plain


def stream(core, chunks):
    key, header = bytes(32), b'h' * 42
    plain = bytes(range(256)) * (CHUNK_SIZE * chunks // 256)
    out = io.BytesIO()
    core.encrypt_stream(key, header, io.BytesIO(plain), len(plain), out)
    return key, header, bytearray(out.getvalue())


def decrypt(core, key, header, data):
    core.decrypt_stream(key, header, io.BytesIO(bytes(data)), len(data), io.BytesIO())


def test_swapped_chunks_are_refused(core):
    key, header, data = stream(core, 3)
    size = CHUNK_SIZE + TAG_SIZE
    first, second = data[size:2 * size], data[2 * size:3 * size]
    data[size:2 * size], data[2 * size:3 * size] = second, first
    with pytest.raises(DamagedFile):
        decrypt(core, key, header, data)


def test_a_dropped_last_chunk_is_refused(core):
    key, header, data = stream(core, 3)
    with pytest.raises(DamagedFile):
        decrypt(core, key, header, data[:2 * (CHUNK_SIZE + TAG_SIZE)])


def test_an_extra_empty_last_chunk_is_refused(core):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    key, header, data = stream(core, 1)
    # Re-encrypt the one chunk as not-last and add an empty last chunk: a
    # second encoding of the same plaintext, which readers must refuse.
    plain = bytes(range(256)) * (CHUNK_SIZE // 256)
    aead = AESGCM(key)
    data = aead.encrypt(StegoCore.chunk_nonce(0, False), plain, header) + \
        aead.encrypt(StegoCore.chunk_nonce(1, True), b'', header)
    with pytest.raises(DamagedFile):
        decrypt(core, key, header, data)


def test_a_changed_header_is_refused(core):
    key, header, data = stream(core, 1)
    with pytest.raises(WrongPassword):
        core.decrypt_stream(key, b'H' + header[1:], io.BytesIO(bytes(data)), len(data), io.BytesIO())


@pytest.mark.parametrize('memory_kib, passes, lanes', [
    (0xFFFFFFFF, 3, 4),      # 4 TiB
    (1024 * 1024 + 1, 3, 4),
    (65536, 0, 4),
    (65536, 17, 4),
    (65536, 3, 0),
    (65536, 3, 200),
    (8, 1, 2),               # less than 8 KiB per lane
])
def test_hostile_settings_are_refused_before_any_key_is_derived(core, monkeypatch, memory_kib, passes, lanes):
    def boom(*a, **k):
        raise AssertionError('derived a key for settings that should be refused')
    monkeypatch.setattr(core, 'derive_key_v2', boom)
    header = StegoCore.v2_header(SALT, {'memory_kib': memory_kib, 'passes': passes, 'lanes': lanes}, 16)
    block = header + bytes(16)
    with pytest.raises(UnsupportedSettings):
        core._read_v2(io.BytesIO(block), 0, len(block), PASSWORD, io.BytesIO(), None)


def test_unknown_kdf_or_chunk_size_is_refused(core):
    header = bytearray(StegoCore.v2_header(SALT, core.KDF_DEFAULTS, 16))
    for at, value in ((10, 2), (33, 20)):  # kdf id, chunk size log2
        bad = bytearray(header)
        bad[at] = value
        block = bytes(bad) + bytes(16)
        with pytest.raises(UnsupportedSettings):
            core._read_v2(io.BytesIO(block), 0, len(block), PASSWORD, io.BytesIO(), None)


def test_format_md_carries_the_same_vectors():
    from .conftest import ROOT
    text = ROOT.joinpath('FORMAT.md').read_text().replace('\n', '')
    for value in (VECTOR_1_KEY, VECTOR_1_BLOCK, VECTOR_2_SHA256, NFC_KEY):
        assert value in text
