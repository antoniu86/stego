#!/usr/bin/env python3
"""
Steganography Core Module
Shared logic for hiding and scanning encrypted data in files.

The file format is described in FORMAT.md. New files are version 2:
Argon2id turns the password into a key, and AES-256-GCM encrypts the data in
64 KiB chunks, each one checked when it is read. Version 1 files (PBKDF2 and
AES-256-CBC) still open.
"""

import gzip
import hashlib
import os
import shutil
import stat
import struct
import tarfile
import tempfile
import unicodedata
import zlib
from pathlib import Path
from typing import Any, BinaryIO, Callable, Dict, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

try:  # Argon2id arrived in cryptography 44. Without it, v1 files still open.
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
except ImportError:  # pragma: no cover - depends on the installed version
    Argon2id = None

__version__ = '2.0'

# Magic marker to identify hidden data — note: STEG-zero-DATA, not letter O
MAGIC_MARKER = b'STEG0DATA'

VERSION = 2                  # the version new files are written as
KDF_ARGON2ID = 1
CHUNK_LOG2 = 16
CHUNK_SIZE = 1 << CHUNK_LOG2  # plaintext bytes per chunk
TAG_SIZE = 16
INNER_VERSION = 1

# marker, version, kdf, memory KiB, passes, lanes, salt, chunk size log2,
# payload length. Little-endian, no padding: 42 bytes.
V2_HEADER = struct.Struct('<9sBBIBB16sBQ')

IO_BLOCK = 4 * 1024 * 1024


class StegoError(Exception):
    """Custom exception for steganography errors"""
    pass


class WrongPassword(StegoError):
    """The password is wrong, or the hidden data was changed. They look the same."""

    def __init__(self, message='Wrong password, or the file was changed after the data was hidden'):
        super().__init__(message)


class DamagedFile(StegoError):
    """The hidden data is cut short, has extra bytes, or fails its check partway."""

    def __init__(self, message='The hidden data is damaged or incomplete'):
        super().__init__(message)


class UnsupportedSettings(StegoError):
    """The file asks for settings this reader refuses (for example, too much memory)."""

    def __init__(self, message='The hidden data uses settings this version of stego does not accept'):
        super().__init__(message)


class NeedsNewerCryptography(StegoError):
    def __init__(self):
        super().__init__(
            'stego needs the Python package cryptography 44 or newer for this. '
            'Update it with: pip3 install --upgrade "cryptography>=44"')


def safe_name(name: str) -> str:
    """The last part of a stored file name, safe to use as a single path component.

    The name comes from the file being read, so it is never trusted to stay
    inside the output folder.
    """
    base = name.replace('\\', '/').split('/')[-1]
    base = ''.join(ch for ch in base if ch >= ' ' and ch != '\x7f')
    if os.name == 'nt':
        base = base.replace(':', '_')
    base = base.encode('utf-8')[:255].decode('utf-8', errors='ignore')
    if base in ('', '.', '..'):
        base = 'carrier'
    return base


def find_last(f: BinaryIO, needle: bytes, size: int, block: int = IO_BLOCK) -> int:
    """Position of the last `needle` in the file, or -1. Reads backwards in blocks."""
    end = size
    tail = b''
    overlap = len(needle) - 1
    while end > 0:
        start = max(0, end - block)
        f.seek(start)
        buf = f.read(end - start) + tail
        i = buf.rfind(needle)
        if i != -1:
            return start + i
        tail = buf[:overlap]
        end = start
    return -1


def _copy_range(src: BinaryIO, dst: BinaryIO, length: int) -> None:
    while length > 0:
        piece = src.read(min(IO_BLOCK, length))
        if not piece:
            raise DamagedFile()
        dst.write(piece)
        length -= len(piece)


def _read_exact(src: BinaryIO, n: int) -> bytes:
    data = src.read(n)
    if len(data) != n:
        raise DamagedFile()
    return data


class _Joined:
    """read(n) over some bytes followed by a file."""

    def __init__(self, head: bytes, rest: BinaryIO):
        self.head = head
        self.rest = rest

    def read(self, n: int) -> bytes:
        out = self.head[:n]
        self.head = self.head[n:]
        if len(out) < n:
            out += self.rest.read(n - len(out))
        return out


class _InnerSink:
    """Takes the decrypted plaintext: the inner header first, then the archive."""

    def __init__(self, archive: BinaryIO):
        self.archive = archive
        self.head = bytearray()
        self.need = None
        self.name = None

    def write(self, data: bytes) -> None:
        if self.name is not None:
            self.archive.write(data)
            return
        self.head += data
        if self.need is None and len(self.head) >= 3:
            inner_version, name_len = struct.unpack('<BH', self.head[:3])
            if inner_version != INNER_VERSION:
                raise StegoError(f'Unsupported inner version: {inner_version}')
            self.need = 3 + name_len
        if self.need is not None and len(self.head) >= self.need:
            try:
                self.name = bytes(self.head[3:self.need]).decode('utf-8')
            except UnicodeDecodeError:
                raise DamagedFile()
            self.archive.write(bytes(self.head[self.need:]))
            self.head = bytearray()

    def finish(self) -> str:
        if self.name is None:
            raise DamagedFile()
        return self.name


class StegoCore:
    """Core steganography functionality"""

    # New files are written with these. They are stored in each file, so
    # changing them later does not stop older files opening.
    KDF_DEFAULTS = {'memory_kib': 65536, 'passes': 3, 'lanes': 4}

    # What a reader accepts, checked before any key is derived, so a hostile
    # file cannot make it allocate gigabytes. A subclass may tighten these.
    KDF_LIMITS = {'memory_kib': (8, 1024 * 1024), 'passes': (1, 16), 'lanes': (1, 16)}

    def __init__(self):
        self.backend = default_backend()

    # ------------------------------------------------------------- version 1 --

    def derive_key(self, password: str, salt: bytes) -> bytes:
        """Version 1 key: PBKDF2-HMAC-SHA256, 100,000 iterations."""
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=100000,
            backend=self.backend
        )
        return kdf.derive(password.encode())

    def decrypt_data(self, encrypted_data: bytes, password: str) -> bytes:
        """Version 1: AES-256-CBC with PKCS#7-style padding, no MAC."""
        if len(encrypted_data) < 48 or (len(encrypted_data) - 32) % 16:
            raise DamagedFile()

        salt = encrypted_data[:16]
        iv = encrypted_data[16:32]
        ciphertext = encrypted_data[32:]

        key = self.derive_key(password, salt)

        cipher = Cipher(
            algorithms.AES(key),
            modes.CBC(iv),
            backend=self.backend
        )
        decryptor = cipher.decryptor()

        padded_data = decryptor.update(ciphertext) + decryptor.finalize()

        # A wrong key almost always leaves padding that does not check out.
        padding_length = padded_data[-1]
        if not 1 <= padding_length <= 16 or \
                padded_data[-padding_length:] != bytes([padding_length]) * padding_length:
            raise WrongPassword()
        return padded_data[:-padding_length]

    # ------------------------------------------------------------- version 2 --

    def derive_key_v2(self, password: str, salt: bytes,
                      memory_kib: int, passes: int, lanes: int) -> bytes:
        """Version 2 key: Argon2id over the NFC-normalised password."""
        if Argon2id is None:
            raise NeedsNewerCryptography()
        secret = unicodedata.normalize('NFC', password).encode('utf-8')
        return Argon2id(salt=salt, length=32, iterations=passes,
                        lanes=lanes, memory_cost=memory_kib).derive(secret)

    def check_kdf(self, memory_kib: int, passes: int, lanes: int) -> None:
        limits = {**StegoCore.KDF_LIMITS, **self.KDF_LIMITS}
        for name, value in (('memory_kib', memory_kib), ('passes', passes), ('lanes', lanes)):
            lo, hi = limits[name]
            if not lo <= value <= hi:
                raise UnsupportedSettings()
        if memory_kib < 8 * lanes:
            raise UnsupportedSettings()

    @staticmethod
    def payload_length(plain_len: int) -> int:
        """Ciphertext length for a plaintext: one 16-byte tag per chunk, at least one chunk."""
        chunks = max(1, -(-plain_len // CHUNK_SIZE))
        return plain_len + chunks * TAG_SIZE

    @staticmethod
    def chunk_nonce(counter: int, last: bool) -> bytes:
        return counter.to_bytes(11, 'big') + (b'\x01' if last else b'\x00')

    @staticmethod
    def v2_header(salt: bytes, kdf: Dict[str, int], payload_len: int) -> bytes:
        return V2_HEADER.pack(MAGIC_MARKER, 2, KDF_ARGON2ID, kdf['memory_kib'],
                              kdf['passes'], kdf['lanes'], salt, CHUNK_LOG2, payload_len)

    def encrypt_stream(self, key: bytes, header: bytes, source, plain_len: int,
                       sink: BinaryIO) -> None:
        """Reads exactly plain_len bytes from source and writes the STREAM chunks."""
        aead = AESGCM(key)
        remaining = plain_len
        counter = 0
        while True:
            n = min(CHUNK_SIZE, remaining)
            chunk = source.read(n)
            if len(chunk) != n:
                raise StegoError('Input changed while it was being encrypted')
            remaining -= n
            last = remaining == 0
            sink.write(aead.encrypt(self.chunk_nonce(counter, last), chunk, header))
            counter += 1
            if last:
                return

    def decrypt_stream(self, key: bytes, header: bytes, source: BinaryIO,
                       payload_len: int, sink) -> None:
        """Checks and decrypts every chunk in order, writing the plaintext to sink."""
        aead = AESGCM(key)
        remaining = payload_len
        counter = 0
        while True:
            last = remaining <= CHUNK_SIZE + TAG_SIZE
            n = remaining if last else CHUNK_SIZE + TAG_SIZE
            if n < TAG_SIZE:
                raise DamagedFile()
            chunk = _read_exact(source, n)
            try:
                plain = aead.decrypt(self.chunk_nonce(counter, last), chunk, header)
            except InvalidTag:
                # The first chunk is where a wrong key shows; it cannot be told
                # apart from a change to that chunk. Later failures mean damage.
                raise WrongPassword() if counter == 0 else DamagedFile()
            if last and counter > 0 and not plain:
                raise DamagedFile()  # an empty last chunk is only valid on its own
            sink.write(plain)
            remaining -= n
            counter += 1
            if last:
                return

    def write_v2(self, out: BinaryIO, password: str, carrier_name: str,
                 archive: BinaryIO, archive_len: int, *,
                 salt: Optional[bytes] = None, kdf: Optional[Dict[str, int]] = None) -> int:
        """Writes header + payload for an archive. Returns the bytes written.

        `salt` and `kdf` are for tests only. Never pass a salt for a real file:
        the same password and salt give the same key, and so the same nonces.
        """
        kdf = dict(kdf or self.KDF_DEFAULTS)
        salt = os.urandom(16) if salt is None else salt
        if len(salt) != 16:
            raise ValueError('salt must be 16 bytes')
        self.check_kdf(**kdf)

        name = carrier_name.encode('utf-8')
        if len(name) > 0xFFFF:
            raise StegoError('Carrier file name is too long')
        inner = struct.pack('<BH', INNER_VERSION, len(name)) + name
        plain_len = len(inner) + archive_len
        payload_len = self.payload_length(plain_len)
        header = self.v2_header(salt, kdf, payload_len)

        key = self.derive_key_v2(password, salt, **kdf)
        out.write(header)
        self.encrypt_stream(key, header, _Joined(inner, archive), plain_len, out)
        return len(header) + payload_len

    # --------------------------------------------------------------- archive --

    def create_tarball(self, source: Path, output_file: Path) -> None:
        """Create a tar.gz archive from a file or directory"""
        with tarfile.open(output_file, 'w:gz') as tar:
            if source.is_file():
                tar.add(source, arcname=f'data/{source.name}')
            else:
                tar.add(source, arcname='data')

    def extract_tarball(self, tarball_path: Path, extract_to: Path) -> None:
        """Extract tar.gz archive, guarding against path traversal"""
        with tarfile.open(tarball_path, 'r:gz') as tar:
            try:
                # filter='data' strips dangerous members (Python >= 3.11.4)
                tar.extractall(extract_to, filter='data')
            except TypeError:
                # Python < 3.11.4: validate every member path manually
                extract_to_str = str(extract_to.resolve()) + os.sep
                for member in tar.getmembers():
                    dest = os.path.normpath(
                        os.path.join(str(extract_to.resolve()), member.name)
                    )
                    if not (dest + os.sep).startswith(extract_to_str) and \
                            dest != str(extract_to.resolve()):
                        raise StegoError(f"Unsafe path in archive: {member.name}")
                    # No links or devices: a link could point anywhere.
                    if not (member.isreg() or member.isdir()):
                        raise StegoError(f"Unsafe member in archive: {member.name}")
                tar.extractall(extract_to)

    # ------------------------------------------------------------------ hide --

    def hide_data(self,
                  data_path: Path,
                  carrier_file: Path,
                  output_file: Path,
                  password: str,
                  progress_callback: Optional[Callable[[int, str], None]] = None) -> Dict[str, Any]:
        """
        Hide encrypted data in a carrier file (always as version 2).

        Args:
            data_path: File or folder to hide
            carrier_file: File to use as carrier
            output_file: Where to save the result
            password: Encryption password
            progress_callback: Optional callback(step, message) for progress updates

        Returns:
            Dictionary with statistics
        """
        data_path = Path(data_path)
        carrier_file = Path(carrier_file)
        output_file = Path(output_file)
        if not data_path.exists():
            raise StegoError(f"Data path not found: {data_path}")
        if not carrier_file.exists():
            raise StegoError(f"Carrier file not found: {carrier_file}")
        if Argon2id is None:
            raise NeedsNewerCryptography()

        temp_tar_fd, temp_tar_path = tempfile.mkstemp(suffix='.tar.gz', prefix='stego_temp_')
        os.close(temp_tar_fd)
        temp_tar = Path(temp_tar_path)
        out_tmp = None

        try:
            if progress_callback:
                progress_callback(1, "Creating archive...")

            self.create_tarball(data_path, temp_tar)
            archive_len = temp_tar.stat().st_size

            if progress_callback:
                progress_callback(2, "Encrypting data...")

            # Written next to the output and moved into place at the end, so a
            # failure leaves no half-written file and the carrier may be the output.
            out_fd, out_tmp_path = tempfile.mkstemp(prefix='.stego_out_', dir=output_file.parent)
            out_tmp = Path(out_tmp_path)
            with os.fdopen(out_fd, 'wb') as out:
                with open(carrier_file, 'rb') as carrier:
                    carrier_size = carrier.seek(0, 2)
                    carrier.seek(0)
                    _copy_range(carrier, out, carrier_size)

                if progress_callback:
                    progress_callback(3, "Writing output file...")

                with open(temp_tar, 'rb') as archive:
                    hidden_size = self.write_v2(out, password, carrier_file.name, archive, archive_len)

            os.chmod(out_tmp, stat.S_IMODE(os.stat(carrier_file).st_mode) & 0o777)
            os.replace(out_tmp, output_file)

            return {
                'carrier_size': carrier_size,
                'hidden_size': hidden_size,
                'output_size': carrier_size + hidden_size,
                'files_count': 1 if data_path.is_file() else sum(1 for _ in data_path.rglob('*') if _.is_file())
            }

        finally:
            temp_tar.unlink(missing_ok=True)
            if out_tmp is not None:
                out_tmp.unlink(missing_ok=True)

    # ------------------------------------------------------------------ show --

    def show_data(self,
                  input_file: Path,
                  output_folder: Path,
                  password: str,
                  progress_callback: Optional[Callable[[int, str], None]] = None) -> Dict[str, Any]:
        """
        Extract hidden data from a file (version 1 or 2).

        Args:
            input_file: File containing hidden data
            output_folder: Folder to extract data to
            password: Decryption password
            progress_callback: Optional callback(step, message) for progress updates

        Returns:
            Dictionary with statistics
        """
        input_file = Path(input_file)
        output_folder = Path(output_folder)

        if progress_callback:
            progress_callback(1, "Reading file...")

        temp_tar_fd, temp_tar_path = tempfile.mkstemp(suffix='.tar.gz', prefix='stego_extract_')
        temp_tar = Path(temp_tar_path)

        try:
            with os.fdopen(temp_tar_fd, 'wb') as archive, open(input_file, 'rb') as f:
                size = f.seek(0, 2)
                marker_pos = find_last(f, MAGIC_MARKER, size)
                if marker_pos == -1:
                    raise StegoError("No hidden data found in file")

                f.seek(marker_pos + len(MAGIC_MARKER))
                version = _read_exact(f, 1)[0]
                if version == 1:
                    original_filename, hidden_size = self._read_v1(f, size, password, archive, progress_callback)
                elif version == 2:
                    original_filename, hidden_size = self._read_v2(
                        f, marker_pos, size, password, archive, progress_callback)
                else:
                    raise StegoError(f"Unsupported version: {version}")

                # Only now, with everything checked, is anything written out.
                # Remember what did not exist, to take it away again on failure.
                data_folder = output_folder / 'data'
                original_folder = output_folder / 'original'
                created = [d for d in (output_folder, data_folder, original_folder) if not d.exists()]
                output_folder.mkdir(parents=True, exist_ok=True)
                data_folder.mkdir(exist_ok=True)
                original_folder.mkdir(exist_ok=True)

                original_filename = safe_name(original_filename)
                original_path = original_folder / original_filename
                original_existed = original_path.exists()
                try:
                    with open(original_path, 'wb') as out_f:
                        f.seek(0)
                        _copy_range(f, out_f, marker_pos)
                except OSError as e:
                    self._undo(created, None if original_existed else original_path)
                    raise StegoError(f"Could not write the original carrier: {e.strerror}")

            if progress_callback:
                progress_callback(3, "Extracting archive...")

            try:
                self.extract_tarball(temp_tar, output_folder)
            except (tarfile.TarError, EOFError, zlib.error, gzip.BadGzipFile):
                self._undo(created, None if original_existed else original_path)
                # Version 1 cannot check its data, so an archive that will not
                # open is nearly always a wrong password. Version 2 has checked
                # every byte, so it can only be a badly made file.
                raise WrongPassword() if version == 1 else DamagedFile()
        finally:
            temp_tar.unlink(missing_ok=True)

        files_count = sum(1 for _ in data_folder.rglob('*') if _.is_file())

        return {
            'original_filename': original_filename,
            'original_size': marker_pos,
            'hidden_size': hidden_size,
            'files_count': files_count
        }

    @staticmethod
    def _undo(created, written_file):
        """Takes away a file and the folders show_data made, newest first."""
        if written_file is not None:
            written_file.unlink(missing_ok=True)
        for folder in reversed(created):
            shutil.rmtree(folder, ignore_errors=True)

    def _read_v1(self, f: BinaryIO, size: int, password: str, archive: BinaryIO, progress_callback):
        """f is just past the version byte. Reads in blocks, so memory stays flat."""
        checksum = _read_exact(f, 32)
        filename_length = struct.unpack('<H', _read_exact(f, 2))[0]
        try:
            original_filename = _read_exact(f, filename_length).decode('utf-8')
        except UnicodeDecodeError:
            raise DamagedFile()
        data_length = struct.unpack('<Q', _read_exact(f, 8))[0]
        start = f.tell()
        # v1 ignored anything after the data, so extra bytes are allowed; too
        # few are not.
        if data_length > size - start:
            raise DamagedFile("Checksum mismatch - data may be corrupted")

        digest = hashlib.sha256()
        remaining = data_length
        while remaining:
            piece = _read_exact(f, min(IO_BLOCK, remaining))
            digest.update(piece)
            remaining -= len(piece)
        if digest.digest() != checksum:
            raise DamagedFile("Checksum mismatch - data may be corrupted")

        if progress_callback:
            progress_callback(2, "Decrypting data...")

        f.seek(start)
        self._decrypt_v1_stream(f, data_length, password, archive)
        return original_filename, data_length

    def _decrypt_v1_stream(self, f: BinaryIO, length: int, password: str, archive: BinaryIO) -> None:
        """Version 1 decryption in blocks; the last block's padding is checked at the end."""
        if length < 48 or (length - 32) % 16:
            raise DamagedFile()
        salt = _read_exact(f, 16)
        iv = _read_exact(f, 16)
        decryptor = Cipher(algorithms.AES(self.derive_key(password, salt)), modes.CBC(iv),
                           backend=self.backend).decryptor()
        remaining = length - 32
        held = b''
        while remaining:
            piece = _read_exact(f, min(IO_BLOCK, remaining))
            remaining -= len(piece)
            plain = held + decryptor.update(piece)
            held = plain[-16:]
            archive.write(plain[:-16])
        held += decryptor.finalize()
        padding_length = held[-1]
        if not 1 <= padding_length <= 16 or \
                held[-padding_length:] != bytes([padding_length]) * padding_length:
            raise WrongPassword()
        archive.write(held[:-padding_length])

    def _read_v2(self, f: BinaryIO, marker_pos: int, size: int, password: str,
                 archive: BinaryIO, progress_callback):
        f.seek(marker_pos)
        header = _read_exact(f, V2_HEADER.size)
        _, _, kdf_id, memory_kib, passes, lanes, salt, chunk_log2, payload_len = V2_HEADER.unpack(header)
        if kdf_id != KDF_ARGON2ID or chunk_log2 != CHUNK_LOG2:
            raise UnsupportedSettings()
        self.check_kdf(memory_kib, passes, lanes)
        if marker_pos + V2_HEADER.size + payload_len != size:
            raise DamagedFile()

        if progress_callback:
            progress_callback(2, "Decrypting data...")

        key = self.derive_key_v2(password, salt, memory_kib, passes, lanes)
        sink = _InnerSink(archive)
        self.decrypt_stream(key, header, f, payload_len, sink)
        return sink.finish(), payload_len

    # ------------------------------------------------------------------ scan --

    def scan_file(self, file_path: Path) -> Dict[str, Any]:
        """
        Scan a file for hidden data.

        Args:
            file_path: File to scan

        Returns:
            Dictionary with scan results. For version 2 the carrier's name is
            encrypted, so original_filename is None and name_encrypted is True.
        """
        result = {
            'file': str(file_path),
            'has_hidden_data': False,
            'marker_position': None,
            'version': None,
            'original_filename': None,
            'name_encrypted': False,
            'kdf': None,
            'hidden_size': None,
            'file_size': None
        }

        try:
            with open(file_path, 'rb') as f:
                size = f.seek(0, 2)
                result['file_size'] = size

                marker_pos = find_last(f, MAGIC_MARKER, size)
                if marker_pos != -1:
                    result['has_hidden_data'] = True
                    result['marker_position'] = marker_pos

                    f.seek(marker_pos + len(MAGIC_MARKER))
                    version = _read_exact(f, 1)[0]
                    result['version'] = version

                    if version == 1:
                        f.seek(32, 1)  # checksum
                        filename_length = struct.unpack('<H', _read_exact(f, 2))[0]
                        result['original_filename'] = _read_exact(f, filename_length).decode('utf-8', errors='ignore')
                        result['hidden_size'] = struct.unpack('<Q', _read_exact(f, 8))[0]
                    elif version == 2:
                        f.seek(marker_pos)
                        fields = V2_HEADER.unpack(_read_exact(f, V2_HEADER.size))
                        result['name_encrypted'] = True
                        result['kdf'] = {'id': fields[2], 'memory_kib': fields[3],
                                         'passes': fields[4], 'lanes': fields[5]}
                        result['hidden_size'] = fields[8]

        except Exception as e:
            result['error'] = str(e)

        return result

    def scan_files(self,
                   path: Path,
                   recursive: bool = False,
                   include_hidden: bool = False,
                   progress_callback: Optional[Callable[[int, int], None]] = None) -> list:
        """
        Scan files for hidden data.

        Args:
            path: File or directory to scan
            recursive: Scan subdirectories
            include_hidden: Include hidden files
            progress_callback: Optional callback(current, total) for progress

        Returns:
            List of scan results
        """
        if path.is_file():
            files = [path]
        else:
            files = list(path.rglob('*') if recursive else path.glob('*'))
            files = [f for f in files if f.is_file()]

            if not include_hidden:
                files = [f for f in files if not any(part.startswith('.') for part in f.parts)]

        total = len(files)
        results = []

        for i, file_path in enumerate(files):
            if progress_callback:
                progress_callback(i + 1, total)
            results.append(self.scan_file(file_path))

        return results
