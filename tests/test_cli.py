"""The stego command itself: hide, show, scan, --version."""

import subprocess
import sys

from .conftest import FIXTURE_PASSWORD, FIXTURES, ROOT

CLI = ROOT / 'cli' / 'cli.py'


def stego(*args):
    return subprocess.run([sys.executable, str(CLI), *map(str, args)],
                          capture_output=True, text=True, timeout=120)


def test_version():
    result = stego('--version')
    assert result.returncode == 0 and result.stdout.strip() == 'stego 2.0'


def test_hide_scan_show(tmp_path):
    (tmp_path / 'secret.txt').write_text('from the command line')
    out = tmp_path / 'hidden.jpg'
    result = stego('hide', FIXTURES / 'carrier.jpg', tmp_path / 'secret.txt', '-o', out, '-p', 'pw')
    assert result.returncode == 0, result.stderr
    assert 'AES-256-GCM' in result.stdout

    result = stego('scan', out, '-v')
    assert 'Version: 2' in result.stdout and 'Original filename: (encrypted)' in result.stdout
    assert 'Argon2id, 64 MiB, 3 passes, 4 lanes' in result.stdout

    result = stego('show', out, '-o', tmp_path / 'shown', '-p', 'pw')
    assert result.returncode == 0, result.stderr
    assert (tmp_path / 'shown/data/secret.txt').read_text() == 'from the command line'


def test_wrong_password_message(tmp_path):
    result = stego('show', FIXTURES / 'v1-file.jpg', '-o', tmp_path / 'shown', '-p', 'nope')
    assert result.returncode == 1
    assert 'Wrong password' in result.stderr


def test_scan_points_out_version_1(tmp_path):
    result = stego('scan', FIXTURES / 'v1-file.jpg', '-v')
    assert 'Version: 1' in result.stdout and 'consider hiding it again' in result.stdout


def test_v1_fixture_opens_from_the_command_line(tmp_path):
    result = stego('show', FIXTURES / 'v1-file.jpg', '-o', tmp_path / 'shown', '-p', FIXTURE_PASSWORD)
    assert result.returncode == 0, result.stderr
