import wave
from pathlib import Path

import pytest

import wav_cipher

SAMPLE = Path(__file__).resolve().parent.parent / "samples" / "sound.wav"


def _frames(path: Path) -> bytes:
    with wave.open(str(path), "rb") as wf:
        return wf.readframes(wf.getnframes())


def test_roundtrip(tmp_path):
    enc, dec = tmp_path / "enc.wav", tmp_path / "dec.wav"
    wav_cipher.encrypt_file(SAMPLE, enc, "correct horse")
    assert _frames(enc) != _frames(SAMPLE)
    wav_cipher.decrypt_file(enc, dec, "correct horse")
    assert _frames(dec) == _frames(SAMPLE)


def test_wrong_password(tmp_path):
    enc = tmp_path / "enc.wav"
    wav_cipher.encrypt_file(SAMPLE, enc, "right")
    with pytest.raises(wav_cipher.WavCipherError):
        wav_cipher.decrypt_file(enc, tmp_path / "dec.wav", "wrong")


@pytest.mark.parametrize("block_align", [1, 2, 4, 6, 8])
def test_header_is_frame_aligned(block_align):
    data = wav_cipher.encrypt_bytes(b"\x01" * block_align * 10, "pw", block_align)
    assert len(data) % block_align == 0
    assert wav_cipher.decrypt_bytes(data, "pw", block_align) == b"\x01" * block_align * 10


def test_rejects_plain_wav(tmp_path):
    with pytest.raises(wav_cipher.WavCipherError):
        wav_cipher.decrypt_file(SAMPLE, tmp_path / "x.wav", "pw")
