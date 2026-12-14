#!/usr/bin/env python3
"""
wav_cipher - encrypt / decrypt the audio data of a WAV file while keeping it a valid WAV.

The RIFF/WAV header is left untouched, so the encrypted file still opens in any
audio player - it just sounds like white noise. Decrypting with the right
password restores the original audio bit-for-bit.

Crypto:
  * Key derivation : scrypt (N=2**15, r=8, p=1) -> 256-bit key
  * Cipher         : ChaCha20-Poly1305 (authenticated - a wrong password or a
                     tampered file is detected instead of producing garbage)

Layout of the encrypted audio data (inside the WAV "data" chunk):
  MAGIC(4) | SALT(16) | NONCE(12) | TAG(16) | zero padding to a frame boundary | CIPHERTEXT
"""
from __future__ import annotations

import argparse
import getpass
import sys
import wave
from pathlib import Path

from Crypto.Cipher import ChaCha20_Poly1305
from Crypto.Protocol.KDF import scrypt
from Crypto.Random import get_random_bytes

MAGIC = b"WVC1"
SALT_LEN = 16
NONCE_LEN = 12
TAG_LEN = 16
RAW_HEADER_LEN = len(MAGIC) + SALT_LEN + NONCE_LEN + TAG_LEN  # 48 bytes


class WavCipherError(Exception):
    """Raised for wrong passwords, corrupted files or unsupported input."""


def _derive_key(password: str, salt: bytes) -> bytes:
    return scrypt(password.encode("utf-8"), salt, key_len=32, N=2**15, r=8, p=1)


def _header_len(block_align: int) -> int:
    """Header length rounded up to a whole number of audio frames."""
    return -(-RAW_HEADER_LEN // block_align) * block_align


def _read_wav(path: Path) -> tuple[wave._wave_params, bytes]:
    try:
        with wave.open(str(path), "rb") as wf:
            params = wf.getparams()
            frames = wf.readframes(params.nframes)
    except (wave.Error, EOFError) as exc:
        raise WavCipherError(f"{path}: not a valid PCM WAV file ({exc})") from exc
    return params, frames


def _write_wav(path: Path, params: wave._wave_params, frames: bytes) -> None:
    with wave.open(str(path), "wb") as wf:
        wf.setnchannels(params.nchannels)
        wf.setsampwidth(params.sampwidth)
        wf.setframerate(params.framerate)
        wf.writeframes(frames)


def encrypt_bytes(frames: bytes, password: str, block_align: int) -> bytes:
    salt = get_random_bytes(SALT_LEN)
    nonce = get_random_bytes(NONCE_LEN)
    cipher = ChaCha20_Poly1305.new(key=_derive_key(password, salt), nonce=nonce)
    cipher.update(MAGIC)
    ciphertext, tag = cipher.encrypt_and_digest(frames)
    header = MAGIC + salt + nonce + tag
    header += b"\x00" * (_header_len(block_align) - len(header))
    return header + ciphertext


def decrypt_bytes(data: bytes, password: str, block_align: int) -> bytes:
    hlen = _header_len(block_align)
    if len(data) < hlen or not data.startswith(MAGIC):
        raise WavCipherError("this file was not encrypted with wav_cipher")
    pos = len(MAGIC)
    salt = data[pos:pos + SALT_LEN]; pos += SALT_LEN
    nonce = data[pos:pos + NONCE_LEN]; pos += NONCE_LEN
    tag = data[pos:pos + TAG_LEN]
    cipher = ChaCha20_Poly1305.new(key=_derive_key(password, salt), nonce=nonce)
    cipher.update(MAGIC)
    try:
        return cipher.decrypt_and_verify(data[hlen:], tag)
    except ValueError as exc:
        raise WavCipherError("wrong password or corrupted file") from exc


def encrypt_file(src: Path, dst: Path, password: str) -> None:
    params, frames = _read_wav(src)
    block_align = params.nchannels * params.sampwidth
    _write_wav(dst, params, encrypt_bytes(frames, password, block_align))


def decrypt_file(src: Path, dst: Path, password: str) -> None:
    params, frames = _read_wav(src)
    block_align = params.nchannels * params.sampwidth
    _write_wav(dst, params, decrypt_bytes(frames, password, block_align))


def _ask_password(confirm: bool) -> str:
    password = getpass.getpass("Password: ")
    if not password:
        raise WavCipherError("password must not be empty")
    if confirm and getpass.getpass("Repeat password: ") != password:
        raise WavCipherError("passwords do not match")
    return password


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Encrypt/decrypt the audio of a WAV file (the result stays a playable WAV)."
    )
    parser.add_argument("mode", choices=["encrypt", "decrypt"])
    parser.add_argument("input", type=Path, help="input .wav file")
    parser.add_argument("output", type=Path, nargs="?",
                        help="output .wav file (default: <input>_encrypted.wav / <input>_decrypted.wav)")
    parser.add_argument("-p", "--password",
                        help="password (avoid on shared machines - prefer the interactive prompt)")
    args = parser.parse_args(argv)

    suffix = "_encrypted" if args.mode == "encrypt" else "_decrypted"
    output = args.output or args.input.with_name(args.input.stem + suffix + ".wav")

    try:
        password = args.password or _ask_password(confirm=args.mode == "encrypt")
        (encrypt_file if args.mode == "encrypt" else decrypt_file)(args.input, output, password)
    except (WavCipherError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"{args.mode}ed -> {output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
