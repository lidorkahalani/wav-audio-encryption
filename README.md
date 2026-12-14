# WAV Audio Encryption

Encrypt and decrypt the audio inside a `.wav` file **while keeping it a valid WAV**.
The encrypted file still opens in any audio player - it just sounds like white noise.
Decrypting with the right password restores the original audio bit-for-bit.

## Features

- **Authenticated encryption** - ChaCha20-Poly1305 with a 256-bit key derived from your password using scrypt.
  A wrong password or a tampered file is detected and reported instead of silently producing noise.
- **Header-preserving** - only the PCM data is encrypted; sample rate, channels and bit depth are kept.
- Works with any uncompressed PCM WAV (mono/stereo, 8/16/24/32-bit).
- Simple command-line interface with a hidden password prompt.

## Installation

Requires Python 3.10+.

```bash
git clone https://github.com/lidorkahalani/wav-audio-encryption.git
cd wav-audio-encryption
pip install -r requirements.txt
```

## Usage

```bash
# Encrypt (you will be asked for a password twice)
python wav_cipher.py encrypt samples/sound.wav
# -> samples/sound_encrypted.wav   (play it: it's noise)

# Decrypt
python wav_cipher.py decrypt samples/sound_encrypted.wav restored.wav
```

Options:

| Argument | Description |
|---|---|
| `mode` | `encrypt` or `decrypt` |
| `input` | input `.wav` file |
| `output` | optional output path (default: `<input>_encrypted.wav` / `<input>_decrypted.wav`) |
| `-p, --password` | pass the password on the command line (not recommended - it ends up in shell history) |

## How it works

```
data chunk = MAGIC(4) | SALT(16) | NONCE(12) | TAG(16) | padding to frame boundary | CIPHERTEXT
```

The 48-byte header is padded to a whole number of audio frames so the file stays a well-formed WAV.

## Running the tests

```bash
pip install pytest
pytest
```

## History

The first version (2024) used two separate scripts with RC4 (ARC4) and a fixed 16-character key.
RC4 is considered broken, so the project was rewritten to use a modern authenticated cipher and a
password-based key derivation function.

## License

[MIT](LICENSE)
