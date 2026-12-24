"""Packs updates and other messages for the practice bootloader, and runs the target.

Everything here talks to the host build only. The byte layouts match common/board.h.
Keys come from a keystore the caller provides; make_keystore() builds a fresh one.
"""

from __future__ import annotations

import os
import struct
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.hazmat.primitives import hashes, hmac, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

ROOT = Path(__file__).resolve().parent.parent
MAGIC = 0x31444C42
FLASH_BASE = 0x08000000
KEYSTORE_ADDR = 0x0800C000
VERSION_ADDR = 0x0800F000
TX_COUNTER_ADDR = 0x0800F800
APP_ADDR = 0x08010000
CARD_BASE = 0x90000000
FLASH_SIZE = 0x00100000
CARD_SIZE = 0x00020000

# NIST P-256 (secp256r1), which TinyCrypt's uECC_secp256r1 implements.
CURVE = ec.SECP256R1()


def _sig_raw(priv: ec.EllipticCurvePrivateKey, data: bytes) -> bytes:
    der = priv.sign(data, ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def _pub_raw(priv: ec.EllipticCurvePrivateKey) -> bytes:
    return priv.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)[1:]


def ctr(key: bytes, nonce16: bytes, data: bytes) -> bytes:
    c = Cipher(algorithms.AES(key), modes.CTR(nonce16)).encryptor()
    return c.update(data) + c.finalize()


@dataclass
class Keystore:
    update_priv: ec.EllipticCurvePrivateKey = field(default_factory=lambda: ec.generate_private_key(CURVE))
    image_key: bytes = field(default_factory=lambda: os.urandom(16))
    config_key: bytes = field(default_factory=lambda: os.urandom(16))
    config_mac_key: bytes = field(default_factory=lambda: os.urandom(32))
    telemetry_key: bytes = field(default_factory=lambda: os.urandom(16))
    telemetry_mac_key: bytes = field(default_factory=lambda: os.urandom(32))
    unlock_key: bytes = field(default_factory=lambda: os.urandom(32))
    pin_salt: bytes = field(default_factory=lambda: os.urandom(16))

    def blob(self) -> bytes:
        return (_pub_raw(self.update_priv) + self.image_key + self.config_key + self.config_mac_key
                + self.telemetry_key + self.telemetry_mac_key + self.unlock_key + self.pin_salt)


def make_keystore() -> Keystore:
    return Keystore()


def _place(flash: bytearray, addr: int, data: bytes) -> None:
    off = addr - FLASH_BASE
    flash[off:off + len(data)] = data


def fresh_flash(keys: Keystore, version: int = 1, app: bytes = b"") -> bytes:
    flash = bytearray(b"\xff" * FLASH_SIZE)
    _place(flash, KEYSTORE_ADDR, keys.blob())
    if version is not None:
        _place(flash, VERSION_ADDR, struct.pack("<I", version))
    if app:
        _place(flash, APP_ADDR, app)
    return bytes(flash)


def update_package(keys: Keystore, firmware: bytes, version: int, notes: bytes = b"",
                   nonce: bytes | None = None, sign: bool = True, encrypt: bool = True) -> bytes:
    nonce = nonce if nonce is not None else os.urandom(16)
    body = ctr(keys.image_key, nonce, firmware) if encrypt else firmware
    head = struct.pack("<IIII16s", MAGIC, version, len(firmware), len(notes), nonce)
    signed = head + notes + body
    sig = _sig_raw(keys.update_priv, signed) if sign else os.urandom(64)
    return head + sig + notes + body


def image_package(keys: Keystore, image: bytes, sign: bool = True, version: int | None = None) -> bytes:
    """A recovery, plugin or card image: magic, length, signature, body. When version is
    given it is prepended to the body (the card and plugin formats carry it there)."""
    body = (struct.pack("<I", version) + image) if version is not None else image
    head = struct.pack("<II", MAGIC, len(body))
    sig = _sig_raw(keys.update_priv, body) if sign else os.urandom(64)
    return head + sig + body


def card_image(keys: Keystore, image: bytes, version: int = 1, sign: bool = True) -> bytes:
    card = bytearray(b"\xff" * CARD_SIZE)
    card[:0] = b""
    pkg = image_package(keys, image, sign=sign, version=version)
    card[:len(pkg)] = pkg
    return bytes(card)


def config_message(keys: Keystore, max_altitude: int, geofence: int, arm_without_gps: int, mac: bool = True) -> bytes:
    plain = struct.pack("<HHB11s", max_altitude, geofence, arm_without_gps, b"")
    nonce = os.urandom(16)
    ct = ctr(keys.config_key, nonce, plain)
    h = hmac.HMAC(keys.config_mac_key, hashes.SHA256())
    h.update(nonce)
    h.update(ct)
    tag = h.finalize() if mac else os.urandom(32)
    return nonce + ct + tag


@dataclass
class Target:
    """One power-on of a built bootloader against a flash image in its own directory."""
    binary: Path
    dir: Path
    env: dict = field(default_factory=dict)

    def write_flash(self, flash: bytes) -> None:
        (self.dir / "flash.bin").write_bytes(flash)

    def read_flash(self) -> bytes:
        return (self.dir / "flash.bin").read_bytes()

    def region(self, addr: int, length: int) -> bytes:
        return self.read_flash()[addr - FLASH_BASE: addr - FLASH_BASE + length]

    def run(self, stdin: bytes, extra_env: dict | None = None, timeout: float = 20.0):
        env = {**os.environ, "SIM_DIR": str(self.dir), **self.env, **(extra_env or {})}
        return subprocess.run([str(self.binary)], input=stdin, capture_output=True, env=env, timeout=timeout)
