"""Each test takes one planted bug and tries to set it off against the built target.

A test fails if the vulnerable bootloader does not do the unsafe thing, or if the
fixed one does: that is how the planted-bug list and the fixes stay honest. Nothing
here is an exploit. The worst that happens is the host simulator prints a banner or
AddressSanitizer aborts; no payload, no real device, no network.
"""

import hashlib
import hmac as hmaclib
import re
import struct

import dronefw as fw

ASAN_OVERFLOW = b"buffer-overflow"


def target(build, variant, workdir, keys, **env):
    t = fw.Target(build[variant], workdir, env=env)
    t.write_flash(fw.fresh_flash(keys, version=5, app=b"GOOD firmware v5\x00"))
    return t


# --- Signatures and images -------------------------------------------------

def test_unsigned_recovery_boots_on_weak(build, workdir, keys):
    """recovery.c ignores the signature result, so a forged image runs."""
    attacker = b"PWNED recovery payload" + b"\x90" * 200
    msg = b"R" + fw.image_package(keys, attacker, sign=False)

    weak = target(build, "vulnerable", workdir, keys).run(msg)
    assert b"BOOT flash: PWNED recovery" in weak.stderr  # it jumped into the forged image

    good = target(build, "fixed", workdir, keys).run(msg)
    assert b"BOOT" not in good.stderr and good.stdout[:1] == b"\x01"


def test_rollback_version_zero(build, workdir, keys):
    """update.c lets version 0 skip the version check and reinstall an old build."""
    # zero nonce so the weak build, which decrypts under a fixed IV, recovers it intact
    old = fw.update_package(keys, b"OLD vulnerable build\x00" + b"\x00" * 200, version=0, nonce=b"\x00" * 16)

    weak = target(build, "vulnerable", workdir, keys)
    assert weak.run(b"U" + old).stdout[:1] == b"\x00"
    assert weak.region(fw.APP_ADDR, 3) == b"OLD"

    good = target(build, "fixed", workdir, keys)
    assert good.run(b"U" + old).stdout[:1] == b"\x01"
    assert good.region(fw.APP_ADDR, 4) == b"GOOD"


def test_card_swapped_after_verify(build, workdir, keys):
    """card.c reads the card twice; swapping it in between installs unverified bytes."""
    good = b"\x06\x00\x00\x00genuine signed image" + b"\x00" * 240
    evil = b"\x06\x00\x00\x00ATTACKER code here!!" + b"\x00" * 240
    (workdir / "card.bin").write_bytes(fw.card_image(keys, good, version=6))
    (workdir / "card_swap.bin").write_bytes(fw.card_image(keys, evil, version=6))

    weak = target(build, "vulnerable", workdir, keys)
    weak.run(b"S", {"SIM_CARD_SWAP": "3"})  # pass the hash, swap before the copy-back read
    assert b"ATTACKER" in weak.region(fw.APP_ADDR, 64)

    (workdir / "card.bin").write_bytes(fw.card_image(keys, good, version=6))
    good_t = target(build, "fixed", workdir, keys)
    good_t.run(b"S", {"SIM_CARD_SWAP": "3"})
    assert b"ATTACKER" not in good_t.region(fw.APP_ADDR, 4096)


def test_plugin_survives_power_cut_before_verify(build, workdir, keys):
    """plugin.c writes to the live slot before verifying, so a reset leaves it there."""
    forged = b"EVIL plugin, unsigned" + b"\x00" * 1000

    target(build, "vulnerable", workdir, keys).run(
        b"P" + fw.image_package(keys, forged, sign=False), {"SIM_POWER_CUT": "1"})
    reboot = fw.Target(build["vulnerable"], workdir)
    assert b"BOOT flash: EVIL plugin" in reboot.run(b"B").stderr

    target(build, "fixed", workdir, keys).run(
        b"P" + fw.image_package(keys, forged, sign=False), {"SIM_POWER_CUT": "1"})
    reboot2 = fw.Target(build["fixed"], workdir)
    assert b"EVIL plugin" not in reboot2.run(b"B").stderr


def test_ram_boot_runs_anything(build, workdir, keys):
    """The factory 'X' command on the weak build runs whatever it is sent."""
    code = b"RAM-RESIDENT SHELLCODE MARKER" + b"\x00" * 100
    msg = b"X" + struct.pack("<I", len(code)) + code
    weak = target(build, "vulnerable", workdir, keys).run(msg)
    assert b"BOOT ram: RAM-RESIDENT" in weak.stderr
    good = target(build, "fixed", workdir, keys).run(msg)
    assert b"BOOT ram" not in good.stderr  # the command no longer exists


# --- Confidentiality and integrity ----------------------------------------

def test_telemetry_nonce_resets_each_boot(build, workdir, keys):
    """telemetry.c keeps its counter in RAM; two power-ons reuse the keystream."""
    known = b"lat=35.0564 lon=-80.8437 bat=80%"
    other = b"lat=35.0564 lon=-80.8437 bat=20%"

    def two_reports(variant):
        # One flash image, two separate power-ons, as a real device would see.
        t = target(build, variant, workdir, keys)
        a, b = t.run(b"T80%").stdout, fw.Target(build[variant], workdir).run(b"T20%").stdout
        return (struct.unpack("<I", a[:4])[0], a[4:36]), (struct.unpack("<I", b[:4])[0], b[4:36])

    (c1, ct1), (c2, ct2) = two_reports("vulnerable")
    assert c1 == c2  # the RAM counter restarted, so both boots reused the nonce
    # Reused keystream cancels: ct1 ^ ct2 == pt1 ^ pt2, so the plaintext difference leaks.
    assert _xor(ct1, ct2) == _xor(known, other)

    (f1, cf1), (f2, cf2) = two_reports("fixed")
    assert f1 != f2  # the counter advanced in flash across the two boots
    assert _xor(cf1, cf2) != _xor(known, other)


def test_config_is_malleable_without_mac(build, workdir, keys):
    """config.c has no MAC, so a CTR bit flip edits the flight limits in transit."""
    msg = bytearray(fw.config_message(keys, max_altitude=120, geofence=50, arm_without_gps=0))
    msg[16] ^= 0xFF  # flip the low byte of max_altitude in the ciphertext

    weak = target(build, "vulnerable", workdir, keys)
    assert weak.run(b"C" + bytes(msg)).stdout[:1] == b"\x00"
    stored = struct.unpack("<H", weak.region(0x0800E000, 2))[0]
    assert stored != 120  # the attacker moved the altitude cap

    good = target(build, "fixed", workdir, keys)
    assert good.run(b"C" + bytes(msg)).stdout[:1] == b"\x01"  # MAC catches the flip


def test_hardcoded_unlock_key(build, workdir, keys):
    """debug.c authenticates with a key printed in the source, so anyone can answer."""
    text = (fw.ROOT / "vulnerable" / "debug.c").read_text()
    body = text[text.index("UNLOCK_KEY[32]"):]
    key = bytes(int(h, 16) for h in re.findall(r"0x([0-9a-fA-F]{2})", body[:body.index("}")]))
    assert len(key) == 32

    assert _unlock(target(build, "vulnerable", workdir, keys), key) == b"\x00"  # attacker gets in
    assert _unlock(target(build, "fixed", workdir, keys), key) == b"\x01"  # per-unit key stops it


def test_session_key_is_logged(build, workdir, keys):
    """debug.c prints the derived session key on the debug port."""
    weak = target(build, "vulnerable", workdir, keys).run(b"M" + b"1234")
    assert b"session key " in weak.stderr
    good = target(build, "fixed", workdir, keys).run(b"M" + b"1234")
    assert b"session key " not in good.stderr


# --- Lengths, caught by AddressSanitizer -----------------------------------

def test_update_length_overflow(build, workdir, keys):
    """update.c adds two lengths before the bound check; the sum wraps past 2^32."""
    header = struct.pack("<IIII16s", fw.MAGIC, 1, 0xFFFFFFF0, 0x20, b"\x00" * 16)
    stdin = b"U" + header + b"\x00" * 64 + b"A" * 9000  # sig + notes + far too much image
    assert ASAN_OVERFLOW in target(build, "vulnerable-asan", workdir, keys).run(stdin, timeout=30).stderr
    assert ASAN_OVERFLOW not in target(build, "fixed-asan", workdir, keys).run(stdin, timeout=30).stderr


def test_notes_overflow(build, workdir, keys):
    """update.c bounds the notes only by the image size, overflowing a 64-byte buffer."""
    header = struct.pack("<IIII16s", fw.MAGIC, 1, 0, 2000, b"\x00" * 16)
    stdin = b"U" + header + b"\x00" * 64 + b"N" * 2000
    assert ASAN_OVERFLOW in target(build, "vulnerable-asan", workdir, keys).run(stdin, timeout=30).stderr


def test_flight_log_negative_count(build, workdir, keys):
    """debug.c checks a signed count only against its upper bound."""
    stdin = b"L" + struct.pack("<h", -1)  # passes `count > sizeof`, becomes huge as size_t
    # The copy size is astronomically large, so ASan aborts the moment it runs off the buffer.
    assert b"AddressSanitizer" in target(build, "vulnerable-asan", workdir, keys).run(stdin, timeout=30).stderr
    assert b"AddressSanitizer" not in target(build, "fixed-asan", workdir, keys).run(stdin, timeout=30).stderr


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def _unlock(t, key):
    """Play the challenge-response: read the challenge, answer HMAC(key, challenge)."""
    challenge = t.run(b"D" + b"\x00" * 32).stdout[:16]  # the firmware sends it before reading
    response = hmaclib.new(key, challenge, hashlib.sha256).digest()
    return t.run(b"D" + response).stdout[16:17]


def test_unlock_challenge_is_predictable(build, workdir, keys):
    """debug.c seeds nothing, so rand() gives every unit the same challenge sequence."""
    def challenges(variant):
        t = fw.Target(build[variant], workdir)
        t.write_flash(fw.fresh_flash(keys))
        first = t.run(b"D" + b"\x00" * 32).stdout[:16]
        again = fw.Target(build[variant], workdir).run(b"D" + b"\x00" * 32).stdout[:16]
        return first, again

    a, b = challenges("vulnerable")
    assert a == b and a != b"\x00" * 16  # two boots, identical challenge: replayable

    c, d = challenges("fixed")
    assert c != d  # the TRNG gives a fresh one each boot


def test_mac_compare_leaks_timing(build, workdir, keys):
    """debug.c compares the unlock MAC with memcmp, which stops at the first wrong byte."""
    def cost(variant, response):
        t = target(build, variant, workdir, keys)
        cyc = workdir / "cyc.txt"
        t.run(b"D" + response, {"SIM_CYCLES": str(cyc)})
        return int(cyc.read_text())

    # A response whose first byte is wrong is rejected sooner than one with more right bytes.
    cheap = cost("vulnerable", b"\x00" * 32)
    # Learn the real first byte by trying all 256 and taking the one that costs more.
    costs = {b: cost("vulnerable", bytes([b]) + b"\x00" * 31) for b in range(256)}
    best = max(costs, key=costs.get)
    assert costs[best] > cheap  # the timing told us the first MAC byte

    # The fixed build reads every byte regardless, so the cost does not depend on the guess.
    spread = {cost("fixed", bytes([b]) + b"\x00" * 31) for b in (0, 50, best)}
    assert len(spread) == 1
