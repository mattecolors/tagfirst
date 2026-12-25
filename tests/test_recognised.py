import json

from tagfirst.cli import main

INSTALL = """
void update(void) {
    uint8_t img[256], sig[64];
    uart_read_bytes(0, img, 256, 100);
    uart_read_bytes(0, sig, 64, 100);
    int ok = 0;
    if (wc_ed25519_verify_msg(sig, 64, img, 256, &ok, &key) != 0 || ok != 1)
        return;
    HAL_FLASH_Program(0, APP_ADDR, img, 256);
}
"""


def test_clean_code_says_what_was_judged(tmp_path, capsys):
    (tmp_path / "a.c").write_text(INSTALL)
    main([str(tmp_path), "--root", str(tmp_path), "--format", "json"])
    kinds = {r["kind"] for r in json.loads(capsys.readouterr().out)["recognised"]}
    assert {"input", "check"} <= kinds


def test_unknown_input_functions_are_admitted(tmp_path, capsys):
    (tmp_path / "a.c").write_text("void f(void) { uint8_t b[8]; my_radio_get_it(b); go(b); }")
    assert main([str(tmp_path), "--root", str(tmp_path)]) == 0
    assert "Did not recognise any place" in capsys.readouterr().out


def test_checked_lists_lines(tmp_path, capsys):
    (tmp_path / "a.c").write_text(INSTALL)
    main([str(tmp_path), "--root", str(tmp_path), "--checked"])
    assert "a.c:4" in capsys.readouterr().out


def test_bundled_library_is_left_out(tmp_path, capsys):
    lib = tmp_path / "wolfssl-5.7.6" / "src"
    lib.mkdir(parents=True)
    (lib / "aes.c").write_text("static const uint8_t key[16] = {1};\nvoid f(void) { mbedtls_aes_setkey_enc(&a, key, 128); }")
    (tmp_path / "main.c").write_text("int main(void) { return 0; }")
    assert main([str(tmp_path), "--root", str(tmp_path)]) == 0
    assert "Left out 1 source files of wolfssl" in capsys.readouterr().out
    assert main([str(tmp_path), "--root", str(tmp_path), "--bundled"]) == 1
    assert main([str(lib), "--root", str(tmp_path)]) == 1  # asked for by name


def test_findings_in_test_code_are_low(tmp_path, capsys):
    (tmp_path / "aes_test.c").write_text(
        "static const uint8_t key[16] = {1, 2, 3};\nvoid f(void) { mbedtls_aes_setkey_enc(&a, key, 128); }")
    main([str(tmp_path), "--root", str(tmp_path), "--format", "json"])
    found = json.loads(capsys.readouterr().out)["findings"]
    assert found and {f["severity"] for f in found} == {"low"}
