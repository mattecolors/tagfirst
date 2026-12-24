API = """
typedef struct { int x; } Aes;
int wc_AesGcmSetKey(Aes*, const unsigned char*, unsigned);
int wc_AesGcmEncrypt(Aes*, unsigned char*, const unsigned char*, unsigned,
                     const unsigned char*, unsigned, unsigned char*, unsigned,
                     const unsigned char*, unsigned);
void trng(unsigned char*, unsigned);
"""


def rules(result):
    return {r for r, _ in result[0]}


def test_constant_nonce(scan_source):
    code = API + """
    void f(Aes* a, const unsigned char* m, unsigned char* o, unsigned char* t) {
        unsigned char iv[12] = {0};
        wc_AesGcmEncrypt(a, o, m, 16, iv, 12, t, 16, 0, 0);
    }
    """
    assert "nonce-reuse" in rules(scan_source(code))


def test_random_nonce_is_fine(scan_source):
    code = API + """
    void f(Aes* a, const unsigned char* m, unsigned char* o, unsigned char* t) {
        unsigned char iv[12]; trng(iv, 12);
        wc_AesGcmEncrypt(a, o, m, 16, iv, 12, t, 16, 0, 0);
    }
    """
    assert "nonce-reuse" not in rules(scan_source(code))


def test_hardcoded_key(scan_source):
    code = API + """
    static const unsigned char K[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
    void f(Aes* a) { wc_AesGcmSetKey(a, K, 16); }
    """
    assert "hardcoded-key" in rules(scan_source(code))


def test_key_from_outside_is_not_hardcoded(scan_source):
    code = API + """
    void f(Aes* a) { unsigned char k[16]; trng(k, 16); wc_AesGcmSetKey(a, k, 16); }
    """
    assert "hardcoded-key" not in rules(scan_source(code))
