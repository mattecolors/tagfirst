"""Focused cases for the parts of the analysis most likely to break quietly:
the integer reasoning, the taint through calls, and the places taint must stop."""

HEAD = """
void uart_read(void *, unsigned);
void *memcpy(void *, const void *, unsigned long);
char buf[64];
char src[4096];
"""


def rules(result):
    return {r for r, _ in result[0]}


def test_wrap_only_when_unbounded(scan_source):
    code = HEAD + """
    void f(void) { unsigned a, b; uart_read(&a, 4); uart_read(&b, 4);
        if (a + b > 64) return; memcpy(buf, src, a); }
    """
    assert "length-overflow" in rules(scan_source(code))


def test_no_wrap_when_each_side_bounded(scan_source):
    code = HEAD + """
    void f(void) { unsigned a, b; uart_read(&a, 4); uart_read(&b, 4);
        if (a > 16 || b > 16) return; if (a + b > 64) return; memcpy(buf, src, a + b); }
    """
    assert "length-overflow" not in rules(scan_source(code))


def test_subtraction_underflow(scan_source):
    code = HEAD + """
    void f(void) { unsigned n; uart_read(&n, 4); if (n > 64) return; memcpy(buf, src, n - 16); }
    """
    assert "length-overflow" in rules(scan_source(code))


def test_subtraction_guarded(scan_source):
    code = HEAD + """
    void f(void) { unsigned n; uart_read(&n, 4); if (n < 16 || n > 64) return; memcpy(buf, src, n - 16); }
    """
    assert "length-overflow" not in rules(scan_source(code))


def test_mask_bounds_index(scan_source):
    code = HEAD + """
    char ring[64];
    void f(void) { unsigned char h; uart_read(&h, 1); ring[h & 63] = 1; }
    """
    assert rules(scan_source(code)) == set()


def test_taint_through_helper(scan_source):
    code = HEAD + """
    static unsigned readlen(void) { unsigned n; uart_read(&n, 4); return n; }
    void f(void) { unsigned n = readlen(); memcpy(buf, src, n); }
    """
    assert "tainted-length" in rules(scan_source(code))


def test_bound_learned_in_helper(scan_source):
    code = HEAD + """
    static int ok(unsigned n) { return n <= sizeof(buf); }
    void f(void) { unsigned n; uart_read(&n, 4); if (!ok(n)) return; memcpy(buf, src, n); }
    """
    assert "tainted-length" not in rules(scan_source(code))


def test_const_length_is_safe(scan_source):
    code = HEAD + "void f(void){ memcpy(buf, src, 64); }"
    assert rules(scan_source(code)) == set()


def test_signed_vs_unsigned(scan_source):
    code = HEAD + """
    void f(void) { int n; uart_read(&n, 4); if (n > 64) return; memcpy(buf, src, n); }
    """
    assert "signed-length" in rules(scan_source(code))
