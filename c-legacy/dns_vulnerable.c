/*
 * Legacy C DNS Wire-Format Name Parser (EDUCATIONAL / VULNERABLE — DO NOT USE)
 *
 * Demonstrates classic real-world DNS parser CVEs eliminated by `verified-dns-rs`:
 *   1. CWE-835 (Infinite Loop / DoS): no cycle check on RFC 1035 compression pointers
 *      (e.g., `0xC0 0x00` at offset 0 hangs the resolver forever).
 *   2. CWE-125 (Out-of-Bounds Read): unchecked `pkt[off + 1]` and label copy past `pkt_len`.
 *   3. CWE-120 (Buffer Overflow): unchecked copy into fixed `out` buffer (> 255 bytes).
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

int dns_parse_name_unsafe(const uint8_t *pkt, size_t pkt_len, size_t off, char *out) {
    size_t out_pos = 0;
    while (1) {
        /* VULN 2: missing bounds check `off < pkt_len` */
        uint8_t tag = pkt[off];
        if (tag == 0) {
            out[out_pos] = '\0';
            return (int)(off + 1);
        }
        if ((tag & 0xC0) == 0xC0) {
            /* VULN 1: no backward-pointer or hop limit -> infinite loop on `0xC0 0x00` */
            /* VULN 2: `pkt[off + 1]` may read out of bounds */
            off = ((size_t)(tag & 0x3F) << 8) | pkt[off + 1];
            continue;
        }
        /* VULN 3: no label <= 63 or total <= 255 check -> stack/heap buffer overflow */
        memcpy(out + out_pos, pkt + off + 1, tag);
        out_pos += tag;
        out[out_pos++] = '.';
        off += 1 + tag;
    }
}
