/* sg_crc32.c — CRC-32, table generated from the polynomial. */
#include "sg_crc32.h"

uint32_t sg_crc32_table[256];
static bool sg_crc32_ready = false;

void sg_crc32_init(void)
{
    if (sg_crc32_ready)
        return;
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int k = 0; k < 8; k++)
            c = (c & 1u) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
        sg_crc32_table[i] = c;
    }
    sg_crc32_ready = true;
}

uint32_t sg_crc32_update(uint32_t crc, const uint8_t *data, size_t len)
{
    sg_crc32_init();
    for (size_t i = 0; i < len; i++)
        crc = sg_crc32_table[(crc ^ data[i]) & 0xFFu] ^ (crc >> 8);
    return crc;
}

uint32_t sg_crc32(const uint8_t *data, size_t len)
{
    return sg_crc32_update(0xFFFFFFFFu, data, len) ^ 0xFFFFFFFFu;
}
