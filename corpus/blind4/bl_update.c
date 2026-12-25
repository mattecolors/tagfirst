/**
  ******************************************************************************
  * @file    bl_update.c
  * @brief   CNC spindle drive - resident bootloader, update handling
  *          (UART service port, SD card slot on the front panel)
  ******************************************************************************
  */
#include "fw.h"

#define APP_ADDR      0x08020000UL
#define APP_SIZE      0x00060000UL
#define STAGE_ADDR    0x08080000UL    /* internal, bank 2 */
#define STAGE_SIZE    0x00060000UL
#define IMG_MAGIC     0x53504E44UL
#define UART_TMO      500u
#define SOF           0x7Eu

typedef enum { BL_OK = 0, BL_ERR_IO, BL_ERR_LEN, BL_ERR_CRC, BL_ERR_HDR, BL_ERR_VER, BL_ERR_SIG, BL_ERR_FLASH } bl_status_t;

typedef struct PACKED
{
  uint32_t magic;
  uint32_t version;
  uint32_t size;          /* bytes after the header */
  uint32_t reserved;      /* keeps the header a multiple of 8 */
  uint8_t  sig[64];       /* over the fields above + body */
} img_hdr_t;

static uint8_t  rx_buf[1024];
static uint16_t rx_len;
static uint8_t  io_buf[512];

#define BL_TRY(expr)  do { bl_status_t s_ = (expr); if (s_ != BL_OK) { return s_; } } while (0)

static bl_status_t FlashProgram(uint32_t dst, const uint8_t *src, uint32_t len)
{
  bl_status_t st = BL_OK;
  uint32_t i, n;
  uint64_t dw;

  HAL_FLASH_Unlock();
  for (i = 0; i < len; i += 8)
  {
    dw = ~0ULL;
    n = MIN(len - i, 8u);
    memcpy(&dw, src + i, n);
    if (HAL_FLASH_Program(FLASH_TYPEPROGRAM_DOUBLEWORD, dst + i, dw) != HAL_OK)
    {
      st = BL_ERR_FLASH;
      break;
    }
  }
  HAL_FLASH_Lock();
  return st;
}

static bl_status_t CheckHeader(const img_hdr_t *h)
{
  if (h->magic != IMG_MAGIC)                              { return BL_ERR_HDR; }
  if (h->size == 0u || h->size > APP_SIZE - sizeof(*h))   { return BL_ERR_LEN; }
  if (h->version < Boot_MinVersion())                     { return BL_ERR_VER; }
  return BL_OK;
}

/* img points at a header in internal flash whose size field was range checked */
static bl_status_t CheckSignature(const img_hdr_t *img)
{
  struct tc_sha256_state_struct sha;
  uint8_t dig[32];

  tc_sha256_init(&sha);
  tc_sha256_update(&sha, (const uint8_t *)img, offsetof(img_hdr_t, sig));
  tc_sha256_update(&sha, (const uint8_t *)(img + 1), img->size);
  tc_sha256_final(dig, &sha);
  return uECC_verify(boot_vendor_pub, dig, sizeof(dig), img->sig, uECC_secp256r1()) ? BL_OK : BL_ERR_SIG;
}

/**
  * @brief  Move the staged image into the application area.
  */
bl_status_t bad_ApplyStaged(void)
{
  const img_hdr_t *stage = (const img_hdr_t *)STAGE_ADDR;
  uint32_t total;

  BL_TRY(CheckHeader(stage));
  total = sizeof(*stage) + stage->size;

  if (flash_erase_range(APP_ADDR, APP_SIZE) != HAL_OK)
  {
    return BL_ERR_FLASH;
  }
  BL_TRY(FlashProgram(APP_ADDR, (const uint8_t *)stage, total)); // expect: verify-after-use
  if (memcmp((const void *)APP_ADDR, stage, total) != 0)
  {
    return BL_ERR_FLASH;
  }
  BL_TRY(CheckSignature((const img_hdr_t *)APP_ADDR));
  return BL_OK;
}

/**
  * @brief  As above, for images that came in through the front panel.
  */
bl_status_t ok_ApplyStagedPanel(void)
{
  const img_hdr_t *stage = (const img_hdr_t *)STAGE_ADDR;
  uint32_t total;

  BL_TRY(CheckHeader(stage));
  BL_TRY(CheckSignature(stage));
  total = sizeof(*stage) + stage->size;

  if (flash_erase_range(APP_ADDR, APP_SIZE) != HAL_OK)
  {
    return BL_ERR_FLASH;
  }
  BL_TRY(FlashProgram(APP_ADDR, (const uint8_t *)stage, total));

  /* read back: catches a weak cell or a supply dip */
  return (memcmp((const void *)APP_ADDR, stage, total) == 0) ? BL_OK : BL_ERR_FLASH;
}

static bl_status_t SdRead(FIL *f, void *dst, uint32_t n)
{
  UINT br = 0;
  return (f_read(f, dst, n, &br) == FR_OK && br == n) ? BL_OK : BL_ERR_IO;
}

/**
  * @brief  Install /SPINDLE.IMG straight from the card.
  */
bl_status_t bad_InstallFromSd(void)
{
  struct tc_sha256_state_struct sha;
  bl_status_t st;
  img_hdr_t h;
  uint8_t dig[32];
  uint32_t off, n;
  FIL f;

  if (f_open(&f, "SPINDLE.IMG", FA_READ) != FR_OK) { return BL_ERR_IO; }

  st = SdRead(&f, &h, sizeof(h));
  if (st == BL_OK) { st = CheckHeader(&h); }
  if (st != BL_OK) { goto done; }

  tc_sha256_init(&sha);
  tc_sha256_update(&sha, (const uint8_t *)&h, offsetof(img_hdr_t, sig));
  for (off = 0; off < h.size; off += n)
  {
    n = MIN(h.size - off, sizeof(io_buf));
    st = SdRead(&f, io_buf, n);
    if (st != BL_OK) { goto done; }
    tc_sha256_update(&sha, io_buf, n);
  }
  tc_sha256_final(dig, &sha);
  if (!uECC_verify(boot_vendor_pub, dig, sizeof(dig), h.sig, uECC_secp256r1()))
  {
    st = BL_ERR_SIG;
    goto done;
  }

  if (f_lseek(&f, sizeof(h)) != FR_OK || flash_erase_range(APP_ADDR, APP_SIZE) != HAL_OK)
  {
    st = BL_ERR_IO;
    goto done;
  }
  for (off = 0; off < h.size; off += n)
  {
    n = MIN(h.size - off, sizeof(io_buf));
    st = SdRead(&f, io_buf, n); // expect: verify-toctou
    if (st == BL_OK) { st = FlashProgram(APP_ADDR + sizeof(h) + off, io_buf, n); }
    if (st != BL_OK) { goto done; }
  }
  /* header last, so a power cut leaves the slot without a magic */
  st = FlashProgram(APP_ADDR, (const uint8_t *)&h, sizeof(h));

done:
  f_close(&f);
  return st;
}

/**
  * @brief  Copy the card image to the internal stage area, then apply it.
  */
bl_status_t ok_StageFromSd(void)
{
  bl_status_t st;
  img_hdr_t h;
  uint32_t off, n, total;
  FIL f;

  if (f_open(&f, "SPINDLE.IMG", FA_READ) != FR_OK) { return BL_ERR_IO; }

  st = SdRead(&f, &h, sizeof(h));
  if (st == BL_OK) { st = CheckHeader(&h); }
  if (st == BL_OK && f_lseek(&f, 0) != FR_OK) { st = BL_ERR_IO; }
  if (st == BL_OK && flash_erase_range(STAGE_ADDR, STAGE_SIZE) != HAL_OK) { st = BL_ERR_FLASH; }

  total = (st == BL_OK) ? sizeof(h) + h.size : 0u;
  for (off = 0; st == BL_OK && off < total; off += n)
  {
    n = MIN(total - off, sizeof(io_buf));
    st = SdRead(&f, io_buf, n);
    if (st == BL_OK) { st = FlashProgram(STAGE_ADDR + off, io_buf, n); }
  }
  f_close(&f);

  return (st == BL_OK) ? ok_ApplyStagedPanel() : st;
}

/**
  * @brief  One service-port block: SOF, seq, len[2], data, crc[2].
  */
bl_status_t bad_RxBlock(uint8_t *seq)
{
  uint8_t hdr[4], crc[2];
  int16_t len;

  if (HAL_UART_Receive(&huart1, hdr, sizeof(hdr), UART_TMO) != HAL_OK || hdr[0] != SOF)
  {
    return BL_ERR_IO;
  }
  len = (int16_t)get_be16(&hdr[2]);
  if (len > (int16_t)sizeof(rx_buf)) // expect: signed-length
  {
    return BL_ERR_LEN;
  }
  if (HAL_UART_Receive(&huart1, rx_buf, len, UART_TMO) != HAL_OK ||
      HAL_UART_Receive(&huart1, crc, sizeof(crc), UART_TMO) != HAL_OK)
  {
    return BL_ERR_IO;
  }
  if (crc16_ccitt(rx_buf, len) != get_be16(crc))
  {
    return BL_ERR_CRC;
  }
  rx_len = len;
  *seq = hdr[1];
  return BL_OK;
}

/**
  * @brief  Parameter block, same framing, caller supplies the buffer.
  * @retval bytes received, or a negative bl_status_t
  */
int ok_RxParams(uint8_t *dst, int dst_size)
{
  uint8_t hdr[4], crc[2];
  int len;

  if (HAL_UART_Receive(&huart1, hdr, sizeof(hdr), UART_TMO) != HAL_OK || hdr[0] != SOF)
  {
    return -BL_ERR_IO;
  }
  len = (int16_t)get_be16(&hdr[2]);
  if (len <= 0 || len > dst_size)
  {
    return -BL_ERR_LEN;
  }
  if (HAL_UART_Receive(&huart1, dst, (uint16_t)len, UART_TMO) != HAL_OK ||
      HAL_UART_Receive(&huart1, crc, sizeof(crc), UART_TMO) != HAL_OK)
  {
    return -BL_ERR_IO;
  }
  return (crc16_ccitt(dst, (size_t)len) == get_be16(crc)) ? len : -BL_ERR_CRC;
}
