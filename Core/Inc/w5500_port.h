/**
  ******************************************************************************
  * @file    w5500_port.h
  * @brief   WIZnet W5500 (SPI2) low-level access + smoke test.
  ******************************************************************************
  */
#ifndef W5500_PORT_H
#define W5500_PORT_H

#include <stdint.h>

/* W5500 common registers (block 0) */
#define W5500_MR        0x0000u
#define W5500_GAR       0x0001u   /* gateway, 4 B */
#define W5500_SUBR      0x0005u   /* subnet mask, 4 B */
#define W5500_SHAR      0x0009u   /* MAC, 6 B */
#define W5500_SIPR      0x000Fu   /* IP, 4 B */
#define W5500_PHYCFGR   0x002Eu
#define W5500_VERSIONR  0x0039u   /* always 0x04 */

void    w5500_hw_reset(void);
void    w5500_read(uint16_t addr, uint8_t block, uint8_t *buf, uint16_t n);
void    w5500_write(uint16_t addr, uint8_t block, const uint8_t *buf, uint16_t n);
uint8_t w5500_read8(uint16_t addr);

/* APP_MODE=W5500_TEST: print chip version / PHY state on UART, set a static
   IP so the module answers ping; never returns. */
void w5500_smoke_run(void);

#endif /* W5500_PORT_H */
