/**
  ******************************************************************************
  * @file    w5500_port.c
  * @brief   WIZnet W5500 on SPI2 (PB13 SCK, PB14 MISO, PB15 MOSI, PB12 CS,
  *          PB1 RST): raw register access and a smoke test.
  *
  *  SPI frame (variable data length mode, CS framed):
  *    addr (16 bit, BE) | control: BSB[7:3] RWB[2] OM[1:0]=00 | data ...
  ******************************************************************************
  */
#include "w5500_port.h"

#include <stdio.h>
#include <string.h>
#include "main.h"
#include "spi.h"
#include "socket.h"                       /* WIZnet ioLibrary */

/* Static address for the direct PC <-> W5500 cable (PC: 10.223.111.111/16) */
static const uint8_t net_ip[4]   = {10u, 223u, 111u, 112u};
static const uint8_t net_mask[4] = {255u, 255u, 0u, 0u};
static const uint8_t net_gw[4]   = {0u, 0u, 0u, 0u};

static void cs_low(void)  { HAL_GPIO_WritePin(W5500_CS_GPIO_Port, W5500_CS_Pin, GPIO_PIN_RESET); }
static void cs_high(void) { HAL_GPIO_WritePin(W5500_CS_GPIO_Port, W5500_CS_Pin, GPIO_PIN_SET); }

void w5500_hw_reset(void)
{
  cs_high();
  HAL_GPIO_WritePin(W5500_RST_GPIO_Port, W5500_RST_Pin, GPIO_PIN_RESET);
  HAL_Delay(1u);                          /* RSTn low >= 500 us */
  HAL_GPIO_WritePin(W5500_RST_GPIO_Port, W5500_RST_Pin, GPIO_PIN_SET);
  HAL_Delay(50u);                         /* PLL lock after reset */
}

static void w5500_xfer(uint16_t addr, uint8_t ctrl, uint8_t *rx, const uint8_t *tx, uint16_t n)
{
  uint8_t hdr[3] = {(uint8_t)(addr >> 8), (uint8_t)addr, ctrl};

  cs_low();
  (void)HAL_SPI_Transmit(&hspi2, hdr, 3u, 100u);
  if (rx != NULL)
  {
    (void)HAL_SPI_Receive(&hspi2, rx, n, 100u);
  }
  else
  {
    (void)HAL_SPI_Transmit(&hspi2, (uint8_t *)tx, n, 100u);
  }
  cs_high();
}

void w5500_read(uint16_t addr, uint8_t block, uint8_t *buf, uint16_t n)
{
  w5500_xfer(addr, (uint8_t)(block << 3), buf, NULL, n);
}

void w5500_write(uint16_t addr, uint8_t block, const uint8_t *buf, uint16_t n)
{
  w5500_xfer(addr, (uint8_t)((block << 3) | 0x04u), NULL, buf, n);
}

uint8_t w5500_read8(uint16_t addr)
{
  uint8_t v = 0u;
  w5500_read(addr, 0u, &v, 1u);
  return v;
}

/* ======================================================================== */
/* TCP server for the LINK mode (WIZnet ioLibrary, socket 0)                */
/* ======================================================================== */
#define NET_SOCK  0u

static uint8_t spi_rb(void)
{
  uint8_t b = 0u;
  (void)HAL_SPI_Receive(&hspi2, &b, 1u, 100u);
  return b;
}

static void spi_wb(uint8_t b)
{
  (void)HAL_SPI_Transmit(&hspi2, &b, 1u, 100u);
}

static void spi_rburst(uint8_t *buf, uint16_t n)
{
  (void)HAL_SPI_Receive(&hspi2, buf, n, 100u);
}

static void spi_wburst(uint8_t *buf, uint16_t n)
{
  (void)HAL_SPI_Transmit(&hspi2, buf, n, 100u);
}

int net_init(void)
{
  /* All 16 KB of RX and TX buffer memory to socket 0 (one qlink peer) */
  uint8_t memsize[2][8] = {{16u, 0u, 0u, 0u, 0u, 0u, 0u, 0u}, {16u, 0u, 0u, 0u, 0u, 0u, 0u, 0u}};
  wiz_NetInfo ni = {0};
  uint32_t uid = HAL_GetUIDw0() ^ HAL_GetUIDw1() ^ HAL_GetUIDw2();

  w5500_hw_reset();
  reg_wizchip_cs_cbfunc(cs_low, cs_high);
  reg_wizchip_spi_cbfunc(spi_rb, spi_wb);
  reg_wizchip_spiburst_cbfunc(spi_rburst, spi_wburst);
  if (ctlwizchip(CW_INIT_WIZCHIP, (void *)memsize) != 0 || getVERSIONR() != 0x04u)
  {
    printf("W5500 not found\r\n");
    return -1;
  }

  ni.mac[0] = 0x02u; ni.mac[3] = (uint8_t)(uid >> 16); ni.mac[4] = (uint8_t)(uid >> 8); ni.mac[5] = (uint8_t)uid;
  memcpy(ni.ip, net_ip, 4u);
  memcpy(ni.sn, net_mask, 4u);
  memcpy(ni.gw, net_gw, 4u);
  ni.dhcp = NETINFO_STATIC;
  wizchip_setnetinfo(&ni);

  printf("qlink TCP server %u.%u.%u.%u:%u\r\n",
         net_ip[0], net_ip[1], net_ip[2], net_ip[3], (unsigned)NET_TCP_PORT);
  return 0;
}

/* Drive socket 0 towards ESTABLISHED; returns 1 when a client is connected. */
static int net_poll(void)
{
  switch (getSn_SR(NET_SOCK))
  {
    case SOCK_ESTABLISHED:
      if (getSn_IR(NET_SOCK) & Sn_IR_CON)
      {
        setSn_IR(NET_SOCK, Sn_IR_CON);
        printf("client connected\r\n");
      }
      return 1;
    case SOCK_CLOSE_WAIT:
      (void)disconnect(NET_SOCK);
      printf("client disconnected\r\n");
      break;
    case SOCK_CLOSED:
      (void)socket(NET_SOCK, Sn_MR_TCP, NET_TCP_PORT, SF_TCP_NODELAY);
      break;
    case SOCK_INIT:
      (void)listen(NET_SOCK);
      break;
    default:                              /* LISTEN, SYNRECV, closing states */
      break;
  }
  return 0;
}

void net_wait_client(void)
{
  while (!net_poll())
  {
  }
}

int net_read(uint8_t *buf, uint16_t n, uint32_t timeout_ms)
{
  uint32_t t0 = HAL_GetTick();
  uint16_t got = 0u;

  while (got < n)
  {
    if (!net_poll())
    {
      /* Waiting for the start of a frame: wait for the next client.
         Inside a frame: the peer is gone, drop the partial frame. */
      if (got == 0u && timeout_ms == HAL_MAX_DELAY)
      {
        continue;
      }
      return -1;
    }
    uint16_t avail = getSn_RX_RSR(NET_SOCK);
    if (avail > 0u)
    {
      uint16_t want = (uint16_t)(n - got);
      int32_t r = recv(NET_SOCK, buf + got, (avail < want) ? avail : want);
      if (r <= 0)
      {
        return -1;
      }
      got = (uint16_t)(got + (uint16_t)r);
    }
    else if (timeout_ms != HAL_MAX_DELAY && (HAL_GetTick() - t0) >= timeout_ms)
    {
      return -1;
    }
  }
  return 0;
}

void net_write(const uint8_t *buf, uint16_t n)
{
  uint16_t sent = 0u;

  while (sent < n && getSn_SR(NET_SOCK) == SOCK_ESTABLISHED)
  {
    int32_t r = send(NET_SOCK, (uint8_t *)buf + sent, (uint16_t)(n - sent));
    if (r <= 0)
    {
      return;
    }
    sent = (uint16_t)(sent + (uint16_t)r);
  }
}

static void print_phy(uint8_t phy)
{
  printf("PHYCFGR=0x%02X link=%s speed=%s duplex=%s\r\n", phy,
         (phy & 0x01u) ? "UP" : "DOWN",
         (phy & 0x02u) ? "100M" : "10M",
         (phy & 0x04u) ? "full" : "half");
}

void w5500_smoke_run(void)
{
  uint8_t mac[6], rd[4];
  uint32_t uid = HAL_GetUIDw0() ^ HAL_GetUIDw1() ^ HAL_GetUIDw2();

  printf("\r\n=== W5500 smoke test (SPI2 %lu kHz) ===\r\n",
         (unsigned long)(HAL_RCC_GetPCLK1Freq() / 4u / 1000u));

  w5500_hw_reset();
  uint8_t ver = w5500_read8(W5500_VERSIONR);
  printf("VERSIONR=0x%02X %s\r\n", ver, (ver == 0x04u) ? "OK" : "FAIL (expected 0x04)");

  /* Locally administered unicast MAC derived from the MCU UID */
  mac[0] = 0x02u; mac[1] = 0x00u; mac[2] = 0x00u;
  mac[3] = (uint8_t)(uid >> 16); mac[4] = (uint8_t)(uid >> 8); mac[5] = (uint8_t)uid;

  w5500_write(W5500_SHAR, 0u, mac, 6u);
  w5500_write(W5500_GAR, 0u, net_gw, 4u);
  w5500_write(W5500_SUBR, 0u, net_mask, 4u);
  w5500_write(W5500_SIPR, 0u, net_ip, 4u);

  w5500_read(W5500_SIPR, 0u, rd, 4u);
  printf("MAC=%02X:%02X:%02X:%02X:%02X:%02X IP=%u.%u.%u.%u (readback %s)\r\n",
         mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], rd[0], rd[1], rd[2], rd[3],
         (rd[0] == net_ip[0] && rd[1] == net_ip[1] && rd[2] == net_ip[2] && rd[3] == net_ip[3])
           ? "OK" : "FAIL");

  for (;;)
  {
    print_phy(w5500_read8(W5500_PHYCFGR));
    HAL_GPIO_TogglePin(LD2_GPIO_Port, LD2_Pin);
    HAL_Delay(1000u);
  }
}
