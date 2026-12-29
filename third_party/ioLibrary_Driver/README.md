# WIZnet ioLibrary_Driver (subset for W5500)

Source: https://github.com/Wiznet/ioLibrary_Driver, tag `v3.3.0`
(commit `86f8d55b885b82482833134e3a667b17d99b17e2`). License: MIT, see `license.txt`.

Only the files needed for the W5500 TCP socket API are copied, unmodified:
`Ethernet/socket.{c,h}`, `Ethernet/wizchip_conf.{c,h}`, `Ethernet/W5500/w5500.{c,h}`.
The chip is selected in CMake with `_WIZCHIP_=W5500` (the default in `wizchip_conf.h` is W6300).
