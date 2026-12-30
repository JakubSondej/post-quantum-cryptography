# qlink przez Ethernet (W5500): możliwości, uruchomienie, testy

Ten dokument opisuje, co potrafi projekt na gałęzi `feature/w5500-ethernet`, jak go uruchomić,
gdzie wpisywać komendy i jak sprawdzić łącze, także w Wiresharku.

## 1. Co jest zrobione

STM32F446RE i PC uzgadniają klucz postkwantowo, a potem wymieniają zaszyfrowane wiadomości.
Robią to przez kabel Ethernet (moduł W5500, TCP) albo przez UART (ST-LINK VCP).

| Element | Realizacja |
|---|---|
| Wymiana klucza (KEM) | **ML-KEM-768** (FIPS 203): STM32 = PQClean `clean` `-Os`, PC = kyber-py |
| Wyprowadzenie kluczy sesji | HKDF-SHA256 (CMOX): osobny klucz dla każdego kierunku |
| Szyfrowanie wiadomości | **AES-256-GCM** (CMOX), 16 B znacznika, ochrona przed powtórzeniem (licznik `seq`) |
| Role | `pc`: PC generuje parę kluczy, STM32 enkapsuluje; `mcu`: odwrotnie |
| Nowa sesja | `/rekey` lub `/role` w dowolnej chwili (nowe HELLO) |
| Transport | Ethernet: W5500, serwer TCP `10.223.111.112:5000`; albo UART COM20 115200 |
| Komendy po stronie STM32 | `led on`, `led off`, `stats`, `uid`; inne wiadomości wracają jako echo |

Wyniki pomiarów (`tests/ethernet/`, 10 uzgodnień):

| | UART 115200 | Ethernet (W5500, SPI 10,5 Mbit/s) |
|---|---|---|
| Uzgodnienie klucza, rola `pc` | 244 ms | **52,5 ms** |
| Uzgodnienie klucza, rola `mcu` | 265 ms | **47,3 ms** |
| Obliczenia STM32 (encaps / keygen+decaps) | 10,7 / 21,9 ms | 10,7 / 22,0 ms |
| RTT wiadomości 16 / 256 / 1000 B | n/d | 3,8 / 6,4 / 12,5 ms |

Przez UART ponad 90 % czasu zajmowała transmisja. Przez Ethernet największy udział ma ML-KEM
w czystym Pythonie po stronie PC (8–17 ms).

**Czego jeszcze nie ma** (ważne dla docelowego projektu, patrz punkt 7):
- **wyboru algorytmu**: zestaw ML-KEM-768 + AES-256-GCM jest na stałe w firmware;
- **uwierzytelnienia stron** (podpisy ML-DSA): łącze chroni przed podsłuchem, ale nie przed aktywnym MITM;
- **sprzętowego RNG**: F446 go nie ma, `pqc_rng.c` jest deterministyczny i służy tylko do badań.

## 2. Sprzęt i sieć

| W5500 Lite | STM32 (NUCLEO-F446RE) | Złącze |
|---|---|---|
| 3.3V | 3V3 | CN7-16 |
| GND | GND | CN10-20 |
| SCLK | PB13 (SPI2_SCK) | CN10-30 |
| MISO | PB14 (SPI2_MISO) | CN10-28 |
| MOSI | PB15 (SPI2_MOSI) | CN10-26 |
| SCSn | PB12 (GPIO, CS) | CN10-16 |
| RSTn | PB1 (GPIO) | CN10-24 |
| INTn | PC4 (GPIO, nieużywany) | CN10-34 |

- Moduł zasilaj **tylko z 3,3 V**. Jeśli ST-LINK pokazuje napięcie celu ok. 0,7 V i `FAIL.txt`,
  zasilanie jest zwarte (np. zamienione 3.3V/GND).
- Kabel Ethernet z modułu idzie prosto do karty sieciowej PC (karta sama dobiera MDI-X).
- Karta PC „Ethernet”: statyczny IP **10.223.111.111**, maska **255.255.0.0**.
- STM32: **10.223.111.112/16**, bez bramy, MAC `02:00:00:xx:xx:xx` (końcówka z UID). Adres jest
  w `Core/Src/w5500_port.c` (`net_ip`, `net_mask`).

## 3. Gdzie wpisywać komendy

| Miejsce | Do czego |
|---|---|
| **PowerShell w katalogu repo** (`C:\work\quantum\quantum`) | build, wgrywanie, `ping`, uruchamianie `tools/pc_link.py` |
| **Prompt `>` programu `pc_link.py`** (ten sam terminal, po uzgodnieniu klucza) | wiadomości do STM32 (szyfrowane) i komendy `/rekey`, `/role`, `/quit` |
| **COM20, 115200 8N1** (PuTTY, Serial Monitor w VS Code albo `tests/ethernet/uartlog.py`) | tylko odczyt logów STM32: adres serwera, `client connected` / `disconnected` |
| **Wireshark na karcie „Ethernet”** | podgląd ruchu: co widzi podsłuchujący |

W trybie Ethernet **COM20 nie przenosi protokołu**, tylko logi. `pc_link.py` łączy się przez TCP.

## 4. Uruchomienie

### 4.1. Test modułu (bez kryptografii)
```powershell
cube cmake -S . --preset w5500-test
cube cmake --build build/w5500-test
STM32_Programmer_CLI -c port=SWD -w build/w5500-test/quantum.elf -v -rst
ping 10.223.111.112
```
Na COM20: `VERSIONR=0x04 OK`, adres IP i co sekundę `link=UP speed=100M duplex=full`
(łącze wstaje po ok. 2 s).

### 4.2. Bezpieczne łącze przez Ethernet
```powershell
cube cmake -S . --preset link-eth
cube cmake --build build/link-eth
STM32_Programmer_CLI -c port=SWD -w build/link-eth/quantum.elf -v -rst
python -m pip install --user -r tools/requirements.txt     # raz
```

Tryb interaktywny (czat):
```powershell
python tools/pc_link.py --tcp 10.223.111.112:5000              # rola pc
python tools/pc_link.py --tcp 10.223.111.112:5000 --role mcu   # STM32 generuje klucze
```
Po `Session ready ...` wpisuj w prompcie `>`:

| Wpisujesz | Co się dzieje |
|---|---|
| `led on` / `led off` | STM32 włącza lub wyłącza zieloną diodę LD2 i odpowiada `LD2 ON` / `LD2 OFF` |
| `stats` | liczniki STM32: odebrane, wysłane, błędy uwierzytelnienia, czas pracy |
| `uid` | unikalny numer mikrokontrolera |
| dowolny tekst | STM32 odsyła `STM32 received N B: ...` (echo) |
| `/rekey` | nowe uzgodnienie klucza, nowa sesja |
| `/role pc` / `/role mcu` | zmiana roli i nowe uzgodnienie |
| `/help`, `/quit` | pomoc, wyjście |

Każda wiadomość idzie zaszyfrowana AES-256-GCM, a odpowiedź pokazuje czas RTT.

Test automatyczny (pliki CSV do pracy):
```powershell
python tools/pc_link.py --tcp 10.223.111.112:5000 --selftest 10 --out tests/ethernet
```
Zapisuje `handshakes.csv` (czasy uzgodnień, naprzemiennie role pc/mcu) i `messages.csv`
(wiadomości 16, 256 i 1000 B: RTT i czasy AES-GCM na STM32).

### 4.3. To samo przez UART (porównanie)
```powershell
cube cmake -S . --preset link
cube cmake --build build/link
STM32_Programmer_CLI -c port=SWD -w build/link/quantum.elf -v -rst
python tools/pc_link.py --port COM20 --selftest 10 --out tests/link
```

## 5. Co testować przez Ethernet

| # | Test | Jak | Czego oczekiwać |
|---|---|---|---|
| 1 | Moduł i łącze | preset `w5500-test`, `ping` | `VERSIONR=0x04`, link UP, odpowiedzi na ping |
| 2 | Uzgodnienie klucza i szyfrowanie | `--selftest 10` | `SELFTEST OK`, czasy jak w punkcie 1 |
| 3 | Statystyka do pracy | `--selftest 50` dla `--tcp` i `--port` | rozkład czasów: min, mediana, max |
| 4 | Komendy | tryb interaktywny: `led on`, `stats`, `uid` | dioda LD2 reaguje, liczniki rosną |
| 5 | Ponowne połączenie | zamknij `pc_link.py` (`/quit`) i uruchom ponownie bez resetu płytki | na COM20 `client disconnected`, potem `client connected`; nowa sesja działa |
| 6 | Zerwanie kabla | wyjmij kabel w trakcie sesji, wepnij, połącz ponownie | PC zgłasza błąd lub timeout; po ponownym połączeniu działa |
| 7 | Drugi klient | dwa `pc_link.py` jednocześnie | drugi powinien dostać odmowę połączenia lub timeout (jedno gniazdo, jedna sesja) |
| 8 | Szybsze SPI | CubeMX: SPI2 prescaler 2 (21 Mbit/s), Generate, build | krótsze RTT dużych wiadomości, brak błędów |
| 9 | Podsłuch | Wireshark, punkt 6 | widać klucz publiczny i szyfrogram ML-KEM, ale nie treść wiadomości |
| 10 | Manipulacja | zmiana bajtu ramki DATA (np. własny skrypt-proxy) | STM32 odrzuca ramkę, `auth_fail` w `stats` rośnie |

Testy 5–8 i 10 nie zostały jeszcze wykonane.

## 6. Wireshark

### 6.1. Przygotowanie
- Wireshark jest zainstalowany, ale do przechwytywania potrzebny jest **Npcap** (https://npcap.com,
  instalacja z prawami administratora). Bez niego Wireshark widzi tylko interfejsy USBPcap.
- Przechwytuj na interfejsie **Ethernet** (karta 10.223.111.111).
- Filtr przechwytywania (capture filter): `host 10.223.111.112`.

Alternatywa bez Npcap (wbudowany `pktmon`, PowerShell jako administrator; nieprzetestowane):
```powershell
pktmon filter add -i 10.223.111.112
pktmon start --capture
pktmon stop
pktmon etl2pcap PktMon.etl --out qlink.pcapng
```
Plik `qlink.pcapng` otwórz w Wiresharku.

### 6.2. Filtry wyświetlania

| Filtr | Co pokazuje |
|---|---|
| `ip.addr == 10.223.111.112` | cały ruch z płytką |
| `arp \|\| icmp` | ARP (MAC `02:00:00:…`) i ping |
| `tcp.port == 5000` | sesja qlink: SYN/ACK, dane, FIN |
| `tcp.port == 5000 && tcp.len > 0` | tylko segmenty z danymi (ramki qlink) |
| `tcp.payload[0:2] == a5:5a` | segmenty zaczynające się od nagłówka ramki qlink |
| `frame contains "ML-KEM"` | HELLO_ACK: nazwa zestawu algorytmów idzie jawnym tekstem |
| `frame contains "led on"` | **nic**: treść wiadomości jest zaszyfrowana |

Prawy klik na pakiecie → **Follow → TCP Stream** → „Show data as: Hex Dump” pokazuje całą
wymianę jako ciąg ramek.

### 6.3. Jak rozpoznać ramki
Ramka: `A5 5A | typ | długość (2 B, LE) | dane | CRC-16 (2 B)`, czyli 7 B narzutu.

| Typ (3. bajt) | Ramka | Rozmiar w TCP | Jawna czy szyfrowana |
|---|---|---|---|
| `01` | HELLO (PC → STM32) | 25 B | jawna: wersja, rola, losowy nonce |
| `81` | HELLO_ACK | 82 B | jawna, z tekstem nazwy algorytmów |
| `02` | PK: klucz publiczny ML-KEM-768 | 1191 B | jawna (to bezpieczne, klucz jest publiczny) |
| `03` | CT: szyfrogram ML-KEM-768 | 1095 B | jawna (bez klucza prywatnego nic z niej nie wynika) |
| `20` | STAT (czasy w cyklach) | kilkadziesiąt B | **jawna**: wyciek metadanych, do poprawy |
| `10` | DATA: wiadomość | treść + 31 B | **zaszyfrowana** AES-256-GCM |

Co pokazać w pracy:
1. Podsłuchujący widzi PK i CT, ale nie może wyliczyć wspólnego sekretu. Nie pomoże mu też
   komputer kwantowy: tak działa ML-KEM, w odróżnieniu od ECDH.
2. Treść (`led on`) nie występuje w ruchu, a ta sama wiadomość wysłana dwa razy daje różne
   bajty (inny `seq`, inny nonce).
3. Narzut danych: ok. 2,3 KB na uzgodnienie wobec ok. 130 B dla ECDH.
4. Czas uzgodnienia z samego zapisu: od HELLO do pierwszej ramki DATA (kolumna Time,
   „Set Time Reference” na HELLO).
5. Metadane widoczne jawnie (nazwa algorytmu, STAT) jako wniosek: w wersji produkcyjnej
   wysyłać je szyfrowane albo wcale.

## 7. Docelowy projekt: co dodać

Cel: wymiana kluczy, różne rodzaje szyfrowania do wyboru, komunikacja po Ethernet.
Ethernet i jeden zestaw algorytmów już działają. Proponowana kolejność dalszych kroków:

1. **Wybór zestawu algorytmów (protokół qlink v2).** PC podaje w HELLO identyfikator zestawu,
   STM32 odpowiada w HELLO_ACK. Kandydaci, wszyscy dostępni w projekcie:
   - KEM: ML-KEM-512 lub ML-KEM-768 (PQClean albo CMOX), X25519 i ECDH P-256 (CMOX) jako
     klasyczne punkty odniesienia, **hybryda X25519 + ML-KEM-768** (podejście stosowane dziś w TLS);
   - AEAD: AES-256-GCM albo **ChaCha20-Poly1305** (oba w CMOX; ChaCha20 jest szybszy bez
     sprzętowego AES, a F446 go nie ma).
   - W `pc_link.py`: opcje `--kem` i `--aead` oraz selftest dla każdej kombinacji, czyli
     gotowa tabela porównawcza do pracy.
2. **Uwierzytelnienie stron ML-DSA (CMOX v5).** STM32 podpisuje transkrypt uzgodnienia,
   PC weryfikuje kluczem zapisanym wcześniej. To usuwa podatność na MITM.
3. **Porównanie ECDH i ML-KEM end-to-end przez Ethernet.** Po punkcie 1 to tylko inny
   identyfikator zestawu.
4. **Szybsza strona PC** (np. `liboqs-python` zamiast kyber-py), żeby czasy pokazywały
   STM32 i sieć, a nie Pythona.
5. **Szyfrowane STAT** albo wyłączenie ich poza trybem pomiarowym.
6. Technicznie: DMA dla SPI2, przerwanie INT zamiast pollingu, DHCP, obsługa błędów SPI,
   kilku klientów naraz.
7. Pomiar energii (zworka IDD JP6) dla każdego zestawu algorytmów.

## 8. Pliki

| Plik | Zawartość |
|---|---|
| `Core/Src/w5500_port.c/h` | sterownik W5500 (SPI2, reset), test dymny, serwer TCP (`net_read`/`net_write`) |
| `Core/Src/kem_link.c` | protokół qlink: opis ramek i kluczy w nagłówku pliku |
| `third_party/ioLibrary_Driver/` | WIZnet ioLibrary v3.3.0 (MIT), bez zmian; układ wybrany w CMake (`_WIZCHIP_=W5500`) |
| `tools/pc_link.py` | strona PC: `--tcp` / `--port`, `--role`, `--selftest`, `--out` |
| `tests/ethernet/` | log testu dymnego, wyniki selftestu przez Ethernet |
| `CMakePresets.json` | presety `w5500-test`, `link-eth`, `link` |
