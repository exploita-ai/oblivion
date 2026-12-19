# Molte Safe aperte insieme — politica multi-Safe e prova live

> Nota interna del 19 dicembre 2026, in italiano. Implementa il modo per tenere aperte molte Safe (agent e miste) su un Mac da 24 GiB e in generale; il bundle usato per la prova è un bundle di sviluppo locale, non una release. La decisione di rilascio resta al proprietario.

## Sintesi

- **Prima**: ogni Safe era configurata a 4 GiB e l'ammissione prenotava l'intero tetto (Safe + gateway) per ogni slot aperto; sul controller Mac da ~12 GiB entravano solo **2 Safe**.
- **Ora**: tetto Safe **2048 MiB**, volume nuovo **1024 MiB**, memoria dinamica accesa di default (balloon + free-page reporting su Safe e gateway, Documenti lascia 1024 MiB di working set), ammissione per **working set** (Safe 512 MiB, gateway 320 MiB, picco avvio Safe 768 MiB) con `MemTotal` e `MemAvailable` come limiti duri. Sul Mac 24 GiB il controller esterno parte a **16 GiB** (allocati lazy da VZ); su Windows resta il tetto 12 GiB di HCS.
- **Prova live Mac (24 GiB)**: **10 Safe aperte insieme** — 4 Documenti, 3 agent OpenCode offline, 3 agent OpenCode online via Tor (gateway attivo, `TOR READY 100%`) — con controller `MemAvailable` **7.476 MiB liberi** su 15.972 MiB, footprint VZ **11 GB**, `storage.raw` allocato **1.040 MiB** su 16 GiB logici, archivio con **5,12 GiB liberi**. Alla chiusura di tutte le Safe il controller è tornato a **15.615 MiB** disponibili (baseline).
- **Disco**: 10 Safe nuove da 1 GiB stanno nell'archivio da 15,5 GiB (Mac/Linux) e in quello Windows da ~11,7 GiB (`general_mib` 11.988). Le Safe già esistenti mantengono la loro dimensione; `safe grow` continua a funzionare.
- **Rischio residuo**: il tetto per Safe/gateway resta un limite per-VM (cgroup `MemoryMax = memoria + 512M`); l'ammissione usa un floor inferiore al consumo reale di un agent TUI + gateway. Con molte agent tutte online e attive il controller può arrivare vicino al limite: l'avvio di nuovi agent/gateway viene fermato dal controllo `MemAvailable`, ma un recupero proattivo sotto pressione (watchdog/balloon) è un lavoro successivo. Il footprint VZ resta alto finché il runtime è fermo anche dopo la chiusura delle Safe: si libera al lock/stop.

## Modifiche

- `packages/oblivion-host/host/runtime-prepare.py`: `SAFE_MEMORY_MIB = 2048`, `SESSION_MIB = 1024`, `DOCUMENTS_KEEP_MIB = 1024`; `runtime_config()` imposta `vm.memory_mib = 2048`, `vm.dynamic_memory = {enabled: true, documents_keep_mib: 1024, free_page_reporting: true}`, `gateway.dynamic_memory = {enabled: true, free_page_reporting: true}`; `general_mib` invariato nella formula (`min(1 GiB, size - 512 MiB)`).
- `packages/oblivion-host/src/storage.rs`: ammissione a working set (`SAFE_WORKING_SET_MIB = 512`, `GATEWAY_WORKING_SET_MIB = 320`, `SAFE_START_PEAK_MIB = 768`) per apertura sessione, agent/promozione gateway, `grow`, restore e Safe figlie; restano `MemTotal >= reserved + additional + 512` e `MemAvailable >= peak + 256`.
- `packages/oblivion-host/src/vm.rs`: `free-page-reporting` anche sul gateway; il balloon resta `virtio-balloon-pci` con fallback se QEMU non lo supporta; target Documenti `memory - 1024`, agent deflato (0) e free-page reporting attivo.
- `packages/oblivion-host/src/native_runtime.rs`: `runtime_memory()` = 16 GiB se la macchina fisica ha ≥24 GiB (Mac/Linux, allocazione lazy), altrimenti metà RAM tra 6 e 12 GiB. Windows (`packages/oblivion-native-windows/src/config.rs`) resta a metà RAM con cap 12 GiB perché HCS prenota tutto all'avvio.
- Test: `packages/oblivion-host/tests/native-runtime.py` aggiornato (13 test OK); test unitari Rust `vm`/`storage` (`cargo test --locked --bin oblivion-storage`: 82 passati, 26 ignorati; `--lib`: 91 passati, 3 ignorati su Debian; test `native_runtime` su Mac passato).

## Prova live Mac (bundle di sviluppo locale)

Bundle di prova: ISO controller derivata da dev95 con `runtime-prepare.py`, `oblivion-storage` e `oblivion-control` ricostruiti dal sorgente corrente (arm64), CLI Mac ricostruita con lo stesso `source_sha256`, helper e manager del bundle dev95. Profilo, password e Safes sintetici e usa-e-getta (`m1`…`m10`, 1 GiB ciascuna); runtime fermato e profilo rimosso a fine prova.

Ambiente: Apple M4 Pro, 24 GiB (`hw.memsize` 25.769.803.776), 12 core; Docker Desktop e altre VM dell'utente già in esecuzione (host sotto pressione di swap: `vm.swapusage` 18,5 GiB usati su 19,5 GiB durante il picco). Controller configurato **16.384 MiB, 4 CPU**; guest `MemTotal` **15.972,5 MiB** (16.748.400.640 byte); `session_bytes` 1.073.741.824 (1 GiB); `general_bytes` 16.642.998.272 (15,5 GiB).

| Scenario | Safe aperte | Controller `MemAvailable` MiB | Footprint VZ MB | `storage.raw` allocato MiB | Archivio libero GiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 Safe creata e chiusa (riferimento) | 0 | 15.606,5 | 1.723 | 397,9 | 14,12 |
| 10 Safe create (1 GiB ciascuna), chiuse | 0 | 15.614,3 | 2.613 | 901,1 | 5,12 |
| 1 Documenti | 1 | 15.329,3 | 2.620 | 901,4 | 5,12 |
| 4 Documenti | 4 | 14.418,9 | 3.339 | 902,2 | 5,12 |
| 4 Documenti + 3 agent offline (OpenCode TUI) | 7 | 11.819,5 | 6.070 | 923,2 | 5,12 |
| + 1 agent online Tor (`TOR READY 100%`) | 8 | 10.211,5 | 8.624 | 981,7 | 5,12 |
| **10 miste: 4 Documenti + 3 agent offline + 3 agent online Tor** | **10** | **7.476,1** | **11 GB** | **1.040,2** | **5,12** |
| Chiusa 1 Safe online (restano 9) | 9 | 8.825,3 | 11 GB | 1.040,5 | 5,12 |
| Chiuse le 3 online, gateway fermato | 7 | 11.555,9 | 11 GB | 1.040,9 | 5,12 |
| Chiuse tutte le Safe | 0 | 15.615,0 | 11 GB | 1.042,6 | 5,12 |

- Le 4 Safe Documenti sono state aperte con `safe open` e `files list` ha risposto con `workspace` e `imports`; i 6 agent sono TUI OpenCode avviate dentro le rispettive Safe (`F7 Files` / `F9 Network` visibili); le 3 online hanno gateway attivo e `network_status.label = TOR READY`, `tor_progress = 100`, `direct_blocked = true`.
- La prova di un task reale su un agent online è arrivata al provider OpenCode attraverso Tor ma il modello gratuito ha risposto `Free usage limit reached` (quota del provider, non un errore di Oblivion); il task non è stato completato. La connettività del percorso online è comunque confermata da `TOR READY` e dal gateway attivo.
- Alla chiusura di una Safe online il gateway resta per le altre online; alla chiusura dell'ultima online `gateway_state` e `gateway_vm_state` tornano `inactive`. `MemAvailable` del controller recupera integralmente; il footprint del processo VZ esterno resta a 11 GB fino allo stop del runtime (comportamento di Virtualization.framework, non memoria usata dalle Safe).

## Proiezioni per piattaforma

| Piattaforma | RAM host | Controller | Ammissione 10 Safe | Archivio per 10 Safe da 1 GiB |
| --- | ---: | ---: | --- | --- |
| macOS 24 GiB | 24 GiB | 16 GiB (VZ lazy) | **provato live**: 10 miste | 15,5 GiB: 5,12 GiB liberi dopo 10 |
| Debian 16 GiB | 15,8 GiB | ~7,9 GiB (7.676 MiB guest) | 10 offline = 5.632 + 512 = 6.144; 6 online + 4 offline = 7.040 + 512 = 7.552 ≤ 7.676; 8 online = 7.168 | 15,5 GiB |
| Windows 32 GiB | 32,5 GiB | 12 GiB (HCS, cap invariato) | 10 online = 8.832 + 512 = 9.344 ≤ 11.948; floor gateway 320 | 11.988 MiB `general_mib`: 10 Safe stanno con ~1,3 GiB liberi; il volume VHDX resta dense 12.500 MiB |

Nota: la Debian 16 GiB può tenere 10 Safe miste con fino a 6 online; con 8+ online il `MemTotal` del controller non basta (le Safes aperte oltre il limite vengono rifiutate con `insufficient_gateway_memory`/`insufficient_session_memory`, non causano OOM). Su Windows il tetto 12 GiB non si alza perché HCS prenota upfront.

## Cosa non è stato fatto

- Nessun tag, release o pubblicazione; il bundle di prova è locale e non firmato.
- Non è stato modificato il tetto 12 GiB di Windows né il volume dense `data.vhdx`.
- Nessun recupero proattivo sotto pressione (fase 2); nessuna prova live su Debian/Windows con il nuovo bundle in questa nota (solo test unitari Linux e proiezioni).
