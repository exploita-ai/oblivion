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

## Stress test Debian e Windows (19 dicembre 2026)

Bundle di prova: stesso sorgente della prova Mac (`2baef12fad`, `source_sha256` `9c11af41eb57299baafea964e8ba69660df20aa668c9bfb0993f987f8d3e790d`, versione `1.0.0~dev96.9c11af41eb57`, canale `dev`), con `oblivion-tools/dist/server.mjs` e le cinque licenze del manager. Su entrambe le piattaforme l'ISO controller deriva dall'ISO pacchettizzata dev93, con `/usr/bin/oblivion-storage`, `/usr/bin/oblivion-control` e `/usr/lib/oblivion/host/runtime-prepare.py` sostituiti dai file del sorgente corrente; l'immagine sessione resta quindi dev93 (OpenCode v2.0.1 e Codex v0.159.2). CLI, helper e bundle sono stati ricostruiti dal sorgente corrente: su Debian in release nativa x86_64; su Windows come utente standard con `build-native-windows.ps1` (bundle id `7b661ce6fcd276697ff44d95528e997170d6c95b51e08cd5f511cd2d307175f4`, ISO `2e75bcaf70cff8bf6e8a07ded1373ea57e20eacdfca04e1c1ef66f4f77dd2287`, `oblivion --version` corretto). Profili, password e Safes sintetici e usa-e-getta; runtime fermato e materiale di prova rimosso a fine prova. L'archivio esistente di `dev` (SID 1003), le Safe `login-*` e le installazioni QA precedenti non sono stati toccati.

### Debian 13 (15,8 GiB host, KVM)

Ambiente: 15.835,3 MiB RAM host, 8 core, controller QEMU `-m 7917` con guest `MemTotal` **7.676,3 MiB**, `general_bytes` 16.642.998.272 (15,5 GiB), `session_bytes` 1 GiB. Create 14 Safe (`m1`…`m14`, 1 GiB ciascuna) con `opencode2 --version`; dopo 14 Safe l'archivio ha **1.204.342.784 byte** liberi. Aperte in Documenti `m1`…`m13`; la 14ª apertura è stata rifiutata con `insufficient_session_memory` («There is not enough memory to open another Safe. Close one you are not using and retry.»).

| Scenario | Safe aperte | Controller `MemAvailable` MiB | QEMU RSS MiB | Host disponibile MiB | `storage.raw` allocato MB |
| --- | ---: | ---: | ---: | ---: | ---: |
| 13 Documenti | 13 | ~3.652 | 6.140,2 | 7.060,7 | 1.496,4 |
| 13 miste: 1 Codex online Tor + 12 Documenti | 13 | 2.974,1 | 7.125,9 | 6.086,3 | 1.527,3 |
| 13 miste: 7 Codex (1 online Tor + 6 offline) + 6 Documenti | 13 | 1.521,2 | 8.079,7 | 5.130,8 | 1.623,6 |
| **13 miste: 10 Codex (1 online Tor + 9 offline) + 3 Documenti** | **13** | **780,9** | **8.079,5** | **5.143,9** | **1.635,9** |
| 11 Codex (dopo chiusura di `m13` e `m12` e avvio di `m11`) | 11 | 1.098,4 | — | — | — |

- Nello stato al limite: gateway `active/active`, `network_status.label = TOR READY`, `tor_progress = 100`, `direct_blocked = true`; il 12º avvio Codex (`m11`) è stato rifiutato con `insufficient_session_memory` finché erano aperte 10 agent + 3 Documenti.
- Recupero: chiuse `m13` e `m12`, `MemAvailable` è risalito (1.037 MiB con 12 aperte, poi 1.292,3 MiB con 11 aperte); l'avvio Codex di `m11` è riuscito (11 agent aperte, 1.098,4 MiB disponibili). Un nuovo tentativo su `m12` è stato rifiutato con `insufficient_session_memory`.
- **Limite raggiunto su Debian: memoria del controller** (13 Safe aperte, 10 agent Codex; rifiuto `insufficient_session_memory`). Non sono stati eseguiti task Codex reali: in un archivio nuovo la TUI Codex si ferma alla schermata di accesso (`Welcome to Codex`, «Sign in with ChatGPT» / «Sign in with Device Code» / «Provide your own API key»); non sono state inserite credenziali né copiati profili di altri archivi.

### Windows 11 (32,5 GiB host, HCS/Hyper-V)

Ambiente: Windows 11 build 26300, 32.544,1 MiB RAM host, i7-13700K, controller HCS con guest `MemTotal` **11.966,4 MiB** (tetto 12 GiB invariato), `general_bytes` 16.642.998.272 (15,5 GiB), `session_bytes` 1 GiB. Installazione in un account amministratore QA usa-e-getta (SID 1021), archivio nuovo `data.vhdx` da 16 GiB virtuali; `oblivion init` e runtime avviati senza toccare l'archivio `dev`/SID 1003 né le vecchie QA.

- Create **15 Safe** (`m1`…`m15`, 1 GiB ciascuna) in ~6,3 s l'una; la 16ª creazione è stata rifiutata con `insufficient_space`: «A new Safe needs 1088 MiB free in the encrypted archive and 124 MiB are free. Nothing was created.» Archivio libero **130.576.384 byte** (124,5 MiB). ID brevi: m1 `ab536159`, m2 `f6f59255`, m3 `8a95c92d`, m4 `ea2fd651`, m5 `a25b255b`, m6 `f627469c`, m7 `cb96afbc`, m8 `e11b8864`, m9 `ee05b073`, m10 `cf36e2bd`, m11 `298caf8e`, m12 `a156b9eb`, m13 `4aea2963`, m14 `0e34d5c5`, m15 `15b3d0e8`.
- Aperte tutte le 15 in Documenti (~5,3 s l'una): nessun rifiuto, `MemAvailable` controller 7.309,1 MiB. Poi `m2`…`m15` avviate come agent Codex offline e `m1` chiusa e riaperta con `--tor --policy open-internet codex`: **15 Safe aperte, tutte in modalità agent**, gateway `active/active`, `TOR READY 100`, `direct_blocked = true`.

| Scenario | Safe aperte | Controller `MemAvailable` MiB | Host usato MiB | Host libero MiB | `data.vhdx` file/allocato MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| 15 Documenti | 15 | 7.309,1 | — | — | — |
| **15 Codex: 1 online Tor + 14 offline** | **15** | **3.377,4** (3.248,9 nello snapshot successivo) | **19.271,7** | **13.272,4** | **1.438,0** (file 1.507.852.288 byte) |

- **Limite raggiunto su Windows: spazio dell'archivio** (15 Safe da 1 GiB; 16ª creazione rifiutata con `insufficient_space`), non la memoria: con 15 agent e gateway attivo il controller aveva ancora ~3,25 GiB di `MemAvailable` e l'host ~13,3 GiB liberi. Il tetto 12 GiB del controller HCS non è stato modificato; con un archivio più grande il limite successivo sarebbe l'ammissione memoria.
- Come su Debian, tutte le 15 TUI Codex si sono fermate alla schermata di accesso (`OpenAI Codex (v0.159.2)`, `Welcome to Codex`, opzioni di sign-in/API key): nessun task Codex reale è stato possibile in un archivio nuovo senza credenziali; non sono state inserite credenziali né lette/copiate credenziali da altri profili.
- Cleanup: sessioni chiuse, `oblivion lock`/`runtime stop`, `runtime atomic` completato dal bundle estratto (rimozione di release, boot, `data.vhdx`), account QA, `ProgramData\Oblivion\SID 1021` e cartella di build rimossi; resta solo la cartella profilo dell'account eliminato (3,3 MB di hive NTUSER/UsrClass bloccati da Windows) che si sblocca al prossimo riavvio. L'archivio `dev`/SID 1003 e i servizi esistenti sono rimasti invariati.

## Proiezioni per piattaforma

| Piattaforma | RAM host | Controller | Ammissione 10 Safe | Archivio per 10 Safe da 1 GiB |
| --- | ---: | ---: | --- | --- |
| macOS 24 GiB | 24 GiB | 16 GiB (VZ lazy) | **provato live**: 10 miste | 15,5 GiB: 5,12 GiB liberi dopo 10 |
| Debian 16 GiB | 15,8 GiB | ~7,9 GiB (7.676 MiB guest) | 10 offline = 5.632 + 512 = 6.144; 6 online + 4 offline = 7.040 + 512 = 7.552 ≤ 7.676; 8 online = 7.168 | 15,5 GiB |
| Windows 32 GiB | 32,5 GiB | 12 GiB (HCS, cap invariato; guest 11.966 MiB) | **provato live**: 15 agent (1 online Tor + 14 offline), gateway attivo, 3.249 MiB disponibili | 15,5 GiB `general_bytes` (16 GiB virtuali): **provato live** 15 Safe da 1 GiB, la 16ª rifiutata (`insufficient_space`); VHDX dinamico, 1.438 MiB allocati |

Nota: la Debian 16 GiB può tenere 10 Safe miste con fino a 6 online; con 8+ online il `MemTotal` del controller non basta (le Safes aperte oltre il limite vengono rifiutate con `insufficient_gateway_memory`/`insufficient_session_memory`, non causano OOM). Su Windows il tetto 12 GiB non si alza perché HCS prenota upfront.

## Cosa non è stato fatto

- Nessun tag, release o pubblicazione; il bundle di prova è locale e non firmato.
- Non è stato modificato il tetto 12 GiB di Windows né il volume `data.vhdx`.
- Nessun recupero proattivo sotto pressione (fase 2).
- Su Debian e Windows non sono stati eseguiti task Codex reali perché l'archivio nuovo non ha un login provider; la TUI Codex si ferma alla schermata di accesso. I bundle usano l'immagine sessione dev93 (OpenCode v2.0.1, Codex v0.159.2) con i tre file host del sorgente corrente.
