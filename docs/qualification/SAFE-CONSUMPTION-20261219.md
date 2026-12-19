# Consumo di una Safe — misure e proposta di leve

> **Aggiornamento 19/12/2026**: i default sono stati cambiati dalla politica multi-Safe descritta in [`MANY-SAFES-20261219.md`](MANY-SAFES-20261219.md) (tetto Safe 2048 MiB, volume nuovo 1024 MiB, memoria dinamica accesa, ammissione a working set, controller 16 GiB su host ≥24 GiB). Le misure sotto restano il riferimento storico della build dev93–dev95.

> Studio interno del 19 dicembre 2026, in italiano. **Nessun default è stato cambiato.** Il prototipo di memoria dinamica è opt-in e spento di default; gateway non modificato.

Lo scopo è capire quanto consumano davvero una o più Safe, separando memoria reale, memoria allocata e disco, e valutare se si può usare Oblivion su computer da 8 e 16 GB o con più Safe aperte. Le misure sono state prese sugli stessi binari installati usati dalla qualifica (`1.0.0~dev93`, `~dev94`, `~dev95`), con profili e password sintetici.

## Sintesi

- Una Safe **Documenti** a riposo usa circa **250–300 MiB dentro il guest**, ma chiede al controller **260–450 MiB di memoria disponibile** (fino a ~500 MiB con il guest appena avviato). La Safe configurata a 4 GiB non occupa 4 GiB reali.
- Un **agent online con Tor** aggiunge circa **325 MiB** (Windows) / **350–450 MiB** (Debian) / **800 MiB** (Mac, dove VZ aggiunge anche il proprio footprint) rispetto alla sola Documenti. Anche gateway e Tor misurano una parte di questo costo (~215–330 MiB sul controller).
- Il **cache degli agent resta nel guest**: l'avvio a vuoto di Codex sulla Mac ha alzato il footprint VZ di **1.337 MB** e abbassato `MemAvailable` del controller di **748 MiB**; dopo l'uscita ha restituito **1 MiB**, perché le pagine restano in page cache del guest. Questo è il caso d'uso principale per balloon e free-page-reporting.
- **Admission attuale**: la Mac 24 GB e Windows 32 GB ammettono **2 Safe** alla volta (4096 MiB ciascuna, limite `insufficient_session_memory` alla terza). La Debian 16 GB misurata (`dev93`) ne ha ammesse **3** (due offline + una online) e ha rifiutato la quarta: c'è una discrepanza con l'aritmetica del sorgente attuale che va verificata prima del rilascio.
- **Windows riserva ~12,9 GiB di RAM host all'apertura dell'archivio**, indipendentemente dal numero di Safe, e il file `data.vhdx` è **dense da 12.500 MiB** anche a runtime fermo. Sono le due leve più grosse su Windows.
- **Disco**: i file `storage.raw` sono sparsi; la prima Safe aggiunge ~298 MiB, ogni Safe vuota in più ~88 MiB. Scrivere 128 MiB nel guest aumenta il file host di ~124,5 MiB; cancellare non lo riduce (`fstrim` non c'è, il drive non ha discard). Su Windows il VHDX resta sempre 12.500 MiB.
- **Memoria dinamica**: prototipo opt-in implementato in `packages/oblivion-host/src/vm.rs` con `virtio-balloon-pci,free-page-reporting=on`, target in modalità Documenti (`memory_mib - documents_keep_mib`, default 1024 MiB), deflazione completa all'avvio dell'agent e fallback fisso se QEMU/QMP non supportano il dispositivo. Test unitari Linux superati; manca la prova A/B live su bundle nuovo.

## Build e ambienti misurati

| | macOS | Debian test | Windows test |
| --- | --- | --- | --- |
| Versione | `oblivion 1.0.0~dev95.5d79aff5ce68` | `oblivion 1.0.0~dev93.14d71cd918e6` | `oblivion 1.0.0~dev94.8783d9811c9d` |
| Release bundle | `6ea33939…271c6e` | `3ec17c01…` | `ee78b092…1919b` |
| Host | Apple M4 Pro, 24 GiB, 12 core | Debian 13, 15.835 GiB visibili | Windows 11, i7-13700K, 32.544 GiB visibili |
| Backend esterno | Apple VZ (`apple-vz`) | QEMU/KVM (`qemu-kvm`) | HCS/Hyper-V (`hcs-hyperv`) |
| Controller configurato | 12.288 MiB, 4 CPU | 7.917 MiB, 4 CPU | 12.288 MiB (in avvio), 4 CPU; `vm.json` fermo 6144 |
| `MemTotal` guest controller | 11.948 MiB | 7.676 MiB | 11.966 MiB |
| Memoria Safe calcolata | 4.096 MiB | 1.920 MiB | 4.096 MiB |
| Prenotazione per Safe | 4.224 MiB | 2.048 MiB | 4.224 MiB |

La Mac era sotto pressione di swap per altre VM dell'utente (Docker/Colima): per questo si usano footprint VZ, `MemAvailable` del controller e `CMPRS`, non la RAM libera host. Su Windows la RAM libera host si muove solo all'avvio/arresto del controller; le differenze tra Safe si leggono in `MemAvailable` del controller. Su Debian si riportano host `MemAvailable`, RSS/PSS del processo QEMU esterno e `MemAvailable` del controller.

## macOS (dev95, Apple VZ)

| Scenario | Controller `MemAvailable` MiB | Footprint VZ MB | `CMPRS` MB | `storage.raw` allocato MiB | Note |
| --- | ---: | ---: | ---: | ---: | --- |
| Archivio aperto, nessuna Safe (chiusura) | 11.647,2 | 1.835 | 2.506–2.822 | 431,7 | baseline dopo chiusura |
| 1 Safe, agent offline | 11.153,9 | 1.835 | 2.820 | 431,7 | guest: 249 MiB usati, 3.668 disponibili |
| 1 Safe online, avvio Tor | 10.858,0 | 2.146 | 3.526 | 432,5 | TOR READY |
| 1 Safe online, 10 s | 10.840,4 | 2.163 | 3.554 | 432,6 | gateway attivo |
| Creazione seconda Safe | 10.836,2 | 2.926 | 4.479 | 521,3 | picco +763 MB; `available_bytes` −2 GiB |
| 2 Safe: 1 online + 1 Documenti | 10.423,5 | 2.930 | 4.598 | 521,5 | |
| 2 Safe: entrambe agent | 10.369,4 | 2.931 | 4.710 | 522,1 | seconda guest: 253 MiB usati |
| Tentativo terza Safe | 10.362,4 | 2.931 | 4.719 | 522,1 | rifiutata: `insufficient_session_memory` |
| Scrittura 128 MiB nella seconda Safe | 10.228,6 | 3.208 | 5.307 | 646,6 | +124,5 MiB host; guest `/vault` 129M |
| Cancellazione del file | 10.227,8 | 3.209 | 5.301 | 646,6 | host NON recuperato; `/vault` 940K |
| Codex TUI a riposo (login) | 9.621,5 | 4.268 | 6.530 | 768,7 | +1.337 MB footprint, +246,6 MiB disco |
| Codex uscito (Ctrl+C) | 9.622,6 | 4.271 | — | — | +1 MiB recuperato; guest cache 581 MiB |

Profilo guest Safe (4 GiB configurati): `MemTotal` 3.917 MiB, `SwapTotal` ~3.917 MiB (zram, 0 usato), `/vault` 2,0 GiB con 940 KiB usati; agent offline usato 249 MiB, buff/cache 65 MiB, available 3.668 MiB. Il footprint VZ parte da ~1,2–1,8 GB con solo controller e arriva a ~2,9 GB con due Safe; il controller può essere configurato 12 GiB senza riservarli tutti subito.

## Debian (dev93, QEMU/KVM)

| Scenario | Controller `MemAvailable` MiB | Host `MemAvailable` MiB | QEMU esterno RSS / PSS MiB | `storage.raw` allocato MiB | Note |
| --- | ---: | ---: | ---: | ---: | --- |
| Baseline, nessuna Safe | 7.199,9 | 12.595,1 | 1.151,7 / 1.143,6 | 515,0 | |
| Dopo chiusura prima Safe | 7.288,5 | 11.981,4 | 1.701,3 / 1.693,1 | 812,9 | QEMU esterno non restituisce RSS |
| Creazione Safe 1 | 7.266,1 | 12.006,0 | 1.695,2 / 1.687,1 | 812,8 | +297,8 MiB prima Safe |
| Safe 1 Documenti | 6.999,9 | 12.003,2 | 1.701,3 / 1.693,1 | 812,8 | −288,6 MiB vs chiusura |
| Safe 1 agent offline | 6.955,5 | 11.982,5 | 1.701,3 / 1.693,1 | 812,9 | guest: 234 MiB usati, 1.613 disponibili |
| Safe 1 online, Tor in corso | 6.785,6 | 11.864,1 | 1.844,8 / 1.836,6 | 812,9 | Documenti in attesa gateway |
| Safe 1 online, agent Tor READY | 6.653,4 | 11.681,4 | 2.019,6 / 2.011,4 | 812,9 | gateway + Tor |
| Creazione Safe 2 | 6.639,5 | 11.060,4 | 2.634,2 / 2.626,0 | 900,8 | +88,0 MiB; `available_bytes` −2 GiB |
| 2 Safe: 1 online + 1 Documenti | 6.381,6 | 11.054,1 | 2.645,6 / 2.637,4 | 900,8 | |
| 2 Safe: entrambe agent | 6.327,8 | 11.037,5 | 2.645,6 / 2.637,4 | 900,8 | |
| Apertura Safe 3 (Documenti) | 6.038,3 | 10.550,6 | 3.129,4 / 3.121,3 | 988,8 | +88,0 MiB; ammessa su dev93 |
| 3 Safe: una online + due agent offline | 5.990,3 | 10.552,9 | 3.144,5 / 3.136,4 | 988,8 | |
| Tentativo di aggiungere un'altra Safe | 6.281,7 | 10.560,3 | 3.129,6 / 3.121,4 | 988,8 | rifiutata: `insufficient_session_memory` (snapshot con 2 sessioni registrate) |

Profilo guest Safe (1.920 MiB configurati): `MemTotal` 1.847 MiB, zram swap 1.847 MiB, usato 234 MiB, buff/cache 62 MiB, disponibile 1.613 MiB.

**Anomalia di ammissione da verificare.** Sul sorgente attuale `reserved_mib` somma la prenotazione gateway (896 MiB) per **ogni** Safe aperta quando il gateway è attivo. Con `MemTotal` 7.676 MiB e Safe 2.048 MiB, l'aritmetica attuale ammetterebbe 2 Safe con gateway (`2 × (2048 + 896) + 512 = 6400 ≤ 7676`) e non 3 (`3 × 2944 + 512 = 9344 > 7676`). La build installata `dev93` ha invece ammesso 3 Safe (una online, due agent offline) e rifiutato la quarta. Prima di prendere decisioni sulla capacità va verificato se è una differenza della build o un conteggio del gateway da correggere. Non è stato toccato il gateway.

## Windows (dev94, HCS/Hyper-V)

| Scenario | Host RAM libera MiB | Controller `MemAvailable` MiB | `data.vhdx` allocato MiB | Sessioni |
| --- | ---: | ---: | ---: | --- |
| Prima dello sblocco | ~26.790 | — | 12.500 | archivio fermo/bloccato |
| Sblocco, nessuna Safe | ~13.876 | 11.515,2 | 12.500 | 0 |
| Creazione Safe 1 | 13.882,0 | 11.529,1 | 12.500 | 0 |
| Safe 1 Documenti | 13.886,1 | 11.126,7 | 12.500 | 1 Documenti |
| Safe 1 online, agent Tor READY | 13.876,2 | 10.802,4 | 12.500 | 1 agent |
| 2 Safe: 1 online + 1 Documenti | 13.883,9 | 10.374,4 | 12.500 | agent + Documenti |
| 2 Safe: entrambe agent | 13.869,0 | 10.287,0 | 12.500 | 2 agent |
| Tentativo terza Safe | 13.866,4 | 10.295,4 | 12.500 | rifiutata: `insufficient_session_memory` |
| Scrittura 64 MiB e cancellazione | 13.865,0 | 10.243,9 | 12.500 | guest usato 323→387→323 MiB |
| Chiusura delle due Safe | 13.890,0 | 11.584,0 | 12.500 | 0 |
| Lock | 26.250,6 | — | 12.500 | runtime `stopped` |

- All'apertura dell'archivio la RAM libera host scende di circa **12,9 GiB** e torna disponibile solo al lock: HCS prenota subito il controller da 12.288 MiB con `AllowOvercommit: false`, anche se poi il controller ne usa meno. Il valore salvato in `vm.json` a runtime fermo (6144 MiB) viene superato dalla formula di avvio su questo host.
- Profilo guest Safe online: `MemTotal` 3.921 MiB, usato 307 MiB, buff/cache 64 MiB, disponibile 3.614 MiB, zram swap 3.921 MiB; `/vault` 2,0 GiB con 940 KiB usati.
- Il file `data.vhdx` è logico **13.107.200.000 byte = 12.500,0 MiB** e allocato **12.500 MiB** (`GetCompressedFileSizeW`) in ogni scenario, anche a runtime fermo e dopo cancellazione di file nel guest.

## Profilo per componente

| Componente | Configurato / nominale | Reale misurato | Note |
| --- | --- | --- | --- |
| Controller VM esterno — Mac VZ | 12.288 MiB, 4 CPU | 1,2–1,8 GB footprint a riposo; 2,1–2,9 GB con Safe; 4,3 GB con Codex | pagine allocate in modo lazy; `CMPRS` host 2,5–6,5 GB |
| Controller VM esterno — Linux QEMU | 7.917 MiB, 4 CPU | RSS 1.152 MiB baseline; 1.701 MiB 1 Safe; 2.646 MiB 2 Safe; 3.145 MiB 3 Safe | PSS ≈ RSS − 8 MiB; RSS resta alto dopo chiusura |
| Controller VM esterno — Windows HCS | 12.288 MiB, 4 CPU | host libero −12,9 GiB subito; release al lock | memoria nel partition Hyper-V; `vmwp.exe` WS ~21 MB |
| Controller guest base | `MemTotal` 7.676–11.966 MiB | −290 MiB (`MemAvailable`) per Documenti; −493 MiB su Mac per agent offline | include kernel guest, servizi, controller |
| Safe guest Documenti | 4.096 MiB (Mac/Win), 1.920 MiB (Deb) | usato 234–307 MiB; buff/cache 62–65 MiB | kernel riserva ~90–175 MiB; zram swap ~= RAM |
| Safe guest agent offline | stessa taglia | +44–54 MiB vs Documenti | tool shell/workspace già nel guest |
| Gateway + Tor | 768 MiB configurati | +215–330 MiB `MemAvailable` controller; +215–420 MiB RSS Mac/Deb | TOR READY in ~3 s; non modificato |
| Agent TUI/cache (Codex) | — | +1.337 MB footprint VZ, −748 MiB controller, +246,6 MiB disco | dopo uscita quasi nulla torna al controller |
| Disco controller — Mac/Debian sparse | 16 GiB logici | 515–342 MiB baseline; +298 MiB prima Safe; +88 MiB marginale | scrittura guest ≈ +124,5 MiB host per 128 MiB; delete non riduce |
| Disco controller — Windows VHDX | 12.500 MiB | 12.500 MiB allocati sempre | dense; indipendente da Safe aperte e da runtime |

Nota di lettura: su Mac e Debian il footprint/RSS del processo hypervisor contiene già controller e guest, quindi non va sommato al `MemAvailable` del controller. Su Windows la RAM libera host contiene l'intera prenotazione HCS; il `MemAvailable` del controller mostra solo le differenze interne tra Safe.

## Proiezione 8 GB e 16 GB

Formule attuali: `runtime_memory = clamp(physical/2, 6144, 12288)`; `safe_memory` in `runtime-prepare.py` usa `MemTotal` del controller, 768 MiB gateway, 512 MiB effimeri e limiti 1024–4096; l'ammissione riserva `Safe + 128 MiB`, `gateway + 128 MiB` e 512 MiB al controller. `MemTotal` guest è stimato togliendo ~240 MiB alla config per 6–8 GiB e usando i valori misurati per 12 GiB.

| Host | Controller config | `MemTotal` guest (stima/misura) | Safe (config) | Prenotazione Safe | Massimo Safe con gateway (aritmetica sorgente) | Massimo solo Documenti, gateway spento | Osservato |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 8 GB | 6.144 MiB | ~5.900 MiB | 1.152 MiB | 1.280 MiB | 2 (`2×2176+512=4864`) | 4 (`4×1280+512=5632`) | non misurato |
| 16 GB Linux | 7.917 MiB | 7.676 MiB | 1.920 MiB | 2.048 MiB | 2 (`2×2944+512=6400`) | 3 (`3×2048+512=6656`) | dev93: 3 Safe (1 online); tentativo successivo rifiutato |
| 16 GB Mac/Win (formula) | 8.192 MiB | ~7.950 MiB | 2.176 MiB | 2.304 MiB | 2 (`2×3200+512=6912`; 3 = 10112 > 7950) | 3 (`3×2304+512=7424`; 4 = 9728 > 7950) | non misurato |
| 24 GB Mac | 12.288 MiB | 11.948 MiB | 4.096 MiB | 4.224 MiB | 2 (`2×5120+512=10752`; 3 = 15872 > 11948) | 2 | 2, terza rifiutata |
| 32 GB Windows | 12.288 MiB avvio | 11.966 MiB | 4.096 MiB | 4.224 MiB | 2 | 2 | 2, terza rifiutata |

- Su 8 GB il controller 6 GiB è il 75% della RAM nominale: su Linux l'outer QEMU dovrebbe attestarsi intorno a ~0,9–1,2 GiB reali di baseline e ~2,5–3 GiB con 2 Safe, quindi 2 Safe sono plausibili; su Windows HCS prenota subito 6 GiB e lascia poco margine all'OS. Da provare su hardware reale.
- Su 16 GB Linux la configurazione misurata (Safe 1.920 MiB) fa stare comodamente 2 Safe; la terza è stata ammessa sulla build `dev93` ma non dall'aritmetica del sorgente attuale. Con 3 Safe il QEMU esterno è arrivato a ~3,1 GiB reali.
- Su 16 GB Mac/Windows la formula alzerebbe la Safe a ~2.176 MiB e il controller a 8 GiB: 2 Safe con gateway, 3 sole Documenti prima del gateway.
- Disco: ogni Safe occupa 2 GiB logici nell'archivio e ~88 MiB reali da vuota su Mac/Debian; il limite pratico su 8/16 GB host è la dimensione dell'archivio e il VHDX Windows (12,5 GiB sempre), non lo spazio delle Safe vuote. L'archivio Windows misurato era quasi pieno (~265 MiB disponibili) prima della pulizia.

## Prototipo di memoria dinamica (opt-in, default spento)

Implementato in `packages/oblivion-host/src/vm.rs` — riguarda solo i guest Safe (`Role::Session`), non gateway/import/export/onion e non cambia alcun default.

Configurazione in `controller.json` (dentro `vm`):

```json
"vm": {
  "memory_mib": 4096,
  "cpus": 2,
  "dynamic_memory": {
    "enabled": true,
    "documents_keep_mib": 1024,
    "free_page_reporting": true
  }
}
```

Comportamento:

- `dynamic_memory` assente → esattamente il comportamento fisso attuale.
- `enabled: true` → alla partenza di ogni guest Safe viene aggiunto `virtio-balloon-pci,free-page-reporting=on` (se QEMU non ha la proprietà, `virtio-balloon-pci` semplice). Il dispositivo viene scelto con una sonda `qemu-system-* -device virtio-balloon-pci,help`; se la sonda fallisce il guest parte senza balloon, come prima.
- Modalità **Documenti** (`start_documents`, condivisione, shell non-agent): dopo il pronto del guest il controller invia via QMP `balloon` con valore `memory_mib - documents_keep_mib` (default 1024 MiB lasciati al guest; per 4096 → 3072 MiB, per 1920 → 896 MiB; se `keep` ≥ RAM nessun target).
- Modalità **agent** (`start_agent`, `start_agent_offline`, resize): target `balloon` = 0, cioè guest completamente deflato; resta attivo il free-page-reporting per restituire page cache e pagine libere.
- Il comando QMP `balloon` è **best-effort**: se il monitor rifiuta il comando o il dispositivo non c'è, la VM continua con la memoria fissa (fallback), senza bloccare l'avvio.
- `deny_unknown_fields` resta attivo: campi sconosciuti in `dynamic_memory` o valori `documents_keep_mib` fuori 256–32768 vengono rifiutati con `invalid_vm_dynamic_memory`.

Verifiche eseguite:

- 4 test unitari Rust (`cargo test --bin oblivion-storage dynamic_memory_tests`) compilati ed eseguiti su Debian x86_64 con Rust 1.92: default fisso invariato, calcolo target Documenti, rifiuto configurazioni sconosciute/insicure, scelta balloon con fallback. Tutti superati.
- Su QEMU 10.0.13 (Debian test) `qemu-system-x86_64 -device virtio-balloon-pci,help` espone `free-page-reporting=<bool>`; prova QMP con `virtio-balloon-pci,free-page-reporting=on` accetta `balloon` e `query-balloon`.
- **Non** è stata ancora fatta una prova A/B live su un bundle con questo codice né su Mac/Windows: serve la prossima build per misurare il risparmio reale e verificare il driver `virtio_balloon` nel guest (i moduli `virtio_balloon.ko.xz` e `virtio_mem.ko.xz` sono presenti nel kernel del guest, non caricati finché non c'è il dispositivo) e il comportamento con agent pesanti, OOM e kill.

## Leve proposte (in ordine di impatto)

1. **Balloon + free-page-reporting sui guest Safe** (prototipo già pronto, opt-in). Atteso: restituzione immediata di pagine libere/cache (caso Codex: ~748 MiB sul controller e ~1,3 GB di footprint Mac); in Documenti fino a ~3 GiB sul guest da 4 GiB e ~0,9 GiB sul guest da 1,92 GiB con `keep=1024`. Rischio basso con fallback, ma da misurare A/B con agent reali (browser, build, molti file) e su 3 OS.
2. **Ridurre il tetto Safe dove la RAM è poca** (8 GB: 1.152 MiB; 16 GB: 1.920 MiB sono già i valori della formula). I guest a riposo usano 234–307 MiB: si può valutare un tetto 1024–1536 MiB per host piccoli o più Safe con balloon, ma prima servono test di workloads agent che superano 1 GiB.
3. **Rivedere il conteggio della prenotazione gateway** (senza toccare il gateway): verificare la differenza dev93 vs sorgente e se il gateway va contato una volta per slot online invece che per ogni Safe aperta. Impatto diretto sul numero di Safe ammesse a 8/16 GB.
4. **Controller esterno Windows**: HCS prenota ~12,9 GiB subito e ignora il valore salvato di 6.144 MiB su host da 32 GB. Valutare avvio a memoria dinamica/minore e allineare `start_memory` al `vm.json` quando più basso. È la leva più grande per Windows su hardware piccolo.
5. **Disco**: abilitare discard/TRIM sul drive `storage` del guest (QEMU `discard=unmap`, mount ext4 con discard o `fstrim` periodico) e rivalutare il VHDX Windows dense da 12,5 GiB (formato dinamico/compattazione al lock, separazione archivio/disco). Attenzione a revisione sicurezza/privacy del discard su LUKS2 e alla conservazione delle garanzie di cancellazione.
6. **Controller esterno Mac** (già ha il dispositivo balloon configurato in Swift, senza target) e baseline controller: opportunità secondaria rispetto alle Safe; non toccare il gateway.
7. **Cache agent**: oltre al balloon, valutare se svuotare page cache del guest all'uscita dell'agent; il free-page-reporting dovrebbe coprire senza comandi distruttivi.

## Rischi e verifiche prima di cambiare default

- Prova A/B del prototipo su bundle nuovo, su Mac/Debian/Windows, con 1–2–3 Safe, agent reali e misura di `MemAvailable`, footprint/RSS, latenza e stabilità.
- Verificare che il guest carichi `virtio_balloon` e negozi free-page-reporting; verificare che un target Documenti non causi OOM se l'utente apre file grandi o usa shell in modalità Documenti.
- Confermare il comportamento di ammissione su una build Debian attuale (dev95) e decidere il conteggio gateway prima di promettere più Safe su 8/16 GB.
- Su Windows HCS verificare supporto e semantica della memoria dinamica e misure reali su host 8/16 GB; il VHDX richiede prova di compattazione senza perdere dati né cambiare il modello di sicurezza.
- Per il disco: test di recupero spazio dopo cancellazione e chiusura, controllo di integrità LUKS, e parere esplicito su ciò che il discard rivela all'host.
- Solo dopo questi esiti si potranno cambiare i default; ora il comportamento di produzione è invariato.

## Evidenze e pulizia

- Snapshot JSON delle misure conservati in locale fuori dal repository: `/private/tmp/oblivion-consumption/mac-*.json`, `/private/tmp/oblivion-consumption/deb-measure/*.json`, `/private/tmp/oblivion-consumption/win-*.json` (nessuna password o token; solo metriche).
- Profili temporanei Mac e Debian fermati e rimossi; runtime Windows riportato a `stopped` e archivio bloccato; nessuna Safe `login-*` toccata. Su Windows l'archivio QA riutilizzato aveva poca spazio: è stata rimossa la vecchia Safe QA `qa-p6-c`, creata `qa-cons-w1` per le misure e poi eliminata anche quest'ultima.
