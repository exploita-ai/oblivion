# Ottimizzazioni multi-Safe — analisi delle tre aree e piano benchmark

> Nota interna del 19 dicembre 2026, in italiano. Sintesi dell'approfondimento richiesto su **Controller VM esterno**, **Molte Safe online** e **Disco e capacità**, con le priorità proposte. I benchmark di ogni ottimizzazione vengono registrati in fondo al documento man mano che sono eseguiti. La decisione di rilascio resta al proprietario.

## Contesto

Dopo la politica multi-Safe (`2baef12fad`) e lo stress test su Mac, Debian e Windows (`006fa6bcc0`, vedi `MANY-SAFES-20261219.md`), i tre punti seguenti sono quelli che possono cambiare il numero di Safe possibili su hardware reale, a parità di RAM e disco.

---

## 1. Controller VM esterno

### Come funziona oggi

| Piattaforma | Controller esterno | Comportamento |
|---|---|---|
| Mac | Apple Virtualization.framework | Configurato 16 GiB su host ≥24 GiB; memoria allocata **lazy** (solo quando toccata), ma il **footprint VZ resta ~11 GB** finché il runtime è acceso, anche dopo aver chiuso tutte le Safe. Si libera solo con lock/stop. |
| Linux | QEMU/KVM `-m` | `start_memory`: 16 GiB se host ≥24 GiB, altrimenti metà RAM tra 6 e 12 GiB; pagine della VM allocate lazy da KVM. Il controller guest `MemTotal` misurato su Debian 16 GiB: **7.676 MiB** (QEMU `-m 7917`). |
| Windows | HCS/Hyper-V | Cap **12 GiB**; HCS prenota upfront ~12 GiB (commit host) all'avvio. Su host 32 GiB va bene; su host 8/16 GiB è la leva più pesante. |

Il controller guest esegue poi: OS + storage LUKS + **QEMU/KVM delle Safe** + **gateway VM** + agent. Le Safe dentro il controller hanno oggi memoria dinamica (balloon + free-page reporting); il **controller esterno** no: ha memoria fissa (a parte lazy paging) e la sua RAM non viene restituita al sistema host.

### Cosa si può migliorare

**a) Misurare l'uso reale del controller prima di cambiare i default**
- Serve un A/B: 10 Safe miste → `MemAvailable` guest vs RSS/footprint host, con e senza balloon del controller.
- Oggi sappiamo che il controller guest usa ~8,5 GiB con 10 Safe miste su Mac; il footprint VZ dice 11 GB, ma non sappiamo quanta parte è guest-attiva e quanta è overhead dell'involucro.

**b) Mac: balloon / free-page-reporting sul controller VZ**
- Virtualization.framework supporta il balloon device (già configurato in Swift, senza target). Aggiungere un target calcolato dal controller verso VZ (es. restituire le pagine libere del guest controller) potrebbe far scendere il footprint verso macOS.
- Attenzione: la memoria viene restituita al macOS **host**, non riallocata alle Safe; aiuta il sistema quando ci sono altre app/VM, non aumenta direttamente il numero di Safe.
- Rischio: un target troppo aggressivo gonfia il controller e rallenta gli agent. Andrebbe guidato da `MemAvailable`/PSI del controller e con un minimo di RAM lasciato al controller (es. 2 GiB).
- Da verificare se il balloon VZ funziona davvero con `free-page-reporting` sul kernel guest e se il footprint scende.

**c) Windows: ridurre il commit upfront di HCS**
- Oggi `start_memory(stored_mib,total_mib,available_mib)` prende metà RAM, cap 12 GiB, minimo stored; su host 32 GiB = 12 GiB fissi. Su host 16 GiB = 8 GiB fissi; su host 8 GiB = 4–6 GiB.
- Due strade:
  1. **Ridurre il commit** del controller (es. 6–8 GiB) lasciando più RAM all'host: aumenta le Safe dentro il controller solo se il guest controller riesce a stare in meno RAM — quindi va accoppiato ad ammissione/reclaim più stretti.
  2. **Memoria dinamica del controller HCS**: Hyper-V ha memoria dinamica (DM) e balloon del guest integrato; da verificare se HCS/Hyper-V espone DM per VM Linux (kernel direct) o se serve un dispositivo balloon nel guest e un worker che agisce.
- Guadagno: su Windows piccolo (8/16 GiB) oggi il controller prenota tantissimo upfront; è il collo di bottiglia principale.
- Rischio: troppa poca RAM al controller → OOM guest o prestazioni scadenti; HCS prenota upfront e non restituisce; serve misurare.

**d) Allineare `MemTotal` del guest alla RAM reale e non lasciare controller sovradimensionato su host medi**
- Debian 16 GiB ha `MemTotal` 7.676 MiB (QEMU `-m 7917`): metà RAM. Con 13 Safe miste arriva a 780 MiB liberi. Se l'ammissione/reclaim migliora, si può tenere lo stesso target e ospitare più Safe; in alternativa, su host 16 GiB si può valutare un controller leggermente più basso (es. 7 GiB) per lasciare RAM all'host, ma si riduce il tetto Safe.
- Da valutare anche `gateway` e controller CPU (4 CPU): il controller non dovrebbe essere il collo di bottiglia per I/O o CPU.

**Metriche da raccogliere prima di toccare**: footprint host del controller (VZ/HCS/RSS QEMU), `MemAvailable` guest, `MemAvailable` guest delle Safe, tempo di avvio Safe, latenza agent, swap guest (deve restare 0).

---

## 2. Molte Safe online

### Come funziona oggi

- Ogni Safe online ha un **gateway** dedicato: gateway VM o processo QEMU con `dynamic_memory` (free-page reporting, floor 320 MiB).
- Regole di rete, proxy, Tor, SOCKS5 sono **per Safe**: ogni gateway ha le sue regole, il suo stato Tor/proxy, il suo blocco diretto.
- Su Debian 16 GiB, 13 Safe miste con 10 agent e 1 online + 3 Documenti hanno `MemAvailable` 780 MiB; con più Safe online il `MemTotal` del controller non basta (già con 6–8 online il conto peggiora; la nota di progetto dice: 10 online = 8.832 + 512 > 7.676). Su Windows/Mac il problema si sposta più avanti.

### Cosa si può migliorare

**a) Un gateway Tor condiviso tra più Safe (con isolamento)**
- Oggi il gateway è per Safe per isolamento: regole, proxy, profili SOCKS5, epoch Tor, traffico.
- Un gateway Tor condiviso può servire N Safe online mantenendo:
  - circuiti Tor separati per Safe? Tor supporta `IsolateSOCKSAuth` / isolamento per destinazione, ma va verificato se basta per isolamento tra Safe (stesso IP di uscita, stream separation).
  - regole firewall per Safe applicate prima del gateway (per namespace/VLAN o per flusso marcato).
  - proxy SOCKS5 per Safe distinti, profili separati.
- Risparmio: da ~320 MiB di floor per Safe online a un solo gateway condiviso (~320–500 MiB totali). Su controller 7.676 MiB, si passa da 6–8 online a potenzialmente 10–13 online.
- Rischio: isolamento tra Safe e attribuzione del traffico; un gateway condiviso è un single point of failure e un bersaglio di correlazione. Va progettato con attenzione: separazione per rete/namespace, regole per Safe, log per Safe, kill-switch per Safe (un Safe bloccato non deve poter uscire tramite il gateway condiviso).
- Alternativa più conservativa: **gateway pooling** con più Safe per gateway solo quando sono offline/simili, o **gateway on-demand** con scale-to-zero e avvio rapido.

**b) Gateway più leggero**
- Misurare il consumo reale del gateway (VM/processo QEMU, memoria guest, Tor). Se il floor 320 MiB è dominato da OS/kernel del gateway, si può usare un'immagine più minimale (musl/BusyBox/systemd minimale), oppure un processo utente con namespace di rete invece di una VM completa (però perde isolamento del kernel: da valutare con attenzione).
- Ritirare il gateway quando l'ultima Safe online si chiude (già fatto: `gateway_state` torna inactive) e non tenerlo acceso in idle.
- `free-page-reporting` sul gateway già attivo; verificare che il balloon del gateway venga effettivamente gonfiato e che il gateway spenda solo quello che serve.

**c) Avvio e connessione più rapidi**
- Se il gateway è per Safe, ogni avvio online costa memoria + tempo; un gateway condiviso o pre-warm richiede attenzione a sicurezza e anonimato (niente circuiti condivisi tra Safe?).
- Ricordare che l'isolamento Tor tra Safe è un requisito di sicurezza: se due Safe condividono lo stesso gateway Tor senza isolamento, potrebbero avere lo stesso circuito/IP di uscita, riducendo l'anonimato. Va deciso esplicitamente.

**d) Metriche**
- Costo reale per Safe online: delta `MemAvailable` controller, RSS gateway, CPU, tempo di `TOR READY`, fallback.
- Test con N Safe online (1, 5, 10) e regole diverse per Safe per verificare che le regole siano applicate per-Safe e non condivise per sbaglio.

---

## 3. Disco e capacità

### Come funziona oggi

| Piattaforma | Archivio | Disco reale | Limite osservato |
|---|---|---|---|
| Mac/Linux | `storage.raw` 16 GiB logici; `general_bytes` 15,5 GiB; ogni nuova Safe **1 GiB**; archivio riserva **1088 MiB liberi** per crearne una | Sparse: dopo 10 Safe su Mac `storage.raw` allocato ~1.040 MiB su 16 GiB logici; su Debian 13 Safe con agent ~1.636 MB; scrittura non riduce dopo delete (no `fstrim`/discard) | 14–15 Safe da 1 GiB (il vincolo è il volume `general` da 15,5 GiB) |
| Windows | `data.vhdx` 16 GiB virtuali; `general_bytes` 15,5 GiB; attualmente **dinamico**: dopo 15 Safe file 1,5 GiB, allocato 1.438 MiB | VHDX dinamico; non era dense come nella vecchia build dev94 | 16ª creazione rifiutata `insufficient_space`: 1088 MiB richiesti, 124 MiB liberi |

Il punto chiave: la capacità è **logica** (quanto `general` considera occupato: 1 GiB per Safe), non fisica. Il disco fisico reale usato è molto meno (sparse/VHDX dinamico), ma l'archivio non può superare 15,5 GiB di volumi Safe.

### Cosa si può migliorare

**a) Volume iniziale più piccolo + auto-grow**
- Oggi ogni nuova Safe riserva 1 GiB logico anche se all'inizio contiene pochi file. Se il volume iniziale fosse più piccolo (es. 256–512 MiB) e crescesse su richiesta (o con un tetto massimo), in 15,5 GiB starebbero molte più Safe.
- `safe grow NAME MIB` esiste già per aumentare una Safe chiusa; la sfida è far crescere automaticamente una Safe quando si riempie, senza interrompere l'agent e senza corruzione. Va progettato: filesystem ext4 online resize? La Safe è una VM con un volume LUKS; il resize richiede coordinamento controller/Safe.
- Anche senza auto-grow automatico, un default 512 MiB permetterebbe ~28–30 Safe in 15,5 GiB (con spazio per snapshot/overhead), lasciando all'utente `safe grow`.
- Attenzione: un volume troppo piccolo può riempirsi durante build/agent pesanti; serve avviso e crescita facile.

**b) Spazio liberato da `safe delete`**
- Oggi `safe delete` libera spazio logico nell'archivio, ma su Mac/Linux il file `storage.raw` **non si restringe** perché il filesystem guest non fa `fstrim`/discard; su Windows il VHDX dinamico può restringersi solo con compattazione offline (richiede runtime fermo e verifica di sicurezza).
- Miglioramento: inviare `fstrim`/`discard` al volume Safe prima di eliminare, abilitare `discard` sul block device del controller e compattare `storage.raw`/`data.vhdx` (es. `qemu-img convert` o `Optimize-VHD`/HCS) a runtime fermo, con verifica dei dati.
- Attenzione: `discard` su LUKS/overlay e sicurezza (non deve leakare dati; TRIM su LUKS va abilitato con consapevolezza: rivela quali blocchi sono usati, non il contenuto). Il requisito LUKS/leakage va verificato.
- Guadagno: spazio fisico host recuperato dopo cancellazioni; non aumenta il numero massimo di Safe (il limite logico resta), ma evita che il disco host si riempia.

**c) Allocazione più efficiente / thin provisioning interno**
- Il limite attuale deriva dal fatto che `general` è formattato a 15,5 GiB e ogni Safe è un file immagine da 1 GiB, presumibilmente **sparso** o `fallocate`? Le misure mostrano che il disco reale è molto meno (1,4 GB per 15 Safe), quindi le immagini sono sparse/thin a livello host, ma il **filesystem ext4 dell'archivio** vede 1 GiB occupato per Safe. Se le immagini Safe sono file sparsi dentro ext4, ext4 comunque addebita 1 GiB all'accounting; per superare il limite bisognerebbe ridurre la dimensione logica per Safe (punto a) o usare un filesystem/allocatore con quote/overlay.
- Alternativa architetturale: non pre-allocare un file immagine da 1 GiB per Safe, ma usare volumi logici dinamici (es. LVM thin pool, btrfs subvolume, virtiofs? no, sicurezza richiede volume separato crittografato). Va mantenuto l'isolamento crittografico per Safe.

**d) Più di 15 Safe su Windows / 15,5 GiB**
- Con volume iniziale 512 MiB si potrebbero avere ~28 Safe. Ma la memoria del controller (12 GiB) diventerebbe il limite intorno a 15–20 Safe agent (dipende dal consumo reale). Su Windows con 32 GiB host il controller è 12 GiB; con 15 agent avevamo 3,25 GiB liberi → probabilmente ~20–25 Safe prima del limite memoria, quindi il disco diventerebbe di nuovo il vincolo principale se non si riduce il volume per Safe.
- Su Mac/Debian con 16 GiB controller, 10–13 Safe miste sono il limite memoria; ridurre il volume Safe aiuta il disco ma non la RAM. Su host con più RAM (Mac 24 GiB, Windows 32 GiB) il disco è il limite: lì il volume più piccolo sblocca davvero più Safe.

### Priorità consigliata per questi tre

1. **Disco — volume iniziale più piccolo + crescita**: è il cambiamento più diretto per aumentare il numero massimo di Safe su Mac/Windows, senza toccare l'architettura di isolamento. Da abbinare a `safe grow` e avvisi di spazio.
2. **Molte Safe online — gateway condiviso/pool con isolamento**: grande guadagno su Linux 16 GiB, ma è il più delicato per sicurezza/anonymity; prima misurare il costo reale per gateway.
3. **Controller esterno — Windows HCS e Mac balloon**: su Windows piccolo è il collo di bottiglia più pesante; su Mac è un guadagno per l'host più che per il numero di Safe. Da affrontare dopo misure A/B e con attenzione a non ridurre troppo la RAM del controller.

---

## Piano benchmark disco

Per ogni ottimizzazione si misura **prima** (baseline sul sorgente attuale) e **dopo** (sorgente modificato), sullo stesso ambiente usa-e-getta, senza toccare archivi esistenti né credenziali:

- numero di Safe create prima del rifiuto `insufficient_space` e bytes liberi dell'archivio;
- dimensione logica e allocata di `storage.raw` / `data.vhdx` a parità di Safe create, aperte in Documenti e con agent;
- tempo di creazione Safe, tempo di apertura, tempo di `safe grow`;
- spazio fisico recuperato dopo `safe delete` (host e archivio) e verifica che l'header LUKS sia cancellato;
- spazio libero dentro una Safe dopo la creazione e comportamento su riempimento (`safe_full`, `safe grow`).

Ambiente dei benchmark: host QA Debian GNU/Linux 13 (trixie), kernel 6.12.121, QEMU 10.0.13, profilo `live` usa-e-getta separato da archivi e credenziali reali; evidenze JSON in `/private/tmp/oblivion-consumption/evidence/disk-bench-*.json`.

### Ottimizzazione 1 — volume iniziale Safe più piccolo

**Implementazione:** `SESSION_MIB` in `runtime-prepare.py` passa da 1024 a 512 MiB. La capacità dell'archivio `general` resta 15,5 GiB; ogni nuova Safe riserva 512 MiB (più 64 MiB di riserva dell'archivio, quindi il rifiuto scatta con `576 MiB` liberi insufficienti) e può essere ampliata con `safe grow`. I test `native-runtime.py` sono stati aggiornati (30 Safe su archivio da 16 GiB).

**Benchmark creazione Safe** (stesso host, `oblivion run --name mN --policy offline opencode2 --version` fino al primo rifiuto):

| Metrica | Baseline 1024 MiB | Dopo 512 MiB | Variazione |
|---|---:|---:|---:|
| Safe create con successo | 15 | 30 | +15 (+100%) |
| Tentativi fino al rifiuto | 16 | 31 | — |
| Messaggio di rifiuto | `needs 1088 MiB ... 124 MiB are free` | `needs 576 MiB ... 124 MiB are free` | riserva 512+64 |
| Tempo totale del ciclo | 143,4 s | 284,0 s | +140,6 s (×2 Safe) |
| Tempo medio per Safe | 9,11 s (8,44–10,21) | 9,04 s (8,55–10,31) | −0,07 s |
| `storage.raw` allocato a fine ciclo | 1.551,4 MiB | 2.823,0 MiB | +1.271,6 MiB (×1,82) |
| Allocato medio per Safe | 103,4 MiB | 94,1 MiB | −9,3 MiB (−9%) |

Evidenze: `disk-bench-baseline-create.json`/`.txt`, `disk-bench-512-create.json`/`.txt`.

### Ottimizzazione 2 — recupero spazio fisico dopo `safe delete`

**Implementazione:**
- `cryptsetup open` di `general` usa `--allow-discards` (solo General, non le Safe);
- dopo `erase_deleted_volumes` e la rimozione del cestino, `trim_released_space()` esegue `FITRIM` su `/run/oblivion/general` (libera i blocchi del volume Safe cancellato dentro `general.luks`), un `sync()` per far committare il journal ext4 esterno, poi `FITRIM` su `/var/lib/oblivion` (libera i blocchi esterni verso `vdb`);
- il disco dati del controller è esposto da QEMU con `virtio-blk-pci,discard=on` e nodo `raw` con `"discard":"unmap"`; i dischi read-only/boot restano `discard=off`/`ignore`. La catena è best-effort: un host o filesystem senza discard mantiene il comportamento precedente.

**Diagnosi chiave:** senza il `sync()` tra i due `FITRIM`, il secondo `FITRIM` riportava di aver liberato 15.993.528.320 byte ma ometteva ~366 MiB (93.690 blocchi da 4 KiB) appena liberati da `general.luks`, perché i blocchi erano ancora in transazione/journal ext4 esterna; `storage.raw` non calava (1.090,9 MiB prima e dopo `safe delete`). Con `sync()` i blocchi liberati entrano nel `FITRIM` esterno e QEMU esegue `fallocate(PUNCH_HOLE|KEEP_SIZE)` sul file host.

**Benchmark `write-delete`** (300 MiB importati con `oblivion files import` in Safe `m1`, chiusa, poi `oblivion safe delete m1`):

| Fase | Senza ottimizzazione (512/no-trim) | Con ottimizzazione run 1 | Con ottimizzazione run 2 |
|---|---:|---:|---:|
| Prima apertura Safe | 702,9 MiB | 795,0 MiB | 794,9 MiB |
| Dopo `files import` 300 MiB | 1.091,0 MiB | 1.091,0 MiB | 1.091,0 MiB |
| Dopo chiusura Safe | 1.091,0 MiB | 1.091,0 MiB | 1.091,0 MiB |
| Dopo `safe delete` | 1.091,0 MiB | **725,0 MiB** | **733,0 MiB** |
| Recupero dopo delete | 0 MiB | **366,0 MiB** | **358,0 MiB** |
| Tempo import 300 MiB | 14,07 s | 11,68 s | 12,59 s |
| Tempo `safe delete` | 0,73 s | 0,79 s | 0,71 s |

Nota: il valore pre-import varia tra profili freschi (702,9 vs ~795 MiB) per scritture di primo avvio della Safe non deterministiche; il confronto controllato è `dopo import → dopo delete`, identico a 1.091,0 MiB in tutti i run. Il recupero di 358–366 MiB comprende i ~296 MiB allocati dal payload da 300 MiB più i blocchi di metadati/spazio della Safe; il tempo di `safe delete` non aumenta in modo misurabile (+0,06/−0,02 s). La verifica dell'header LUKS cancellato resta coperta dai test di `oblivion-storage` (`erase_deleted_volumes`), invariata.

Evidenze: `disk-bench-notrim-write-delete.json`, `disk-bench-trim-sync-write-delete.json`, `disk-bench-trim-sync-write-delete-2.json`.

**Nota collaterale (bug trovato durante il benchmark):** `file-channel.py` nella Safe rifiutava il campo `replace` inviato da `Request::Import` dopo il commit `68e0b4d537`, causando `transfer_peer_failed` a 0 byte. Corretto in `guest/file-channel.py` (campo richiesto per `import`, validazione booleana) con test in `tests/file-channel.py`; l'import 300 MiB è poi riuscito in 11,58–14,07 s.

**Stato:** implementata e verificata su Debian; Mac (Apple VZ) e Windows (VHDX/HCS) non ancora misurati per il reclaim fisico (dipende dal supporto discard del backend host).

### Ottimizzazione 3 — crescita e thin provisioning

**Implementazione:**
- **Crescita online (`safe grow` su Safe aperta)**: quando la Safe è aperta in modalità `documents` o `agent`, il controller cresce il file `.luks` in place estendendolo della sola coda necessaria (con `posix_fallocate`), esegue `cryptsetup resize` sulla mappatura, aggiorna la dimensione del device esposto a QEMU con QMP `block_resize` e chiede alla Safe di ridimensionare online ext4 tramite una porta virtio dedicata (`oblivion.grow.<id>`), servita da `oblivion-grow@.service` e dallo script root-only `grow.py`. `grow.py` verifica porta, device `/dev/vdb`, mount `/vault` rw ext4, aspetta il nuovo `BLKGETSIZE64`, esegue `resize2fs` e verifica la superblock ext4 con la stessa regola `measured` del resize offline. Il file e la mappatura vengono estesi senza copiare i dati esistenti; la Safe e gli agent restano attivi. Una Safe chiusa continua a usare la crescita tramite copia verificata con `renameat2(RENAME_EXCHANGE)`.
- **Ritentativi e idempotenza**: una crescita online accetta anche la dimensione corrente come richiesta no-op (per completare un tentativo interrotto); `extend_volume` alloca solo i blocchi mancanti (`posix_fallocate(fd, 0, target)`) senza troncare la mappatura già estesa; gli errori distinguono estensione, mappatura, device QEMU e resize ext4 e non alterano la Safe originale prima della mappatura. `safe grow` e la UI consentono la dimensione uguale solo su Safe aperta.
- **Auto-grow durante l'uso**: un upload dal computer verso una Safe aperta che il receiver rifiuta per spazio (`DestinationFull` o `safe_full`) rilascia l'allegato, chiede al controller `GrowAuto` (senza password, usando la capability della famiglia già autorizzata per quella Safe), poi ritenta una sola volta lo stesso upload revisionato. La crescita automatica calcola `mancante + 64 MiB` di headroom, arrotonda a passi di 128 MiB, aggiunge almeno 128 MiB e rispetta il tetto di 1 TiB; l'operazione di trasferimento può essere ritentata con lo stesso ID solo se il receiver aveva lasciato esclusivamente `context.json` con contesto e target identici (nessuno staging o marker di pubblicazione/scarto).
- **Avvisi di riempimento**: `agent.sh` avvisa sotto i 64 MiB liberi con il nuovo testo “This Safe is almost full. Delete files in it, or make it larger while it stays open: oblivion safe grow SAFE MIB” e, in terminale interattivo, “Press Enter to open the agent anyway.”; per le Safe RAM-only il messaggio resta “cannot grow”. CLI e messaggi di errore di copia/resize indicano che `safe grow` funziona con la Safe aperta. Il manager abilita “Increase storage” anche su Safe aperta e segnala “expands while the Safe stays open”.
- **Bug trovati e corretti durante la verifica live**: l'unit `oblivion-grow@.service` con `ProtectSystem=strict` rendeva `/vault` read-only nel namespace del servizio e `grow.py` usciva prima di rispondere; aggiunto `ReadWritePaths=/vault`. Il retry dell'upload dopo auto-grow falliva con `transfer_peer_failed` perché `begin_at` trovava il `context.json` del primo rifiuto per spazio; ora il receiver consente il retry solo nella forma stretta sopra descritta.

**Benchmark Debian** (host QA Debian 13, QEMU/KVM, profilo `live` usa-e-getta; tre Safe da 512 MiB; file vuoti da 300 MiB con SHA-256 verificato; `storage.raw` 16 GiB logici):

| Prova | Safe | Operazione | Esito | Tempo | Dimensione Safe | `storage.raw` allocato |
|---|---|---|---:|---:|---|---:|
| Crescita online con Documenti aperti | `m1` | import `small.bin` 1 MiB + `first300.bin` 300 MiB, poi `safe grow m1 1024` | rc 0 | **2,18 s** | 512 → 1024 MiB | 1.231,8 → 1.232,3 MiB (**+0,5 MiB**) |
| Uso della capacità estesa | `m1` | import `second300.bin` 300 MiB dopo la crescita | rc 0 | 7,31 s | 1024 MiB | 1.232,3 → 1.563,3 MiB |
| Retry stessa dimensione | `m1` | `safe grow m1 1024` ripetuto | rc 0 | 1,77 s | 1024 MiB | invariato |
| Persistenza dopo chiusura/riapertura | `m1` | export `small.bin` (hash corretto), close, reopen, list | rc 0 | — | 1024 MiB | invariato |
| Crescita a Safe chiusa (baseline copia) | `m2` | `safe grow m2 1024` senza Safe aperta | rc 0 | **10,11 s** | 512 → 1024 MiB | 1.563,3 → 2.075,3 MiB (**+512,0 MiB**) |
| Auto-grow su upload | `m3` | apertura, import `first300.bin`, poi import `second300.bin` che non entra | rc 0 | 8,87 s (secondo import, crescita inclusa) | 512 → 768 MiB (805.306.368 B) | 2.371,4 → 2.679,3 MiB |
| Integrità dopo auto-grow | `m3` | export di entrambi i file 300 MiB, SHA-256 | rc 0 | 5,21 s / 5,33 s | 768 MiB | hash entrambi `17a88a…bf0` |

Note: la crescita online di `m1` aggiunge solo 0,5 MiB allocati (metadati LUKS/ext4), a conferma del thin provisioning: i blocchi del nuovo spazio vengono allocati quando scritti (dopo `second300.bin`, +331 MiB per 300 MiB di payload più metadati). La crescita a Safe chiusa copia l'intero volume e alloca fisicamente i nuovi 512 MiB; è 4,6× più lenta (10,11 s vs 2,18 s) e non è più necessaria mentre la Safe è in uso. L'auto-grow di `m3` è scattato al rifiuto del secondo file da 300 MiB e l'import è riuscito al primo retry senza copiare di nuovo i dati; il primo import da 300 MiB aveva richiesto 11,81 s.

**Avviso di riempimento e agente attivo** (Safe `m3` a 768 MiB con `fill64.bin` da 64 MiB importato):
- `oblivion run --safe m3 --policy offline opencode2 --version` ha mostrato l'avviso di Safe quasi piena entro 0,84 s, con attesa di Invio; dopo Invio l'agente è uscito con codice 0.
- Con OpenCode interattivo in esecuzione su `m3`, `safe grow m3 1024` è riuscito in **1,76 s** mantenendo la UI dell'agente attiva; dopo l'uscita volontaria dell'agente il codice è 0 e la Safe risulta da 1024 MiB. Nessun `pending_growth` residuo e nessuna porta di crescita rimasta.

**Comportamento sui tre OS:** il controller headless è sempre la stessa VM Debian; crescita online, auto-grow, avvisi e protocollo CLI/controller sono nel controller e nel codice condiviso, quindi il comportamento è lo stesso su Mac, Debian e Windows. La verifica end-to-end live di questa ottimizzazione è stata eseguita su Debian con QEMU/KVM; Mac (Apple Virtualization.framework) e Windows (VHDX/HCS) non sono stati ri-misurati in questo passaggio. Il thin provisioning fisico dipende dal backend host: `storage.raw` sparso su Mac/Linux e `data.vhdx` dinamico su Windows; la crescita online aggiunge solo la coda logica e lascia al backend l'allocazione dei blocchi quando scritti. I test unitari e di integrazione coprono il percorso condiviso (host, CLI, transfer, wire, manager, script guest Python); la UI manager è stata verificata con typecheck e test.

**Test superati:** `cargo check --locked --tests` e `cargo test --locked` in `oblivion-host`, `oblivion-cli`, `oblivion-transfer`, `oblivion-wire`; `bun run typecheck` e `bun test` in `oblivion-manager` (381 pass, 1 skip); test Python `grow.py` (5), `file-channel.py` (4), `native-runtime.py` (13).

**Stato:** implementata e verificata su Debian; Mac e Windows non ancora misurati live per questa ottimizzazione. Evidenze: `disk-bench-m1-online-grow.json`, `disk-bench-m2-closed-grow.json`, `disk-bench-m3-autogrow.json`, `disk-bench-m3-fill-warning.json`, `disk-bench-m3-agent-online-grow.json` in `/private/tmp/oblivion-consumption/evidence/`.
