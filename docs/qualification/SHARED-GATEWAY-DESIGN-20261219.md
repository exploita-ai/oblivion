# Gateway condiviso/pool con isolamento — studio e proposta

> Nota interna del 19 dicembre 2026. Studio del design richiesto e **implementazione completata** lo stesso giorno: due modalità di gateway per le Safe online, una come oggi (gateway dedicato) e una con gateway condiviso/pool ma isolamento per Safe. **Dedicato resta la modalità predefinita**; il pool si attiva con la configurazione del controller (`gateway_mode: "pooled"`). I risultati misurati sono nella sezione 9. La decisione di rilascio resta al proprietario.

## 1. Obiettivo

Aumentare il numero di Safe online senza cambiare il modello di sicurezza di Oblivion: ogni Safe deve continuare a vedere solo il proprio percorso di rete, il proprio Tor, le proprie regole, il proprio token e il proprio ciclo di vita. Il risparmio viene dal non avviare una VM gateway completa per ogni Safe, non dal condividere Tor o le regole tra Safe.

Le due modalità proposte:

| Modalità | Cosa fa | Quando |
|---|---|---|
| **Dedicato** | Esattamente il comportamento attuale: una VM gateway per Safe online, con il suo kernel, Tor, firewall e proxy. | **Predefinita**, soprattutto in 1.0. |
| **Pool condiviso** | Un pool di VM gateway; ogni VM ospita fino a K **celle isolate**, una cella per Safe online. Ogni cella ha rete, Tor, firewall, proxy, policy, stato e cgroup propri. | Scelta esplicita dell'utente, applicata alle nuove aperture di rete. |

La modalità condivisa è una decisione di sicurezza: dentro una VM del pool il kernel del gateway, il processo QEMU e il supervisore root sono condivisi tra le celle. Il design limita questo confine con celle piccole, namespace, UID e cgroup distinti, e con un numero massimo di Safe per VM (proposta: **K = 4**). Non si propone un unico gateway con un unico Tor per tutte le Safe.

---

## 2. Come funziona oggi il gateway dedicato

Fatti rilevanti dal codice attuale:

- Ogni Safe online occupa uno **slot** del controller (`scope::within(slot, ...)`). Il gateway è una VM QEMU dedicata (`Role::Gateway`) con servizio proprietario per slot (`oblivion-gateway-host.service` / `oblivion-gateway-host@N.service`). Runtime e socket sono per slot (`/run/oblivion/...` oppure `/run/oblivion/slots/N/...`).
- La VM gateway ha due NIC virtio: `inside` collegata con un `-netdev stream` punto-punto a un socket Unix che il controller monta nella Safe come `/run/oblivion-session/network.sock`; `outside` collegata a un `-netdev user` (NAT QEMU, IPv6 spento). La Safe vede solo `10.88.0.2/30` e il gateway `10.88.0.1/30`; nessuna rotta di default, nessun DNS, nessun DHCP.
- Configurazione attuale del gateway: `memory_mib: 768`, `cpus: 1`, memoria dinamica con balloon e free-page reporting; l'ammissione del controller prenota **320 MiB di working set** per gateway. Una Safe online costa in ammissione **512 + 320 = 832 MiB**.
- Il processo `oblivion-gateway-control` nella VM gateway è root, senza rete propria oltre ai canali privati, e gestisce **un solo grant attivo** alla volta:
  - UID fissi: Tor `1200`, egress `1201`, tools `1301`, web `1302`, rotation `1303`.
  - Un solo processo Tor con `DataDirectory /var/lib/tor`, SOCKS `127.0.0.1:9050` con `IsolateSOCKSAuth`, control socket `/run/tor/control`, stato Tor salvato dal controller nello storage cifrato della Safe.
  - Processi egress/tools/web/rotation separati, lanciati con UID dedicato, file descriptor ereditati, `PDEATHSIG`, `NO_NEW_PRIVS`, no dumpable, `RLIMIT_CORE=0`; il servizio di controllo ha `MemoryMax=512M` e `TasksMax=64`.
  - Listener fissi: egress `127.0.0.1:9051`, tools `10.88.0.1:8112`, web `10.88.0.1:8113`, rotation `10.88.0.1:8114`.
  - `firewall.nft` con policy `drop` su input/forward/output: la Safe può raggiungere solo `10.88.0.1` TCP `8112/8113/8114`; l'uscita è consentita solo a Tor/egress/tools/web nelle forme previste, con blocco delle reti riservate e nessun DNS diretto. `network.sh` verifica `ip_forward=0`, IPv6 disabilitato e swap assente.
- Il token di sessione è 32 byte casuali (64 hex) generato dal controller all'apertura; arriva alla Safe via virtio serial `oblivion.session` e non passa sulla rete. Il grant viene legato al processo Safe (`SO_PEERPIDFD` dal console socket) e revocato quando la Safe esce.
- Policy (`Open Internet`/`Strict`/`Offline`), stato Tor, rotazione, rifiuti (`Refused`) e cambio trasporto sono per Safe. OnionShare ha un gateway separato (`Role::OnionGateway`/`OnionFile`) e un interlock indipendente: **non va toccato** da questa modifica.

Misure già raccolte: gateway + Tor circa **215–330 MiB** sul controller; il floor di ammissione è 320 MiB. Su Debian 16 GiB (controller guest 7.676 MiB) oggi entrano circa **6 Safe online** insieme a 4 offline; 10 tutte online non entrano per l'ammissione (10 × 832 + 512 > 7.676).

---

## 3. Opzioni confrontate

| Opzione | Risparmio | Isolamento | Giudizio |
|---|---|---|---|
| **A. Dedicato (oggi)** | Nessuno | Massimo: VM e kernel per Safe | Resta la modalità predefinita. |
| **B. Pool di VM con una cella isolata per Safe (raccomandata)** | Alto: si amortizza il costo fisso di VM/kernel/QEMU; Tor e proxy restano per Safe | Buono: netns, NIC dedicate, UID, mount ns, cgroup, Tor e processi separati; si condivide solo il kernel/QEMU della VM del pool | **Proposta.** K piccolo (4) limita il blast radius. |
| C. VM unica con un solo Tor condiviso (`IsolateSOCKSAuth`) | Massimo | Scarso per anonimato e attribuzione: stesso processo Tor, stessi guard/exit policy, rotazione e stato condivisi; un bug di Tor espone tutte le Safe | Scartata per il default. Non garantisce l'isolamento richiesto. |
| D. Gateway come processi sul controller (netns sul kernel del controller) | Massimo | Perde il confine fra gateway e controller: il gateway vedrebbe il filesystem/storage del controller e condividerebbe il kernel con controller e Safe QEMU | Scartata: indebolisce il modello di sicurezza di Oblivion. |
| E. VM unica con bridge/VLAN e routing condiviso | Medio-alto | Piano dati e nft globali condivisi, regole per Safe più fragili, traffico est/ovest possibile se una regola è sbagliata | Scartata: più complessa e meno verificabile della B. |

La B è l'unica che conserva la forma di rete attuale (una coppia di NIC per Safe, nessun bridge tra Safe, firewall per Safe) dentro una VM più grande.

---

## 4. Design della modalità Pool (B)

### 4.1 Cella

Una **cella** è l'equivalente logico di un gateway dedicato, ma senza un kernel proprio. Al momento dell'assegnazione a una Safe la cella ottiene:

1. **Network namespace nuovo** (creato per quella generazione e distrutto al rilascio) con una coppia di NIC virtio:
   - `inside0`: collegata via il `-netdev stream` della cella al socket che il controller monta solo nella Safe proprietaria;
   - `outside0`: collegata a un `-netdev user` QEMU dedicato alla cella.
   - Dentro il namespace si ripetono gli indirizzi attuali (`10.88.0.1/30`, `10.88.0.2/30`, `10.0.2.15/24`, default via `10.0.2.2`) e lo stesso `firewall.nft` tradotto con gli UID della cella. Il kernel Linux tiene conntrack, tabelle nft, loopback e rotte separati per namespace, quindi due celle possono usare gli stessi indirizzi e porte senza condividere nulla.
   - `ip_forward=0`, IPv6 disabilitato, redirect/source-route disabilitati, regole default `drop`, protezione delle reti riservate: le stesse verifiche di `network.sh` di oggi, eseguite nel namespace della cella.
2. **Mount namespace privato** (o directory tmpfs dedicate per generazione) per `DataDirectory` di Tor, `/run/tor`, configurazioni e runtime della cella; tutto creato da zero e distrutto al rilascio.
3. **UID distinti per cella e per ruolo**: Tor, egress, tools, web, rotation hanno UID numerici derivati dalla cella (es. base `12000 + cella × 16 + ruolo`). Nessun processo di una cella può leggere, segnalare o condividere memoria/file con un'altra. I file di configurazione restano root-only; i processi worker non hanno capability.
4. **Cgroup per cella**, delegato dal servizio del pool al supervisore: `MemoryMax`, `MemoryHigh`, `TasksMax`, `CPUWeight`/`CPUQuota` per cella. Un OOM o un loop di una cella colpisce solo quella cella; il supervisore e le altre celle restano fuori dal cgroup.
5. **Un Tor per cella**: processo separato, `torrc` per cella, `DataDirectory` per cella, control socket per cella, SOCKS `127.0.0.1:9050` nel loopback del namespace. **Non si condivide il demone Tor** tra Safe: guard, circuiti, exit policy, rotazione, snapshot `tor_state` e stato di bootstrap restano indipendenti e vengono salvati solo nel profilo cifrato della Safe proprietaria. Due Tor separati possono comunque scegliere per caso lo stesso exit IP: l'isolamento qui significa nessuno stato/processo/canale condiviso, non un exit IP diverso garantito.
6. **Worker per cella** (`egress`, `tools`, `web`, `rotation`) con gli stessi limiti di oggi (FD ereditati, UID drop, `PDEATHSIG`, `NO_NEW_PRIVS`, no dumpable, core 0), listener fissi nel namespace (`127.0.0.1:9051`, `10.88.0.1:8112/8113/8114`). Token, policy, `Refused`, rotazione e cambio trasporto sono per cella.

La Safe non cambia nulla: stesso kernel guest, stesso `network.sh`, stesso MAC `52:54:00:6f:00:03`, stesso `10.88.0.2/30`, stesso token su virtio serial. Cambia solo dove finisce il socket `network.sock`: invece del socket della VM dedicata, il controller monta il socket della cella assegnata.

### 4.2 Topologia del pool

```
Controller (Linux guest, uguale su Mac/Debian/Windows)
  slot Safe A ── gateway backend ─┐
  slot Safe B ── gateway backend ─┼── pool broker (servizio controller, fuori dagli slot)
  slot Safe C ── gateway backend ─┘        │
                                            │ control.sock (virtio serial, mux per cella)
                                            ▼
                                  VM gateway del pool (QEMU, K celle)
                                    ├─ supervisore pool (root, solo control plane)
                                    ├─ cella 0: netns + NIC inside0/outside0 + cgroup
                                    │            Tor + egress + tools + web + rotation
                                    ├─ cella 1: netns + NIC inside0/outside0 + cgroup
                                    └─ cella K-1
```

- La VM del pool ha `2K` NIC virtio (una coppia per cella), MAC unici per generazione, e `K` `-netdev stream` lato inside più `K` `-netdev user` lato outside. Non esiste un bridge né una NIC condivisa tra celle.
- La VM parte con `-S` (vCPU ferme) e con tutte le NIC in una **quarantena**: link down, nessun indirizzo, regole default drop, nessun processo della cella. Solo dopo la configurazione di una cella il supervisore sposta la coppia di NIC nel namespace di quella cella e la collega.
- Il broker del pool è un servizio del controller **fuori dagli slot** (`/run/oblivion/gateway-pool/<id>/...`, UID proprio): deve sopravvivere alla chiusura di un singolo slot e servire più slot. Ogni slot chiede in affitto una cella, riceve un handle di generazione casuale e usa solo i comandi di quella cella. I socket di controllo per cella sono separati e utilizzabili solo dal proprietario dell'affitto.
- Il controllo verso il supervisore del pool passa su un unico canale virtio serial locale (root-only sul controller, mai esposto alla rete), con messaggi multiplexati da `(handle, generazione)`. Il supervisore mantiene una macchina a stati per cella: `Empty → Preparing → Granted → Revoked → Resetting`. Ogni comando (`Grant`, `Revoke`, `Policy`, `RotationAllowed`, `TransportChange`, `Check`, `Observe`, `Refused`, `Stop`) è validato contro la cella e lo stato corrente.
- Il token resta generato dal controller all'apertura (32 byte casuali), consegnato solo alla Safe via il suo virtio serial e passato al broker solo in memoria. Solo i processi proxy della cella lo accettano (confronto a tempo costante). Non viene scritto su disco né loggato.

### 4.3 Isolamento: cosa si condivide e cosa no

| Risorsa | Dedicato (oggi) | Pool (proposta) |
|---|---|---|
| Kernel e OS base del gateway | Per Safe | **Condivisi** nella VM del pool (fino a K Safe) |
| Processo QEMU / stack SLIRP | Per Safe | **Condiviso** nella VM del pool (un netdev user per cella) |
| Supervisore root del gateway | Per Safe | **Condiviso** nel pool (minimale, senza rete, solo control plane) |
| Kernel della Safe | Per Safe | Per Safe (invariato) |
| Network namespace, NIC, indirizzi, nft, conntrack | Per gateway | Per cella |
| Tor (processo, dati, control, circuiti, rotazione, stato) | Per Safe | Per cella, **non condiviso** |
| Egress, tools, web, rotation, rifiuti, policy | Per Safe | Per cella |
| Token, grant, revoca, cambio trasporto | Per Safe | Per cella |
| UID, mount namespace/tmp, cgroup | Per gateway | Per cella |
| QMP/NIC kill switch | Per VM | Per coppia NIC della cella; in caso di revoca non confermata si spegne l'intera VM del pool |

**Modello di minaccia esplicito.** La Safe compromessa (root nella Safe) resta nella stessa posizione di oggi: raggiunge solo i tre servizi proxy della propria cella, non ha rotta verso altre celle o verso il controller, non vede il filesystem del gateway, non può indovinare il token di un'altra Safe. Un bug in un worker non privilegiato di una cella resta confinato da UID, namespace, cgroup e assenza di capability; può al massimo compromettere la propria cella. Il rischio aggiuntivo è che un bug nel **kernel del gateway, in QEMU/SLIRP o nel supervisore root** della VM del pool attraversi il confine tra le celle di quella VM: per questo K è piccolo (4), il pool è separato dal controller, il supervisore non ha rete, QEMU gira con sandbox e senza privilegi, e ogni cella viene ricreata da zero. Chi non accetta questo rischio usa la modalità Dedicato.

### 4.4 Ciclo di vita, riuso e fallimenti

**Apertura di una Safe con rete (pool):**
1. Il controller ammette la memoria (base pool + cella) e chiede una cella al broker; se la VM del pool non esiste o è piena, ne avvia una nuova se l'ammissione lo consente, altrimenti rifiuta con errore chiaro (`insufficient_gateway_memory` o pool pieno). **Nessun fallback silenzioso** a Dedicato: la modalità scelta è visibile e non cambia da sola.
2. Il broker alloca una cella libera con una nuova generazione; il supervisore crea netns, coppia NIC, firewall, UID, cgroup e Tor; carica lo stato Tor cifrato della Safe se previsto; prepara i listener.
3. Il controller prepara il token, monta il socket `inside` della cella come `network.sock` della Safe, avvia la Safe, esegue `Grant` con il token, lega il grant al processo Safe (`SO_PEERPIDFD`) e poi fa partire la Safe (`cont`). Se la Safe o lo slot sparisce, il proprietario dell'affitto revoca la cella; la chiusura del canale di controllo dello slot equivale a revoca.
4. Alla revoca il supervisore ferma i worker, salva/chiude Tor, svuota token/rifiuti/listener e passa la cella a `Resetting`.

**Riuso di una cella.** Una cella non deve mai passare a un'altra Safe con residui della precedente. Al rilascio:
- si uccide l'intero cgroup della cella e si aspetta che sia vuoto;
- si salvano (se richiesto) stato Tor e snapshot nel profilo cifrato della Safe proprietaria; si distruggono directory tmpfs e mount namespace;
- si spostano le NIC in quarantena e si elimina il network namespace, azzerando nft, conntrack, NAT e code;
- si **rimuovono e ricreano via QMP** i due virtio-net e i due netdev della cella (nuovo socket `inside` e nuovo MAC per generazione), così il nuovo affitto non eredita connessioni, porte NAT o code del SLIRP precedente. Se questo reset non è confermato, la cella non viene riassegnata e la VM del pool viene fermata.

**Fallimenti:**

| Evento | Comportamento |
|---|---|
| Un worker di una cella muore o va in OOM | Si revoca solo quella cella (fail closed); le altre celle continuano. |
| Tor di una cella fallisce | Quella cella resta senza rete e lo segnala nell'osservazione; le altre non sono toccate. |
| `TransportChange` fallisce | Blocca solo la cella, come oggi `blocked`; ritentabile. |
| Revoca non confermata dal supervisore | Il broker toglie la NIC `outside` della cella via QMP; se ancora non confermata ferma l'intera VM del pool. |
| Supervisore pool, servizio o QEMU della VM muore | Tutte le celle della VM sono revocate e senza rete; il controller lo registra; nessun traffico diretto. |
| Controller si riavvia | Il broker ferma le VM del pool rimaste; stato fail closed. |
| Cambio modalità nelle impostazioni | Vale per le nuove aperture; le Safe già online restano sulla modalità corrente fino a revoca/chiusura. Lo stato Tor per Safe è già nel profilo cifrato, quindi la riapertura nell'altra modalità riparte dallo stato dal salvataggio previsto. |

**Vita del pool:** la VM parte on demand alla prima Safe di rete; le successive riusano celle libere finché ce ne sono, poi si avvia un'altra VM del pool. Quando l'ultima cella è rilasciata, la VM del pool viene fermata (recupero RAM immediato). OnionShare continua a usare il proprio gateway e non entra mai nel pool; resta l'interlock esistente.

---

## 5. Memoria, CPU e ammissione

Numeri da **misurare** prima di fissare i default; proposta di lavoro:

- Gateway dedicato: 320 MiB di working set ammesso, ~215–330 MiB misurati con Tor.
- VM del pool: K = 4 celle; `memory_mib` iniziale da testare (candidato 1024 MiB con balloon/free-page reporting), vCPU 2; tetto per cella candidato 128–160 MiB, working set ammesso candidato 96 MiB per cella; base del pool ammessa una volta per VM (candidato 256 MiB).
- L'ammissione continua a usare `MemTotal` e `MemAvailable` come limiti duri e prenota base pool + celle; il tetto cgroup del pool e quello di ogni cella restano i limiti rigidi. La pressione su una cella non deve poter uccidere il supervisore o le altre celle.
- CPU: il pool condivide i vCPU tra K celle; per evitare che una cella affamata consumi tutto si usano `CPUWeight` e, se serve, `CPUQuota` per cgroup. Il costo CPU di Tor è per lo più di bootstrap e traffico; va misurato con più celle attive.

Stima indicativa con base 256 + 96/cella e K = 4 (da verificare):

| Safe online | Gateway dedicato (ammesso) | Pool (ammesso) | Risparmio gateway |
|---:|---:|---:|---:|
| 1 | 320 MiB | 352 MiB (1 pool) | −32 MiB (il primo avvio è più pesante) |
| 4 | 1.280 MiB | 640 MiB | −640 MiB (−50%) |
| 6 | 1.920 MiB | 1.088 MiB (4+2) | −832 MiB (−43%) |
| 10 | 3.200 MiB | 1.728 MiB (4+4+2) | −1.472 MiB (−46%) |

Sul Debian 16 GiB l'ammissione passerebbe da circa 6 a 10 Safe online (10 × 512 + 1.728 + 512 = 7.360 ≤ 7.676 MiB). È un obiettivo di ammissione, non una promessa di consumo reale: con 10 agent Tor attivi il working set effettivo può superare il floor di 512 MiB per Safe; il controllo su `MemAvailable` continuerà a fermare nuovi avvii e il benchmark dovrà dire quante agent online reali stanno davvero in 7.676 MiB. Oltre all'ammissione, il pool evita l'avvio di una VM gateway per ogni Safe dopo la prima della VM (resta il bootstrap Tor della cella).

---

## 6. Impatto sul codice (mappa)

- **`packages/oblivion-gateway` (guest e supervisore)**
  - Generalizzare `supervisor.rs` da singolo grant a stato per cella con handle/generazione; comandi e risposte per cella; `Observe`/`Refused`/`Policy`/`RotationAllowed`/`TransportChange` per cella.
  - Nuovo setup rete per cella: creare/distruggere netns, spostare la coppia NIC, caricare `firewall.nft` nel netns, avviare `network.sh` nel netns; Tor per cella (config, data dir, control socket, UID); UID derivati per cella; cgroup per cella.
  - `guest/install.sh`, `firewall.nft`, `network.sh`, `torrc` diventano template/configurazioni per cella; niente più unità Tor unica per VM nel pool.
  - Reset cella: kill cgroup, pulizia mount/tmpfs, coordinamento con il broker per NIC/netdev.
- **`packages/oblivion-host` (controller)**
  - Nuovo broker/servizio pool fuori dagli slot, runtime `/run/oblivion/gateway-pool/...`, proprio UID; avvio/stop VM pool; allocazione celle e affitti; mux sul virtio serial; controllo QMP per reset NIC e kill switch.
  - Nuovo ruolo VM pool in `vm.rs` (QEMU con 2K NIC, `-S`, quarantena iniziale, sandbox, dynamic memory) e gestione del bind `network.sock` della Safe verso il socket della cella affittata.
  - `gateway.rs` diventa backend selezionabile (dedicato/pool): `prepare`, `grant`, `policy`, `change_transport`, `revoke`, `stop`, `observation`, `refused`, `rotation_allowed`. Il watcher del processo Safe resta per slot; la chiusura del canale slot revoca la cella.
  - `storage.rs`: ammissione base+cella, avvio pool on demand, stop a pool vuoto, errori dedicati, lock e recovery; `scope.rs`: percorsi/UID del pool fuori dagli slot.
  - Config effettiva (top-level in `controller.json` / `live-controller.json`): `gateway_mode` (`dedicated` predefinito, `pooled` opzionale) e `gateway_pool` (`cells`: 4, `memory_mib`: 1024, `cpus`: 2, `max_vms`: 4). `runtime-prepare.py` e `live-controller.json` aggiornati. Lo stato attivo e l'uso del pool sono visibili in `oblivion status --json` (`gateway_mode`, `gateway_pool`) e nella riga **Gateway mode** della pagina System del manager. Il cambio di modalità non ha un pulsante nel manager: si cambia la configurazione del controller e si applica alle nuove aperture.
- **Manager, CLI e documentazione**
  - Impostazione visibile con due scelte e descrizione del compromesso; indicazione della modalità attiva e, se utile, dello stato del pool; nessun dettaglio interno della cella esposto alla Safe.
  - Aggiornare `docs/ARCHITECTURE.md` (la frase «ogni Safe online si collega solo alla propria VM gateway» diventa «alla propria cella isolata, in una VM dedicata o in un pool»), `docs/CLI.md`, i testi di qualificazione e i test del manager.
  - OnionShare e le sue unità restano invariati e fuori dal pool.

Mac, Debian e Windows non richiedono modifiche al controller esterno: la VM gateway e il controller guest sono Linux su tutte e tre le piattaforme. Il beneficio si applica a tutte; il guadagno maggiore si vede dove la RAM del controller è il limite (Debian 16 GiB; Windows con controller HCS da 12 GiB).

---

## 7. Verifica e fasi

### Fase 0 — spike tecnico e misure (prima di scrivere il codice di prodotto)

Su Debian QA usa-e-getta:
- verificare che una VM QEMU Q35 con K coppie di NIC virtio (K=4, poi K=8 se serve) si avvii e che una coppia possa essere spostata in un network namespace, usata e poi rimossa/ricreata via QMP con reset pulito;
- verificare netns separati con gli stessi indirizzi/porte, nft/conntrack per namespace, cgroup delegato per cella, Tor separato per cella;
- misurare memoria reale: base pool, una cella Tor inattiva, K celle con Tor pronte, celle con traffico; costo CPU; tempo di bootstrap Tor della prima cella e delle successive;
- **gate di uscita**: se il reset NIC/netdev non è affidabile o il risparmio reale non c'è, fermarsi e non implementare il pool.

### Fase 1 — celle isolate nel gateway

Testare: nessun pacchetto tra celle (ping, TCP, loopback, porte 8112/8113/8114, 9050/9051); token di A rifiutato da B; policy/allow/deny/Strict/Open/Offline indipendenti; rotazione di A non cambia lo stato Tor di B; revoca/OOM/morte di Tor di A non toccano B; `ip_forward=0`, IPv6 off, reti riservate bloccate in ogni cella; pulizia completa dopo il rilascio (processi, tmpfs, nft, conntrack, NIC); nessun residuo dopo N cicli di riuso.

### Fase 2 — controller, brokering e ammissione

Testare: pool on demand e stop a pool vuoto; più VM pool quando K è esaurito; rifiuto senza fallback; bind del socket solo alla Safe proprietaria; revoca su uscita Safe e su chiusura canale slot; QMP kill switch per cella; morte del supervisore/VM → tutte le celle fail closed; riavvio controller; cambio modalità; stato Tor cifrato per Safe invariato; OnionShare separato.

### Fase 3 — qualificazione e benchmark

- Benchmark A/B Dedicato vs Pool (K=4) su Debian 16 GiB, Mac e Windows: 1, 4, 6, 10 Safe online, con Tor pronto e con agent reali; `MemAvailable` controller, footprint host, memoria per cella, tempi di avvio, CPU.
- Rieseguire i test di qualificazione esistenti su policy, profili SOCKS5, cambio trasporto, rotazione, rifiuti, recovery, connessioni in errore, isolamento Tor e OnionShare.
- Verificare che la modalità Dedicato resti identica (test e benchmark senza regressioni) e che il pool non possa essere attivato per errore da una Safe o da un profilo.

---

## 8. Raccomandazione

1. **Due modalità sì**, con **Dedicato come predefinito** e invariato; **Pool condiviso come scelta esplicita** e visibile.
2. Realizzare il pool come **VM gateway con celle isolate** (netns + coppia NIC dedicata + UID/mount/cgroup + Tor e proxy per cella), non come VM unica con Tor condiviso e non come processi gateway sul controller.
3. Tenere **K = 4** come default (configurabile) e più VM pool automatiche quando serve: si ottiene la maggior parte del risparmio senza mettere tutte le Safe sotto un unico kernel/QEMU.
4. **Non condividere mai il demone Tor**, lo stato Tor, il token, le regole o il grant tra Safe; il riuso di una cella richiede reset completo e verificato di namespace, processi e netdev.
5. Procedere solo dopo la Fase 0 (fattibilità e misure) e la revisione di sicurezza del confine condiviso; accettare esplicitamente che nella modalità Pool un compromesso del kernel/QEMU/supervisore root della VM del pool riguarda le Safe di quella VM.

Con queste condizioni il pool può portare il gateway da circa 320 MiB per Safe online a circa la metà, con l'obiettivo di ammissione di 10 Safe online su Debian 16 GiB (da verificare con agent reali), lasciando la modalità Dedicato per chi vuole il massimo isolamento.


---

## 9. Stato implementazione e risultati (19 dicembre 2026)

### Implementazione

- **Modalità dedicata**: invariata, predefinita. Unità `oblivion-gateway-host.service` / `@N` e una VM gateway per Safe online.
- **Modalità pool**: `Role::PoolGateway(index)` (fino a `max_vms` VM pool), K=4 celle per VM. Ogni cella ha network namespace, coppia NIC virtio dedicata (`in-{cell}-{gen}` stream + user netdev, MAC per generazione), virtio serial `/dev/virtio-ports/oblivion.gateway.{0..3}`, tmpfs `/run/oblivion-pool/cells/N` da 96 MiB, cgroup con `MemoryMax=160M`, `MemoryHigh=120M`, `TasksMax=64`, UID derivati per cella, Tor e worker propri. La cella viene creata/distrutta dal supervisore nel guest (`gateway/src/pool.rs`, `cell.rs`, `supervisor.rs`).
- **Broker/controller**: `oblivion-gateway-pool.service` (`gateway_pool.rs`) distribuisce le celle, proxy i frame dei canali virtio serial, usa QMP per rimuovere e ricreare la coppia NIC al riuso (attesa `DEVICE_DELETED` verificata con `info qtree`) e ferma la VM pool quando l'ultima cella è rilasciata. `gateway.rs` sceglie il backend in base a `gateway_mode`; i lease sono in `/run/oblivion/.../pool-lease.json`; lo stato del pool è in `/run/oblivion/gateway-pool-state.json`.
- **Fail-closed**: errore di protocollo/canale del supervisore → uscita della VM pool; errore locale di una cella → distruzione della sola cella; revoca non confermata → stop della VM; riavvio del broker/controller → stop delle VM pool rimaste e rimozione dei lease prima di servire nuove aperture. Nessun fallback automatico tra le modalità.
- **Ammissione**: costanti `SAFE_WORKING_SET_MIB=512`, `POOL_BASE_MIB=256`, `POOL_CELL_MIB=96`, `SAFE_START_PEAK_MIB=768`; su controller guest da 7.676 MiB entrano 10 Safe online con 3 VM pool (4+4+2) contro 8 con gateway dedicati.
- **Visibilità**: `oblivion status --json` aggiunge `gateway_mode` e `gateway_pool {cells, max_vms, active_vms, busy_cells}`; il manager (System → Gateway mode) mostra modalità e occupazione. Il parametro si imposta in `script/oblivion/live-controller.json` / `/etc/oblivion/controller.json` alla preparazione del controller; non esiste ancora un pulsante di cambio a runtime (limite noto rispetto alla proposta).

### Verifiche funzionali su Debian 16 GiB (build finale)

Build: sorgente `469fb9bf8419f9ee6451dcb3cee6646e7f04ed448f838571e9ddab1bfaab4d34`, versione `1.0.0~dev96.469fb9bf8419`; bundle Linux pooled `fd5ac98c...`, dedicato `f633ca9c...`; ISO pooled `4701a2c4...` (sha256 completo `4701a2c454d767bee56dc0d3b33b84fd26fb71f3a756f4cf64029852b4c08e37`), dedicata `87b90bc5...`.

Nota artefatti: l'ISO pooled `4701a2c4...` usata in questi test e nel bundle Windows contiene le aggiunte solo-QA (`pool-qa-agent.py`/`.service` e la regola di reverse-agent in `host-firewall.nft`) oltre ai file host finali; per il rilascio l'ISO va ricostruita pulita senza tali aggiunte (l'hash dell'inventario host `469fb9...` resta quello del sorgente di rilascio).

- 10 Safe online in pooled: tutte le richieste HTTPS a example.com = 200; exit IP Tor distinti tra le Safe; policy Strict/allow/deny e Offline verificate; chiusura pulita con stato pool 0/0 e nessuna VM pool residua.
- Riuso celle su più generazioni: socket e MAC rigenerati, verifica `info qtree` superata; nessuna collisione `Duplicate device ID` dopo il fix di attesa `DEVICE_DELETED`.
- Failure: SIGKILL della VM pool → stato 0, traffico 000, lease rimossi, riapertura funzionante; riavvio `oblivion-gateway-pool.service` → VM fermate, lease rimossi (fix startup), traffico 000, riapertura 25.5 s. Riavvio completo controller e morte di un worker/Tor di singola cella non sono stati iniettati dall'esterno: la logica è coperta dal codice e dai test di build, non da un test live dedicato.
- Dedicato: 8 Safe online, 9ª rifiutata con `insufficient_session_memory` in 2.4 s; tutte le 8 con HTTPS 200; chiusura pulita.

### Benchmark A/B Debian (controller guest 7.676 MiB, host 15.8 GiB, K=4)

Aperture sequenziali; `MemAvailable` e RSS QEMU misurati **dentro il controller**; dopo ogni apertura è stato atteso Tor pronto. I tempi includono il bootstrap Tor e l'apertura della Safe. I dati completi sono in `evidence/final2/bench-{pool,ded}-final2-*.json`.

| Safe online | Dedicato: MemAvailable (MiB) | Pool: MemAvailable (MiB) | Dedicato: gateway VM | Pool: VM pool attive | Pool: celle occupate | Dedicato: tempo apertura (s) | Pool: tempo apertura (s) |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 0 | 7291 | 7282 | 0 | 0 | 0 | — | — |
| 1 | 6624 | 6614 | 1 | 1 | 1 | 20.2 | 20.9 |
| 2 | 5997 | 6217 | 2 | 1 | 2 | 21.0 | 17.2 |
| 3 | 5364 | 5828 | 3 | 1 | 3 | 20.9 | 17.6 |
| 4 | 4740 | 5443 | 4 | 1 | 4 | 21.8 | 18.0 |
| 5 | 4130 | 4764 | 5 | 2 | 5 | 25.9 | 27.6 |
| 6 | 3510 | 4388 | 6 | 2 | 6 | 22.5 | 17.6 |
| 7 | 2882 | 4049 | 7 | 2 | 7 | 22.6 | 18.0 |
| 8 | 2258 | 3673 | 8 | 2 | 8 | 22.9 | 22.1 |
| 9 | rifiutata | 3047 | 8 | 3 | 9 | 2.4 (rifiuto) | 27.9 |
| 10 | non ammessa | 2680 | 8 | 3 | 10 | — | 26.2 |

- A 8 Safe online il pool lascia **1.415 MiB in più** di `MemAvailable` nel controller (3.673 vs 2.258 MiB) e usa 2 VM pool invece di 8 VM gateway.
- Somma RSS QEMU delle VM interne (Safe + gateway/pool): dedicato 5.491 MiB a 8 Safe; pool 3.883 MiB a 8 Safe (−1.608 MiB) e 4.981 MiB a 10 Safe. Il pool ammette quindi 10 Safe online con 2.680 MiB ancora disponibili, dove il dedicato rifiuta la 9ª.
- Dopo la chiusura di tutte le Safe: dedicato `MemAvailable` 7.292 MiB, 0 processi QEMU interni; pool 7.298 MiB, 0 processi, stato pool 0/0 e nessuna VM pool residua.
- Costo: in pooled il primo avvio di una VM pool e il bootstrap Tor della cella sono più lenti (fino a ~28 s); con celle già pronte i tempi sono simili al dedicato. Il footprint host esterno non è confrontabile alla pari in questi snapshot perché il controller dedicato era già stato usato a lungo (RSS QEMU host di base 6,2 GiB) mentre il pooled era appena riavviato (2,5 GiB); i numeri guest-side sopra sono quelli significativi per l'ammissione.


### Verifiche e benchmark su Windows 11 (HCS/Hyper-V)

Ambiente: Windows 11 build 26300, i7-13700K, 24 CPU logiche, 32 GiB RAM host, HCS/Hyper-V, controller guest Debian 13 con 4 core e `MemTotal` 11.966 MiB (HCS). Bundle Windows ricostruito dal sorgente `469fb9bf8419f9ee6451dcb3cee6646e7f04ed448f838571e9ddab1bfaab4d34` (`1.0.0~dev96.469fb9bf8419`, bundle id `16ab103167aa603a2815e13e24f2b1794c3d630b23cd88778045735106e4316f`, ISO `4701a2c4...` = stessa ISO pooled usata su Debian, con aggiunte QA). Build, installazione per utente standard in un profilo QA nuovo (SID `S-1-5-21-576898300-1311416994-2046868484-1022`), `init`, creazione di 10 Safe sintetiche da 512 MiB e avvio runtime: tutti riusciti. `oblivion status --json` riporta `gateway_mode: pooled` e `gateway_pool {cells:4,max_vms:4,active_vms,busy_cells}`; il manager/CLI vedono la modalità pooled.

**Risultato funzionale Windows (limite bloccante):** in questa immagine controller HCS il gateway non arriva mai a Tor pronto. Con una Safe aperta con `oblivion shell --safe sN --policy open-internet`, il processo resta in attesa di `gateway_not_ready` fino al timeout CLI di 240 s; `status` mostra `gateway_state: active`, `tor_progress: 5`, sessione ancora in modalità `documents` (`OFFLINE · NO NETWORK DEVICE`), 0 traffico unicast sull'adapter HNS del controller (solo broadcast, nessun neighbor IP .162), quindi nessuna promozione ad `agent`, nessun `curl` e nessun egress Tor verificabile. La causa esatta non è stata provata dall'interno del guest HCS (accesso console/exec non disponibile); l'evidenza punta al profilo di rete del controller HCS non applicato (NIC presente con traffico solo broadcast, IP statico assente). Su HCS, a differenza di QEMU/KVM Debian, non sono quindi verificati in questa sede: promozione sessione ad agente, Tor/SOCKS5, exit IP distinti e traffico esterno; resta un blocco da chiudere lato controller/HCS prima del rilascio Windows. La build precedente con ISO dev93 aveva raggiunto `TOR READY` su Windows, quindi va verificata una regressione tra quell'immagine e l'ISO ricostruita da dev95.

**Benchmark pool Windows (parziale, controllo pool e memoria):** apertura sequenziale di sessioni `shell --safe s1..s6 --policy open-internet` in attesa dell'evento di attesa gateway; per ogni passo `status --json` (memoria disponibile nel controller, stato pool, celle) e memoria libera host da `Win32_OperatingSystem.FreePhysicalMemory`. Dati in `evidence/final2-windows/bench-pool-win-{0..6,after-close}.json`; lo stato `status` di ogni passo riporta `tor_progress: 5`.

| Sessioni aperte | Controller MemAvailable (MiB) | Host libero (MiB) | VM pool attive | Celle occupate | Stato gateway |
|---:|---:|---:|---:|---:|---|
| 0 | 11546,1 | 13132,5 | 0 | 0 | inactive |
| 1 | 10878,6 | 13114,3 | 1 | 1 | active |
| 2 | 10677,7 | 13099,7 | 1 | 2 | active |
| 3 | 10389,6 | 13074,4 | 1 | 3 | active |
| 4 | 10101,7 | 13053,5 | 1 | 4 | active |
| 5 | 9565,3 | 13040,1 | 2 | 5 | active |
| 6 | 9233,9 | 13018,5 | 2 | 6 | active |
| dopo chiusura | 11549,8 | 13142,9 | 0 | 0 | inactive |

- Il pool crea automaticamente la seconda VM pool alla 5ª cella (`cells=4`, `max_vms=4`), esattamente come su Debian; la memoria del controller e dell'host viene restituita dopo `oblivion close` (stato 0/0, nessuna VM pool residua).
- Con 6 sessioni in attesa simultanea di Tor, la 7ª apertura può fallire con `controller_busy` e `oblivion status` può andare in timeout: ogni shell bloccata in `gateway_not_ready` ripete `StartAgent` ogni 500 ms e il broker Windows serializza le operazioni; il limite nasce dal polling infinito dovuto al Tor non pronto, non dalla capacità del pool (una rilevazione con 6 sessioni aperte ha riportato `active_vms: 2, busy_cells: 6, cells: 4, max_vms: 4`). Su Debian, con Tor che diventa pronto in 17–28 s, 10 sessioni concorrenti non mostrano questo comportamento.
- Non sono stati eseguiti su Windows i test funzionali di traffico/exit IP/failure injection del pool perché dipendono dal gateway online; la logica pool/ammissione è la stessa coperta su Debian e dai test di build.
- Cleanup Windows: alias temporaneo `10.0.2.2/32` e regola firewall QA rimossi, bridge QA terminato, cartella profilo errata rimossa, archivio bloccato con `oblivion lock`, runtime fermato con `oblivion runtime stop`, 0 processi `vmwp`/QA residui; restano solo l'account QA e la sua installazione per eventuale seguito. Su Debian: fermati bridge/HTTP QA e il runtime dedicato residuo, nessun processo QEMU/QA attivo.


---

## 10. Fix rete Windows e ISO pulita (20 dicembre 2026)

### Causa e correzione della rete Windows

L'ipotesi di profilo di rete non applicato riportata nella sezione precedente non era la causa. La diagnosi successiva ha mostrato che l'indirizzo gateway dell'adapter HNS sul host Windows (`172.18.237.161`) entrava nello stato Windows `Duplicate` perché la VM HCS veniva creata e collegava la NIC mentre il host stava ancora completando la Duplicate Address Detection (DAD) del gateway. Il traffico ARP del guest durante quella finestra faceva marcare l'indirizzo come duplicato a Windows (evento 4199, conflitto con il MAC del guest `02-36-02-19-2E-DA`); il gateway restava in `Tor 5%` / `gateway_not_ready` anche se HNS e HCS erano attivi.

Correzione in `packages/oblivion-native-windows/src/network.rs` e `runtime.rs`:
- dopo la creazione del network HCN e prima di `config.hcs(...)` (creazione della VM guest), `Lease::wait_until_ready` interroga `GetUnicastIpAddressTable(AF_INET, ...)` e attende che tutti gli indirizzi noti per il gateway siano `IpDadStatePreferred`;
- se compare `IpDadStateDuplicate` fallisce chiuso con `hcn_gateway_address_conflict`; se la DAD non finisce entro 10 secondi fallisce con `hcn_gateway_address_not_ready`; il lifetime check viene ripetuto a ogni giro;
- aggiunto il test unitario `revoked_lifetime_never_enters_an_hcn_or_route_call`; `cargo test --locked --offline --manifest-path packages\oblivion-native-windows\Cargo.toml` su Windows: PASS (165 lib + 11 native + test binari, 0 failures).

### ISO pulita ricostruita

Sorgente: HEAD `e259753ce4` più la correzione Windows sopra e `packages/oblivion-tools/dist/server.mjs` generato. Inventario `host-sources.sha256` = **`c844c0d89fca8a8f324aec53d3ec60dd3ebcfbd877d7a7dfeda6d70154cd12eb`** (contiene `network.rs` `78cc45bb...` e `runtime.rs` `643d76fc...`). Artefatti ricostruiti da sorgente pulita su Debian: `oblivion-control`, `oblivion-storage`, `oblivion-copy`, `oblivion-onion-file`, `oblivion-gateway-control`, `oblivion-egress`, `oblivion-rotation`, `oblivion-tools`, `oblivion-web`, `oblivion-onion-gateway`; aggiornati anche manager e asset (UI pool presente), file host/systemd/config (`controller.json` con `gateway_mode: dedicated` predefinito e blocco `gateway_pool {cells:4,memory_mib:1024,cpus:2,max_vms:4}`, `host-firewall.nft` senza regola 4444), payload guest e history, OpenCode 2.6.0 (lock `e8364701...`, `build-evidence.json` aggiornato), script grow/unità `oblivion-grow@.service` e regola udev 78, rootfs annidati. Verifica: nessun file `pool-qa-agent`/`qa-diag`, nessuna regola 4444, `unsquashfs -cat` della configurazione pulita.

- ISO pulita: **`oblivion-clean-20261220-amd64.iso`**, 1.678.770.176 byte, SHA-256 **`ddbdd09949902fcef26e69ca110970dd4dee11e7ef2f33d3555d46fd27fa1f6f`**.
- Evidence: `host-sources.sha256` file SHA-256 `c844c0d8...`, `gateway-sources.sha256` file `68887aec...`, `iso-sources.sha256` file `6dcd745d...`, `runtime.sha256` file `ef7b7d7f...`, `client-evidence.json` file `aaa431fe...`; SHA-256 rootfs/binari principali in `runtime.sha256` (control `34ee8cbd...`, storage `e804bfed...`, copy `5cc7b377...`, manager `460db507...`, session `fa29b895...`, gateway `e3a31740...`, onion-gateway `74cdb1ee...`, onion-file `7ccd43dc...`, import `bb6969e6...`, export `6095e251...`).
- La ISO pulita è inclusa nel bundle Windows pulito: versione **`1.0.0~dev98.c844c0d89fca`**, bundle id **`45ef9dfd7846468bfae6b0ef3616166066422f5e1049ec02c6d8b970badf6432`**, 39 file, manifest SHA-256 `29323fb58428d201e6e9e980298f125c0fa8c0a5c083f7694d4637abf065480c`. Build nativa Windows eseguita come utente standard: PASS (39 file verificati, hash ISO e versione corrispondenti).

### Test Windows con ISO pulita

Installazione QA aggiornata in loco dal bundle di diagnostica precedente al bundle pulito tramite `runtime update` elevato una tantum (`phase=updating` → `phase=ready`, bundle `45ef9dfd...`, ISO `ddbdd099...`, runtime `c86d96d7829590b4797b573602192eda`); account QA poi rimosso da Administrators e task temporaneo eliminato. Il runtime pulito è stato avviato da fermo in più cicli freddi con Safe `s1` e `curl https://check.torproject.org/api/ip`:

| Avvio pulito | Ready (s) | IsTor | Exit IP |
|---:|---:|---|---|
| 1 (shellcmd) | 21,11 | true | 192.42.116.99 |
| 2 | 21,56 | true | 89.58.26.216 |
| 3 | 25,67 | true | 109.70.100.14 |
| 4 | 25,88 | true | 192.42.116.114 |
| 5 | 21,38 | true | 192.42.116.106 |
| 6 | 21,38 | true | 192.42.116.53 |
| 7 | 21,24 | true | 89.58.26.216 |

- Durante una sessione attiva `status --json` riporta `gateway_mode: dedicated`, `gateway_state: active`, `gateway_vm_state: active`, `network_status.label: TOR READY`, `tor_progress: 100`, sessione `s1` in modalità `agent`; l'adapter host HNS è `vEthernet (Oblivion.c86d96d7829590b4797b573602192eda.a6aa82d76bd74a03255eb62e6ac631d9.network)` con IP `172.18.237.161`.
- Un test intermedio con driver ConPTY ha inviato il comando prima che il prompt della shell fosse pronto (timeout del comando, non della rete); corretto il driver attendendo il prompt `oblivion@oblivion-safe`, i successivi 6 cicli sono passati 6/6. Il problema `Duplicate` non si è più ripresentato in nessuno degli avvii.
- Stato finale QA Windows: account standard (non admin), staging `qa-clean-files` e task di update rimossi, runtime fermo; processo broker `oblivion-vm.exe` del bundle pulito presente come servizio. Server HTTP temporanei Debian (8081/8082) fermati. Evidenze locali in `evidence/clean-20261220/` e `evidence/clean-windows-*`.

### Benchmark Windows con ISO pulita (modalità dedicata predefinita)

Ambiente: stesso Windows 11 del QA (i7-13700K, 4 core visibili al controller, 32 GiB RAM host), bundle pulito `45ef9dfd...` con ISO pulita `ddbdd099...`, runtime `c86d96d7...`, `gateway_mode: dedicated` predefinito (nessuna modifica QA all'ISO). Prova in background con il driver ConPTY: runtime attivo e bloccato a 0 Safe, poi aperture sequenziali di `s1..s10` (Safe sintetiche 512 MiB) con `oblivion shell --safe sN --policy open-internet`, in attesa del prompt shell e dell'evento `QA_DONE` dopo `curl -s --max-time 30 https://check.torproject.org/api/ip`. Per ogni passo: `oblivion status --json` (memoria disponibile dentro il controller, stato gateway/Tor, sessioni) e `Win32_OperatingSystem.FreePhysicalMemory` più working set dei processi `vmwp`/`oblivion-vm` sul host. Evidenze grezze in `evidence/clean-20261220/windows-bench/` (`bench-clean-summary.json`, `bench-clean-{0..10,after-close,after-stop}.json`, log driver per Safe).

| Safe online | Tempo shell pronta (s) | Tempo comando (s) | Controller MemAvailable (MiB) | Host libero (MiB) | Gateway | Tor | Exit IP | IsTor |
|---:|---:|---:|---:|---:|---|---|---|---|
| 0 | — | — | 11587,7 | 13552,0 | inactive | NOT STARTED | — | — |
| 1 | 16,63 | 17,26 | 10934,4 | 13531,3 | active/active | TOR READY 100 | 192.42.116.96 | true |
| 2 | 32,37 | 33,48 | 10301,2 | 13503,7 | active/active | TOR READY 100 | 147.90.234.214 | true |
| 3 | 44,21 | 44,84 | 9654,3 | 13512,9 | active/active | TOR READY 100 | 192.42.116.106 | true |
| 4 | 23,88 | 24,51 | 9037,4 | 13479,5 | active/active | TOR READY 100 | 192.42.116.13 | true |
| 5 | 19,63 | 20,26 | 8384,2 | 13465,1 | active/active | TOR READY 100 | 185.220.101.99 | true |
| 6 | 24,23 | 24,86 | 7744,9 | 13437,9 | active/active | TOR READY 100 | 45.66.35.31 | true |
| 7 | 31,67 | 32,14 | 7146,2 | 13397,1 | active/active | TOR READY 100 | 45.9.168.93 | true |
| 8 | 24,34 | 25,14 | 6523,8 | 13381,4 | active/active | TOR READY 100 | 185.220.101.163 | true |
| 9 | 24,32 | 24,96 | 5857,1 | 13349,4 | active/active | TOR READY 100 | 171.25.193.132 | true |
| 10 | 31,74 | 32,52 | 5256,1 | 13333,7 | active/active | TOR READY 100 | 192.42.116.104 | true |
| dopo chiusura | — | — | 11582,8 | 13547,5 | inactive | NOT STARTED | — | — |
| dopo `runtime stop` | — | — | — | 25967,7 | — | — | — | — |

- **10/10 Safe ammesse e funzionanti** sulla ISO pulita in modalità dedicata; nessun rifiuto di ammissione, nessun errore di rete. Tempo shell pronta: min 16,63 s, media 27,30 s, max 44,21 s; comando completato dopo ulteriori 0,5–1,2 s (media 28,00 s totali dal lancio del driver). La 3ª apertura (44,21 s) è stata la più lenta per bootstrap Tor; la prima apertura include lo sblocco archivio (2,69 s dall'avvio driver), le successive riusano l'archivio sbloccato.
- **Tor e isolamento egress:** tutte le 10 sessioni riportano `TOR READY`, `tor_progress: 100`, `IsTor: true` e **10 exit IP distinti** (nessuna collisione); `direct_blocked: true` e `host_link: CONNECTED` nello stato di rete a 10 Safe online.
- **Memoria:** il `MemAvailable` del controller scende di circa 600–667 MiB per Safe (media ~633 MiB), da 11.587,7 a 5.256,1 MiB a 10 Safe online, con 5.256 MiB ancora disponibili; il conteggio dell'host resta stabile (~13,3–13,5 GiB liberi) mentre il runtime è attivo, poi risale a ~25,97 GiB dopo `runtime stop` (chiusura del controller VM).
- **Chiusura e pulizia:** chiusura di tutte le Safe → 0 sessioni aperte, `gateway_state/gateway_vm_state: inactive`, `MemAvailable` 11.582,8 MiB (baseline 11.587,7 MiB, differenza nel rumore di misura), nessuna VM gateway residua; `runtime stop` in 0,46 s e runtime `stopped`. File `stop-*` rimossi, account QA ancora standard (non in Administrators), nessun task di update pulito residuo. Restano i broker `oblivion-vm.exe` di sistema dei profili già installati (comportamento preesistente).
- **Limiti di questa prova:** è stata misurata la modalità **dedicata** predefinita della ISO pulita (non la modalità pooled, non presente di default nella ISO pulita); non sono stati eseguiti test di failure injection né su macOS in questa prova. Il benchmark non modifica l'ISO pulita né contiene aggiunte QA all'immagine.

### Limite di verifica rimasto

La ISO pulita è stata verificata strutturalmente (hash, contenuto, assenza aggiunte QA) e funzionalmente su Windows (controller guest e gateway Linux della ISO pulita, rete/Tor/shell reali, benchmark dedicato 10 Safe sopra). I benchmark Debian della sezione 9 restano misurati sulla ISO QA precedente instrumentata, non sulla ISO pulita: la ISO pulita non contiene l'agente QA di test e non è stata riavviata nel banco QEMU Debian. Non è stato eseguito un nuovo benchmark pooled sulla ISO pulita né su macOS in questa modifica.
