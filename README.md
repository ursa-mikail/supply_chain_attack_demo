# 🛡 Breach & Supply-Chain Attack: Education Demo

An **interactive, canned simulation** that teaches two real-world attack patterns, with a **tracked, tamper-evident audit trail**:

| | Scenario | Core lesson |
|---|---|---|
| **A** | Breach of core infrastructure through a *traditional software vulnerability* | Old exposed software + injection flaw + over-privileged secrets = full breach |
| **B** | *Software supply-chain attack*: compromised automation accounts and trusted CI/CD workflows used to steal release credentials | Your own trusted pipeline can be turned into the attacker's tool |

> ⚠️ **This is a simulation.** All data is scripted. No real exploit runs, nothing scans or attacks anything, and there are no real secrets.
> Every "malicious code" snippet is **defanged**: inert placeholder text (`<<DEFANGED: …>>`, fake tokens, `attacker.invalid` host) shown in red so you can *recognize* the pattern, with the matching weakness (amber) and fix (green).

**Stack:** React (Vite) · Go (net/http) · PostgreSQL · Docker Compose

---

## Quick start (3 steps)

**Prerequisite:** [Docker Desktop](https://www.docker.com/products/docker-desktop/) (or Docker Engine + Compose v2) running. Nothing else to install.

```text
1.  unzip supplychain-demo.zip  &&  cd supplychain-demo
2.  ./up                  (Windows: up.bat)
3.  open  http://localhost:8484
```

| One word | What it does |
|---|---|
| `./up`    | Build and start everything, then prints the URL |
| `./down`  | Stop (audit data is kept) |
| `./clean` | Stop and delete containers, database volume and images |

(If `./up` says permission denied: `sh up`.)

| Service | URL |
|---|---|
| **Web UI (open this)** | **http://localhost:8484** |
| API | http://localhost:8485/api/health |
| Postgres | internal only (user/db/password: `demo`) |

First start takes 1 to 3 minutes while images build.

---

## Step-by-step walkthrough

### Step 1: Open the UI
Go to http://localhost:8484. A green pill in the header says **API + Postgres connected**. A guide card explains the flow.

### Step 2: Pick scenario A or B
Click a card. A new *run* is created in Postgres and the **attack chain** appears (red = attacker steps, green = defender steps).

### Step 3: Walk the chain with **Next step →**
Each step shows:

| Panel | Meaning |
|---|---|
| Plain-English explanation + MITRE ATT&CK tag | What the attacker does and why it works |
| 🟥 **Malicious code (defanged)** | The attack payload pattern, highlighted lines in red, inert |
| 🟨 **Weakness** | The mistake that made it possible |
| 🟩 **Fix** | Hardened version |
| 🔎 Signals / 🛡 Defenses | What defenders could have seen and how to stop it |
| 📝 Logged to audit trail | The simulated log line just written to Postgres |

The last step shows **Key lessons**.

### Step 4: Inspect the audit trail
Open the **2 · Audit trail** tab. You'll see every event: simulated system logs (`SIM`) and your own demo actions (`CONTROL`), each with severity, a SHA-256 hash and the previous row's hash.

### Step 5: Verify, tamper, verify again
1. Click **✔ Verify chain** → ✅ "Chain intact".
2. Click **☠ Simulate intruder tampering**: the backend edits a high-severity row *directly in Postgres* (like an intruder erasing evidence).
3. Click **Verify chain** again → 🚨 **Tampering detected** at that event, and all later rows are flagged.
4. **Reset demo data** to start fresh.

### Step 6: Shut down
`./down` (keep data) or `./clean` (wipe all).

---

## Diagrams

### System architecture
```mermaid
flowchart LR
    U[Browser<br/>localhost:8484] -->|HTTP| N[web: nginx + React build]
    N -->|/api/* proxy| G[api: Go :8081<br/>exposed as localhost:8485]
    G -->|SQL| P[(PostgreSQL<br/>runs, audit_events)]
    G -. embeds .-> S[scenarios.json<br/>canned steps + defanged code]
```

### Scenario A: traditional vulnerability → core infrastructure breach
```mermaid
flowchart LR
    A1[1 Recon<br/>find exposed old portal] --> A2[2 Exploit<br/>injection flaw<br/>MALCODE: defanged input]
    A2 --> A3[3 Foothold<br/>plaintext secrets read]
    A3 --> A4[4 Escalate<br/>stolen key, flat network]
    A4 --> A5[5 Core access<br/>rogue admin planted]
    A5 --> A6[6 Exfiltrate<br/>bulk data egress]
    A6 --> A7[7 Detect<br/>SIEM correlation]
    A7 --> A8[8 Respond<br/>contain + fix root cause]
    style A2 fill:#5a1f28,stroke:#ff5d6c
    style A5 fill:#5a1f28,stroke:#ff5d6c
    style A6 fill:#5a1f28,stroke:#ff5d6c
    style A7 fill:#124230,stroke:#4cd98f
    style A8 fill:#124230,stroke:#4cd98f
```

### Scenario B: CI/CD supply-chain attack
```mermaid
sequenceDiagram
    autonumber
    participant ATK as Attacker
    participant GIT as Repo (release-bot trusted)
    participant CI as Trusted CI/CD pipeline
    participant REG as Package registry
    participant DOWN as Downstream users
    ATK->>GIT: Use leaked release-bot token
    ATK->>GIT: Push edit to release.yml (bypasses review)
    Note over GIT,CI: MALCODE (defanged): extra "innocent" workflow step
    GIT->>CI: Trigger trusted release run
    CI->>CI: Step reads RELEASE_TOKEN + SIGNING_KEY
    CI-->>ATK: Secrets sent out (defanged)
    ATK->>REG: Publish trojanized 4.2.1 using stolen token
    REG->>DOWN: Auto-upgrade pulls poisoned version
    Note over GIT,REG: Audit trail correlates all 5 signals in order
```

### Tamper-evident audit chain
```mermaid
flowchart LR
    E0[GENESIS] --> E1["#1<br/>hash1 = SHA256(content1 + GENESIS)"]
    E1 --> E2["#2<br/>hash2 = SHA256(content2 + hash1)"]
    E2 --> E3["#3<br/>hash3 = SHA256(content3 + hash2)"]
    E3 -.-> X["Edit #2 → hash2 changes → #3's link no longer matches<br/>→ Verify chain flags it"]
```

---

## Project layout
```text
supplychain-demo/
├── up / down / clean          one-word launchers (+ .bat for Windows)
├── docker-compose.yml         db + api + web
├── README.md
├── backend/                   Go API
│   ├── main.go                handlers + hash-chained audit log
│   ├── scenarios.json         ★ the canned scenarios and defanged code
│   ├── go.mod
│   └── Dockerfile
└── frontend/                  React (Vite) UI
    ├── src/App.jsx
    ├── src/styles.css
    ├── nginx.conf
    └── Dockerfile
```

## API reference

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/health` | API + DB health |
| GET | `/api/scenarios`, `/api/scenarios/{id}` | List / full scenario |
| POST | `/api/runs` `{scenario}` | Start a run (writes audit events) |
| POST | `/api/runs/{id}/goto` `{step}` | Move to a step (writes audit event) |
| GET | `/api/audit[?run=ID]` | Audit events |
| GET | `/api/audit/verify` | Recompute the hash chain |
| POST | `/api/audit/tamper` | Demo-only: edit one row directly in the DB |
| POST | `/api/reset` | Clear demo data |

Try it: `curl http://localhost:8485/api/audit/verify`

## Customize
Edit `backend/scenarios.json` (steps, text, defanged snippets, log lines), then `./up` to rebuild. Keep snippets inert; the red highlighting triggers on lines containing `DEFANGED`, `<<`, or a leading `+` diff marker.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `Docker is not installed or not running` | Start Docker Desktop, rerun `./up` |
| Port 8484/8485 already in use | Change the left-hand port numbers in `docker-compose.yml` |
| Weird state / want a fresh build | `./clean` then `./up` |
| See logs | `docker compose logs -f api` |
| UI says "API unreachable" | Wait ~10 s after `./up`, or check `docker compose ps` |

## Safety notes
- Educational use only; contains no working exploit code, payloads, or real credentials.
- Fictional organization `examplecorp`; IPs are from RFC 5737 documentation ranges; the attacker host uses the reserved `.invalid` TLD.
- The "tamper" endpoint only edits this demo's own table.
