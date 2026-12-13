// Education demo backend. EVERYTHING here is a scripted simulation.
// No real exploit, vulnerability, or credential is involved.
package main

import (
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"time"

	_ "github.com/lib/pq"
)

//go:embed scenarios.json
var scenarioJSON []byte

const genesis = "GENESIS"

// ---------- scenario model ----------

type Code struct {
	Title string `json:"title"`
	Lang  string `json:"lang"`
	Code  string `json:"code"`
	Note  string `json:"note,omitempty"`
}
type LogLine struct {
	Actor    string `json:"actor"`
	Action   string `json:"action"`
	Severity string `json:"severity"`
	Detail   string `json:"detail"`
}
type Step struct {
	Phase    string   `json:"phase"`
	Side     string   `json:"side"`
	Title    string   `json:"title"`
	Actor    string   `json:"actor"`
	Mitre    string   `json:"mitre,omitempty"`
	What     string   `json:"what"`
	Malcode  *Code    `json:"malcode,omitempty"`
	Weakness *Code    `json:"weakness,omitempty"`
	Fix      *Code    `json:"fix,omitempty"`
	Signals  []string `json:"signals"`
	Defense  []string `json:"defense"`
	Log      LogLine  `json:"log"`
}
type Scenario struct {
	ID      string   `json:"id"`
	Title   string   `json:"title"`
	Summary string   `json:"summary"`
	Lessons []string `json:"lessons"`
	Steps   []Step   `json:"steps"`
}

var scenarios = map[string]Scenario{}
var scenarioOrder []string

// ---------- db ----------

var db *sql.DB

const schema = `
CREATE TABLE IF NOT EXISTS runs (
  id           SERIAL PRIMARY KEY,
  scenario     TEXT NOT NULL,
  current_step INT  NOT NULL DEFAULT 0,
  max_step     INT  NOT NULL DEFAULT 0,
  status       TEXT NOT NULL DEFAULT 'running',
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS audit_events (
  seq       BIGINT PRIMARY KEY,
  run_id    INT NOT NULL,
  ts        TIMESTAMPTZ NOT NULL,
  kind      TEXT NOT NULL,
  actor     TEXT NOT NULL,
  action    TEXT NOT NULL,
  severity  TEXT NOT NULL,
  step      INT NOT NULL,
  detail    TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  hash      TEXT NOT NULL
);`

func connect() {
	url := os.Getenv("DATABASE_URL")
	for i := 0; i < 60; i++ {
		d, err := sql.Open("postgres", url)
		if err == nil {
			if err = d.Ping(); err == nil {
				db = d
				return
			}
		}
		log.Printf("waiting for postgres... (%v)", err)
		time.Sleep(time.Second)
	}
	log.Fatal("postgres not reachable")
}

// ---------- tamper-evident audit log (hash chain) ----------

type Event struct {
	Seq      int64     `json:"seq"`
	RunID    int       `json:"run_id"`
	TS       time.Time `json:"ts"`
	Kind     string    `json:"kind"` // SIM = simulated system log, CONTROL = trainee/demo action
	Actor    string    `json:"actor"`
	Action   string    `json:"action"`
	Severity string    `json:"severity"`
	Step     int       `json:"step"`
	Detail   string    `json:"detail"`
	PrevHash string    `json:"prev_hash"`
	Hash     string    `json:"hash"`
}

func hashEvent(seq int64, runID int, ts time.Time, kind, actor, action, sev string, step int, detail, prev string) string {
	s := fmt.Sprintf("%d|%d|%s|%s|%s|%s|%s|%d|%s|%s",
		seq, runID, ts.UTC().Format(time.RFC3339Nano), kind, actor, action, sev, step, detail, prev)
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func appendAudit(tx *sql.Tx, runID int, kind, actor, action, sev string, step int, detail string) error {
	if _, err := tx.Exec("SELECT pg_advisory_xact_lock(4242)"); err != nil {
		return err
	}
	var seq int64
	var prev string
	err := tx.QueryRow("SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1").Scan(&seq, &prev)
	if err == sql.ErrNoRows {
		seq, prev = 0, genesis
	} else if err != nil {
		return err
	}
	seq++
	ts := time.Now().UTC().Truncate(time.Microsecond)
	h := hashEvent(seq, runID, ts, kind, actor, action, sev, step, detail, prev)
	_, err = tx.Exec(`INSERT INTO audit_events
	  (seq,run_id,ts,kind,actor,action,severity,step,detail,prev_hash,hash)
	  VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
		seq, runID, ts, kind, actor, action, sev, step, detail, prev, h)
	return err
}

func readEvents(query string, args ...any) ([]Event, error) {
	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Event{}
	for rows.Next() {
		var e Event
		if err := rows.Scan(&e.Seq, &e.RunID, &e.TS, &e.Kind, &e.Actor, &e.Action,
			&e.Severity, &e.Step, &e.Detail, &e.PrevHash, &e.Hash); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

const evCols = "seq,run_id,ts,kind,actor,action,severity,step,detail,prev_hash,hash"

// ---------- helpers ----------

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
func fail(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

type Run struct {
	ID          int       `json:"id"`
	Scenario    string    `json:"scenario"`
	CurrentStep int       `json:"current_step"`
	MaxStep     int       `json:"max_step"`
	Status      string    `json:"status"`
	CreatedAt   time.Time `json:"created_at"`
}

const runCols = "id,scenario,current_step,max_step,status,created_at"

func scanRun(s interface{ Scan(...any) error }) (Run, error) {
	var r Run
	err := s.Scan(&r.ID, &r.Scenario, &r.CurrentStep, &r.MaxStep, &r.Status, &r.CreatedAt)
	return r, err
}

func emitSim(tx *sql.Tx, runID, idx int, st Step) error {
	return appendAudit(tx, runID, "SIM", st.Log.Actor, st.Log.Action, st.Log.Severity, idx, st.Log.Detail)
}

// ---------- handlers ----------

func handleScenarios(w http.ResponseWriter, r *http.Request) {
	type sum struct {
		ID      string `json:"id"`
		Title   string `json:"title"`
		Summary string `json:"summary"`
		Steps   int    `json:"steps"`
	}
	out := []sum{}
	for _, id := range scenarioOrder {
		s := scenarios[id]
		out = append(out, sum{s.ID, s.Title, s.Summary, len(s.Steps)})
	}
	writeJSON(w, 200, out)
}

func handleScenario(w http.ResponseWriter, r *http.Request) {
	s, ok := scenarios[r.PathValue("id")]
	if !ok {
		fail(w, 404, "unknown scenario")
		return
	}
	writeJSON(w, 200, s)
}

func handleCreateRun(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Scenario string `json:"scenario"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	sc, ok := scenarios[body.Scenario]
	if !ok {
		fail(w, 400, "unknown scenario")
		return
	}
	tx, err := db.Begin()
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	defer tx.Rollback()
	run, err := scanRun(tx.QueryRow(
		`INSERT INTO runs(scenario) VALUES($1) RETURNING `+runCols, sc.ID))
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	if err = appendAudit(tx, run.ID, "CONTROL", "trainee", "RUN_STARTED", "info", 0,
		"Started scenario: "+sc.Title); err == nil {
		err = emitSim(tx, run.ID, 0, sc.Steps[0])
	}
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	if err = tx.Commit(); err != nil {
		fail(w, 500, err.Error())
		return
	}
	writeJSON(w, 201, run)
}

func handleGetRun(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.Atoi(r.PathValue("id"))
	run, err := scanRun(db.QueryRow(`SELECT `+runCols+` FROM runs WHERE id=$1`, id))
	if err != nil {
		fail(w, 404, "run not found")
		return
	}
	writeJSON(w, 200, run)
}

func handleGoto(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.Atoi(r.PathValue("id"))
	var body struct {
		Step int `json:"step"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)

	tx, err := db.Begin()
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	defer tx.Rollback()
	run, err := scanRun(tx.QueryRow(`SELECT `+runCols+` FROM runs WHERE id=$1 FOR UPDATE`, id))
	if err != nil {
		fail(w, 404, "run not found")
		return
	}
	sc := scenarios[run.Scenario]
	if body.Step < 0 || body.Step >= len(sc.Steps) {
		fail(w, 400, "step out of range")
		return
	}
	if body.Step > run.MaxStep {
		for s := run.MaxStep + 1; s <= body.Step; s++ {
			if err = emitSim(tx, run.ID, s, sc.Steps[s]); err != nil {
				fail(w, 500, err.Error())
				return
			}
		}
		run.MaxStep = body.Step
	} else {
		err = appendAudit(tx, run.ID, "CONTROL", "trainee", "REVISIT_STEP", "info", body.Step,
			fmt.Sprintf("Revisited step %d: %s", body.Step+1, sc.Steps[body.Step].Title))
		if err != nil {
			fail(w, 500, err.Error())
			return
		}
	}
	run.CurrentStep = body.Step
	run.Status = "running"
	if run.MaxStep == len(sc.Steps)-1 {
		run.Status = "completed"
	}
	if _, err = tx.Exec(`UPDATE runs SET current_step=$1,max_step=$2,status=$3 WHERE id=$4`,
		run.CurrentStep, run.MaxStep, run.Status, run.ID); err != nil {
		fail(w, 500, err.Error())
		return
	}
	if err = tx.Commit(); err != nil {
		fail(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, run)
}

func handleAudit(w http.ResponseWriter, r *http.Request) {
	var ev []Event
	var err error
	if rid := r.URL.Query().Get("run"); rid != "" {
		n, _ := strconv.Atoi(rid)
		ev, err = readEvents(`SELECT `+evCols+` FROM audit_events WHERE run_id=$1 OR run_id=0 ORDER BY seq`, n)
	} else {
		ev, err = readEvents(`SELECT ` + evCols + ` FROM audit_events ORDER BY seq`)
	}
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, ev)
}

func handleVerify(w http.ResponseWriter, r *http.Request) {
	ev, err := readEvents(`SELECT ` + evCols + ` FROM audit_events ORDER BY seq`)
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	prev := genesis
	for i, e := range ev {
		if e.PrevHash != prev {
			writeJSON(w, 200, map[string]any{"ok": false, "checked": i, "total": len(ev),
				"broken_seq": e.Seq, "reason": "chain link broken: an earlier event was removed or reordered"})
			return
		}
		h := hashEvent(e.Seq, e.RunID, e.TS, e.Kind, e.Actor, e.Action, e.Severity, e.Step, e.Detail, e.PrevHash)
		if h != e.Hash {
			writeJSON(w, 200, map[string]any{"ok": false, "checked": i, "total": len(ev),
				"broken_seq": e.Seq, "reason": "content of this event was modified after it was recorded"})
			return
		}
		prev = e.Hash
	}
	writeJSON(w, 200, map[string]any{"ok": true, "checked": len(ev), "total": len(ev)})
}

// Demo-only: simulates an intruder covering their tracks by editing a log row directly in the DB.
func handleTamper(w http.ResponseWriter, r *http.Request) {
	var seq int64
	err := db.QueryRow(`SELECT seq FROM audit_events
	   WHERE kind='SIM' AND severity IN ('high','critical') ORDER BY seq LIMIT 1`).Scan(&seq)
	if err == sql.ErrNoRows {
		err = db.QueryRow(`SELECT seq FROM audit_events ORDER BY seq LIMIT 1`).Scan(&seq)
	}
	if err != nil {
		fail(w, 409, "no audit events yet: start a scenario first")
		return
	}
	if _, err = db.Exec(`UPDATE audit_events SET detail='[REDACTED by intruder to hide evidence]' WHERE seq=$1`, seq); err != nil {
		fail(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"tampered_seq": seq})
}

func handleReset(w http.ResponseWriter, r *http.Request) {
	tx, err := db.Begin()
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`TRUNCATE runs, audit_events RESTART IDENTITY`); err != nil {
		fail(w, 500, err.Error())
		return
	}
	if err = appendAudit(tx, 0, "CONTROL", "trainee", "DEMO_RESET", "info", 0, "All demo data cleared"); err != nil {
		fail(w, 500, err.Error())
		return
	}
	if err = tx.Commit(); err != nil {
		fail(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func handleHealth(w http.ResponseWriter, r *http.Request) {
	if err := db.Ping(); err != nil {
		fail(w, 503, "db down")
		return
	}
	writeJSON(w, 200, map[string]string{"status": "ok", "mode": "SIMULATION"})
}

func cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		w.Header().Set("Access-Control-Allow-Methods", "GET,POST,OPTIONS")
		if r.Method == http.MethodOptions {
			w.WriteHeader(204)
			return
		}
		log.Printf("%s %s", r.Method, r.URL.Path)
		next.ServeHTTP(w, r)
	})
}

func main() {
	var list []Scenario
	if err := json.Unmarshal(scenarioJSON, &list); err != nil {
		log.Fatal(err)
	}
	for _, s := range list {
		scenarios[s.ID] = s
		scenarioOrder = append(scenarioOrder, s.ID)
	}
	connect()
	if _, err := db.Exec(schema); err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", handleHealth)
	mux.HandleFunc("GET /api/scenarios", handleScenarios)
	mux.HandleFunc("GET /api/scenarios/{id}", handleScenario)
	mux.HandleFunc("POST /api/runs", handleCreateRun)
	mux.HandleFunc("GET /api/runs/{id}", handleGetRun)
	mux.HandleFunc("POST /api/runs/{id}/goto", handleGoto)
	mux.HandleFunc("GET /api/audit", handleAudit)
	mux.HandleFunc("GET /api/audit/verify", handleVerify)
	mux.HandleFunc("POST /api/audit/tamper", handleTamper)
	mux.HandleFunc("POST /api/reset", handleReset)

	log.Println("education demo API (SIMULATION ONLY) listening on :8081")
	log.Fatal(http.ListenAndServe(":8081", cors(mux)))
}
