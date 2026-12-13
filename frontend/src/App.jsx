import { useEffect, useState, useCallback } from 'react'

async function api(path, opts = {}) {
  const r = await fetch('/api' + path, {
    headers: { 'Content-Type': 'application/json' },
    ...opts,
    body: opts.body ? JSON.stringify(opts.body) : undefined,
  })
  const data = await r.json().catch(() => ({}))
  if (!r.ok) throw new Error(data.error || r.statusText)
  return data
}

/* ---------- small components ---------- */

function CodeBlock({ kind, c }) {
  if (!c) return null
  const label = {
    mal: '⚠ MALICIOUS CODE (DEFANGED: inert, for teaching only)',
    weak: '△ WEAKNESS THAT MADE IT POSSIBLE',
    fix: '✓ THE FIX / HARDENED VERSION',
  }[kind]
  return (
    <div className={`code ${kind}`}>
      <div className="ch"><span>{label}</span><span>{c.lang}</span></div>
      <div style={{ padding: '6px 12px 0', fontSize: 12, opacity: 0.85 }}>{c.title}</div>
      <pre>
        {c.code.split('\n').map((line, i) => (
          <div key={i} className={'ln' + (kind === 'mal' && /DEFANGED|<<|^\+/.test(line) ? ' hl' : '')}>
            {line || ' '}
          </div>
        ))}
      </pre>
      {c.note && <div className="note">{c.note}</div>}
    </div>
  )
}

function Guide({ onHide }) {
  return (
    <div className="card guide">
      <div className="guide-head">
        <h2>👋 How to use this demo (30 seconds)</h2>
        <button onClick={onHide}>Hide</button>
      </div>
      <ol>
        <li><b>Pick a scenario</b> below (A: classic vulnerability, B: CI/CD supply chain).</li>
        <li><b>Click “Next step”</b>. Each step shows what the attacker does, the <span style={{ color: 'var(--red)' }}>malicious code (defanged)</span>, the weakness, the signals defenders could see, and the fix.</li>
        <li>Every step writes a log line to Postgres. Open the <b>“Audit trail”</b> tab to see them, then press <b>Verify chain</b>.</li>
        <li>Try <b>“Simulate intruder tampering”</b> in the audit tab, then verify again to see tampering detected.</li>
      </ol>
      <p className="muted" style={{ margin: '8px 0 0' }}>Everything here is a canned simulation. No real exploit runs, no real secrets exist.</p>
    </div>
  )
}

function Chain({ scenario, run, onGo }) {
  return (
    <div className="chain">
      {scenario.steps.map((s, i) => (
        <span key={i} style={{ display: 'contents' }}>
          <span
            className={`node ${s.side} ${i <= run.max_step ? 'seen' : ''} ${i === run.current_step ? 'current' : ''}`}
            onClick={() => onGo(i)}
            title={s.title}
          >
            {i + 1}. {s.phase}
          </span>
          {i < scenario.steps.length - 1 && <span className="arrow">→</span>}
        </span>
      ))}
    </div>
  )
}

/* ---------- demo tab ---------- */

function Demo({ run, setRun, scenarios, scenario, setScenario, onEvent }) {
  const [err, setErr] = useState('')

  const start = async (id) => {
    try {
      setErr('')
      const sc = await api('/scenarios/' + id)
      const r = await api('/runs', { method: 'POST', body: { scenario: id } })
      setScenario(sc); setRun(r); onEvent()
    } catch (e) { setErr(e.message) }
  }
  const go = async (step) => {
    try {
      setErr('')
      const r = await api(`/runs/${run.id}/goto`, { method: 'POST', body: { step } })
      setRun(r); onEvent()
    } catch (e) { setErr(e.message) }
  }

  const st = scenario && run ? scenario.steps[run.current_step] : null
  const last = scenario ? scenario.steps.length - 1 : 0

  return (
    <>
      <div className="card">
        <h2>Step 1: choose a scenario</h2>
        <div className="scen-grid">
          {scenarios.map((s) => (
            <div key={s.id} className={`card scen ${scenario?.id === s.id ? 'sel' : ''}`} style={{ marginBottom: 0 }} onClick={() => start(s.id)}>
              <h2>{s.id === 'core-breach' ? 'A. ' : 'B. '}{s.title}</h2>
              <div className="muted">{s.summary}</div>
              <div className="row" style={{ marginTop: 10 }}>
                <span className="pill">{s.steps} steps</span>
                <button className="primary">{scenario?.id === s.id ? 'Restart' : 'Start'} ▶</button>
              </div>
            </div>
          ))}
        </div>
        {err && <div className="banner bad" style={{ marginTop: 10 }}>{err}</div>}
      </div>

      {st && (
        <>
          <div className="card">
            <h3>Attack chain (red = attacker, green = defender, click to jump)</h3>
            <Chain scenario={scenario} run={run} onGo={go} />
            <div className="row">
              <button onClick={() => go(run.current_step - 1)} disabled={run.current_step === 0}>← Back</button>
              <button className="primary" onClick={() => go(run.current_step + 1)} disabled={run.current_step === last}>
                Next step →
              </button>
              <span className="muted">Step {run.current_step + 1} of {last + 1}</span>
              {run.status === 'completed' && <span className="pill ok">✓ walkthrough complete</span>}
            </div>
          </div>

          <div className="layout">
            <div className="card stepper">
              <h3>Steps</h3>
              {scenario.steps.map((s, i) => (
                <button key={i} className={i === run.current_step ? 'cur' : i > run.max_step ? 'future' : ''} onClick={() => go(i)}>
                  {i + 1}. {s.title}
                </button>
              ))}
            </div>

            <div>
              <div className="card">
                <div className="row" style={{ marginBottom: 6 }}>
                  <span className={`tag ${st.side}`}>{st.side === 'attack' ? 'ATTACKER' : 'DEFENDER'} · {st.phase}</span>
                  {st.mitre && <span className="tag mitre">{st.mitre}</span>}
                </div>
                <h2>{st.title}</h2>
                <p style={{ margin: '4px 0' }}>{st.what}</p>
                <div className="muted" style={{ fontSize: 13 }}>Actor: <code>{st.actor}</code></div>

                <CodeBlock kind="mal" c={st.malcode} />
                <CodeBlock kind="weak" c={st.weakness} />
                <CodeBlock kind="fix" c={st.fix} />

                <div className="emit">
                  📝 Logged to audit trail → <code>{st.log.action}</code> <span className={`sev ${st.log.severity}`}>{st.log.severity}</span><br />
                  <span className="muted">{st.log.detail}</span>
                </div>
              </div>

              <div className="two">
                {st.signals?.length > 0 && (
                  <div className="card">
                    <h3>🔎 What defenders could see</h3>
                    <ul className="clean">{st.signals.map((s, i) => <li key={i}>{s}</li>)}</ul>
                  </div>
                )}
                {st.defense?.length > 0 && (
                  <div className="card">
                    <h3>🛡 How to stop / limit it</h3>
                    <ul className="clean">{st.defense.map((s, i) => <li key={i}>{s}</li>)}</ul>
                  </div>
                )}
              </div>

              {run.current_step === last && (
                <div className="card guide">
                  <h2>🎓 Key lessons</h2>
                  <ul className="clean">{scenario.lessons.map((l, i) => <li key={i}>{l}</li>)}</ul>
                  <p className="muted">Next: open the <b>Audit trail</b> tab and press <b>Verify chain</b>.</p>
                </div>
              )}
            </div>
          </div>
        </>
      )}
    </>
  )
}

/* ---------- audit tab ---------- */

function Audit({ run, tick, onEvent }) {
  const [events, setEvents] = useState([])
  const [scope, setScope] = useState('all')
  const [verify, setVerify] = useState(null)
  const [msg, setMsg] = useState('')

  const load = useCallback(async () => {
    const q = scope === 'run' && run ? `?run=${run.id}` : ''
    setEvents(await api('/audit' + q))
  }, [scope, run])

  useEffect(() => { load().catch(() => {}) }, [load, tick])
  useEffect(() => { const t = setInterval(() => load().catch(() => {}), 4000); return () => clearInterval(t) }, [load])

  const doVerify = async () => { setVerify(await api('/audit/verify')); setMsg('') }
  const tamper = async () => {
    try {
      const r = await api('/audit/tamper', { method: 'POST' })
      setMsg(`Simulated intruder edited event #${r.tampered_seq} directly in Postgres. Now press “Verify chain”.`)
      setVerify(null); load()
    } catch (e) { setMsg(e.message) }
  }
  const reset = async () => { await api('/reset', { method: 'POST' }); setVerify(null); setMsg('Demo data cleared.'); onEvent(); load() }
  const brokenSeq = verify && !verify.ok ? verify.broken_seq : Infinity

  return (
    <div className="card">
      <h2>Audit trail (tamper-evident)</h2>
      <p className="muted" style={{ marginTop: 0 }}>
        Each row stores the SHA-256 of its own content plus the previous row’s hash, forming a chain. Editing or deleting any row breaks every hash after it.
        <b> SIM</b> rows are the simulated system logs produced by the scenario; <b>CONTROL</b> rows record what you did in the demo.
      </p>
      <div className="row" style={{ marginBottom: 12 }}>
        <button className="primary" onClick={doVerify}>✔ Verify chain</button>
        <button className="danger" onClick={tamper}>☠ Simulate intruder tampering</button>
        <button onClick={reset}>Reset demo data</button>
        <select value={scope} onChange={(e) => setScope(e.target.value)} style={{ background: 'var(--panel2)', color: 'var(--text)', border: '1px solid var(--line)', borderRadius: 8, padding: 8 }}>
          <option value="all">All events</option>
          <option value="run" disabled={!run}>Current run only</option>
        </select>
        <span className="muted">{events.length} events</span>
      </div>
      {msg && <div className="banner ok">{msg}</div>}
      {verify && (verify.ok
        ? <div className="banner ok">✅ Chain intact: all {verify.total} events verified. No tampering detected.</div>
        : <div className="banner bad">🚨 TAMPERING DETECTED at event #{verify.broken_seq}: {verify.reason}. Events from #{verify.broken_seq} onward cannot be trusted.</div>)}
      {events.length === 0 ? <p className="muted">No events yet. Go to the demo tab and start a scenario.</p> : (
        <div className="scroll">
          <table>
            <thead><tr><th>#</th><th>Time (UTC)</th><th>Run</th><th>Kind</th><th>Actor</th><th>Action</th><th>Sev</th><th>Detail</th><th>Hash ← prev</th></tr></thead>
            <tbody>
              {events.map((e) => (
                <tr key={e.seq} className={e.seq >= brokenSeq ? 'broken' : ''}>
                  <td>{e.seq}</td>
                  <td>{new Date(e.ts).toISOString().slice(11, 23)}</td>
                  <td>{e.run_id || '–'}</td>
                  <td className="kind">{e.kind}</td>
                  <td><code>{e.actor}</code></td>
                  <td><code>{e.action}</code></td>
                  <td><span className={`sev ${e.severity}`}>{e.severity}</span></td>
                  <td>{e.detail}</td>
                  <td className="hash">{e.hash.slice(0, 10)}…<br />← {e.prev_hash.slice(0, 10)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}

/* ---------- app ---------- */

export default function App() {
  const [tab, setTab] = useState('demo')
  const [health, setHealth] = useState(null)
  const [scenarios, setScenarios] = useState([])
  const [scenario, setScenario] = useState(null)
  const [run, setRun] = useState(null)
  const [tick, setTick] = useState(0)
  const [showGuide, setShowGuide] = useState(true)

  useEffect(() => {
    api('/health').then(() => setHealth(true)).catch(() => setHealth(false))
    api('/scenarios').then(setScenarios).catch(() => {})
  }, [])

  return (
    <>
      <div className="sim-banner">🧪 EDUCATIONAL SIMULATION: scripted demo data only. No real attack, exploit or credential is involved. All “malicious code” is defanged.</div>
      <header>
        <h1>🛡 Breach &amp; Supply-Chain Attack: Education Demo</h1>
        <span className={`pill ${health ? 'ok' : 'bad'}`}>{health === null ? 'checking…' : health ? 'API + Postgres connected' : 'API unreachable'}</span>
        <nav>
          <button className={tab === 'demo' ? 'active' : ''} onClick={() => setTab('demo')}>1 · Guided demo</button>
          <button className={tab === 'audit' ? 'active' : ''} onClick={() => setTab('audit')}>2 · Audit trail</button>
        </nav>
      </header>
      <main>
        {showGuide && <Guide onHide={() => setShowGuide(false)} />}
        {tab === 'demo'
          ? <Demo run={run} setRun={setRun} scenarios={scenarios} scenario={scenario} setScenario={setScenario} onEvent={() => setTick((t) => t + 1)} />
          : <Audit run={run} tick={tick} onEvent={() => { setRun(null); setScenario(null); setTick((t) => t + 1) }} />}
      </main>
    </>
  )
}
