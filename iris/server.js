const express = require('express');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { Pool } = require('pg');
const IORedis = require('ioredis');
const { Queue, Worker } = require('bullmq');
const { Annotation, StateGraph, START, END } = require('@langchain/langgraph');

const app = express();
app.use(express.json({ limit: '2mb' }));
app.use(express.static(path.join(__dirname, 'public')));
const PORT = Number(process.env.PORT || 3000);
const PROM_URL = process.env.PROMETHEUS_URL || 'http://prometheus:9090';
const DATA_FILE = process.env.DATA_FILE || '/data/iris.json';
const TARGET_FILE = process.env.TARGET_FILE || '/etc/prometheus/targets/websites.json';
const DATABASE_URL = process.env.DATABASE_URL || 'postgres://iris:iris_dev_password@postgres:5432/iris';
const REDIS_URL = process.env.REDIS_URL || 'redis://redis:6379';
const pool = new Pool({ connectionString: DATABASE_URL });
const redis = new IORedis(REDIS_URL, { maxRetriesPerRequest: null });
const investigationQueue = new Queue('iris-investigations', { connection: redis });
let legacy = { sites: [], incidents: [] };
try { legacy = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')); } catch {}

function validUrl(raw) {
  try { const u = new URL(raw); if (!['http:', 'https:'].includes(u.protocol) || !u.hostname || u.username || u.password) return null; return u.toString(); }
  catch { return null; }
}
function writeTargets(sites) {
  fs.mkdirSync(path.dirname(TARGET_FILE), { recursive: true });
  const data = sites.map(s => ({ targets: [s.url], labels: { iris_site_id: s.id, iris_site_name: s.name } }));
  const tmp = TARGET_FILE + '.tmp'; fs.writeFileSync(tmp, JSON.stringify(data, null, 2)); fs.renameSync(tmp, TARGET_FILE);
}
async function initDb() {
  await pool.query(`CREATE TABLE IF NOT EXISTS sites (id TEXT PRIMARY KEY, name TEXT NOT NULL, url TEXT UNIQUE NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW());
  CREATE TABLE IF NOT EXISTS incidents (id TEXT PRIMARY KEY, fingerprint TEXT, site TEXT NOT NULL, alert_name TEXT NOT NULL, severity TEXT NOT NULL, priority TEXT NOT NULL, title TEXT NOT NULL, summary TEXT, status TEXT NOT NULL DEFAULT 'OPEN', decision TEXT NOT NULL, decision_reason TEXT, first_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(), last_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(), resolved_at TIMESTAMPTZ, investigation_status TEXT NOT NULL DEFAULT 'PENDING', investigation JSONB, simulated BOOLEAN NOT NULL DEFAULT FALSE);
  CREATE INDEX IF NOT EXISTS incidents_site_status_idx ON incidents(site, status);
  CREATE TABLE IF NOT EXISTS alert_events (id BIGSERIAL PRIMARY KEY, incident_id TEXT REFERENCES incidents(id) ON DELETE SET NULL, fingerprint TEXT, alert_name TEXT, status TEXT, severity TEXT, site TEXT, payload JSONB NOT NULL, decision TEXT NOT NULL, decision_reason TEXT, received_at TIMESTAMPTZ NOT NULL DEFAULT NOW());
  CREATE TABLE IF NOT EXISTS active_alerts (fingerprint TEXT PRIMARY KEY, incident_id TEXT REFERENCES incidents(id) ON DELETE CASCADE, alert_name TEXT NOT NULL, site TEXT NOT NULL, status TEXT NOT NULL, last_seen TIMESTAMPTZ NOT NULL DEFAULT NOW());
  CREATE TABLE IF NOT EXISTS audit_logs (id BIGSERIAL PRIMARY KEY, incident_id TEXT, event_type TEXT NOT NULL, actor TEXT NOT NULL DEFAULT 'IRIS', details JSONB, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW());`);
  for (const s of legacy.sites || []) await pool.query('INSERT INTO sites(id,name,url,created_at) VALUES($1,$2,$3,$4) ON CONFLICT(id) DO NOTHING', [s.id,s.name,s.url,s.createdAt || new Date()]);
  const { rows } = await pool.query('SELECT id,name,url,created_at AS "createdAt" FROM sites ORDER BY created_at');
  writeTargets(rows);
}
async function promQuery(query) {
  const r = await fetch(`${PROM_URL}/api/v1/query?query=${encodeURIComponent(query)}`);
  if (!r.ok) throw new Error(`Prometheus returned ${r.status}`);
  const body = await r.json(); if (body.status !== 'success') throw new Error('Prometheus query failed'); return body.data.result || [];
}

// JEV #1: deterministic, auditable event-to-incident decision gate.
function evaluateAlert(alert) {
  const labels = alert.labels || {}; const name = labels.alertname || 'UnknownAlert';
  const severity = String(labels.severity || 'info').toLowerCase();
  const status = String(alert.status || 'firing').toLowerCase();
  if (status === 'resolved') return { decision: 'RESOLVE_INCIDENT', reason: 'Alertmanager reported that this alert has recovered.' };
  if (!labels.instance) return { decision: 'IGNORE', reason: 'Alert has no target instance; cannot safely correlate it to a monitored website.' };
  if (!['critical','warning','info'].includes(severity)) return { decision: 'MONITOR', reason: 'Unrecognized severity; retain the event for review without opening an incident.' };
  if (severity === 'info') return { decision: 'MONITOR', reason: 'Informational alert does not meet the incident threshold.' };
  const supported = ['WebsiteUnavailable','WebsiteHttpError','WebsiteSlow','WebsiteCertificateExpiring'];
  if (!supported.includes(name)) return { decision: 'MONITOR', reason: 'Alert type is not covered by the external-monitoring incident policy.' };
  return { decision: 'CREATE_OR_UPDATE_INCIDENT', reason: `${severity.toUpperCase()} ${name} from ${labels.instance} meets the external-monitoring incident policy.` };
}
function priorityFor(severity, alertName) {
  if (severity === 'critical' || alertName === 'WebsiteUnavailable') return 'P1';
  if (severity === 'warning') return 'P2'; return 'P3';
}

// RAG-lite retrieval over versioned local runbooks. This is transparent keyword retrieval,
// not a claim of vector search. It can be replaced with Qdrant embeddings later.
function retrieveRunbooks(query) {
  const dir = path.join(__dirname, 'runbooks'); let docs = [];
  try { docs = fs.readdirSync(dir).filter(f => f.endsWith('.md')).map(f => ({ name:f, text:fs.readFileSync(path.join(dir,f),'utf8') })); } catch {}
  const terms = [...new Set(query.toLowerCase().match(/[a-z0-9_-]{3,}/g) || [])];
  return docs.map(d => ({ ...d, score: terms.reduce((n,t) => n + (d.text.toLowerCase().includes(t) ? 1 : 0), 0) }))
    .filter(d => d.score > 0).sort((a,b) => b.score-a.score).slice(0,3)
    .map(d => ({ source:d.name, score:d.score, excerpt:d.text.slice(0,1600) }));
}

// LangGraph investigation pipeline: evidence -> runbook retrieval -> RCA -> recovery plan -> JEV action validation.
const GraphState = Annotation.Root({ incident: Annotation(), evidence: Annotation(), runbooks: Annotation(), analysis: Annotation(), recommendations: Annotation(), validation: Annotation(), jevContext: Annotation() });
const investigationGraph = new StateGraph(GraphState)
  .addNode('collect_evidence', async s => {
    const i=s.incident; const labels = i.labels || {};
    const [success,duration,http] = await Promise.all([
      promQuery(`probe_success{instance=${JSON.stringify(i.site)}}`).catch(()=>[]),
      promQuery(`probe_duration_seconds{instance=${JSON.stringify(i.site)}}`).catch(()=>[]),
      promQuery(`probe_http_status_code{instance=${JSON.stringify(i.site)}}`).catch(()=>[])
    ]);
    const pick = arr => arr[0]?.value?.[1] ?? null;
    return { evidence: { collectedAt:new Date().toISOString(), source:'Prometheus / Blackbox Exporter', probeSuccess:pick(success)===null?null:Number(pick(success)), responseSeconds:pick(duration)===null?null:Number(pick(duration)), httpStatus:pick(http)===null?null:Number(pick(http)), alertName:i.alert_name, severity:i.severity, target:i.site, availableSources:['external HTTP probe','HTTP response status','probe duration'], unavailableSources:['private application logs','database logs','CPU / memory','distributed traces'], limitation:'Only externally observable website telemetry is connected in this deployment.' } };
  })
  .addNode('retrieve_runbooks', async s => ({ runbooks: retrieveRunbooks(`${s.incident.alert_name} ${s.incident.summary||''} ${s.evidence.httpStatus||''} ${s.evidence.target}`) }))
  .addNode('analyze', async s => {
    const e=s.evidence, i=s.incident; let rootCause='Insufficient external evidence to determine a definitive root cause.'; let confidence=0.35; let explanation='The available external probe confirms an abnormal response, but private application telemetry is not connected.';
    if (e.httpStatus >= 500) { rootCause=`The monitored endpoint returned HTTP ${e.httpStatus} (server-side error response).`; confidence=0.78; explanation='The external probe observed a 5xx response. This confirms a server-side HTTP failure at the endpoint, but does not identify the internal failing component.'; }
    else if (e.httpStatus >= 400) { rootCause=`The monitored endpoint returned HTTP ${e.httpStatus} (client/request or access error response).`; confidence=0.72; explanation='The endpoint responded with a 4xx status. This is an observed HTTP response, not proof of an application crash.'; }
    else if (e.probeSuccess === 0) { rootCause='The external probe could not complete a successful HTTP check.'; confidence=0.62; explanation='The probe failed. DNS, TLS, connection, timeout or endpoint availability may be involved; additional diagnostics are required to isolate the cause.'; }
    else if (i.alert_name==='WebsiteSlow' && e.responseSeconds) { rootCause='The endpoint response exceeded the configured latency threshold.'; confidence=0.68; explanation='The external measurement confirms slow response but cannot identify the internal bottleneck.'; }
    const result={ rootCause, confidence, explanation, evidence:[`Probe success: ${e.probeSuccess ?? 'not available'}`,`HTTP status: ${e.httpStatus ?? 'not available'}`,`Response time: ${e.responseSeconds ?? 'not available'} seconds`], limitations:e.unavailableSources, runbookSources:s.runbooks.map(x=>x.source) };
    if (process.env.OPENAI_API_KEY) {
      try {
        const r=await fetch(process.env.OPENAI_BASE_URL || 'https://api.openai.com/v1/chat/completions',{method:'POST',headers:{Authorization:`Bearer ${process.env.OPENAI_API_KEY}`,'Content-Type':'application/json'},body:JSON.stringify({model:process.env.OPENAI_MODEL||'gpt-4o-mini',temperature:0.1,messages:[{role:'system',content:'You are IRIS Analyze Agent. Use only supplied evidence. Never invent logs or internal causes. Return concise JSON with rootCause, confidence (0-1), explanation, recommendedChecks (array). Explicitly state uncertainty.'},{role:'user',content:JSON.stringify({incident:i,evidence:e,runbooks:s.runbooks})}]})});
        if(r.ok){const j=await r.json();const content=j.choices?.[0]?.message?.content||'';const parsed=JSON.parse(content.replace(/^```json\s*/,'').replace(/```$/,''));Object.assign(result,parsed,{llmAssisted:true});}
      } catch(err) { result.llmNote=`LLM unavailable; deterministic evidence analysis used (${err.message}).`; }
    } else result.llmNote='No OPENAI_API_KEY configured; deterministic evidence analysis used.';
    return { analysis:result };
  })
  .addNode('recommend', async s => {
    const e=s.evidence; const actions=[];
    if (e.httpStatus >= 500) {
      actions.push({ id:'inspect_server_logs', title:'Inspect origin application/server logs', actionType:'READ_LOGS', target:e.target, risk:'LOW', kind:'DIAGNOSTIC', reason:'Identify the server-side exception behind the observed 5xx response.' });
      // A proposed operational option is included for governance review only. It is never executed by this MVP.
      actions.push({ id:'restart_origin_service', title:'Restart the affected origin service', actionType:'RESTART_SERVICE', target:e.target, risk:'HIGH', kind:'REMEDIATION', reason:'A restart may restore service, but can interrupt active users and requires an authorized operator.' });
    }
    if (e.probeSuccess === 0) actions.push({ id:'check_dns_tls_network', title:'Check DNS, TLS and origin connectivity', actionType:'CHECK_CONNECTIVITY', target:e.target, risk:'LOW', kind:'DIAGNOSTIC', reason:'Separate DNS, certificate, network and origin availability failures.' });
    if (e.responseSeconds > 2) actions.push({ id:'inspect_latency', title:'Inspect upstream latency and recent deployments', actionType:'INSPECT_LATENCY', target:e.target, risk:'LOW', kind:'DIAGNOSTIC', reason:'External probe confirms elevated response time.' });
    actions.push({ id:'verify_recovery', title:'Re-run external probe and verify recovery', actionType:'VERIFY_HEALTH', target:e.target, risk:'LOW', kind:'VERIFICATION', reason:'Confirm that the endpoint returns to a healthy state.' });
    return { recommendations:actions };
  })
  .addNode('jev_validate_actions', async s => {
    const context = {
      incidentId:s.incident.id, severity:s.incident.severity, priority:s.incident.priority,
      target:s.incident.site, httpStatus:s.evidence.httpStatus, probeSuccess:s.evidence.probeSuccess,
      environment:'UNKNOWN', approvalAvailable:false
    };
    const blockedTypes = new Set(['DISABLE_TLS_VERIFICATION','DISABLE_AUTHENTICATION','EXPOSE_SECRET','DELETE_DATA','DROP_DATABASE']);
    const approvalTypes = new Set(['RESTART_SERVICE','ROLLBACK_DEPLOYMENT','SCALE_SERVICE','CHANGE_PRODUCTION_CONFIG']);
    const validation = s.recommendations.map(action => {
      const targetValid = typeof action.target === 'string' && action.target === context.target && /^https?:\/\//i.test(action.target);
      let decision, reason, policyId;
      if (!targetValid) {
        decision='BLOCK'; reason='Target is missing, invalid, or does not match the incident target.'; policyId='JEV-TARGET-001';
      } else if (blockedTypes.has(action.actionType)) {
        decision='BLOCK'; reason=`${action.actionType} is explicitly prohibited by the security policy.`; policyId='JEV-SECURITY-001';
      } else if (approvalTypes.has(action.actionType) || action.risk==='HIGH' || action.risk==='CRITICAL') {
        decision='REQUIRE_APPROVAL'; reason='This action can change production behaviour or interrupt users. Human authorization is required; no execution is available in this MVP.'; policyId='JEV-PROD-APPROVAL-001';
      } else if (['READ_LOGS','CHECK_CONNECTIVITY','INSPECT_LATENCY','VERIFY_HEALTH'].includes(action.actionType) && ['DIAGNOSTIC','VERIFICATION'].includes(action.kind)) {
        decision='ALLOW'; reason='Read-only diagnostic or verification action; target matches the incident and no production state is changed.'; policyId='JEV-DIAGNOSTIC-ALLOW-001';
      } else {
        decision='BLOCK'; reason='Action type is not recognized by the current allow-list. Unknown actions fail closed.'; policyId='JEV-DEFAULT-DENY-001';
      }
      return { actionId:action.id, action:action.title, actionType:action.actionType, target:action.target, risk:action.risk, decision, allowed:decision==='ALLOW', requiresHumanApproval:decision==='REQUIRE_APPROVAL', reason, policyId, checks:{targetValid,knownAction:!(!action.actionType),productionImpact:approvalTypes.has(action.actionType)||action.risk==='HIGH'||action.risk==='CRITICAL',approvalAvailable:context.approvalAvailable}, context:{severity:context.severity,priority:context.priority,httpStatus:context.httpStatus,probeSuccess:context.probeSuccess,environment:context.environment} };
    });
    return { validation, jevContext:context };
  });
const graph = investigationGraph.addEdge(START,'collect_evidence').addEdge('collect_evidence','retrieve_runbooks').addEdge('retrieve_runbooks','analyze').addEdge('analyze','recommend').addEdge('recommend','jev_validate_actions').addEdge('jev_validate_actions',END).compile();

async function logAudit(incidentId,eventType,details={}) { await pool.query('INSERT INTO audit_logs(incident_id,event_type,details) VALUES($1,$2,$3)',[incidentId,eventType,details]); }
async function processAlert(alert, payload) {
  const labels=alert.labels||{}, name=labels.alertname||'UnknownAlert', site=labels.instance||'Unknown target';
  const fingerprint=alert.fingerprint||crypto.createHash('sha256').update(`${name}|${site}`).digest('hex');
  const decision=evaluateAlert(alert);
  if(decision.decision==='RESOLVE_INCIDENT') {
    const active=await pool.query('UPDATE active_alerts SET status=\'resolved\',last_seen=NOW() WHERE fingerprint=$1 RETURNING incident_id',[fingerprint]);
    const incidentId=active.rows[0]?.incident_id || (await pool.query("SELECT id FROM incidents WHERE site=$1 AND status='OPEN' ORDER BY first_seen DESC LIMIT 1",[site])).rows[0]?.id;
    await pool.query('INSERT INTO alert_events(incident_id,fingerprint,alert_name,status,severity,site,payload,decision,decision_reason) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)',[incidentId||null,fingerprint,name,'resolved',labels.severity||'info',site,alert,decision.decision,decision.reason]);
    if(incidentId) {
      const remaining=await pool.query("SELECT COUNT(*)::int AS count FROM active_alerts WHERE incident_id=$1 AND status='firing'",[incidentId]);
      if(remaining.rows[0].count===0) {
        await pool.query("UPDATE incidents SET status='RESOLVED',resolved_at=NOW(),last_seen=NOW() WHERE id=$1",[incidentId]);
        await logAudit(incidentId,'INCIDENT_RESOLVED',{alertName:name,site});
      }
    }
    return {decision:decision.decision,incidentId:incidentId||null};
  }
  if(decision.decision==='IGNORE'||decision.decision==='MONITOR') {
    await pool.query('INSERT INTO alert_events(fingerprint,alert_name,status,severity,site,payload,decision,decision_reason) VALUES($1,$2,$3,$4,$5,$6,$7,$8)',[fingerprint,name,alert.status||'firing',labels.severity||'info',site,alert,decision.decision,decision.reason]);
    return {decision:decision.decision,reason:decision.reason};
  }
  const client=await pool.connect(); let incident;
  try {
    await client.query('BEGIN');
    const found=await client.query("SELECT * FROM incidents WHERE site=$1 AND status='OPEN' ORDER BY first_seen DESC LIMIT 1 FOR UPDATE",[site]);
    if(found.rows.length) {
      incident=found.rows[0];
      await client.query('UPDATE incidents SET last_seen=NOW(), severity=$2, priority=$3, summary=$4 WHERE id=$1',[incident.id,labels.severity||'warning',priorityFor(labels.severity||'warning',name),alert.annotations?.summary||incident.summary]);
      decision.decision='UPDATE_INCIDENT';
    } else {
      const id=`INC-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;
      const inserted=await client.query(`INSERT INTO incidents(id,fingerprint,site,alert_name,severity,priority,title,summary,status,decision,decision_reason)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8,'OPEN',$9,$10) RETURNING *`,[id,fingerprint,site,name,labels.severity||'warning',priorityFor(labels.severity||'warning',name),name.replace(/([A-Z])/g,' $1').trim(),alert.annotations?.summary||'Monitoring alert received',decision.decision,decision.reason]);
      incident=inserted.rows[0];
      await client.query('INSERT INTO audit_logs(incident_id,event_type,details) VALUES($1,$2,$3)',[id,'INCIDENT_CREATED',{site,name,priority:incident.priority}]);
    }
    await client.query('INSERT INTO alert_events(incident_id,fingerprint,alert_name,status,severity,site,payload,decision,decision_reason) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)',[incident.id,fingerprint,name,alert.status||'firing',labels.severity||'warning',site,alert,decision.decision,decision.reason]);
    await client.query(`INSERT INTO active_alerts(fingerprint,incident_id,alert_name,site,status) VALUES($1,$2,$3,$4,'firing') ON CONFLICT(fingerprint) DO UPDATE SET incident_id=EXCLUDED.incident_id,status='firing',last_seen=NOW()`,[fingerprint,incident.id,name,site]);
    await client.query('COMMIT');
  } catch(e) { await client.query('ROLLBACK'); throw e; } finally { client.release(); }
  if(incident && incident.investigation_status!=='RUNNING') {
    await pool.query("UPDATE incidents SET investigation_status='QUEUED' WHERE id=$1",[incident.id]);
    await investigationQueue.add('investigate',{incidentId:incident.id},{jobId:`investigate-${incident.id}`,removeOnComplete:100,removeOnFail:100});
  }
  return {decision:decision.decision,incidentId:incident.id};
}

app.get('/api/health', async (_req,res) => { try { await pool.query('SELECT 1'); await redis.ping(); res.json({status:'ok',database:'connected',queue:'connected',workflow:'langgraph'}); } catch(e) { res.status(503).json({status:'degraded',error:e.message}); } });
app.get('/api/sites', async (_req,res) => { const {rows}=await pool.query('SELECT id,name,url,created_at AS "createdAt" FROM sites ORDER BY created_at'); res.json(rows); });
app.post('/api/sites', async (req,res) => { const url=validUrl(String(req.body?.url||'').trim()); if(!url)return res.status(400).json({error:'Enter a valid http:// or https:// URL.'}); const name=String(req.body?.name||new URL(url).hostname).trim().slice(0,80); const id=crypto.randomUUID(); try { await pool.query('INSERT INTO sites(id,name,url) VALUES($1,$2,$3)',[id,name,url]); const {rows}=await pool.query('SELECT id,name,url,created_at AS "createdAt" FROM sites ORDER BY created_at'); writeTargets(rows); res.status(201).json({id,name,url}); } catch(e) { res.status(409).json({error:e.code==='23505'?'This URL is already monitored.':e.message}); } });
app.delete('/api/sites/:id', async (req,res) => { const d=await pool.query('DELETE FROM sites WHERE id=$1',[req.params.id]); if(!d.rowCount)return res.status(404).json({error:'Website not found.'}); const {rows}=await pool.query('SELECT id,name,url,created_at AS "createdAt" FROM sites ORDER BY created_at'); writeTargets(rows); res.json({ok:true}); });
app.get('/api/status', async (_req,res) => { try { const [success,duration,status]=await Promise.all([promQuery('probe_success'),promQuery('probe_duration_seconds'),promQuery('probe_http_status_code')]); const {rows:sites}=await pool.query('SELECT id,name,url,created_at AS "createdAt" FROM sites'); const map=new Map(sites.map(s=>[s.url,{...s,state:'PENDING',probeSuccess:null,responseSeconds:null,httpStatus:null}])); for(const x of success){const r=map.get(x.metric.instance);if(r){r.probeSuccess=Number(x.value[1]);r.state=r.probeSuccess===1?'UP':'DOWN';}} for(const x of duration){const r=map.get(x.metric.instance);if(r)r.responseSeconds=Number(x.value[1]);} for(const x of status){const r=map.get(x.metric.instance);if(r)r.httpStatus=Number(x.value[1]);} res.json({sites:[...map.values()]}); } catch(e) { const {rows}=await pool.query('SELECT id,name,url FROM sites'); res.status(503).json({error:'Waiting for Prometheus metrics.',detail:e.message,sites:rows.map(s=>({...s,state:'PENDING'}))}); } });
app.get('/api/incidents', async (_req,res) => { const {rows}=await pool.query('SELECT id,fingerprint,site,alert_name AS "alertName",severity,priority,title,summary,status,decision,decision_reason AS "decisionReason",first_seen AS "firstSeen",last_seen AS "lastSeen",resolved_at AS "resolvedAt",investigation_status AS "investigationStatus",investigation,simulated FROM incidents ORDER BY first_seen DESC LIMIT 100'); res.json(rows); });
app.get('/api/incidents/:id', async (req,res) => { const {rows}=await pool.query('SELECT * FROM incidents WHERE id=$1',[req.params.id]); if(!rows[0])return res.status(404).json({error:'Incident not found'}); const alerts=await pool.query('SELECT id,alert_name AS "alertName",status,severity,site,decision,decision_reason AS "decisionReason",received_at AS "receivedAt" FROM alert_events WHERE incident_id=$1 ORDER BY received_at',[req.params.id]); const audit=await pool.query('SELECT event_type AS "eventType",details,created_at AS "createdAt" FROM audit_logs WHERE incident_id=$1 ORDER BY created_at',[req.params.id]); res.json({...rows[0],alerts:alerts.rows,audit:audit.rows}); });
app.post('/api/webhooks/alertmanager', async (req,res) => { const alerts=Array.isArray(req.body?.alerts)?req.body.alerts:[]; try { const results=[]; for(const a of alerts) results.push(await processAlert(a,req.body)); res.status(200).json({received:alerts.length,results}); } catch(e) { console.error('Alert processing failed:',e); res.status(500).json({error:'Alert processing failed',detail:e.message}); } });
app.post('/api/demo-alert', async (_req,res) => { const alert={status:'firing',fingerprint:crypto.randomUUID(),labels:{alertname:'WebsiteHttpError',severity:'warning',instance:'https://demo-website.invalid'},annotations:{summary:'Simulated demo event – not a real probe result',description:'Presentation-only event.'}}; const result=await processAlert(alert,{}); await pool.query('UPDATE incidents SET simulated=TRUE WHERE id=$1',[result.incidentId]); res.json({ok:true,simulated:true,...result}); });
app.get('/api/metrics',async(_req,res)=>{const {rows}=await pool.query("SELECT status,COUNT(*)::int AS count FROM incidents GROUP BY status");const {rows:investigations}=await pool.query("SELECT investigation_status AS status,COUNT(*)::int AS count FROM incidents GROUP BY investigation_status");res.json({incidents:rows,investigations});});

const worker = new Worker('iris-investigations', async job => {
  const {incidentId}=job.data; await pool.query("UPDATE incidents SET investigation_status='RUNNING' WHERE id=$1",[incidentId]);
  const {rows}=await pool.query('SELECT * FROM incidents WHERE id=$1',[incidentId]); if(!rows[0])return;
  try {
    const result=await graph.invoke({incident:rows[0]});
    const report={...result.analysis,evidenceSnapshot:result.evidence,runbooks:result.runbooks,recommendations:result.recommendations,actionValidation:result.validation,jevContext:result.jevContext,completedAt:new Date().toISOString(),workflow:'LangGraph'};
    await pool.query("UPDATE incidents SET investigation_status='COMPLETED',investigation=$2 WHERE id=$1",[incidentId,JSON.stringify(report)]);
    await logAudit(incidentId,'INVESTIGATION_COMPLETED',{rootCause:report.rootCause,confidence:report.confidence,recommendationCount:report.recommendations.length});
  } catch(e) { console.error('Investigation failed',incidentId,e); await pool.query("UPDATE incidents SET investigation_status='FAILED',investigation=$2 WHERE id=$1",[incidentId,JSON.stringify({error:e.message,completedAt:new Date().toISOString()})]); await logAudit(incidentId,'INVESTIGATION_FAILED',{error:e.message}); }
}, {connection:redis,concurrency:3});
worker.on('failed',(job,err)=>console.error('IRIS investigation job failed',job?.id,err));

async function start(){ await initDb(); app.listen(PORT,()=>console.log(`IRIS backend listening on ${PORT}`)); }
start().catch(e=>{console.error('IRIS startup failed:',e);process.exit(1)});
process.on('SIGTERM',async()=>{await worker.close();await investigationQueue.close();await pool.end();await redis.quit();process.exit(0)});
