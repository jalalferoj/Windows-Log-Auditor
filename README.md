
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0"/>
  <title>Windows Log Auditor (Client‑Side)</title>
  <style>
    body{font-family:system-ui,-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;margin:0;background:#0b1020;color:#e7ebff}
    header{padding:18px 20px;background:#121a35;position:sticky;top:0;z-index:10;border-bottom:1px solid #263056}
    h1{font-size:20px;margin:0}
    main{padding:20px;max-width:1100px;margin:auto}
    .card{background:#121a35;border:1px solid #263056;border-radius:12px;padding:16px;margin:12px 0}
    .row{display:flex;gap:16px;flex-wrap:wrap}
    .col{flex:1;min-width:280px}
    input[type="file"]{display:block;margin-top:8px}
    button{border:1px solid #3b4a84;background:#16224a;color:#e7ebff;border-radius:10px;padding:10px 14px;cursor:pointer}
    button:disabled{opacity:.5;cursor:not-allowed}
    select, input[type="number"], input[type="text"]{width:100%;padding:10px;border-radius:10px;border:1px solid #3b4a84;background:#0f1633;color:#e7ebff}
    label{font-weight:600}
    .hint{font-size:12px;opacity:.8}
    .badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:12px;margin-right:6px;border:1px solid #3b4a84;background:#0f1633}
    .sev-critical{background:#3b1220;border-color:#d0415a}
    .sev-high{background:#3b1c12;border-color:#d07441}
    .sev-medium{background:#2f2e12;border-color:#d0c341}
    .sev-low{background:#123b22;border-color:#41d08d}
    table{width:100%;border-collapse:collapse;margin-top:10px}
    th,td{border-bottom:1px solid #263056;padding:8px;text-align:left;vertical-align:top}
    th{position:sticky;top:0;background:#10173a;z-index:5}
    details{border:1px dashed #3b4a84;border-radius:10px;padding:8px 12px}
    code,pre{background:#0f1633;border:1px solid #3b4a84;border-radius:8px;padding:2px 6px}
    .footer{opacity:.7;font-size:12px;margin-top:20px}
    .ok{color:#8ae234}
    .warn{color:#fce94f}
    .err{color:#ef6d76}
    .pill{display:inline-block;padding:2px 6px;border-radius:8px;border:1px solid #3b4a84;margin:0 4px 4px 0}
    .muted{opacity:.75}
  </style>
</head>
<body>
  <header>
    <h1>Windows Log Auditor (100% Client‑Side)</h1>
  </header>
  <main>
    <div class="card">
      <p><strong>What it does:</strong> Analyzes <em>Windows Event Logs exported to CSV</em> (no data leaves your computer) for common indicators of suspicious activity, then suggests remediation steps.</p>
      <p class="hint">Tip: In Event Viewer → select a log (e.g., <em>Security</em>) → <em>Filter Current Log…</em> (optional) → <em>Save Filtered Log File As…</em> → choose <strong>CSV (Comma delimited) (*.csv)</strong>. You can also export from System, Application, and TerminalServices-RemoteConnectionManager/Operational.</p>
    </div>

    <div class="card row">
      <div class="col">
        <label for="file">Upload CSV files (you can select multiple)</label>
        <input id="file" type="file" accept=".csv" multiple />
        <div class="hint">Recommended logs & Event IDs: Security (4624, 4625, 4648, 4672, 4688, 4719, 4720, 4728/4732, 1102), System (7045), Terminal Services (1149).</div>
      </div>
      <div class="col">
        <label for="threshold">Failed logon threshold per account/IP (4625)</label>
        <input id="threshold" type="number" min="1" value="5"/>
        <label for="timeHint" style="margin-top:10px;display:block;">Process name keywords to flag (4688)</label>
        <input id="procKeywords" type="text" value="powershell.exe,-enc,-nop,cmd.exe,rundll32.exe,regsvr32.exe,mshta.exe,wscript.exe,cscript.exe,wmic.exe,bitsadmin.exe,certutil.exe,ssh.exe,plink.exe" />
      </div>
      <div class="col" style="align-self:flex-end">
        <button id="analyze">Analyze Logs</button>
        <button id="download">Export Report (.html)</button>
      </div>
    </div>

    <div id="summary" class="card"></div>
    <div id="findings" class="card"></div>
    <div id="raw" class="card"></div>

    <div class="footer">Privacy: All analysis runs locally in your browser. No uploads.</div>
  </main>

  <script>
    // --- Minimal CSV parser that handles quoted fields and commas ---
    function parseCSV(text){
      const rows=[]; let i=0, field='', row=[], inQuotes=false;
      for(;i<text.length;i++){
        const c=text[i], n=text[i+1];
        if(inQuotes){
          if(c==='"' && n==='"'){ field+='"'; i++; }
          else if(c==='"'){ inQuotes=false; }
          else{ field+=c; }
        }else{
          if(c==='"'){ inQuotes=true; }
          else if(c===','){ row.push(field); field=''; }
          else if(c==='\n'){ row.push(field); rows.push(row); row=[]; field=''; }
          else if(c==='\r'){ /* ignore */ }
          else{ field+=c; }
        }
      }
      if(field.length>0 || row.length>0){ row.push(field); rows.push(row); }
      return rows;
    }

    function normalizeHeader(h){
      return h.trim().toLowerCase()
        .replace(/\s+/g,'_')
        .replace(/[^a-z0-9_]/g,'');
    }

    function parseEventData(evData){
      // Attempt to turn "Key=Value; Key2=Value2" or "Key: Value, Key2: Value2" into an object
      if(!evData || typeof evData!=='string') return {};
      const out={};
      const parts = evData.split(/;|,\s(?=[A-Za-z_]+)/g);
      for(const p of parts){
        const m = p.match(/^\s*([^:=]+)\s*[:=]\s*(.*)\s*$/);
        if(m){ out[m[1].trim().toLowerCase().replace(/\s+/g,'_')] = m[2].trim(); }
      }
      return out;
    }

    function bucketBy(arr,keyFn){
      const m=new Map();
      for(const x of arr){
        const k = keyFn(x) ?? '__null__';
        m.set(k,(m.get(k)||0)+1);
      }
      return [...m.entries()].sort((a,b)=>b[1]-a[1]);
    }

    function htmlEscape(s){ return String(s).replace(/[&<>"']/g, m=>({ '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;' }[m])); }

    function renderTable(items, columns){
      const thead = '<tr>' + columns.map(c=>`<th>${c.header}</th>`).join('') + '</tr>';
      const rows = items.map(it=>'<tr>'+columns.map(c=>`<td>${c.render(it)}</td>`).join('')+'</tr>').join('');
      return `<table>${thead}${rows}</table>`;
    }

    function nowISO(){ return new Date().toISOString(); }

    const rules = {
      // Map of rule id to detector & remediation
      R4625_bruteforce: {
        title: "Excessive failed logons (4625)",
        severity: "high",
        detect: (events, ctx) => {
          const failed = events.filter(e=>e.event_id==='4625');
          const ed = failed.map(e=>Object.assign({},{...parseEventData(e.eventdata)}));
          // try usernames & IPs
          // common keys: account_name, targetuser, target_user_name, ipaddress, source_network_address, workstations
          const userKey = (x)=> x.target_user_name || x.account_name || x.targetusername || x.target_account_name || 'Unknown';
          const ipKey = (x)=> x.ip_address || x.ip || x.source_network_address || x.source || '';
          const perUser = bucketBy(ed, userKey).filter(x=>x[1] >= ctx.threshold);
          const perIP   = bucketBy(ed, ipKey).filter(x=>x[0] && x[1] >= ctx.threshold);
          const total = failed.length;
          if(total===0) return null;
          return {
            evidence: { total, topUsers: perUser.slice(0,5), topIPs: perIP.slice(0,5) },
            message: `Detected ${total} failed logons. ${perUser.length||perIP.length? 'Some exceed threshold '+ctx.threshold: 'No single user/IP exceeded threshold '+ctx.threshold}.`
          };
        },
        remediation: [
          "Enable account lockout policy (e.g., 10 attempts, 15 mins).",
          "Require MFA for remote and privileged accounts.",
          "Restrict RDP from the internet; use VPN or Just‑In‑Time access.",
          "Block offending IPs; enable smart lockout if using AAD.",
          "Monitor for corresponding successful logons (4624) after failures."
        ]
      },
      R1102_cleared_logs: {
        title: "Audit logs cleared (1102)",
        severity: "critical",
        detect: (events)=>{
          const hits = events.filter(e=>e.event_id==='1102');
          if(hits.length===0) return null;
          return { evidence:{count:hits.length}, message:`${hits.length} event(s) indicate security logs were cleared.` };
        },
        remediation: [
          "Restrict 'Manage auditing and security log' privilege to a minimal admin group.",
          "Forward logs to a remote SIEM so clearing local logs doesn’t destroy evidence.",
          "Investigate who/what cleared the logs and why."
        ]
      },
      R4719_audit_policy_changed: {
        title: "Audit policy changed (4719)",
        severity: "high",
        detect: (events)=>{
          const hits = events.filter(e=>e.event_id==='4719');
          if(hits.length===0) return null;
          return { evidence:{count:hits.length}, message:`Detected ${hits.length} audit policy change event(s).` };
        },
        remediation: [
          "Baseline and alert on audit policy changes.",
          "Limit who can modify audit policies; require change control.",
          "Review the modified subcategories and revert if unauthorized."
        ]
      },
      R7045_service_installed: {
        title: "New service installed (7045)",
        severity: "high",
        detect: (events)=>{
          const svc = events.filter(e=>e.event_id==='7045');
          if(svc.length===0) return null;
          const names = svc.map(e=>parseEventData(e.eventdata).service_name || 'Unknown');
          return { evidence:{count:svc.length, names: names.slice(0,10)}, message:`${svc.length} service installation event(s) detected.` };
        },
        remediation: [
          "Verify each service’s binary path and publisher.",
          "Remove unauthorized services and block via AppLocker/WDAC.",
          "Restrict service installation rights."
        ]
      },
      R4688_suspicious_process: {
        title: "Suspicious process creation (4688)",
        severity: "medium",
        detect: (events, ctx)=>{
          const procs = events.filter(e=>e.event_id==='4688');
          if(procs.length===0) return null;
          const kw = (ctx.procKeywords||'').split(',').map(s=>s.trim().toLowerCase()).filter(Boolean);
          const hits=[];
          for(const e of procs){
            const ed = parseEventData(e.eventdata);
            const name = (ed.new_process_name || ed.process_name || e.task_category || '').toLowerCase();
            const cmd  = (ed.command_line || ed.process_command_line || e.eventdata || '').toLowerCase();
            if(kw.some(k=>name.includes(k) || cmd.includes(k))){
              hits.push({time:e.date_time, user:e.user||'', process:name, cmd:cmd.slice(0,180)});
            }
          }
          if(hits.length===0) return null;
          return { evidence:{count:hits.length, examples:hits.slice(0,10)}, message:`Found ${hits.length} process creation(s) matching risky keywords.` };
        },
        remediation: [
          "Constrain PowerShell to Constrained Language Mode; log Script Block (4104).",
          "Harden with Attack Surface Reduction rules and WDAC/AppLocker.",
          "Investigate the parent process and user account for each hit."
        ]
      },
      R4672_special_privs: {
        title: "Special privileges assigned (4672)",
        severity: "medium",
        detect: (events)=>{
          const hits = events.filter(e=>e.event_id==='4672');
          if(hits.length===0) return null;
          return { evidence:{count:hits.length}, message:`${hits.length} privileged logon(s) detected (likely admin accounts).` };
        },
        remediation: [
          "Use dedicated, MFA‑protected admin accounts for admin tasks only.",
          "Alert on 4672 outside business hours or from unusual hosts.",
          "Review membership of Administrators and Domain Admins."
        ]
      },
      R4624_rdp_success: {
        title: "RDP/remote logon success (4624/Type 10 or 1149)",
        severity: "medium",
        detect: (events)=>{
          // 1149 from TerminalServices-RemoteConnectionManager OR 4624 with LogonType 10
          const rdp1149 = events.filter(e=>e.event_id==='1149').length;
          let rdp4624 = 0;
          for(const e of events){
            if(e.event_id==='4624'){
              const ed = parseEventData(e.eventdata);
              const lt = (ed.logon_type || ed.logontype || '').toString();
              if(lt==='10'){ rdp4624++; }
            }
          }
          const total = rdp1149 + rdp4624;
          if(total===0) return null;
          return { evidence:{count:total, byId:{'1149':rdp1149,'4624_type10':rdp4624}}, message:`Detected ${total} successful remote logon event(s).` };
        },
        remediation: [
          "Disable direct RDP from the internet; require VPN or Azure Bastion.",
          "Enforce MFA for remote desktop users.",
          "Limit which users can log on via RDP; monitor geolocation anomalies."
        ]
      },
      R4720_user_created: {
        title: "New local/domain user created (4720)",
        severity: "high",
        detect: (events)=>{
          const hits = events.filter(e=>e.event_id==='4720');
          if(hits.length===0) return null;
          const users = hits.map(e=>parseEventData(e.eventdata).target_user_name || 'Unknown');
          return { evidence:{count:hits.length, users:users.slice(0,10)}, message:`${hits.length} user creation event(s) detected.` };
        },
        remediation: [
          "Verify each new account’s business justification.",
          "Require approvals and tickets for account lifecycle events.",
          "Monitor for immediate group elevation (4728/4732) after creation."
        ]
      },
      R4728_4732_group_add: {
        title: "User added to privileged group (4728/4732)",
        severity: "high",
        detect: (events)=>{
          const hits = events.filter(e=>e.event_id==='4728' || e.event_id==='4732');
          if(hits.length===0) return null;
          const details = hits.map(e=>parseEventData(e.eventdata));
          return { evidence:{count:hits.length, examples:details.slice(0,10)}, message:`Detected ${hits.length} group membership change(s).` };
        },
        remediation: [
          "Require approvals for privileged group changes.",
          "Use Privileged Access Management / PIM for time‑bound access.",
          "Alert on changes to Administrators, Remote Desktop Users, Domain Admins, etc."
        ]
      },
      R4648_explicit_creds: {
        title: "Logon with explicit credentials (4648)",
        severity: "low",
        detect: (events)=>{
          const hits = events.filter(e=>e.event_id==='4648');
          if(hits.length===0) return null;
          return { evidence:{count:hits.length}, message:`${hits.length} event(s) where alternate credentials were used.` };
        },
        remediation: [
          "Check for credential theft attempts or lateral movement.",
          "Limit use of runas/alternate creds; prefer Just‑Enough‑Admin."
        ]
      }
    };

    function severityBadge(sev){
      const cls = sev==='critical'?'sev-critical':sev==='high'?'sev-high':sev==='medium'?'sev-medium':'sev-low';
      return `<span class="badge ${cls}">${sev.toUpperCase()}</span>`;
    }

    function analyzeEvents(allEvents, ctx){
      const results=[];
      for(const [id, rule] of Object.entries(rules)){
        try{
          const hit = rule.detect(allEvents, ctx);
          if(hit){
            results.push({ id, title: rule.title, severity: rule.severity, message: hit.message, evidence: hit.evidence, remediation: rule.remediation });
          }
        }catch(e){ console.error('Rule failed', id, e); }
      }
      // Sort by severity then title
      const order = {critical:0, high:1, medium:2, low:3};
      results.sort((a,b)=> (order[a.severity]-order[b.severity]) || a.title.localeCompare(b.title));
      return results;
    }

    function renderFindings(findings){
      if(findings.length===0){
        return '<p class="ok">No suspicious patterns matched the selected rules. That does not guarantee the system is clean—consider increasing log scope/time range.</p>';
      }
      let html='';
      for(const f of findings){
        html += `<div class="card"><h3>${severityBadge(f.severity)} ${htmlEscape(f.title)}</h3>`;
        html += `<p>${htmlEscape(f.message)}</p>`;
        if(f.evidence){
          html += '<details><summary>Evidence</summary>';
          html += `<pre>${htmlEscape(JSON.stringify(f.evidence, null, 2))}</pre>`;
          html += '</details>';
        }
        if(f.remediation && f.remediation.length){
          html += '<div><strong>How to fix / reduce risk:</strong><ul>';
          for(const step of f.remediation){ html += `<li>${htmlEscape(step)}</li>`; }
          html += '</ul></div>';
        }
        html += '</div>';
      }
      return html;
    }

    function detectHeaders(headerRow){
      const map={};
      headerRow.forEach((h,idx)=> map[normalizeHeader(h)] = idx);
      function get(row, nameCandidates){
        for(const n of nameCandidates){
          const idx = map[normalizeHeader(n)];
          if(idx !== undefined){ return row[idx]; }
        }
        return '';
      }
      return { get };
    }

    function loadFiles(files){
      return Promise.all([...files].map(f => new Promise((resolve,reject)=>{
        const reader = new FileReader();
        reader.onload = () => resolve({name:f.name, text: reader.result});
        reader.onerror = reject;
        reader.readAsText(f);
      })));
    }

    function extractEventsFromCSV(csvText){
      const rows = parseCSV(csvText);
      if(rows.length<2) return [];
      const headers = rows[0];
      const helper = detectHeaders(headers);
      const events = [];
      for(let i=1;i<rows.length;i++){
        const r = rows[i];
        if(r.length===1 && r[0].trim()==='') continue;
        const ev = {
          raw: r,
          date_time: helper.get(r, ['Date and Time','TimeCreated','Time Created','Created']),
          provider: helper.get(r, ['Provider Name','Source','Provider']),
          event_id: helper.get(r, ['Event ID','EventID','ID']).toString(),
          task_category: helper.get(r, ['Task Category','TaskCategory','Task']),
          level: helper.get(r, ['Level']),
          user: helper.get(r, ['User','User Name','Security ID','Account Name']),
          computer: helper.get(r, ['Computer','Computer Name','Hostname']),
          eventdata: helper.get(r, ['EventData','Rendered Description','General','Message'])
        };
        // normalize event_id to digits only
        ev.event_id = (ev.event_id||'').toString().match(/\d+/)?.[0] || '';
        events.push(ev);
      }
      return events;
    }

    function summarize(events){
      const byId = bucketBy(events, e=>e.event_id);
      const byProvider = bucketBy(events, e=>e.provider);
      const total = events.length;
      let html = `<div><span class="pill">Events: <strong>${total}</strong></span>` +
                 `<span class="pill">Distinct Event IDs: <strong>${byId.length}</strong></span>` +
                 `<span class="pill">Distinct Providers: <strong>${byProvider.length}</strong></span>` +
                 `<span class="pill muted">Generated: ${nowISO()}</span></div>`;
      html += '<h3>Top Event IDs</h3>';
      html += renderTable(byId.slice(0,10).map(([k,v])=>({id:k,count:v})), [
        {header:'Event ID', render:x=>htmlEscape(x.id)},
        {header:'Count', render:x=>htmlEscape(x.count)}
      ]);
      html += '<h3>Top Providers</h3>';
      html += renderTable(byProvider.slice(0,10).map(([k,v])=>({prov:k,count:v})), [
        {header:'Provider', render:x=>htmlEscape(x.prov)},
        {header:'Count', render:x=>htmlEscape(x.count)}
      ]);
      return html;
    }

    let lastFindings = null;
    let lastSummary = null;
    let lastRawCounts = null;

    document.getElementById('analyze').addEventListener('click', async ()=>{
      const input = document.getElementById('file');
      if(!input.files.length){ alert('Please select one or more CSV files exported from Event Viewer.'); return; }
      const threshold = parseInt(document.getElementById('threshold').value || '5', 10);
      const procKeywords = document.getElementById('procKeywords').value;
      const files = await loadFiles(input.files);
      let allEvents = [];
      for(const f of files){
        const evs = extractEventsFromCSV(f.text);
        allEvents = allEvents.concat(evs);
      }
      if(allEvents.length===0){
        document.getElementById('summary').innerHTML = '<p class="warn">No events parsed. Ensure your export is CSV and includes headers like "Event ID", "Date and Time", and "EventData/Message".</p>';
        return;
      }
      const ctx = { threshold, procKeywords };
      const findings = analyzeEvents(allEvents, ctx);
      const sum = summarize(allEvents);
      lastFindings = findings;
      lastSummary = sum;
      // raw counts
      const byId = bucketBy(allEvents, e=>e.event_id);
      lastRawCounts = byId;

      document.getElementById('summary').innerHTML = sum;
      document.getElementById('findings').innerHTML = '<h2>Findings & Recommendations</h2>' + renderFindings(findings);
      document.getElementById('raw').innerHTML = '<h2>Raw Event ID Counts</h2>' + renderTable(byId.map(([k,v])=>({id:k,count:v})), [
        {header:'Event ID', render:x=>htmlEscape(x.id)},
        {header:'Count', render:x=>htmlEscape(x.count)}
      ]);
      window.scrollTo({top:0,behavior:'smooth'});
    });

    document.getElementById('download').addEventListener('click', ()=>{
      const summary = lastSummary || '<p>(No analysis run yet)</p>';
      const findings = lastFindings ? renderFindings(lastFindings) : '<p>(No analysis run yet)</p>';
      const raw = lastRawCounts ? renderTable(lastRawCounts.map(([k,v])=>({id:k,count:v})), [
        {header:'Event ID', render:x=>htmlEscape(x.id)},
        {header:'Count', render:x=>htmlEscape(x.count)}
      ]) : '<p>(No analysis run yet)</p>';

      const content = `<!DOCTYPE html><html><head><meta charset="utf-8"><title>Windows Log Auditor Report</title></head>
      <body style="font-family:Arial,Helvetica,sans-serif;padding:20px">
      <h1>Windows Log Auditor Report</h1>
      <p>Generated: ${nowISO()}</p>
      <h2>Summary</h2>${summary}
      <h2>Findings & Recommendations</h2>${findings}
      <h2>Raw Event ID Counts</h2>${raw}
      <hr><p style="opacity:.7">This report was generated locally by the Windows Log Auditor (client-side HTML app).</p>
      </body></html>`;
      const blob = new Blob([content], {type:'text/html'});
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'windows-log-auditor-report.html';
      a.click();
      setTimeout(()=>URL.revokeObjectURL(url), 1000);
    });
  </script>
</body>
</html>
