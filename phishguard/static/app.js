const $=s=>document.querySelector(s), form=$('#scan-form'), input=$('#url'), button=$('#scan'), result=$('#result'), error=$('#error');
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const pretty=s=>String(s||'').replaceAll('_',' ').replace(/\b\w/g,c=>c.toUpperCase());
const riskClass=s=>['critical','high'].includes(s)?'danger':s==='medium'?'warning':'safe';
function evidenceRows(items){return items?.length?items.map(x=>`<div class="evidence-item"><span class="severity ${riskClass(x.severity)}"></span><div class="evidence-copy"><b>${esc(pretty(x.code||x.feature))}</b><p>${esc(x.detail||'Indicator detected.')}</p></div><span class="points">${x.points?`+${esc(x.points)}`:'INFO'}</span></div>`).join(''):'<p class="empty-state">No indicators were triggered by this layer.</p>'}
function engineCard(name,data){let status='Available';let note='';if(name==='domain_intelligence'&&!data.enrichment_performed) {status='Passive';note='Live enrichment not requested.'} if(name==='web_content'){status='Offline';note=data.detail} if(name==='ml_intelligence'&&!data.available){status='Not configured';note=data.reason} if(name==='threat_intelligence'){status=data.matched?'Match found':'No local match';note=`${data.entries_loaded} local entries loaded.`} if(name==='unicode_security'){status=data.evidence?.length?`${data.evidence.length} Unicode signal(s)`:'No Unicode signal';note=data.method} if(name==='infrastructure_intelligence'){status=data.local_or_private_target?'Local/private target':data.tunnel_infrastructure?'Tunnel infrastructure':data.campaign_tracking_markers?.length?'Campaign markers':'No infrastructure signal';note=data.limitations?.[0]||''} if(name==='brand_intelligence'){status=data.impersonation_suspected?'Impersonation signal':data.recognized_brand?`Recognized: ${data.recognized_brand}`:'No brand match';note=data.registry_scope} return `<article class="engine-result"><div><span>${esc(pretty(name))}</span><b>${esc(status)}</b></div><p>${esc(note)}</p></article>`}
function renderResult(d){const cls=riskClass(d.risk_level);const engines=d.engines||{};result.innerHTML=`<div class="result-block"><div class="result-head"><div><span class="overline">INVESTIGATION RESULT</span><div class="risk-line"><strong class="risk-score">${d.risk_score}<small>/100</small></strong><span class="risk-pill ${cls}">${esc(d.risk_level)} risk</span></div><p class="result-url">${esc(d.normalized_url)}</p></div><button id="download-json" class="secondary-button" type="button">Export JSON ↓</button></div><div class="score-track"><span class="${cls}" style="width:${d.risk_score}%"></span></div><div class="result-columns"><div><h3>Evidence ledger <span>${d.evidence.length} signals</span></h3><div class="evidence-list">${evidenceRows(d.evidence)}</div></div><div><h3>Engine status</h3><div class="engine-results">${Object.entries(engines).map(([k,v])=>engineCard(k,v)).join('')}</div></div></div><div class="caveat"><b>Interpretation</b><p>This is a triage score, not a calibrated probability. A low score does not prove legitimacy. Validate high-impact findings with trusted intelligence.</p></div><details class="technical-details"><summary>Technical features and limitations</summary><pre>${esc(JSON.stringify({features:d.features,limitations:d.limitations},null,2))}</pre></details></div>`;result.hidden=false;result.classList.remove('enter');void result.offsetWidth;result.classList.add('enter');$('#download-json').onclick=()=>download(d,'phishguard-investigation.json')}
function download(data,name){const blob=new Blob([JSON.stringify(data,null,2)],{type:'application/json'}),a=document.createElement('a'),u=URL.createObjectURL(blob);a.href=u;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(u),1000)}
form.addEventListener('submit',async e=>{e.preventDefault();result.hidden=true;error.hidden=true;button.disabled=true;button.innerHTML='<span class="spinner"></span> Analysing';try{const r=await fetch('/api/analyze',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({url:input.value,enrich:$('#enrich').checked})});const d=await r.json();if(!r.ok)throw new Error(d.detail||'Analysis failed');renderResult(d)}catch(e){error.textContent=e.message;error.hidden=false}finally{button.disabled=false;button.innerHTML='Run investigation <span>↗</span>'}});
document.querySelectorAll('.example').forEach(b=>b.addEventListener('click',()=>{input.value=b.dataset.url;input.focus()}));
$('#inspect-html').addEventListener('click',async()=>{const box=$('#html-result'),btn=$('#inspect-html');box.hidden=true;btn.disabled=true;btn.innerHTML='<span class="spinner"></span> Inspecting';try{const r=await fetch('/api/analyze/html',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({html:$('#html-source').value,page_url:$('#page-url').value||'https://unknown.invalid/'})});const d=await r.json();if(!r.ok)throw new Error(d.detail||'HTML inspection failed');box.innerHTML=`<div class="html-output"><div class="html-output-head"><b>Offline inspection complete</b><span>${d.evidence.length} findings</span></div>${evidenceRows(d.evidence)}<div class="html-counts">Password inputs: <b>${d.password_input_count}</b> · Forms: <b>${d.form_count}</b> · External iframes: <b>${d.external_iframes.length}</b> · External scripts: <b>${d.external_scripts.length}</b></div></div>`;box.hidden=false;box.classList.add('enter')}catch(e){box.textContent=e.message;box.hidden=false}finally{btn.disabled=false;btn.innerHTML='Inspect HTML <span>↗</span>'}});

// Email investigation is passive: file bytes are read as text and never executed.
const emailButton = $('#analyze-email');
const emailResult = $('#email-result');
const emailError = $('#email-error');
let selectedEmailText = '';

function showEmailError(message) {
  emailError.textContent = message;
  emailError.hidden = false;
  emailError.scrollIntoView({ block: 'nearest' });
}

document.querySelectorAll('[data-email-mode]').forEach(tab => tab.addEventListener('click', () => {
  document.querySelectorAll('[data-email-mode]').forEach(item => {
    const active = item === tab;
    item.classList.toggle('active', active);
    item.setAttribute('aria-selected', String(active));
  });
  $('#email-paste-panel').hidden = tab.dataset.emailMode !== 'paste';
  $('#email-file-panel').hidden = tab.dataset.emailMode !== 'file';
  emailError.hidden = true;
}));

$('#email-file').addEventListener('change', async event => {
  const file = event.target.files?.[0];
  selectedEmailText = '';
  $('#email-file-name').textContent = '';
  emailError.hidden = true;
  if (!file) return;
  if (!file.name.toLowerCase().endsWith('.eml')) {
    event.target.value = '';
    showEmailError('Please select an .eml email file. Other file types are not accepted here.');
    return;
  }
  if (file.size === 0 || file.size > 2_000_000) {
    event.target.value = '';
    showEmailError(file.size === 0 ? 'The selected email file is empty.' : 'Email file exceeds the 2 MB limit.');
    return;
  }
  try {
    selectedEmailText = await file.text();
    if (!selectedEmailText.trim()) throw new Error('The selected email file is empty or unreadable.');
    $('#email-file-name').textContent = `Selected: ${file.name} · ${file.size.toLocaleString()} bytes`;
  } catch (error) {
    selectedEmailText = '';
    event.target.value = '';
    showEmailError(error.message || 'Could not read the selected email file.');
  }
});

function emailEngineCards(engines) {
  const entries = [
    ['Sender identity', engines.sender_identity, x => `From: ${x.from_domain || 'not supplied'} · Reply-To: ${x.reply_to_domain || 'not supplied'}`],
    ['Email authentication', engines.email_authentication, x => `SPF ${x.claims?.spf || 'unknown'} · DKIM ${x.claims?.dkim || 'unknown'} · DMARC ${x.claims?.dmarc || 'unknown'}`],
    ['Header forensics', engines.header_forensics, x => `${x.received_hops ?? 0} Received hops · ${x.message_id_present ? 'Message-ID present' : 'Message-ID absent'}`],
    ['Sender domain intelligence', engines.sender_domain_intelligence, x => `${x.enrichment_performed ? 'DNS/TLS/RDAP enrichment attempted' : 'Passive only'} · ${x.hostname || x.status || 'unknown'}`],
    ['URL intelligence', engines.url_intelligence, x => `${x.links_analyzed ?? 0}/${x.links_found ?? 0} links analysed locally`],
    ['OAuth security', engines.oauth_security, x => `${x.authorization_links?.length ?? 0} authorization-style links · verify app identity and scopes`],
    ['Attachment analysis', engines.attachment_analysis, x => `${x.attachments?.length ?? 0} attachments · no execution`],
    ['Language / social engineering', engines.language_social_engineering, x => `${x.urgency_terms?.length ?? 0} urgency · ${x.credential_terms?.length ?? 0} credential · ${x.payment_terms?.length ?? 0} payment cues`],
    ['Unknown-threat anomaly', engines.unknown_threat_anomaly, x => `${x.category_count ?? 0} independent categories · ${x.method || 'not available'}`],
  ];
  return entries.filter(([, data]) => data).map(([name, data, summary]) =>
    `<article class="email-engine"><b>${esc(name)}</b><span>${esc(summary(data))}</span></article>`
  ).join('');
}

function renderEmail(data) {
  const cls = riskClass(data.risk_level);
  const engines = data.engines || {};
  const links = engines.url_intelligence?.results || [];
  const attachments = engines.attachment_analysis?.attachments || [];
  const oauth = engines.oauth_security?.authorization_links || [];
  const linkRows = links.length ? links.map(item =>
    `<div class="email-link-row"><b>${esc(item.url)}</b><p>${esc(item.risk_level || 'unavailable')} risk · ${esc(item.risk_score ?? '—')}/100 · ${esc(item.hostname || item.analysis_error || '')}</p></div>`
  ).join('') : '<p class="empty-state">No HTTP(S) links were found in the supplied content.</p>';
  const attachmentRows = attachments.length ? attachments.map(item =>
    `<div class="attachment-row"><b>${esc(item.filename)}</b><p>${esc(item.content_type)} · ${esc(item.size_bytes)} bytes · SHA-256 ${esc(item.sha256)}${item.dangerous_extension ? ' · risky extension' : ''}${item.double_extension ? ' · double extension' : ''}</p></div>`
  ).join('') : '<p class="empty-state">No MIME attachments found.</p>';
  const oauthRows = oauth.length ? oauth.map(item =>
    `<div class="attachment-row"><b>${esc(item.host)}</b><p>Client ID: ${item.client_id_present ? 'present' : 'not visible'} · High-risk scopes: ${esc(item.high_privilege_scopes?.join(', ') || 'none identified')} · Redirect URI: ${esc(item.redirect_uri || 'not visible')}</p></div>`
  ).join('') : '<p class="empty-state">No OAuth-style authorization URL detected. This does not rule out OAuth abuse.</p>';

  emailResult.innerHTML = `<div class="email-result enter"><div class="email-result-head"><div><span class="overline">EMAIL INVESTIGATION RESULT</span><div class="risk-line"><strong class="risk-score">${Number(data.risk_score) || 0}<small>/100</small></strong><span class="risk-pill ${cls}">${esc(data.risk_level || 'unknown')} risk</span></div><h3>${esc(data.subject || '(No subject supplied)')}</h3><p class="email-meta">From: ${esc(data.from || 'Not supplied')} · Date: ${esc(data.date || 'Not supplied')}</p></div><button id="email-json" class="secondary-button" type="button">Export JSON ↓</button></div><div class="score-track"><span class="${cls}" style="width:${Math.max(0, Math.min(100, Number(data.risk_score) || 0))}%"></span></div><div class="email-result-grid"><div><h4>Evidence ledger · ${data.evidence.length} findings</h4><div class="evidence-list">${evidenceRows(data.evidence)}</div></div><div><h4>Embedded links · ${links.length}</h4>${linkRows}<h4 class="result-subheading">Attachments · ${attachments.length}</h4>${attachmentRows}<h4 class="result-subheading">OAuth review · ${oauth.length}</h4>${oauthRows}</div></div><h4 class="result-subheading">Engine coverage</h4><div class="email-engine-grid">${emailEngineCards(engines)}</div><div class="email-disclaimer"><b>Investigator caveat:</b> ${esc((data.limitations || []).join(' '))}</div></div>`;
  emailResult.hidden = false;
  emailResult.classList.remove('enter');
  void emailResult.offsetWidth;
  emailResult.classList.add('enter');
  $('#email-json').addEventListener('click', () => download(data, 'phishguard-email-investigation.json'));
}

emailButton.addEventListener('click', async () => {
  const fromFile = !$('#email-file-panel').hidden;
  const raw = fromFile ? selectedEmailText : $('#email-source').value;
  emailError.hidden = true;
  emailResult.hidden = true;
  if (!raw.trim()) {
    showEmailError(fromFile ? 'Choose a valid .eml file first.' : 'Paste the email content first.');
    return;
  }
  if (new Blob([raw]).size > 2_000_000) {
    showEmailError('Email content exceeds the 2 MB limit.');
    return;
  }
  emailButton.disabled = true;
  emailButton.setAttribute('aria-busy', 'true');
  emailButton.innerHTML = '<span class="spinner"></span> Reviewing email…';
  try {
    const response = await fetch('/api/analyze/email', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' },
      body: JSON.stringify({ raw_email: raw, enrich: $('#email-enrich').checked }),
    });
    const data = await response.json().catch(() => ({ detail: `Server returned an unreadable response (HTTP ${response.status}). Confirm that the local PhishGuard service is running.` }));
    if (!response.ok) throw new Error(typeof data.detail === 'string' ? data.detail : `Email analysis failed (HTTP ${response.status}).`);
    if (!data || data.analysis_type !== 'email' || !Array.isArray(data.evidence) || !data.engines) {
      throw new Error('The API returned an incomplete email-analysis result. Restart PhishGuard and try again.');
    }
    renderEmail(data);
    emailResult.scrollIntoView({ behavior: 'smooth', block: 'start' });
  } catch (error) {
    showEmailError(`Email investigation failed: ${error.message || 'Unexpected error'}`);
  } finally {
    emailButton.disabled = false;
    emailButton.removeAttribute('aria-busy');
    emailButton.innerHTML = 'Analyse email <span>↗</span>';
  }
});
