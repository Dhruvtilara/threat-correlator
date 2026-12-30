function esc(val) {
    return String(val ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

document.addEventListener('DOMContentLoaded', () => {
    const urlParams = new URLSearchParams(window.location.search);
    const id = urlParams.get('id');
    
    if (!id) {
        showError('loadingState', 'No Incident ID provided in URL.');
        return;
    }
    
    fetchIncidentDetail(id);
});

async function fetchIncidentDetail(id) {
    showLoading('loadingState');
    try {
        const incident = await api(`/api/v1/incidents/${encodeURIComponent(id)}`);
        document.getElementById('loadingState').style.display = 'none';
        document.getElementById('incidentContent').style.display = 'grid';
        
        renderIncident(incident);
    } catch (err) {
        if (err.message === "MOCK_NOT_FOUND") {
            showEmpty('loadingState', `Detailed mock data for ${id} is not available in the demo environment. Try INC-0187.`);
        } else {
            showError('loadingState', `Failed to load incident: ${err.message}`);
        }
    }
}

function renderIncident(inc) {
    // 1. Header
    document.getElementById('incTitle').textContent = inc.title;
    document.getElementById('incId').textContent = inc.id;
    document.getElementById('incRisk').textContent = inc.risk_score;
    document.getElementById('incOpened').textContent = fmtDateTime(inc.opened_at);
    document.getElementById('incLastSeen').textContent = fmtDateTime(inc.last_seen_at);
    
    const priorityPill = document.getElementById('incPriority');
    priorityPill.textContent = inc.priority;
    priorityPill.className = `priority-pill color-${inc.priority}`;
    
    const contrastPill = document.getElementById('contrastIncPriority');
    contrastPill.textContent = inc.priority;
    contrastPill.className = `priority-pill color-${inc.priority}`;

    // Compute actual individual event priorities rather than assuming P4.
    const prioOrder = ['P1', 'P2', 'P3', 'P4'];
    const presentPrios = [...new Set((inc.events || []).map(e => e.individual_priority || 'P4'))]
        .sort((a, b) => prioOrder.indexOf(a) - prioOrder.indexOf(b));
    const highestEvPrio = presentPrios[0] || 'P4';
    const contrastEvPill = document.getElementById('contrastEventPriority');
    contrastEvPill.textContent = presentPrios.length ? presentPrios.join(' / ') : 'P4';
    contrastEvPill.className = `priority-pill color-${highestEvPrio}`;
    document.getElementById('contrastDesc').textContent = presentPrios.length
        ? `Individual events scored ${presentPrios.join(' / ')} on their own (highest: ${highestEvPrio}); correlation scored the combined incident as ${inc.priority}.`
        : `Correlated incident priority: ${inc.priority}.`;

    // 2. Risk Breakdown (Stacked Bar)
    const breakdown = inc.risk_breakdown || {};
    const segments = ['model_confidence', 'asset_criticality', 'exploitability', 'blast_radius', 'kill_chain_depth', 'recency'];
    const colors = ['#dc2626', '#ea580c', '#ca8a04', '#64748b', '#3b82f6', '#8b5cf6'];
    
    const bar = document.getElementById('riskBar');
    const labels = document.getElementById('riskLabels');
    bar.innerHTML = '';
    labels.innerHTML = '';
    
    segments.forEach((seg, i) => {
        const data = breakdown[seg] || { raw: 0, weight: 0, points: 0 };
        const pct = inc.risk_score > 0 ? (data.points / inc.risk_score) * 100 : 0;
        
        bar.insertAdjacentHTML('beforeend', `<div class="stacked-segment" style="width: ${pct}%; background-color: ${colors[i]}" title="${esc(seg)}: ${esc(data.raw)} x ${esc(data.weight)} = ${esc(data.points)}"></div>`);
        labels.insertAdjacentHTML('beforeend', `<div class="risk-label" style="color: ${colors[i]}">${esc(seg.replace(/_/g, ' '))}<br><strong style="color:white">${Number(data.points).toFixed(1)} pts</strong></div>`);
    });

    // 3. Summary
    document.getElementById('incSummary').textContent = inc.summary;

    // 4. Kill Chain
    const kcContainer = document.getElementById('killChain');
    kcContainer.innerHTML = '';
    (inc.kill_chain || []).forEach(stage => {
        kcContainer.insertAdjacentHTML('beforeend', `
            <div class="kc-stage">
                <div class="kc-tactic">${esc(stage.tactic)}</div>
                <div class="kc-tech">${esc(stage.technique_id)} - ${esc(stage.technique)}</div>
                <div style="font-size: 11px; margin-top: 10px; color: var(--accent-blue);">${esc(stage.event_count)} events</div>
            </div>
        `);
    });

    // 5. Entity Graph (server-rendered SVG)
    document.getElementById('entityGraphContainer').innerHTML = inc.entity_graph_svg || '';

    // 6. Threat Intel
    const tiContainer = document.getElementById('threatIntel');
    tiContainer.innerHTML = '';
    (inc.threat_intel || []).forEach(ti => {
        let loudHtml = '';
        if (ti.in_kev) {
            loudHtml = `<div style="background: rgba(239, 68, 68, 0.2); border: 1px solid var(--accent-red); color: var(--accent-red); padding: 10px; border-radius: 4px; margin-bottom: 10px; font-weight: bold;">CISA KEV MATCH: Listed as Actively Exploited</div>`;
        }
        tiContainer.insertAdjacentHTML('beforeend', `
            ${loudHtml}
            <div style="font-size: 13px; line-height: 1.6;">
                <strong>${esc(ti.value)}</strong> (${esc(ti.name)})<br>
                Source: ${esc(ti.source)}<br>
                EPSS: ${esc(ti.epss ?? 'N/A')}<br>
                Triggered by path: <code class="path-chip">${esc(ti.triggered_by_path ?? 'N/A')}</code><br>
                Matched Asset: ${esc(ti.matched_asset ?? 'None')} (${esc(ti.matched_software ?? 'N/A')})
            </div>
        `);
    });

    // 7. Similar Past Incident
    if (inc.similar_incident) {
        const sim = inc.similar_incident;
        const chips = (sim.shared || []).map(s => `<span style="background:var(--bg-hover); padding:2px 8px; border-radius:12px; font-size:11px; margin:2px; display:inline-block;">${esc(s)}</span>`).join('');
        document.getElementById('similarIncident').innerHTML = `
            <div style="display:flex; align-items:center; gap: 15px; margin-bottom: 15px;">
                <div style="font-size: 32px; font-weight: bold; color: var(--accent-blue);">${(Number(sim.similarity) * 100).toFixed(0)}%</div>
                <div>Match to <strong>${esc(sim.id)}</strong><br><span style="color:var(--text-secondary); font-size:12px;">${esc(sim.days_ago)} days ago • Verdict: ${esc(sim.verdict)}</span></div>
            </div>
            <div><strong>Shared Entities &amp; Tactics:</strong><br><div style="margin-top: 8px;">${chips}</div></div>
        `;
    } else {
        document.getElementById('similarIncident').innerHTML = `<div style="color:var(--text-secondary)">No highly similar past incidents found.</div>`;
    }

    // 8. Events Table
    const tbody = document.getElementById('eventsTbody');
    tbody.innerHTML = '';
    (inc.events || []).forEach(ev => {
        const prio = ev.individual_priority || 'P4';
        const prioCell = `<span class="priority-pill color-${esc(prio)}">${esc(prio)}</span>`;
        
        const tr = document.createElement('tr');
        tr.style.cursor = 'pointer';
        tr.onclick = () => {
            const evRow = document.getElementById(`ev-details-${ev.id}`);
            if (evRow) evRow.style.display = evRow.style.display === 'none' ? 'table-row' : 'none';
        };
        
        tr.innerHTML = `
            <td>${esc(fmtTime(ev.ts))}</td>
            <td style="font-family:monospace">${esc(ev.src_ip)}</td>
            <td style="font-family:monospace">${esc(ev.url_path)}</td>
            <td>${esc(ev.http_status)}</td>
            <td>${esc(ev.pred_class)}</td>
            <td>${ev.pred_confidence != null ? Number(ev.pred_confidence).toFixed(2) : '-'}</td>
            <td>${prioCell}</td>
        `;
        tbody.appendChild(tr);

        const evHtml = (ev.evidence || []).map(e => `
            <tr>
                <td style="padding:4px 0;"><strong>${esc(e.feature)}</strong></td>
                <td>Value: ${esc(e.value ?? 'absent')}</td>
                <td>Baseline: ${esc(e.baseline)}</td>
                <td><span style="color:var(--accent-red)">Deviation: ${esc(e.deviation)}</span></td>
                <td><em>${esc(e.note)}</em></td>
            </tr>
        `).join('');

        const evTr = document.createElement('tr');
        evTr.id = `ev-details-${ev.id}`;
        evTr.style.display = 'none';
        evTr.style.backgroundColor = 'var(--bg-dark)';
        evTr.innerHTML = `<td colspan="7"><div style="padding: 15px; border-left: 3px solid var(--accent-blue);"><table style="width:100%; font-size:12px;">${evHtml}</table></div></td>`;
        tbody.appendChild(evTr);
    });

    // 9. Recommendations
    const recContainer = document.getElementById('recommendations');
    recContainer.innerHTML = '';
    const recs = inc.recommendations || {};
    ['containment', 'eradication', 'recovery', 'hunt'].forEach(group => {
        if (!recs[group] || recs[group].length === 0) return;
        
        let html = `<div class="rec-group"><h4>${esc(group)}</h4>`;
        recs[group].forEach(r => {
            let q = r.query ? `<div class="rec-query">${esc(r.query)}</div>` : '';
            html += `
                <div class="rec-item">
                    <div style="display:flex; justify-content:space-between; margin-bottom:8px;">
                        <span class="rec-id">${esc(r.id)}</span>
                        <span style="font-size:11px; color:var(--text-secondary)">ETA: ${esc(r.eta_min)}m • ${esc(r.owner)}</span>
                    </div>
                    <div style="font-size:13px; font-weight:bold; margin-bottom:5px;">${esc(r.action)}</div>
                    <div style="font-size:12px; color:var(--text-secondary);">Rollback: ${esc(r.rollback)}</div>
                    ${q}
                </div>
            `;
        });
        html += `</div>`;
        recContainer.insertAdjacentHTML('beforeend', html);
    });

    // 10. Narrative (rendered safely via textContent)
    const narContainer = document.getElementById('incNarrative');
    narContainer.innerHTML = '';
    (inc.narrative || '').split('\n\n').filter(Boolean).forEach(p => {
        const el = document.createElement('p');
        el.style.marginBottom = '10px';
        el.textContent = p;
        narContainer.appendChild(el);
    });
}

async function submitFeedback(label) {
    const id = new URLSearchParams(window.location.search).get('id');
    try {
        const res = await api(`/api/v1/incidents/${encodeURIComponent(id)}/feedback`, {
            method: 'POST',
            body: JSON.stringify({ label, analyst: "demo" })
        });
        if (res.ok) {
            alert(`Incident marked as ${res.new_status}. ${res.labels_pending} labels pending.`);
            window.location.href = 'incidents.html';
        }
    } catch (err) {
        alert("Failed to submit feedback.");
    }
}
