function getCurrentUser() {
    try {
        const data = localStorage.getItem('user');
        return data ? JSON.parse(data) : null;
    } catch (e) {
        return null;
    }
}

function getAccessToken() {
    return localStorage.getItem('access_token');
}

async function authFetch(url, options) {
    const opts = options || {};
    opts.headers = opts.headers || {};
    const token = getAccessToken();
    if (token) {
        opts.headers['Authorization'] = 'Bearer ' + token;
        opts.headers['Content-Type'] = opts.headers['Content-Type'] || 'application/json';
    }
    const resp = await fetch(url, opts);
    if (resp.status === 401) {
        const refreshed = await tryRefreshToken();
        if (refreshed) {
            const newToken = getAccessToken();
            opts.headers['Authorization'] = 'Bearer ' + newToken;
            return fetch(url, opts);
        }
        return resp;
    }
    return resp;
}

async function tryRefreshToken() {
    const refreshToken = localStorage.getItem('refresh_token');
    if (!refreshToken) return false;
    try {
        const resp = await fetch('/api/auth/refresh', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ refresh_token: refreshToken })
        });
        if (!resp.ok) {
            logout();
            return false;
        }
        const data = await resp.json();
        localStorage.setItem('access_token', data.access_token);
        return true;
    } catch (e) {
        logout();
        return false;
    }
}

function logout() {
    localStorage.removeItem('access_token');
    localStorage.removeItem('refresh_token');
    localStorage.removeItem('user');
    sessionStorage.removeItem('lastReport');
    window.location.href = '/login';
}

function esc(str) {
    if (!str) return '';
    const div = document.createElement('div');
    div.textContent = str;
    return div.innerHTML;
}

function initAuthUI() {
    const user = getCurrentUser();
    const loginBtn = document.getElementById('loginBtn');
    const registerBtn = document.getElementById('registerBtn');
    const userInfo = document.getElementById('userInfo');
    const userDisplay = document.getElementById('userDisplay');
    const navAdmin = document.getElementById('navAdmin');

    if (user) {
        if (loginBtn) loginBtn.style.display = 'none';
        if (registerBtn) registerBtn.style.display = 'none';
        if (userInfo) userInfo.style.display = 'inline';
        if (userDisplay) userDisplay.textContent = user.username || user.email;
        if (navAdmin && user.role === 'admin') navAdmin.style.display = 'inline';
    } else {
        if (loginBtn) loginBtn.style.display = 'inline';
        if (registerBtn) registerBtn.style.display = 'inline';
        if (userInfo) userInfo.style.display = 'none';
        if (navAdmin) navAdmin.style.display = 'none';
    }
}

document.addEventListener('DOMContentLoaded', initAuthUI);

function getLastReport() {
    try {
        const data = sessionStorage.getItem('lastReport');
        return data ? JSON.parse(data) : null;
    } catch (e) {
        return null;
    }
}

function saveLastReport(data) {
    sessionStorage.setItem('lastReport', JSON.stringify(data));
}

function toggleDomain(header) {
    header.classList.toggle('collapsed');
}

function updateProgress() {
    const radios = document.querySelectorAll('#assessmentForm input[type="radio"]:checked');
    const total = document.querySelectorAll('#assessmentForm .control-item').length;
    const assessed = radios.length;
    const pct = total > 0 ? Math.round(assessed / total * 100) : 0;

    const fill = document.getElementById('progressFill');
    const text = document.getElementById('progressText');
    if (fill) fill.style.width = pct + '%';
    if (text) text.textContent = assessed + ' / ' + total + ' controls assessed';
}

function initAssessment() {
    const form = document.getElementById('assessmentForm');
    if (!form) return;

    form.addEventListener('change', function(e) {
        if (e.target.type === 'radio') updateProgress();
    });

    form.addEventListener('reset', function() {
        setTimeout(updateProgress, 50);
    });

    form.addEventListener('submit', async function(e) {
        e.preventDefault();
        const overlay = document.getElementById('loadingOverlay');
        overlay.style.display = 'flex';

        const formData = new FormData(form);
        const controls = [];

        const items = document.querySelectorAll('.control-item');
        items.forEach(function(item) {
            const cid = item.dataset.controlId;
            const status = formData.get('status_' + cid) || 'not_implemented';
            const evidence = formData.get('evidence_' + cid) || '';
            const notes = formData.get('notes_' + cid) || '';
            controls.push({
                control_id: cid,
                status: status,
                evidence: evidence,
                notes: notes
            });
        });

        try {
            const resp = await fetch('/api/assess', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ controls: controls })
            });
            const result = await resp.json();
            saveLastReport(result);
            window.location.href = '/report';
        } catch (err) {
            alert('Error: ' + err.message);
        } finally {
            overlay.style.display = 'none';
        }
    });

    updateProgress();
}

function renderDashboard(data) {
    const noData = document.getElementById('noDataMessage');
    const content = document.getElementById('dashboardContent');
    if (!data || !data.gap_analysis) {
        if (noData) noData.style.display = 'block';
        if (content) content.style.display = 'none';
        return;
    }

    if (noData) noData.style.display = 'none';
    if (content) content.style.display = 'block';

    const ga = data.gap_analysis;

    document.getElementById('overallScore').textContent = ga.overall_score + '%';
    document.getElementById('implementedCount').textContent = ga.implemented;
    document.getElementById('partialCount').textContent = ga.partial;
    document.getElementById('missingCount').textContent = ga.missing;

    renderDomainChart(ga.compliance_by_domain);
    renderRegulatoryChart(data.regulatory_analysis);
    renderTopGaps(ga.gaps);
}

function renderDomainChart(complianceByDomain) {
    const container = document.getElementById('domainChart');
    if (!container) return;

    const domainNames = Object.keys(complianceByDomain);
    if (domainNames.length === 0) {
        container.innerHTML = '<p class="text-muted">No domain data available.</p>';
        return;
    }

    let html = '<div class="chart-bars">';
    domainNames.forEach(function(domain) {
        const d = complianceByDomain[domain];
        const pct = d.score || 0;
        const color = pct >= 80 ? '#16a34a' : pct >= 50 ? '#d97706' : '#dc2626';
        html += '<div class="chart-bar">';
        html += '<div class="chart-bar-label">' + domain + '</div>';
        html += '<div class="chart-bar-track">';
        html += '<div class="chart-bar-fill" style="width:' + pct + '%;background:' + color + ';"></div>';
        html += '</div>';
        html += '<div class="chart-bar-value">' + pct + '%</div>';
        html += '</div>';
    });
    html += '</div>';

    html += '<div style="margin-top:16px;display:grid;grid-template-columns:repeat(auto-fill,minmax(180px,1fr));gap:8px;">';
    domainNames.forEach(function(domain) {
        const d = complianceByDomain[domain];
        html += '<div class="domain-card" style="padding:12px;">';
        html += '<h3>' + domain + '</h3>';
        html += '<div class="domain-stat success">Implemented: ' + d.implemented + '</div>';
        html += '<div class="domain-stat warning">Partial: ' + d.partial + '</div>';
        html += '<div class="domain-stat danger">Missing: ' + d.missing + '</div>';
        html += '</div>';
    });
    html += '</div>';

    container.innerHTML = html;
}

function renderRegulatoryChart(regulatoryAnalysis) {
    const container = document.getElementById('regulatoryChart');
    if (!container || !regulatoryAnalysis) {
        if (container) container.innerHTML = '<p class="text-muted">No regulatory data available.</p>';
        return;
    }

    let html = '';
    regulatoryAnalysis.forEach(function(reg) {
        const color = reg.compliance_pct >= 80 ? '#16a34a' : reg.compliance_pct >= 50 ? '#d97706' : '#dc2626';
        html += '<div class="chart-bar">';
        html += '<div class="chart-bar-label">' + reg.regulation_id + '</div>';
        html += '<div class="chart-bar-track">';
        html += '<div class="chart-bar-fill" style="width:' + reg.compliance_pct + '%;background:' + color + ';"></div>';
        html += '</div>';
        html += '<div class="chart-bar-value">' + reg.compliance_pct + '%</div>';
        html += '</div>';
    });

    container.innerHTML = html;
}

function renderTopGaps(gaps) {
    const container = document.getElementById('topGapsList');
    if (!container) return;

    if (!gaps || gaps.length === 0) {
        container.innerHTML = '<p class="text-muted">No gaps found. Great job!</p>';
        return;
    }

    const top = gaps.slice(0, 5);
    let html = '';
    top.forEach(function(gap) {
        html += '<div class="gap-item">';
        html += '<h4>' + gap.control_id + ' - ' + gap.control_name + '</h4>';
        html += '<p>' + gap.description + '</p>';
        html += '<div class="gap-guidance">' + gap.implementation_guidance + '</div>';
        html += '</div>';
    });

    if (gaps.length > 5) {
        html += '<p class="text-muted" style="margin-top:8px;">+ ' + (gaps.length - 5) + ' more gaps. See full report for details.</p>';
    }

    container.innerHTML = html;
}

function renderReport(data) {
    const noData = document.getElementById('noDataMessage');
    const content = document.getElementById('reportContent');
    if (!data || !data.gap_analysis) {
        if (noData) noData.style.display = 'block';
        if (content) content.style.display = 'none';
        return;
    }

    if (noData) noData.style.display = 'none';
    if (content) content.style.display = 'block';

    const ga = data.gap_analysis;
    const ra = data.regulatory_analysis;

    renderExecSummary(ga);
    renderGapsList(ga.gaps, ga.compliance_by_domain);
    renderDomainBreakdown(ga.compliance_by_domain);
    renderRegulatoryBreakdown(ra);
    renderRecommendations(ga, ra);
}

function renderExecSummary(ga) {
    const container = document.getElementById('execSummary');
    if (!container) return;

    container.innerHTML =
        '<div class="score-card primary"><div class="score-value">' + ga.overall_score + '%</div><div class="score-label">Overall Compliance</div></div>' +
        '<div class="score-card success"><div class="score-value">' + ga.implemented + '</div><div class="score-label">Implemented (' + Math.round(ga.implemented/ga.total_controls*100) + '%)</div></div>' +
        '<div class="score-card warning"><div class="score-value">' + ga.partial + '</div><div class="score-label">Partial (' + Math.round(ga.partial/ga.total_controls*100) + '%)</div></div>' +
        '<div class="score-card danger"><div class="score-value">' + ga.missing + '</div><div class="score-label">Gaps (' + Math.round(ga.missing/ga.total_controls*100) + '%)</div></div>';
}

function renderGapsList(gaps, complianceByDomain) {
    const container = document.getElementById('gapsList');
    const domainFilter = document.getElementById('domainFilter');
    if (!container) return;

    if (domainFilter) {
        const domains = Object.keys(complianceByDomain);
        domainFilter.innerHTML = '<option value="all">All Domains</option>';
        domains.forEach(function(d) {
            domainFilter.innerHTML += '<option value="' + d + '">' + d + '</option>';
        });
    }

    window.filterGaps = function() {
        const search = (document.getElementById('gapSearch') || {}).value || '';
        const domain = (document.getElementById('domainFilter') || {}).value || 'all';

        let filtered = gaps || [];
        if (domain !== 'all') {
            filtered = filtered.filter(function(g) { return g.domain === domain; });
        }
        if (search) {
            const q = search.toLowerCase();
            filtered = filtered.filter(function(g) {
                return g.control_id.toLowerCase().includes(q) ||
                       g.control_name.toLowerCase().includes(q) ||
                       g.description.toLowerCase().includes(q);
            });
        }

        if (filtered.length === 0) {
            container.innerHTML = '<p class="text-muted">No gaps match your criteria.</p>';
            return;
        }

        let html = '';
        filtered.forEach(function(gap) {
            html += '<div class="gap-item">';
            html += '<h4>' + gap.control_id + ' - ' + gap.control_name + ' <small>(' + gap.domain + ')</small></h4>';
            html += '<p>' + gap.description + '</p>';
            html += '<div class="gap-guidance"><strong>Recommended Action:</strong> ' + gap.implementation_guidance + '</div>';
            if (gap.mapped_regulations && gap.mapped_regulations.length > 0) {
                html += '<div class="gap-regs">';
                html += '<small>Related regulations: ';
                gap.mapped_regulations.forEach(function(reg) {
                    html += '<span class="reg-badge">' + reg + '</span> ';
                });
                html += '</small></div>';
            }
            html += '</div>';
        });
        container.innerHTML = html;
    };

    window.filterGaps();
}

function renderDomainBreakdown(complianceByDomain) {
    const container = document.getElementById('domainBreakdown');
    if (!container) return;

    let html = '';
    Object.keys(complianceByDomain).forEach(function(domain) {
        const d = complianceByDomain[domain];
        html += '<div class="domain-card">';
        html += '<h3>' + domain + '</h3>';
        html += '<div class="domain-stat">Score: <strong>' + d.score + '%</strong></div>';
        html += '<div class="domain-stat success">Implemented: ' + d.implemented + '/' + d.total + '</div>';
        html += '<div class="domain-stat warning">Partial: ' + d.partial + '/' + d.total + '</div>';
        html += '<div class="domain-stat danger">Missing: ' + d.missing + '/' + d.total + '</div>';
        html += '</div>';
    });

    container.innerHTML = html;
}

function renderRegulatoryBreakdown(regulatoryAnalysis) {
    const container = document.getElementById('regulatoryBreakdown');
    if (!container || !regulatoryAnalysis) {
        if (container) container.innerHTML = '<p class="text-muted">No regulatory data available.</p>';
        return;
    }

    let html = '';
    regulatoryAnalysis.forEach(function(reg) {
        const level = reg.compliance_pct >= 80 ? 'high' : reg.compliance_pct >= 50 ? 'medium' : 'low';

        html += '<div class="regulation-item">';
        html += '<div class="regulation-header" onclick="this.nextElementSibling.style.display = this.nextElementSibling.style.display === \'none\' ? \'block\' : \'none\'">';
        html += '<div><h3>' + reg.regulation_name + '</h3><small>' + reg.jurisdiction + ' - ' + reg.description + '</small></div>';
        html += '<div><span class="regulation-badge ' + level + '">' + reg.compliance_pct + '% Compliant</span></div>';
        html += '</div>';
        html += '<div class="regulation-body">';

        reg.article_details.forEach(function(article) {
            const statusClass = article.status === 'compliant' ? 'compliant' : article.status === 'partially_compliant' ? 'partial' : 'non-compliant';
            const statusText = article.status === 'compliant' ? 'Compliant' : article.status === 'partially_compliant' ? 'Partial' : 'Non-Compliant';

            html += '<div class="article-row">';
            html += '<div class="article-status ' + statusClass + '"></div>';
            html += '<div style="flex:1;"><strong>' + article.article_id + '</strong> - ' + article.title + '</div>';
            html += '<div style="flex:1;font-size:0.8rem;color:var(--gray-500);">' + article.description + '</div>';
            html += '<div style="font-size:0.8rem;font-weight:600;">' + statusText + '</div>';
            html += '</div>';
        });

        html += '</div></div>';
    });

    container.innerHTML = html;
}

function renderRecommendations(ga, ra) {
    const container = document.getElementById('recommendations');
    if (!container) return;

    const recs = [];

    if (ga.missing > 0) {
        recs.push({
            title: 'Address ' + ga.missing + ' Missing Controls',
            detail: 'Focus on implementing the ' + ga.missing + ' controls that are not yet in place. Prioritize based on risk assessment and regulatory requirements.'
        });
    }

    if (ga.partial > 0) {
        recs.push({
            title: 'Strengthen ' + ga.partial + ' Partially Implemented Controls',
            detail: 'Review the ' + ga.partial + ' partially implemented controls and close the remaining gaps to achieve full implementation.'
        });
    }

    const lowComplianceRegs = (ra || []).filter(function(r) { return r.compliance_pct < 80; });
    if (lowComplianceRegs.length > 0) {
        lowComplianceRegs.forEach(function(reg) {
            const missingArticles = reg.article_details.filter(function(a) { return a.status !== 'compliant'; });
            recs.push({
                title: 'Improve ' + reg.regulation_id + ' Compliance (' + reg.compliance_pct + '%)',
                detail: missingArticles.length + ' articles need attention. Focus on implementing the missing controls mapped to: ' +
                    missingArticles.map(function(a) { return a.article_id; }).join(', ') + '.'
            });
        });
    }

    if (ga.overall_score < 50) {
        recs.push({
            title: 'Consider a Formal Gap Assessment',
            detail: 'Your overall compliance score is below 50%. Consider engaging a qualified ISO 27001 auditor for a formal gap assessment and roadmap development.'
        });
    }

    if (recs.length === 0) {
        recs.push({
            title: 'Maintain Current Posture',
            detail: 'Your organization appears to have strong compliance. Continue monitoring and maintaining controls through regular internal audits and reviews.'
        });
        recs.push({
            title: 'Consider Certification',
            detail: 'If not already certified, consider pursuing formal ISO 27001 certification to validate your ISMS.'
        });
    }

    let html = '';
    recs.forEach(function(rec) {
        html += '<div class="recommendation-item">';
        html += '<h4>' + rec.title + '</h4>';
        html += '<p style="font-size:0.85rem;color:var(--gray-500);">' + rec.detail + '</p>';
        html += '</div>';
    });

    container.innerHTML = html;
}

function exportReport() {
    const data = getLastReport();
    if (!data) {
        alert('No report data to export.');
        return;
    }

    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'infosec_gap_analysis_report.json';
    a.click();
    URL.revokeObjectURL(url);
}
