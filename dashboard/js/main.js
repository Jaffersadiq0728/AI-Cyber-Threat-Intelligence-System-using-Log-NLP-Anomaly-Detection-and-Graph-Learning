/**
 * AI Cyber Threat Intelligence System - Main Application Logic
 * Initializes Socket.IO connection, handles navigation, and updates UI state.
 */

document.addEventListener('DOMContentLoaded', () => {
    // --- State ---
    let state = {
        alerts: [],
        alertsTotal: 0,
        timeline: [],
        metrics: null,
        mitre: null,
        attackPaths: [],
        graphData: null
    };

    // --- DOM Elements ---
    const connectionStatus = document.getElementById('connection-status');
    const alertCountBadge = document.getElementById('alert-count-badge');
    const lastUpdated = document.getElementById('last-updated');
    const btnRefresh = document.getElementById('btn-refresh');
    const pageTitle = document.getElementById('page-title');
    const navItems = document.querySelectorAll('.nav-item');
    const sections = document.querySelectorAll('.content-section');
    const sidebar = document.getElementById('sidebar');
    const menuToggle = document.getElementById('menu-toggle');
    const alertsFeed = document.getElementById('alerts-feed');
    const alertsTableBody = document.getElementById('alerts-table-body');
    const severityFilter = document.getElementById('severity-filter');
    const ingestForm = document.getElementById('ingest-form');
    const ingestResult = document.getElementById('ingest-result');

    // Stats
    const statCritical = document.getElementById('stat-critical');
    const statHigh = document.getElementById('stat-high');
    const statMedium = document.getElementById('stat-medium');
    const statTotalLogs = document.getElementById('stat-total-logs');

    // Modal
    const modal = document.getElementById('alert-modal');
    const modalClose = document.getElementById('modal-close');
    const modalBody = document.getElementById('modal-body');

    // --- Navigation & Mobile Menu ---
    menuToggle.addEventListener('click', () => {
        sidebar.classList.toggle('open');
    });

    navItems.forEach(item => {
        item.addEventListener('click', () => {
            const tempSection = item.getAttribute('data-section');
            if (!tempSection) return;

            // Update nav active state
            navItems.forEach(n => n.classList.remove('active'));
            item.classList.add('active');

            // Update title
            pageTitle.textContent = item.querySelector('span').textContent;

            // Show section
            sections.forEach(s => s.classList.remove('active'));
            document.getElementById(`section-${tempSection}`).classList.add('active');

            // Close mobile menu
            if (window.innerWidth <= 768) {
                sidebar.classList.remove('open');
            }

            // Trigger specific renders if needed
            if (tempSection === 'attack-graph' && window.renderGraph) {
                setTimeout(() => window.renderGraph(state.graphData, state.attackPaths), 100);
            } else if (tempSection === 'models' && window.renderMetricsUI) {
                setTimeout(() => window.renderMetricsUI(state.metrics), 100);
            }
        });
    });

    // --- Socket.IO Connection ---
    const socket = io({
        reconnectionDelayMax: 10000,
        transports: ['websocket', 'polling']
    });

    socket.on('connect', () => {
        connectionStatus.className = 'connection-status connected';
        connectionStatus.querySelector('span:last-child').textContent = 'Connected (Live)';
        fetchInitialData();
    });

    socket.on('disconnect', () => {
        connectionStatus.className = 'connection-status disconnected';
        connectionStatus.querySelector('span:last-child').textContent = 'Disconnected';
    });

    // --- Socket Events ---
    socket.on('alert_new', (alert) => {
        // Add to front of timeline/alerts list
        state.alerts.unshift(alert);
        state.alertsTotal++;
        if (state.alerts.length > 500) state.alerts.pop();
        
        updateUI();
        
        // Notification
        if (alert.severity === 'critical') {
            showToast(`CRITICAL THREAT: ${alert.attack_type} detected from ${alert.source_ip}`, 'error');
        }
    });

    socket.on('alerts_update', (data) => {
        state.alerts = data.alerts || [];
        state.alertsTotal = data.total || state.alerts.length;
        updateUI();
    });

    socket.on('graph_update', (data) => {
        state.graphData = data;
        if (document.getElementById('section-attack-graph').classList.contains('active') && window.renderGraph) {
            window.renderGraph(state.graphData, state.attackPaths);
        }
    });

    socket.on('metrics_update', (data) => {
        state.metrics = data;
        if (window.renderMetricsUI) window.renderMetricsUI(state.metrics);
    });

    // --- Data Fetching ---
    async function fetchInitialData() {
        try {
            const [statusRes, alertsRes, metricsRes, mitreRes, pathsRes] = await Promise.all([
                fetch('/api/status'),
                fetch('/api/alerts?per_page=50'),
                fetch('/api/metrics'),
                fetch('/api/mitre'),
                fetch('/api/attack-paths')
            ]);

            const status = await statusRes.json();
            const alertsData = await alertsRes.json();
            
            state.alerts = alertsData.alerts || [];
            state.alertsTotal = alertsData.total || 0;
            state.metrics = await metricsRes.json();
            state.mitre = await mitreRes.json();
            const pathsData = await pathsRes.json();
            state.attackPaths = pathsData.paths || [];

            if (status.total_logs_processed) {
                statTotalLogs.textContent = status.total_logs_processed.toLocaleString();
            }

            updateUI();

            if (window.renderMitreMatrix) {
                window.renderMitreMatrix(state.mitre);
            }
            if (window.renderAttackPathsList) {
                window.renderAttackPathsList(state.attackPaths);
            }

        } catch (error) {
            console.error('Error fetching initial data:', error);
            showToast('Failed to load dashboard data. Assuming demo mode.', 'error');
            loadDemoData(); // fallback
        }
    }

    btnRefresh.addEventListener('click', () => {
        fetchInitialData();
        socket.emit('request_graph');
    });

    // --- UI Updating ---
    function updateUI() {
        // Update clock
        const now = new Date();
        lastUpdated.textContent = `Last updated: ${now.toLocaleTimeString()}`;

        // Update counts
        alertCountBadge.textContent = state.alertsTotal > 99 ? '99+' : state.alertsTotal;

        let crit = 0, high = 0, med = 0;
        state.alerts.forEach(a => {
            if (a.severity === 'critical') crit++;
            else if (a.severity === 'high') high++;
            else if (a.severity === 'medium') med++;
        });

        statCritical.textContent = crit;
        statHigh.textContent = high;
        statMedium.textContent = med;

        renderAlertsFeed();
        renderAlertsTable();

        // Update charts (from charts.js)
        if (window.updateDashboardCharts) {
            window.updateDashboardCharts(state.alerts);
        }
    }

    // --- Renders ---
    function renderAlertsFeed() {
        alertsFeed.innerHTML = '';
        // take top 10 most recent
        const recent = state.alerts.slice(0, 10);
        
        if (recent.length === 0) {
            alertsFeed.innerHTML = '<div style="padding:20px; text-align:center; color:var(--text-muted)">No alerts detected yet.</div>';
            return;
        }

        recent.forEach(alert => {
            const div = document.createElement('div');
            div.className = 'alert-item';
            
            const time = new Date(alert.timestamp).toLocaleTimeString([], {hour: '2-digit', minute:'2-digit', second:'2-digit'});
            
            div.innerHTML = `
                <div class="alert-severity-dot ${alert.severity}"></div>
                <div class="alert-content">
                    <div class="alert-title">${formatAttackType(alert.attack_type)}</div>
                    <div class="alert-meta">${time} • Src: ${alert.source_ip}</div>
                </div>
                <div class="alert-score ${alert.severity}">${(alert.threat_score * 100).toFixed(0)}</div>
            `;
            
            div.addEventListener('click', () => openAlertModal(alert));
            alertsFeed.appendChild(div);
        });
    }

    function renderAlertsTable() {
        const filterVal = severityFilter.value;
        alertsTableBody.innerHTML = '';
        
        let filtered = state.alerts;
        if (filterVal) {
            filtered = filtered.filter(a => a.severity === filterVal);
        }

        if (filtered.length === 0) {
            alertsTableBody.innerHTML = '<tr><td colspan="8" style="text-align:center">No alerts match criteria.</td></tr>';
            return;
        }

        filtered.slice(0, 50).forEach(alert => {
            const tr = document.createElement('tr');
            const time = new Date(alert.timestamp).toLocaleString();
            const mitreId = alert.mitre ? alert.mitre.technique_id : '-';
            
            tr.innerHTML = `
                <td><span class="severity-badge ${alert.severity}">${alert.severity}</span></td>
                <td>${time}</td>
                <td>${alert.source_ip}</td>
                <td>${alert.dest_ip}</td>
                <td>${formatAttackType(alert.attack_type)}</td>
                <td>${mitreId}</td>
                <td><span style="color:var(--text-white); font-weight:600">${alert.threat_score.toFixed(3)}</span></td>
                <td><button class="btn btn-sm" onclick="window.viewAlert('${alert.id}')">View</button></td>
            `;
            alertsTableBody.appendChild(tr);
        });
    }

    severityFilter.addEventListener('change', renderAlertsTable);

    window.viewAlert = function(id) {
        const alert = state.alerts.find(a => a.id === id);
        if (alert) openAlertModal(alert);
    };

    function openAlertModal(alert) {
        const time = new Date(alert.timestamp).toLocaleString();
        
        let mitreHtml = '';
        if (alert.mitre) {
            mitreHtml = `
                <div class="detail-row"><span class="label">MITRE Tactic</span><span class="value">${alert.mitre.tactic}</span></div>
                <div class="detail-row"><span class="label">MITRE Technique</span><span class="value">${alert.mitre.technique_id}: ${alert.mitre.technique_name}</span></div>
            `;
        }

        let scoresHtml = '';
        if (alert.score_components) {
            scoresHtml = `
                <div class="detail-row" style="margin-top:16px;"><strong>Score Breakdown</strong><span></span></div>
                <div class="detail-row"><span class="label">Anomaly Score (NLP+ML)</span><span class="value">${alert.score_components.anomaly_score.toFixed(3)}</span></div>
                <div class="detail-row"><span class="label">Graph Score (GNN)</span><span class="value">${alert.score_components.gnn_score.toFixed(3)}</span></div>
                <div class="detail-row"><span class="label">MITRE Base Risk</span><span class="value">${alert.score_components.mitre_severity.toFixed(3)}</span></div>
                <div class="detail-row"><span class="label">Contextual Risk</span><span class="value">${alert.score_components.context_score.toFixed(3)}</span></div>
            `;
        }
        
        modalBody.innerHTML = `
            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:16px;">
                <span class="severity-badge ${alert.severity}" style="font-size:0.9rem">${alert.severity.toUpperCase()}</span>
                <span style="font-family:var(--font-mono); font-size:1.2rem; font-weight:bold; color:var(--text-white)">Score: ${(alert.threat_score * 100).toFixed(1)}/100</span>
            </div>
            
            <div class="detail-row"><span class="label">Alert ID</span><span class="value">${alert.id}</span></div>
            <div class="detail-row"><span class="label">Timestamp</span><span class="value">${time}</span></div>
            <div class="detail-row"><span class="label">Attack Type</span><span class="value">${formatAttackType(alert.attack_type)}</span></div>
            
            <div style="display:flex; gap:10px; margin: 16px 0;">
                <div style="flex:1; background:rgba(0,0,0,0.2); padding:10px; border-radius:4px;">
                    <div style="font-size:0.7rem; color:var(--text-muted); margin-bottom:4px;">SOURCE</div>
                    <div style="font-family:var(--font-mono); font-size:0.9rem; color:var(--text-white)">${alert.source_ip}</div>
                    <div style="font-family:var(--font-mono); font-size:0.8rem; color:var(--text-secondary)">Port ${alert.source_port}</div>
                    <div style="font-family:var(--font-mono); font-size:0.8rem; color:var(--text-secondary)">User: ${alert.username || '-'}</div>
                </div>
                <div style="display:flex; align-items:center; color:var(--neon-red);">&rarr;</div>
                <div style="flex:1; background:rgba(0,0,0,0.2); padding:10px; border-radius:4px;">
                    <div style="font-size:0.7rem; color:var(--text-muted); margin-bottom:4px;">DESTINATION</div>
                    <div style="font-family:var(--font-mono); font-size:0.9rem; color:var(--text-white)">${alert.dest_ip}</div>
                    <div style="font-family:var(--font-mono); font-size:0.8rem; color:var(--text-secondary)">Port ${alert.dest_port}</div>
                    <div style="font-family:var(--font-mono); font-size:0.8rem; color:var(--text-secondary)">Proto: ${alert.protocol}</div>
                </div>
            </div>

            ${mitreHtml}
            ${scoresHtml}

            <div class="explanation">
                <strong>AI Explanation:</strong><br/>
                ${alert.explanation}
            </div>

            <div style="margin-top:16px;">
                <div style="font-size:0.8rem; color:var(--text-muted); margin-bottom:6px; font-weight:600;">RAW LOG (Snippet)</div>
                <div style="background:rgba(0,0,0,0.4); padding:10px; border-radius:4px; font-family:var(--font-mono); font-size:0.75rem; color:var(--text-secondary); word-break:break-all; max-height:100px; overflow-y:auto;">
                    ${alert.log_message || 'N/A'}
                </div>
            </div>
        `;
        modal.classList.add('active');
    }

    modalClose.addEventListener('click', () => {
        modal.classList.remove('active');
    });

    // Close modal on click outside
    modal.addEventListener('click', (e) => {
        if (e.target === modal) {
            modal.classList.remove('active');
        }
    });

    // --- Log Ingestion Form ---
    ingestForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        
        const msg = document.getElementById('ingest-message').value;
        const src = document.getElementById('ingest-src-ip').value;
        const dst = document.getElementById('ingest-dst-ip').value;
        
        const payload = {
            message: msg,
            source_ip: src || '192.168.1.100',
            dest_ip: dst || '10.0.1.5',
            timestamp: new Date().toISOString()
        };

        try {
            const res = await fetch('/api/ingest', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
            const data = await res.json();
            
            ingestResult.innerHTML = `<span style="color:var(--neon-green)">✓ ${data.message}</span>`;
            setTimeout(() => { ingestResult.innerHTML = ''; }, 3000);
            
            // Clear message but keep IPs for quick testing
            document.getElementById('ingest-message').value = '';
        } catch (err) {
            ingestResult.innerHTML = `<span style="color:var(--neon-red)">✗ Failed to submit: ${err.message}</span>`;
        }
    });

    // --- Utilities ---
    function formatAttackType(type) {
        if (!type || type === 'none') return 'Anomaly / Unknown';
        return type.split('_').map(w => w.charAt(0).toUpperCase() + w.slice(1)).join(' ');
    }

    function showToast(message, type = 'info') {
        const toast = document.createElement('div');
        toast.style.position = 'fixed';
        toast.style.bottom = '20px';
        toast.style.right = '20px';
        toast.style.padding = '12px 20px';
        toast.style.borderRadius = '8px';
        toast.style.background = type === 'error' ? 'var(--bg-card)' : 'var(--bg-card)';
        toast.style.border = type === 'error' ? '1px solid var(--neon-red)' : '1px solid var(--neon-blue)';
        toast.style.color = 'var(--text-white)';
        toast.style.boxShadow = '0 4px 12px rgba(0,0,0,0.5)';
        toast.style.zIndex = '9999';
        toast.style.fontFamily = 'var(--font-sans)';
        toast.style.fontSize = '0.9rem';
        toast.style.opacity = '0';
        toast.style.transform = 'translateY(20px)';
        toast.style.transition = 'all 0.3s ease';
        
        toast.innerHTML = `<span style="color:${type==='error'?'var(--neon-red)':'var(--neon-blue)'}; margin-right:8px; font-weight:bold">${type==='error'?'!':'ℹ'}</span> ${message}`;
        
        document.body.appendChild(toast);
        
        // animate in
        setTimeout(() => {
            toast.style.opacity = '1';
            toast.style.transform = 'translateY(0)';
        }, 10);
        
        // animate out
        setTimeout(() => {
            toast.style.opacity = '0';
            toast.style.transform = 'translateY(20px)';
            setTimeout(() => toast.remove(), 300);
        }, 5000);
    }

    // --- Background Particles Animation ---
    const canvas = document.getElementById('particles-canvas');
    const ctx = canvas.getContext('2d');
    let particles = [];

    function resizeCanvas() {
        canvas.width = window.innerWidth;
        canvas.height = window.innerHeight;
    }
    window.addEventListener('resize', resizeCanvas);
    resizeCanvas();

    class Particle {
        constructor() {
            this.x = Math.random() * canvas.width;
            this.y = Math.random() * canvas.height;
            this.vx = (Math.random() - 0.5) * 0.5;
            this.vy = (Math.random() - 0.5) * 0.5;
            this.radius = Math.random() * 1.5;
            this.color = Math.random() > 0.8 ? 'rgba(0, 255, 136, 0.4)' : 'rgba(100, 116, 139, 0.2)';
        }
        update() {
            this.x += this.vx;
            this.y += this.vy;
            if (this.x < 0 || this.x > canvas.width) this.vx *= -1;
            if (this.y < 0 || this.y > canvas.height) this.vy *= -1;
        }
        draw() {
            ctx.beginPath();
            ctx.arc(this.x, this.y, this.radius, 0, Math.PI * 2);
            ctx.fillStyle = this.color;
            ctx.fill();
        }
    }

    for (let i = 0; i < 50; i++) particles.push(new Particle());

    function animateParticles() {
        ctx.clearRect(0, 0, canvas.width, canvas.height);
        particles.forEach(p => {
            p.update();
            p.draw();
        });
        requestAnimationFrame(animateParticles);
    }
    animateParticles();

    // Fallback Demo Data Generator if API is down
    function loadDemoData() {
        // Just creates some fake alerts so UI isn't totally blank
        const severities = ['critical', 'high', 'medium', 'low'];
        const attacks = ['brute_force', 'sql_injection', 'xss', 'port_scan', 'malware_c2'];
        
        for(let i=0; i<45; i++) {
            const sev = severities[Math.floor(Math.random() * (i < 5 ? 2 : 4))];
            state.alerts.push({
                id: Math.random().toString(36).substring(7),
                timestamp: new Date(Date.now() - Math.random() * 86400000).toISOString(),
                severity: sev,
                threat_score: sev === 'critical' ? 0.95 : (sev === 'high' ? 0.8 : (sev === 'medium' ? 0.6 : 0.4)),
                source_ip: `192.168.1.${Math.floor(Math.random()*100)}`,
                dest_ip: `10.0.1.${Math.floor(Math.random()*20)}`,
                attack_type: attacks[Math.floor(Math.random() * attacks.length)],
                log_message: "DEMO MODE: API not connected. Displaying synthetic data."
            });
        }
        state.alertsTotal = state.alerts.length;
        updateUI();
    }
});
