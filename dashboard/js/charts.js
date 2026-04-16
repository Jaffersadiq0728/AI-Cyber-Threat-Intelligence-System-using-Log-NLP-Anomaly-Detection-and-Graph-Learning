/**
 * AI Cyber Threat Intelligence System - Charts logic (Plotly)
 */

window.updateDashboardCharts = function(alerts) {
    if (!alerts || alerts.length === 0) return;

    // Dark theme layout base
    const layoutBase = {
        paper_bgcolor: 'transparent',
        plot_bgcolor: 'transparent',
        font: { color: '#94a3b8', family: 'Inter, sans-serif' },
        margin: { t: 20, r: 20, l: 40, b: 40 },
        xaxis: { showgrid: true, gridcolor: 'rgba(99, 122, 159, 0.1)', zeroline: false },
        yaxis: { showgrid: true, gridcolor: 'rgba(99, 122, 159, 0.1)', zeroline: false },
        hovermode: 'closest',
        showlegend: false
    };

    // 1. Timeline Chart (Threat Score over Time)
    const sortedAlerts = [...alerts].sort((a,b) => new Date(a.timestamp) - new Date(b.timestamp));
    
    // Group by hour/minute
    let timeBins = {};
    sortedAlerts.forEach(a => {
        let date = new Date(a.timestamp);
        // Round to nearest 5 minutes
        let coeff = 1000 * 60 * 5; 
        let rounded = new Date(Math.round(date.getTime() / coeff) * coeff);
        let k = rounded.toISOString();
        if(!timeBins[k]) timeBins[k] = { count: 0, maxScore: 0 };
        timeBins[k].count++;
        timeBins[k].maxScore = Math.max(timeBins[k].maxScore, a.threat_score);
    });

    const times = Object.keys(timeBins).sort();
    const scores = times.map(t => timeBins[t].maxScore);
    const counts = times.map(t => timeBins[t].count);

    const timelineData = [{
        x: times.map(t => new Date(t)),
        y: scores,
        type: 'scatter',
        mode: 'lines+markers',
        line: { color: '#00ff88', width: 2, shape: 'spline' },
        marker: { 
            size: counts.map(c => Math.min(c * 3 + 4, 15)), 
            color: scores,
            colorscale: [
                [0, '#44aaff'],
                [0.5, '#ffbb33'],
                [0.8, '#ff6b35'],
                [1.0, '#ff2d55']
            ],
            line: { color: '#111827', width: 1 }
        },
        fill: 'tozeroy',
        fillcolor: 'rgba(0, 255, 136, 0.05)',
        text: counts.map((c,i) => `Events: ${c}<br>Max Score: ${scores[i].toFixed(2)}`),
        hoverinfo: 'x+text'
    }];

    Plotly.react('timeline-chart', timelineData, {
        ...layoutBase,
        yaxis: { ...layoutBase.yaxis, range: [0, 1.05], title: 'Max Threat Score' }
    }, {displayModeBar: false});

    // 2. Attack Type Distribution
    let typeCounts = {};
    alerts.forEach(a => {
        let t = formatAttackType(a.attack_type);
        typeCounts[t] = (typeCounts[t] || 0) + 1;
    });

    const types = Object.keys(typeCounts).sort((a,b) => typeCounts[b] - typeCounts[a]);
    const tVals = types.map(t => typeCounts[t]);

    const distData = [{
        y: types.slice(0, 8).reverse(), // Top 8
        x: tVals.slice(0, 8).reverse(),
        type: 'bar',
        orientation: 'h',
        marker: {
            color: '#4488ff',
            opacity: 0.8,
            line: { width: 0 }
        }
    }];

    Plotly.react('attack-dist-chart', distData, {
        ...layoutBase,
        margin: { t: 20, r: 20, l: 120, b: 40 },
    }, {displayModeBar: false});

    // 3. Severity Distribution (Donut)
    let sevCounts = {'critical':0, 'high':0, 'medium':0, 'low':0};
    alerts.forEach(a => {
        if(sevCounts[a.severity] !== undefined) sevCounts[a.severity]++;
    });

    const sevColors = {
        'critical': '#ff2d55',
        'high': '#ff6b35',
        'medium': '#ffbb33',
        'low': '#44aaff'
    };

    const donutData = [{
        values: [sevCounts.critical, sevCounts.high, sevCounts.medium, sevCounts.low],
        labels: ['Critical', 'High', 'Medium', 'Low'],
        type: 'pie',
        hole: 0.6,
        marker: {
            colors: Object.values(sevColors),
            line: { color: '#111827', width: 2 }
        },
        textinfo: 'percent',
        hoverinfo: 'label+value'
    }];

    Plotly.react('severity-chart', donutData, {
        ...layoutBase,
        showlegend: true,
        legend: { orientation: 'h', y: -0.1, x: 0.5, xanchor: 'center' }
    }, {displayModeBar: false});

    // 4. Top IPs
    let ipCounts = {};
    alerts.forEach(a => {
        if(a.source_ip !== 'unknown') {
            ipCounts[a.source_ip] = (ipCounts[a.source_ip] || 0) + 1;
        }
    });

    let topIps = Object.keys(ipCounts).sort((a,b) => ipCounts[b] - ipCounts[a]).slice(0, 5);
    let topIpVals = topIps.map(ip => ipCounts[ip]);

    const ipData = [{
        x: topIps,
        y: topIpVals,
        type: 'bar',
        marker: {
            color: topIpVals,
            colorscale: [
                [0, 'rgba(255, 68, 68, 0.3)'],
                [1, 'rgba(255, 68, 68, 0.9)']
            ]
        }
    }];

    Plotly.react('top-ips-chart', ipData, {
        ...layoutBase,
        xaxis: { ...layoutBase.xaxis, tickangle: -25 }
    }, {displayModeBar: false});
};

window.renderMetricsUI = function(metrics) {
    if (!metrics || !metrics.ensemble) return;

    // Update stat cards
    function updateMetricVal(id, modelKey) {
        const el = document.getElementById(id);
        if(!el) return;
        const m = modelKey === 'ensemble' ? metrics.ensemble : (metrics.individual ? metrics.individual[modelKey] : null);
        if(m && m.f1_score !== undefined) {
            el.textContent = m.f1_score.toFixed(3);
        }
    }

    updateMetricVal('metric-iso-f1', 'isolation_forest');
    updateMetricVal('metric-ae-f1', 'autoencoder');
    updateMetricVal('metric-svm-f1', 'one_class_svm');
    updateMetricVal('metric-ensemble-f1', 'ensemble');

    // Chart: Model Radar / Bar
    const mNames = ['Iso Forest', 'Autoenc', 'OC-SVM', 'Ensemble'];
    const p = [], r = [], f1 = [];
    
    const getM = key => key === 'ensemble' ? metrics.ensemble : (metrics.individual ? metrics.individual[key] : {});
    
    [getM('isolation_forest'), getM('autoencoder'), getM('one_class_svm'), getM('ensemble')].forEach(m => {
        p.push(m.precision || 0);
        r.push(m.recall || 0);
        f1.push(m.f1_score || 0);
    });

    const compData = [
        { x: mNames, y: p, type: 'bar', name: 'Precision', marker: {color: '#44aaff'} },
        { x: mNames, y: r, type: 'bar', name: 'Recall', marker: {color: '#ffbb33'} },
        { x: mNames, y: f1, type: 'bar', name: 'F1 Score', marker: {color: '#00ff88'} }
    ];

    const layoutBase = {
        paper_bgcolor: 'transparent',
        plot_bgcolor: 'transparent',
        font: { color: '#94a3b8', family: 'Inter, sans-serif' },
        barmode: 'group',
        margin: { t: 20, r: 20, l: 40, b: 40 },
        legend: { orientation: 'h', y: -0.2 }
    };

    Plotly.react('model-comparison-chart', compData, layoutBase, {displayModeBar: false});

    // ROC comparison chart
    const rocVals = [
        getM('isolation_forest').roc_auc || 0,
        getM('autoencoder').roc_auc || 0,
        getM('one_class_svm').roc_auc || 0,
        getM('ensemble').roc_auc || 0
    ];

    const rocData = [{
        x: rocVals,
        y: mNames,
        type: 'bar',
        orientation: 'h',
        marker: {
            color: ['#1e293b', '#1e293b', '#1e293b', '#aa44ff'],
            line: { width: 0 }
        }
    }];

    Plotly.react('roc-chart', rocData, {
        ...layoutBase,
        xaxis: { range: [0.5, 1.0], title: 'ROC-AUC' },
        margin: { t: 20, r: 20, l: 80, b: 40 }
    }, {displayModeBar: false});
};

function formatAttackType(type) {
    if (!type || type === 'none') return 'Unknown';
    return type.split('_').map(w => w.charAt(0).toUpperCase() + w.slice(1)).join(' ');
}
