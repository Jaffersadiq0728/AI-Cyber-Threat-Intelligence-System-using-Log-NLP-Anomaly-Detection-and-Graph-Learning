/**
 * AI Cyber Threat Intelligence System - D3.js Graph Visualization
 * Force-directed layout for network traffic and attack paths.
 */

window.renderGraph = function(data, attackPaths) {
    if (!data || !data.nodes || data.nodes.length === 0) {
        document.getElementById('attack-graph-svg').innerHTML = 
            '<text x="50%" y="50%" fill="#64748b" text-anchor="middle">No graph data available. Run the analysis pipeline.</text>';
        return;
    }

    const container = document.getElementById('attack-graph-container');
    const width = container.clientWidth;
    const height = container.clientHeight;

    const svg = d3.select('#attack-graph-svg')
        .attr('viewBox', [0, 0, width, height]);
    
    svg.selectAll("*").remove();

    // Setup zoom container
    const g = svg.append('g');

    const zoom = d3.zoom()
        .scaleExtent([0.1, 4])
        .on('zoom', (event) => {
            g.attr('transform', event.transform);
        });

    svg.call(zoom);

    // Color definitions
    const colors = {
        'normal': '#00ff88',
        'suspicious': '#ffaa00',
        'attacker': '#ff2d55',
        'victim': '#44aaff'
    };

    const typeSymbols = {
        'ip': d3.symbolCircle,
        'user': d3.symbolDiamond,
        'process': d3.symbolSquare,
        'port': d3.symbolTriangle
    };

    // Deep copy data for D3 force layout
    const nodes = data.nodes.map(d => Object.create(d));
    const links = data.links.map(d => Object.create(d));

    const simulation = d3.forceSimulation(nodes)
        .force("link", d3.forceLink(links).id(d => d.id).distance(d => 50 + (1 - (d.anomaly_score || 0)) * 100))
        .force("charge", d3.forceManyBody().strength(-150))
        .force("center", d3.forceCenter(width / 2, height / 2))
        .force("collide", d3.forceCollide().radius(d => Math.sqrt(d.events || 1) * 2 + 15));

    // Links
    const link = g.append("g")
        .attr("stroke-opacity", 0.6)
        .selectAll("line")
        .data(links)
        .join("line")
        .attr("stroke", d => {
            if (d.anomaly_score > 0.8) return "#ff2d55";
            if (d.anomaly_score > 0.5) return "#ffbb33";
            return "rgba(99, 122, 159, 0.3)";
        })
        .attr("stroke-width", d => Math.max(1, Math.min(5, d.weight / 10 + d.anomaly_score * 3)));

    // Nodes
    const node = g.append("g")
        .selectAll("g")
        .data(nodes)
        .join("g")
        .call(drag(simulation));

    // Glow filter
    const defs = svg.append("defs");
    const filter = defs.append("filter")
        .attr("id", "glow");
    filter.append("feGaussianBlur")
        .attr("stdDeviation", "3")
        .attr("result", "coloredBlur");
    const feMerge = filter.append("feMerge");
    feMerge.append("feMergeNode").attr("in", "coloredBlur");
    feMerge.append("feMergeNode").attr("in", "SourceGraphic");

    // Node shapes
    node.append("path")
        .attr("d", d => d3.symbol().type(typeSymbols[d.type] || d3.symbolCircle).size(150 + Math.min(500, (d.events || 1)*5))())
        .attr("fill", d => colors[d.label] || colors.normal)
        .attr("stroke", "#111827")
        .attr("stroke-width", 2)
        .attr("filter", d => d.label !== 'normal' ? "url(#glow)" : null);

    // Node labels
    node.append("text")
        .attr("dx", 12)
        .attr("dy", ".35em")
        .text(d => d.id.includes(':') ? d.id.split(':')[1] : d.id)
        .attr("fill", "#e2e8f0")
        .attr("font-size", d => d.label !== 'normal' ? "12px" : "10px")
        .attr("font-weight", d => d.label !== 'normal' ? "bold" : "normal")
        .style("pointer-events", "none")
        .style("opacity", d => d.label !== 'normal' || (d.degree > 5) ? 1 : 0.2);

    // Tooltips
    node.append("title")
        .text(d => `ID: ${d.id}\nType: ${d.type}\nLabel: ${d.label}\nEvents: ${d.events}\nAttack Type: ${d.attack_type}`);

    simulation.on("tick", () => {
        link
            .attr("x1", d => d.source.x)
            .attr("y1", d => d.source.y)
            .attr("x2", d => d.target.x)
            .attr("y2", d => d.target.y);

        node
            .attr("transform", d => `translate(${d.x},${d.y})`);
    });

    // Buttons
    document.getElementById('graph-reset').onclick = () => {
        svg.transition().duration(750).call(zoom.transform, d3.zoomIdentity);
        node.style('opacity', 1);
        link.style('opacity', 0.6);
    };

    document.getElementById('graph-highlight').onclick = () => {
        node.style('opacity', d => d.label !== 'normal' ? 1 : 0.1);
        link.style('opacity', d => d.anomaly_score > 0.5 ? 0.8 : 0.05);
    };

    function drag(simulation) {
        function dragstarted(event) {
            if (!event.active) simulation.alphaTarget(0.3).restart();
            event.subject.fx = event.subject.x;
            event.subject.fy = event.subject.y;
        }
        function dragged(event) {
            event.subject.fx = event.x;
            event.subject.fy = event.y;
        }
        function dragended(event) {
            if (!event.active) simulation.alphaTarget(0);
            event.subject.fx = null;
            event.subject.fy = null;
        }
        return d3.drag()
            .on("start", dragstarted)
            .on("drag", dragged)
            .on("end", dragended);
    }
};

window.renderAttackPathsList = function(paths) {
    const list = document.getElementById('attack-paths-list');
    if (!list) return;
    
    if (!paths || paths.length === 0) {
        list.innerHTML = '<div style="padding:16px; color:var(--text-muted)">No distinct attack paths identified yet.</div>';
        return;
    }

    let html = '';
    paths.slice(0, 5).forEach((p, i) => {
        let pathStr = p.path.map((node, j) => {
            if (j === p.path.length - 1) return `<span class="path-node">${node}</span>`;
            return `<span class="path-node">${node}</span> <span class="path-arrow">&rarr;</span> `;
        }).join('');

        html += `
            <div class="attack-path-item" style="animation-delay: ${i*0.1}s">
                <div class="attack-path-header">
                    <h4>Path #${i+1}: ${p.source} &rarr; ${p.target}</h4>
                    <span class="risk-score">Risk: ${(p.risk_score * 100).toFixed(0)}</span>
                </div>
                <div class="attack-path-chain">${pathStr}</div>
                <div style="font-size:0.75rem; color:var(--text-muted); margin-top:8px;">Hops: ${p.length - 1}</div>
            </div>
        `;
    });
    list.innerHTML = html;
};

window.renderMitreMatrix = function(mitreData) {
    const matrix = document.getElementById('mitre-matrix');
    if (!matrix || !mitreData) return;

    if (Object.keys(mitreData).length === 0) {
        matrix.innerHTML = '<div style="grid-column:1/-1; padding:20px; color:var(--text-muted)">Awaiting threat detections to populate matrix.</div>';
        return;
    }

    let html = '';
    // Ordering tactics logically
    const tacticOrder = ['Initial Access', 'Discovery', 'Credential Access', 'Lateral Movement', 'Command and Control', 'Exfiltration', 'Impact'];
    
    // Sort keys based on order
    const tactics = Object.keys(mitreData).sort((a,b) => {
        let iA = tacticOrder.indexOf(a); let iB = tacticOrder.indexOf(b);
        if(iA === -1) iA = 99; if(iB === -1) iB = 99;
        return iA - iB;
    });

    tactics.forEach(tactic => {
        const data = mitreData[tactic];
        let techHtml = '';
        
        // Group by techniques to avoid duplicates
        let techCounts = {};
        data.techniques.forEach(t => {
            if(!techCounts[t.id]) techCounts[t.id] = {name: t.name, count: 0};
            techCounts[t.id].count++;
        });

        Object.keys(techCounts).forEach(id => {
            techHtml += `
                <div class="mitre-technique">
                    <div>
                        <div class="mitre-technique-id">${id}</div>
                        <div style="font-size:0.75rem">${techCounts[id].name}</div>
                    </div>
                    <div class="mitre-technique-count">${techCounts[id].count}</div>
                </div>
            `;
        });

        html += `
            <div class="mitre-tactic">
                <div class="mitre-tactic-name">${tactic} (${data.count})</div>
                <div class="mitre-tactic-techs">${techHtml}</div>
            </div>
        `;
    });

    matrix.innerHTML = html;
};
