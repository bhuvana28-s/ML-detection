// ============================================================
// CONFIGURATION
// ============================================================
const REFRESH_INTERVAL = 5000; // Refresh every 5 seconds
let timelineChart, threatChart, methodsChart;

// ============================================================
// UPDATE STATS CARDS
// ============================================================
async function updateStats() {
    try {
        const response = await fetch('/api/stats');
        const stats    = await response.json();

        // Update each stat card
        document.getElementById('total').textContent       = stats.total;
        document.getElementById('today').textContent       = stats.today;
        document.getElementById('critical').textContent    = stats.critical;
        document.getElementById('ml-today').textContent    = stats.ml_today;
        document.getElementById('ml-accuracy').textContent = stats.ml_accuracy + '%';

        // Update last refresh time
        document.getElementById('last-update').textContent =
            new Date().toLocaleTimeString();

    } catch (error) {
        console.error('Stats update failed:', error);
    }
}

// ============================================================
// UPDATE DETECTIONS TABLE
// ============================================================
async function updateDetections() {
    try {
        const response  = await fetch('/api/recent');
        const detections = await response.json();
        const tbody      = document.getElementById('detections-body');

        // Show message if no detections yet
        if (!detections.length) {
            tbody.innerHTML = `
                <tr>
                    <td colspan="7" class="loading">
                        No detections yet - drop a file in the watch folder!
                    </td>
                </tr>`;
            return;
        }

        // Build table rows
        tbody.innerHTML = detections.map(d => `
            <tr>
                <td>${d.detection_time}</td>
                <td><strong>${d.filename}</strong></td>
                <td>${d.malware_name || 'Unknown'}</td>
                <td>
                    <span class="threat-level threat-${d.threat_level}">
                        ${d.threat_level}
                    </span>
                </td>
                <td>
                    <span class="method-badge method-${d.method}">
                        ${d.method || 'N/A'}
                    </span>
                </td>
                <td>${d.ml_score !== null ? renderScore(d.ml_score) : 'N/A'}</td>
                <td>
                    ${d.vt_detections !== null
                        ? `${d.vt_detections}/${d.vt_total}`
                        : 'N/A'}
                </td>
            </tr>
        `).join('');

    } catch (error) {
        console.error('Detections update failed:', error);
    }
}

// ============================================================
// RENDER ML SCORE BAR
// ============================================================
function renderScore(score) {
    const percentage = (score * 100).toFixed(1);
    const color = score > 0.7
        ? '#f56565'   // Red = high risk
        : score > 0.4
            ? '#ed8936'  // Orange = medium risk
            : '#48bb78'; // Green = low risk

    return `
        <div style="min-width: 80px;">
            <div style="font-size:0.85em; font-weight:600; color:${color}">
                ${percentage}%
            </div>
            <div class="score-bar">
                <div class="score-fill"
                     style="width:${percentage}%; background:${color}">
                </div>
            </div>
        </div>`;
}

// ============================================================
// UPDATE ALL CHARTS
// ============================================================
async function updateCharts() {
    try {
        // Fetch all chart data at the same time
        const [tlRes, thRes, mtRes] = await Promise.all([
            fetch('/api/chart/timeline'),
            fetch('/api/chart/threats'),
            fetch('/api/chart/methods')
        ]);

        const timeline = await tlRes.json();
        const threats  = await thRes.json();
        const methods  = await mtRes.json();

        // Timeline Chart (line chart)
        if (timelineChart) timelineChart.destroy();
        timelineChart = new Chart(
            document.getElementById('timelineChart'), {
            type: 'line',
            data: {
                labels: timeline.map(d => d.date),
                datasets: [{
                    label: 'Detections',
                    data: timeline.map(d => d.count),
                    borderColor: '#667eea',
                    backgroundColor: 'rgba(102,126,234,0.1)',
                    fill: true,
                    tension: 0.4,
                    pointRadius: 4
                }]
            },
            options: {
                responsive: true,
                plugins: { legend: { display: false } },
                scales: {
                    y: { beginAtZero: true, ticks: { stepSize: 1 } }
                }
            }
        });

        // Threat Level Chart (doughnut)
        const threatColors = {
            critical: '#fc8181',
            high: '#f6ad55',
            medium: '#f6e05e',
            low: '#68d391',
            unknown: '#cbd5e0'
        };

        if (threatChart) threatChart.destroy();
        threatChart = new Chart(
            document.getElementById('threatChart'), {
            type: 'doughnut',
            data: {
                labels: threats.map(d => d.level.toUpperCase()),
                datasets: [{
                    data: threats.map(d => d.count),
                    backgroundColor: threats.map(
                        d => threatColors[d.level] || '#cbd5e0'
                    ),
                    borderWidth: 2,
                    borderColor: '#fff'
                }]
            },
            options: {
                responsive: true,
                plugins: { legend: { position: 'bottom' } }
            }
        });

        // Detection Methods Chart (bar)
        const methodColors = {
            signature: '#4299e1',
            virustotal: '#ed8936',
            machine_learning: '#48bb78'
        };

        if (methodsChart) methodsChart.destroy();
        methodsChart = new Chart(
            document.getElementById('methodsChart'), {
            type: 'bar',
            data: {
                labels: methods.map(
                    d => d.method.replace('_', ' ').toUpperCase()
                ),
                datasets: [{
                    data: methods.map(d => d.count),
                    backgroundColor: methods.map(
                        d => methodColors[d.method] || '#cbd5e0'
                    ),
                    borderRadius: 6
                }]
            },
            options: {
                responsive: true,
                plugins: { legend: { display: false } },
                scales: {
                    y: { beginAtZero: true, ticks: { stepSize: 1 } }
                }
            }
        });

    } catch (error) {
        console.error('Charts update failed:', error);
    }
}

// ============================================================
// UPDATE TOP MALWARE LIST
// ============================================================
async function updateTopMalware() {
    try {
        const response = await fetch('/api/top-malware');
        const malware  = await response.json();
        const container = document.getElementById('top-malware');

        if (!malware.length) {
            container.innerHTML = '<p class="loading">No malware detected yet</p>';
            return;
        }

        container.innerHTML = malware.map(m => `
            <div class="malware-item">
                <span class="malware-name">🦠 ${m.name}</span>
                <span class="malware-count">${m.count}</span>
            </div>
        `).join('');

    } catch (error) {
        console.error('Top malware update failed:', error);
    }
}

// ============================================================
// UPDATE EVERYTHING
// ============================================================
async function updateAll() {
    await Promise.all([
        updateStats(),
        updateDetections(),
        updateCharts(),
        updateTopMalware()
    ]);
}

// ============================================================
// START - load data immediately then refresh every 5 seconds
// ============================================================
updateAll();
setInterval(updateAll, REFRESH_INTERVAL);