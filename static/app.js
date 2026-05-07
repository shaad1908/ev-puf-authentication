document.addEventListener("DOMContentLoaded", () => {
    // Connect to the Flask-SocketIO server
    const socket = io();

    // -------------------------------------------------------------------------
    // 1. Chart.js Setup (Right Panel)
    // -------------------------------------------------------------------------
    const ctx = document.getElementById('loadChart').getContext('2d');
    
    // Gradient for Actual Load (Normal)
    let normalGradient = ctx.createLinearGradient(0, 0, 0, 400);
    normalGradient.addColorStop(0, 'rgba(25, 135, 84, 0.5)'); // Green
    normalGradient.addColorStop(1, 'rgba(25, 135, 84, 0.0)');

    // Gradient for Actual Load (Tamper)
    let tamperGradient = ctx.createLinearGradient(0, 0, 0, 400);
    tamperGradient.addColorStop(0, 'rgba(220, 53, 69, 0.6)'); // Red
    tamperGradient.addColorStop(1, 'rgba(220, 53, 69, 0.0)');

    const loadChart = new Chart(ctx, {
        type: 'line',
        data: {
            labels: [], // X-axis (Time)
            datasets: [
                {
                    label: 'Expected Load (kW)',
                    borderColor: '#0d6efd', // Blue
                    borderDash: [5, 5],     // Dashed line
                    backgroundColor: 'transparent',
                    data: [],
                    borderWidth: 2,
                    pointRadius: 0,
                    tension: 0.1
                }, 
                {
                    label: 'Actual Load (kW)',
                    borderColor: '#20c997', // Teal/Green initially
                    backgroundColor: normalGradient,
                    data: [],
                    borderWidth: 3,
                    pointRadius: 3,
                    pointBackgroundColor: '#20c997',
                    fill: true,
                    tension: 0.3
                }
            ]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            animation: {
                duration: 400,
                easing: 'linear'
            },
            plugins: {
                legend: {
                    labels: { color: '#adb5bd' }
                }
            },
            scales: {
                x: { 
                    grid: { color: '#333' },
                    ticks: { color: '#6c757d', maxTicksLimit: 10 },
                    title: { display: true, text: 'Time (s)', color: '#6c757d' }
                },
                y: { 
                    grid: { color: '#333' },
                    ticks: { color: '#adb5bd' },
                    title: { display: true, text: 'Power (kW)', color: '#6c757d' },
                    min: 0, 
                    max: 10 
                }
            }
        }
    });

    let timeCounter = 0;

    // -------------------------------------------------------------------------
    // 2. UI Action Handlers
    // -------------------------------------------------------------------------
    const startBtn = document.getElementById('start-btn');
    const terminal = document.getElementById('terminal-content');

    startBtn.addEventListener('click', () => {
        // Clear terminal
        terminal.innerHTML = '';
        
        // Reset Chart
        timeCounter = 0;
        loadChart.data.labels = [];
        loadChart.data.datasets[0].data = [];
        loadChart.data.datasets[1].data = [];
        loadChart.data.datasets[1].borderColor = '#20c997'; // Reset color
        loadChart.data.datasets[1].pointBackgroundColor = '#20c997';
        loadChart.data.datasets[1].backgroundColor = normalGradient;
        loadChart.update();

        // Emit trigger to backend
        socket.emit('start_simulation', { evse_id: 'EVSE-1' });
        
        // Update button state visually
        startBtn.innerHTML = '<span class="spinner-border spinner-border-sm me-2" role="status" aria-hidden="true"></span> Running...';
        startBtn.classList.replace('btn-outline-success', 'btn-success');
        startBtn.disabled = true;
    });

    // -------------------------------------------------------------------------
    // 3. Socket.IO Event Listeners
    // -------------------------------------------------------------------------
    
    // Handle incoming terminal logs
    socket.on('terminal_log', (data) => {
        const msgDiv = document.createElement('div');
        msgDiv.className = "mb-1";
        
        // Syntax highlighting for specific log keywords
        let formattedMsg = data.msg;
        if (formattedMsg.includes('TAMPER DETECTED') || formattedMsg.includes('[!]')) {
            msgDiv.style.color = '#ff4444'; // Bright Red
            msgDiv.style.fontWeight = 'bold';
        } else if (formattedMsg.includes('Success') || formattedMsg.includes('secured')) {
            msgDiv.style.color = '#00ff00'; // Lime Green
        } else {
            msgDiv.style.color = '#a8e6cf'; // Soft Green for general logs
        }
        
        msgDiv.textContent = formattedMsg;
        terminal.appendChild(msgDiv);
        
        // Auto-scroll to bottom
        terminal.scrollTop = terminal.scrollHeight;
    });

    // Handle node status badge updates
    socket.on('status_update', (data) => {
        const badge = document.getElementById(`status-${data.evse_id}`);
        if (badge) {
            badge.textContent = data.state;
            
            // Reset existing specific classes
            badge.className = 'badge text-uppercase shadow-sm'; 
            
            // Apply new styling class
            switch (data.state) {
                case 'Offline': 
                    badge.classList.add('badge-offline'); 
                    // Reset start button if returning to offline
                    startBtn.innerHTML = '<i class="bi bi-play-circle-fill me-2"></i> Initiate Simulation';
                    startBtn.classList.replace('btn-success', 'btn-outline-success');
                    startBtn.disabled = false;
                    break;
                case 'Enrolling PUF': 
                    badge.classList.add('badge-enrolling'); 
                    break;
                case 'PQC Auth in Progress': 
                    badge.classList.add('badge-pqc-auth'); 
                    break;
                case 'Charging Securely': 
                    badge.classList.add('badge-charging'); 
                    break;
                case 'Tamper Alert: Load Modified!': 
                    badge.classList.add('badge-tamper'); 
                    
                    // Also reset start button so user can restart
                    setTimeout(() => {
                        startBtn.innerHTML = '<i class="bi bi-arrow-clockwise me-2"></i> Restart Simulation';
                        startBtn.classList.replace('btn-success', 'btn-outline-success');
                        startBtn.disabled = false;
                    }, 5000);
                    break;
            }
        }
    });

    // Handle latency metrics updates
    socket.on('metrics_update', (data) => {
        document.getElementById('t_comp').textContent = data.t_comp;
        document.getElementById('t_comm').textContent = data.t_comm;
    });

    // Handle real-time chart data updates
    socket.on('load_update', (data) => {
        timeCounter++;
        
        loadChart.data.labels.push(timeCounter);
        loadChart.data.datasets[0].data.push(data.expected);
        loadChart.data.datasets[1].data.push(data.actual);
        
        // Change visual style immediately if tampered
        if (data.tamper) {
            loadChart.data.datasets[1].borderColor = '#dc3545'; // Red line
            loadChart.data.datasets[1].pointBackgroundColor = '#dc3545';
            loadChart.data.datasets[1].backgroundColor = tamperGradient;
        }
        
        // Sliding window of max 20 data points
        if (loadChart.data.labels.length > 20) {
            loadChart.data.labels.shift();
            loadChart.data.datasets[0].data.shift();
            loadChart.data.datasets[1].data.shift();
        }
        
        loadChart.update();
    });
});
