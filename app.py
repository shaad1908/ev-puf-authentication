import time
import random
from flask import Flask, render_template
from flask_socketio import SocketIO

app = Flask(__name__)
app.config['SECRET_KEY'] = 'pqc_puf_secure_key!'
# using threading as async mode is generally easiest for mock background tasks without eventlet/gevent
socketio = SocketIO(app, async_mode='threading', cors_allowed_origins="*")

def simulate_auth_cycle(evse_id):
    """
    Mock background thread simulating the full PUF + PQC authentication cycle
    and subsequent normal charging followed by a physical tamper event.
    Replace this logic later with your actual `integration_pipeline.py` methods.
    """
    # Small delay to let the UI settle after button click
    socketio.sleep(0.5)

    def log(msg):
        """Helper to emit logs to the frontend terminal."""
        socketio.emit('terminal_log', {'evse_id': evse_id, 'msg': msg})
        
    def status(state):
        """Helper to update the badge status of the node."""
        socketio.emit('status_update', {'evse_id': evse_id, 'state': state})
        
    def metrics(t_comp, t_comm):
        """Helper to update the latency metrics."""
        socketio.emit('metrics_update', {'evse_id': evse_id, 't_comp': t_comp, 't_comm': t_comm})

    # === Phase 1: PUF Enrollment & Extractor ===
    log(f"> [0.00s] Initializing session for {evse_id}...")
    status('Enrolling PUF')
    socketio.sleep(1.0)
    
    log(f"> [0.02s] Reading noisy PUF response (BER: 4.93%)")
    socketio.sleep(1.0)
    
    log(f"> [0.04s] Fuzzy Extractor applied. 256-bit stable key reconstructed.")
    socketio.sleep(1.0)
    
    # === Phase 2: Post-Quantum Cryptography Auth ===
    status('PQC Auth in Progress')
    log(f"> [0.15s] ML-KEM-512 Key Encapsulation complete.")
    socketio.sleep(1.2)
    
    log(f"> [0.85s] ML-DSA-44 Signature Verified. Mutual Auth Success.")
    # Update mock latencies
    metrics('850ms', '45ms') 
    socketio.sleep(1.0)
    
    # === Phase 3: Secure Charging Operation ===
    status('Charging Securely')
    log(f"> [1.00s] Session secured. Initiating power transfer.")
    
    # Simulate charging for a random duration (up to 15 seconds)
    charging_duration = random.randint(8, 15)
    tamper_occurred = False
    
    for i in range(charging_duration):
        # 15% chance of tampering each second after the first 3 seconds
        if i >= 3 and random.random() < 0.15:
            tamper_occurred = True
            break
            
        actual_load = 7.0 + random.uniform(-0.1, 0.1)
        socketio.emit('load_update', {
            'evse_id': evse_id, 
            'expected': 7.0, 
            'actual': actual_load,
            'tamper': False
        })
        socketio.sleep(1.0)
        
    # === Phase 4: Physical Tampering Event (Randomized) ===
    if tamper_occurred:
        status('Tamper Alert: Load Modified!')
        log(f"> [!] TAMPER DETECTED! Unauthorized physical switching attack. Load diverted.")
        
        # Simulate anomalous load (drops suddenly to ~3.2 kW)
        for _ in range(5):
            actual_load = 3.2 + random.uniform(-0.2, 0.2) 
            socketio.emit('load_update', {
                'evse_id': evse_id, 
                'expected': 7.0, 
                'actual': actual_load, 
                'tamper': True
            })
            socketio.sleep(1.0)
            
        log(f"> [!] Protective countermeasures deployed. EVSE isolated.")
    else:
        # If no tamper occurred, finish charging cleanly
        log(f"> [INFO] Charging session completed successfully without incidents.")
        status('Offline')

@app.route('/')
def index():
    """Serves the main dashboard UI."""
    return render_template('index.html')

@socketio.on('start_simulation')
def handle_start_simulation(data):
    """
    Socket.IO event handler triggered by the 'Start Simulation' button.
    Starts the auth cycle in a separate background thread so the main server is not blocked.
    """
    evse_id = data.get('evse_id', 'EVSE-1')
    # Reset metrics UI for new simulation
    socketio.emit('metrics_update', {'evse_id': evse_id, 't_comp': '--', 't_comm': '--'})
    # Fire and forget the background simulation task
    socketio.start_background_task(simulate_auth_cycle, evse_id)

if __name__ == '__main__':
    # Starts the Flask server with Socket.IO enabled
    print("Starting secure dashboard server on http://127.0.0.1:5000")
    socketio.run(app, debug=True, port=5000, allow_unsafe_werkzeug=True)
