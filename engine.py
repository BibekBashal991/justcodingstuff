"""
engine.py — Main ML pipeline engine for the Hybrid-NIDS.

This script orchestrates the "Snort First, ML Second" architecture.
1. It runs pyflowmeter to capture all network flows or accepts direct POST payloads.
2. For each flow, it first checks a correlation database to see if Snort
   has already recently flagged this exact flow.
3. If Snort has already handled it, the flow is skipped.
4. If not, the flow is passed to the full ML pipeline (Autoencoder +
   XGBoost) for deep analysis and dynamic rule generation.
"""

import os
import sys
import time
import json
import argparse
import threading
import queue
import subprocess
from http.server import HTTPServer, BaseHTTPRequestHandler

# Add pipeline directory to path to import pipeline components
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'pipeline'))

from pipeline import HybridNIDS
from rule_db import was_recently_flagged_by_snort, init_db, log_detection
from preprocessor import map_features

# Give Snort's alert logger a short head start before the ML decision.
SNORT_CORRELATION_DELAY_SECONDS = float(
    os.environ.get('SNORT_CORRELATION_DELAY_SECONDS', '1.0')
)

# ── 1. AUTOMATED RULE GENERATOR ──────────────────────────────────────────────
CURRENT_SID = 1000000

def generate_snort_rule(src_ip, dst_ip, src_port, dst_port, protocol, attack_type):
    """
    Translates an ML-detected attack flow into a standard Snort rule,
    appends it to local.rules, and reloads Snort.
    """
    global CURRENT_SID
    CURRENT_SID += 1
    
    # Ensure protocol is valid for Snort rules (tcp, udp, icmp)
    proto = str(protocol).lower()
    if proto not in ['tcp', 'udp', 'icmp']:
        proto = 'ip'
        
    # Format the Snort rule syntax
    rule = f'alert {proto} {src_ip} any -> {dst_ip} any (msg:"Hybrid-NIDS ML Block: {attack_type}"; sid:{CURRENT_SID}; rev:1;)\n'
    
    rule_path = '/etc/snort/rules/local.rules'
    try:
        with open(rule_path, 'a') as f:
            f.write(rule)
        print(f"[Rule Generator] Generated New Signature: {rule.strip()}", flush=True)
        
        # Reload Snort dynamically so it adopts the new signature immediately
        subprocess.run(["pkill", "-SIGHUP", "snort"], check=False)
        
        return rule
    except Exception as e:
        print(f"[Rule Generator] Error writing rule to {rule_path}: {e}", flush=True)
        return None
# ─────────────────────────────────────────────────────────────────────────────


class DelayedFlowProcessor:
    """Processes captured flows after a short Snort-correlation grace period."""

    def __init__(self, nids: HybridNIDS, delay_seconds: float):
        self.nids = nids
        self.delay_seconds = max(0.0, delay_seconds)
        self._queue = queue.Queue(maxsize=10_000)
        self._stop_event = threading.Event()
        self._worker = threading.Thread(
            target=self._run,
            name='snort-correlation-worker',
            daemon=True,
        )

    def start(self):
        self._worker.start()
        print(
            f"[Engine] Snort correlation grace period: "
            f"{self.delay_seconds:.1f}s",
            flush=True,
        )

    def submit(self, flow_data: dict) -> bool:
        """Queue a flow without blocking the HTTP receiver."""
        try:
            self._queue.put_nowait(flow_data)
            return True
        except queue.Full:
            print("[Engine] Flow queue full; dropping flow from ML processing", flush=True)
            return False

    def stop(self):
        self._stop_event.set()
        self._worker.join(timeout=5)

    def _run(self):
        while not self._stop_event.is_set():
            try:
                flow_data = self._queue.get(timeout=0.25)
            except queue.Empty:
                continue

            # Let snort_logger.py append a matching 5-tuple to SQLite first.
            if self._stop_event.wait(self.delay_seconds):
                return

            try:
                process_flow(flow_data, self.nids)
            except Exception as exc:
                print(f"[Engine] Delayed flow processing error: {exc}", flush=True)
            finally:
                self._queue.task_done()

# --- Main Processing Logic ---

def process_flow(flow_data: dict, nids: HybridNIDS):
    """
    Processes a single flow, first checking against the Snort correlation
    database before invoking the ML model.
    """
    # 1. The "Gate": Check if Snort has recently seen this flow.
    if was_recently_flagged_by_snort(flow_data):
        print(f"[Engine] Skipping flow already handled by Snort: {flow_data.get('src_ip', flow_data.get('Src IP', '0.0.0.0'))} -> {flow_data.get('dst_ip', flow_data.get('Dst IP', '0.0.0.0'))}", flush=True)
        src_ip   = flow_data.get('src_ip', flow_data.get('Src IP', '0.0.0.0'))
        dst_ip   = flow_data.get('dst_ip', flow_data.get('Dst IP', '0.0.0.0'))
        src_port = int(flow_data.get('src_port', flow_data.get('Src Port', 0)) or 0)
        dst_port = int(flow_data.get('dst_port', flow_data.get('Dst Port', 0)) or 0)
        proto_val = flow_data.get('protocol', flow_data.get('Protocol', 6))
        protocol = {6: 'TCP', 17: 'UDP', 1: 'ICMP'}.get(int(proto_val or 6), 'OTHER')
        log_detection(
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol=protocol,
            attack_type='SNORT_RULE_MATCH',
            ae_mse=0.0,
            ae_flagged=False,
            xgb_label='SNORT_SKIPPED',
            xgb_confidence=1.0,
            sid_triggered=None,
            action_taken='pass_ml_skipped',
            source='snort'
        )
        return

    # 2. If not handled by Snort, proceed to ML analysis.
    src_ip   = flow_data.get('src_ip', flow_data.get('Src IP', '0.0.0.0'))
    dst_ip   = flow_data.get('dst_ip', flow_data.get('Dst IP', '0.0.0.0'))
    src_port = int(flow_data.get('src_port', flow_data.get('Src Port', 0)) or 0)
    dst_port = int(flow_data.get('dst_port', flow_data.get('Dst Port', 0)) or 0)
    proto_val = flow_data.get('protocol', flow_data.get('Protocol', 6))
    protocol = {6: 'TCP', 17: 'UDP', 1: 'ICMP'}.get(int(proto_val or 6), 'OTHER')
    
    print(f"[Engine] New flow requires analysis: {src_ip} -> {dst_ip}", flush=True)
    
    # Map features to the names the model expects
    features = map_features(flow_data)

    # Run the full ML pipeline
    result = nids.process_flow(
        flow_features=features,
        src_ip=src_ip, dst_ip=dst_ip,
        src_port=src_port, dst_port=dst_port,
        protocol=protocol,
    )

    # Print results and generate Snort rule upon attack confirmation
    if result['is_attack']:
        print(f"\n{'='*55}", flush=True)
        print(f"  ML_ALERT: 🚨 {result['xgb_label']}", flush=True)
        print(f"  Confidence: {result['xgb_confidence']*100:.1f}%", flush=True)
        print(f"  AE MSE    : {result['ae_mse']:.6f}", flush=True)
        print(f"  Source    : {src_ip}:{src_port}", flush=True)
        print(f"  Dest      : {dst_ip}:{dst_port} [{protocol}]", flush=True)
        print(f"  Action    : {result['action_taken']}", flush=True)
        print(f"{'='*55}\n", flush=True)
        
        # ── Trigger Rule Generation for Known Attacks ──
        generate_snort_rule(
            src_ip=src_ip, 
            dst_ip=dst_ip, 
            src_port=src_port, 
            dst_port=dst_port, 
            protocol=protocol, 
            attack_type=result['xgb_label']
        )

    elif result['ae_flagged']:
        print(f"[Engine] ML Anomaly: src={src_ip}->{dst_ip} MSE={result['ae_mse']:.6f} XGB=BENIGN", flush=True)
        
        # ── Trigger Rule Generation for Zero-Day Anomalies ──
        generate_snort_rule(
            src_ip=src_ip, 
            dst_ip=dst_ip, 
            src_port=src_port, 
            dst_port=dst_port, 
            protocol=protocol, 
            attack_type="Zero-Day-Anomaly"
        )


# --- HTTP Server Setup for Flow Ingestion ---

def make_handler(flow_processor: DelayedFlowProcessor):
    """
    Factory for creating the request handler class that processes flows.
    """
    class FlowHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get('Content-Length', 0))
            body = self.rfile.read(length)
            try:
                payload = json.loads(body)
                
                # Write the raw flow to the log file for Promtail to ship
                with open('/app/logs/flows.log', 'a') as f:
                    f.write(json.dumps(payload) + '\n')

                if isinstance(payload, dict) and 'flows' in payload:
                    flow_list = payload['flows']
                elif isinstance(payload, list):
                    flow_list = payload
                else:
                    flow_list = [payload]
                
                for flow in flow_list:
                    if isinstance(flow, dict):
                        # Accept payloads from both pyflowmeter and send_demo_flows.py
                        if any(k in flow for k in ['src_ip', 'Src IP', 'flow duration', 'Flow Duration']):
                            flow_processor.submit(flow)

            except Exception as e:
                print(f"[FlowHandler] Error: {e}", flush=True)
            self.send_response(200)
            self.end_headers()

        def log_message(self, format, *args):
            pass

    return FlowHandler


def run_sniffer(iface: str, nids: HybridNIDS, port: int = 8765):
    """
    Starts the flow receiver server and optional network sniffer.
    """
    flow_processor = DelayedFlowProcessor(
        nids=nids,
        delay_seconds=SNORT_CORRELATION_DELAY_SECONDS,
    )
    flow_processor.start()
    handler = make_handler(flow_processor)
    server = HTTPServer(('0.0.0.0', port), handler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    print(f"[Engine] Flow receiver listening on 0.0.0.0:{port}", flush=True)

    # Conditionally start pyflowmeter if interface is specified and valid
    try:
        from pyflowmeter.sniffer import create_sniffer
        sniffer = create_sniffer(
            input_interface=iface,
            server_endpoint=f'http://127.0.0.1:{port}',
            verbose=False,
        )
        sniffer.start()
        print(f"[Engine] Sniffer started on interface {iface}", flush=True)
    except Exception as e:
        print(f"[Engine] Running in API/Direct-feed mode (Sniffer skipped: {e})", flush=True)
        sniffer = None

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[Engine] Shutting down.")
    finally:
        if sniffer:
            sniffer.stop()
        server.shutdown()
        flow_processor.stop()
        nids.print_stats()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(
        description="Main engine for the Hybrid NIDS."
    )
    parser.add_argument(
        '--iface', default='dummy0',
        help="Network interface to capture from."
    )
    parser.add_argument(
        '--port', type=int, default=8765,
        help="Port for the flow receiver HTTP server."
    )
    args = parser.parse_args()

    # Ensure DB is initialized before starting
    init_db()

    # Initialize the main NIDS pipeline
    nids = HybridNIDS()

    # Start the sniffer and processing loop
    run_sniffer(args.iface, nids, args.port)
