#!/usr/bin/env python3
"""Secure Automatic Zoom socket server (TCP + SSL/TLS)."""
import json
import logging
import socket
import ssl
import threading
import time
from collections import deque
from datetime import datetime, timedelta
from datetime import time as dt_time # Alias to avoid conflict with time module
import pytz

CERTFILE = 'server.crt'
KEYFILE = 'server.key'

# Global list to hold active client connections and a lock for thread safety
CLIENT_CONNECTIONS = deque()
CONNECTIONS_LOCK = threading.Lock()

# Indian Standard Time (IST) timezone object
IST = pytz.timezone('Asia/Kolkata')

# Flag to ensure the good morning message is sent only once per day
MORNING_MESSAGE_SENT_TODAY = False

logging.basicConfig(level=logging.INFO, format='[%(asctime)s][%(levelname)s] %(message)s')


def send_response(conn, response):
    try:
        encoded = (json.dumps(response) + '\n').encode('utf-8')
        conn.sendall(encoded)
    except Exception as exc:
        # Client might have disconnected, or other network issue
        logging.debug('Send failed to a client: %s', exc)


def send_good_morning_message():
    global MORNING_MESSAGE_SENT_TODAY
    message = {'status': 'info', 'command': 'broadcast', 'payload': {'message': 'Good Morning!'}}
    logging.info('Sending good morning message to all connected clients.')
    connections_to_remove = []
    with CONNECTIONS_LOCK:
        for conn in list(CLIENT_CONNECTIONS): # Iterate over a copy to allow modification
            try:
                send_response(conn, message)
            except Exception:
                # If sending fails, assume client is disconnected and mark for removal
                connections_to_remove.append(conn)
                logging.debug('Failed to send good morning message to a client, marking for removal.')
        for conn in connections_to_remove:
            CLIENT_CONNECTIONS.remove(conn)
    MORNING_MESSAGE_SENT_TODAY = True
    logging.info('Good morning message broadcast complete.')


def handle_client(conn, addr):
    logging.info('Client connected: %s', addr)
    with CONNECTIONS_LOCK:
        CLIENT_CONNECTIONS.append(conn)
    try:
        with conn:
            while True:
                data = conn.recv(8192)
                if not data:
                    logging.info('Client disconnected: %s', addr)
                    break

                for line in data.splitlines():
                    if not line.strip():
                        continue

                    try:
                        req = json.loads(line.decode('utf-8', errors='replace'))
                    except json.JSONDecodeError:
                        send_response(conn, {'status': 'error', 'error': 'invalid_json'})
                        continue

                    cmd = str(req.get('command', '')).lower().strip()
                    payload = req.get('payload', {}) or {}

                    logging.info('Request from %s: %s', addr, cmd)

                    if cmd == 'ping':
                        send_response(conn, {'status': 'ok', 'command': 'pong', 'time': datetime.utcnow().isoformat() + 'Z'})

                    elif cmd == 'echo':
                        send_response(conn, {'status': 'ok', 'command': 'echo', 'payload': payload})

                    elif cmd == 'zoom':
                        try:
                            factor = float(payload.get('factor', 1.0))
                            current_zoom = float(payload.get('current', 1.0))
                            scale = max(0.1, min(16.0, current_zoom * factor))
                            send_response(conn, {
                                'status': 'ok',
                                'command': 'zoom',
                                'payload': {
                                    'before': current_zoom,
                                    'factor': factor,
                                    'result': scale,
                                },
                            })
                        except Exception:
                            send_response(conn, {'status': 'error', 'error': 'invalid_zoom_payload'})

                    elif cmd == 'time':
                        send_response(conn, {
                            'status': 'ok',
                            'command': 'time',
                            'payload': {'server': datetime.utcnow().isoformat() + 'Z'},
                        })

                    elif cmd == 'quit':
                        send_response(conn, {'status': 'ok', 'command': 'closing'})
                        return

                    else:
                        send_response(conn, {'status': 'error', 'error': 'unknown_command', 'command': cmd})

    except ssl.SSLError as e:
        logging.warning('SSL error for client %s: %s', addr, e)
    except Exception as e:
        logging.exception('Unexpected error in client handler for %s: %s', addr, e)
    finally:
        with CONNECTIONS_LOCK:
            if conn in CLIENT_CONNECTIONS:
                CLIENT_CONNECTIONS.remove(conn)
        logging.info('Client handler finished for %s', addr)


if __name__ == '__main__':
    import argparse

    parser = argparse.ArgumentParser(description='Automatic Zoom secure server (TLS)')
    parser.add_argument('--host', default='0.0.0.0', help='Host/interface to bind (0.0.0.0 for all)')
    parser.add_argument('--port', type=int, default=8443, help='TCP port to listen')
    parser.add_argument('--cert', default=CERTFILE, help='Server certificate file')
    parser.add_argument('--key', default=KEYFILE, help='Server private key file')
    args = parser.parse_args()

    print('Automatic Zoom secure server starting...')
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.options |= ssl.OP_NO_SSLv2 | ssl.OP_NO_SSLv3 | ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1
    context.set_ciphers('ECDHE+AESGCM')
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    try:
        context.load_cert_chain(certfile=args.cert, keyfile=args.key)
    except FileNotFoundError as e:
        logging.error('Certificate/key file not found: %s', e)
        logging.error('Generate one with: openssl req -x509 -nodes -days 365 -newkey rsa:2048 -keyout %s -out %s -subj "/CN=localhost"', args.key, args.cert)
        raise

    # Start the morning message scheduler in a daemon thread
    scheduler_thread = threading.Thread(target=morning_message_scheduler, daemon=True)
    scheduler_thread.start()

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((args.host, args.port))
        sock.listen(100)

        logging.info('Listening on %s:%s', args.host, args.port)

        while True:
            raw_conn, client_addr = sock.accept()
            try:
                tls_conn = context.wrap_socket(raw_conn, server_side=True)
            except ssl.SSLError as e:
                logging.warning('Failed TLS handshake from %s: %s', client_addr, e)
                raw_conn.close()
                continue

            t = threading.Thread(target=handle_client, args=(tls_conn, client_addr), daemon=True)
            t.start()


def morning_message_scheduler():
    global MORNING_MESSAGE_SENT_TODAY
    logging.info('Morning message scheduler started.')
    while True:
        now_ist = datetime.now(IST)
        
        # Target time for 9 AM IST today
        target_9am_ist_today = now_ist.replace(hour=9, minute=0, second=0, microsecond=0)

        # Determine the next target 9 AM IST
        if now_ist < target_9am_ist_today:
            # 9 AM hasn't passed today yet
            next_send_time = target_9am_ist_today
        else:
            # 9 AM has already passed today, schedule for tomorrow
            next_send_time = target_9am_ist_today + timedelta(days=1)
            MORNING_MESSAGE_SENT_TODAY = False # Reset for the new day

        time_to_sleep = (next_send_time - now_ist).total_seconds()
        
        logging.info('Next good morning message scheduled for %s IST (in %.1f seconds).', next_send_time.isoformat(), time_to_sleep)
        
        # Ensure positive sleep duration, minimum 1 second to avoid busy-waiting
        if time_to_sleep <= 0:
            time_to_sleep = 1

        time.sleep(time_to_sleep)
        
        # After waking up, it should be exactly or very close to the scheduled time
        # Send message if the flag allows (it should be False at this point due to previous resets)
        if not MORNING_MESSAGE_SENT_TODAY:
            send_good_morning_message()
            # send_good_morning_message will set MORNING_MESSAGE_SENT_TODAY = True
