#!/usr/bin/env python3
"""Secure Automatic Zoom socket server (TCP + SSL/TLS)."""
import json
import logging
import socket
import ssl
import threading
from datetime import datetime

CERTFILE = 'server.crt'
KEYFILE = 'server.key'

logging.basicConfig(level=logging.INFO, format='[%(asctime)s][%(levelname)s] %(message)s')


def send_response(conn, response):
    try:
        encoded = (json.dumps(response) + '\n').encode('utf-8')
        conn.sendall(encoded)
    except Exception as exc:
        logging.warning('Send failed: %s', exc)


def handle_client(conn, addr):
    logging.info('Client connected: %s', addr)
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
