#!/usr/bin/env python3
"""Secure Automatic Zoom client for TCP + SSL/TLS server."""

import argparse
import json
import logging
import socket
import ssl

logging.basicConfig(level=logging.INFO, format='[%(asctime)s][%(levelname)s] %(message)s')


def recv_message(conn):
    data = conn.recv(8192)
    if not data:
        return None
    for line in data.splitlines():
        if line.strip():
            try:
                return json.loads(line.decode('utf-8', errors='replace'))
            except json.JSONDecodeError:
                return {'status': 'error', 'error': 'invalid_json_received'}
    return None


def send_request(conn, request):
    msg = json.dumps(request) + '\n'
    conn.sendall(msg.encode('utf-8'))


def interactive_loop(conn):
    print('Connected. commands: ping, echo, time, zoom, quit')
    while True:
        cmd = input('> ').strip().lower()
        if not cmd:
            continue

        if cmd == 'ping':
            send_request(conn, {'command': 'ping'})

        elif cmd == 'echo':
            text = input('Echo text: ').strip()
            send_request(conn, {'command': 'echo', 'payload': {'text': text}})

        elif cmd == 'time':
            send_request(conn, {'command': 'time'})

        elif cmd == 'zoom':
            try:
                cur = float(input('Current zoom (float): ').strip() or '1.0')
                fac = float(input('Zoom factor (float): ').strip() or '1.0')
            except ValueError:
                print('Invalid numeric values.')
                continue
            send_request(conn, {'command': 'zoom', 'payload': {'current': cur, 'factor': fac}})

        elif cmd == 'quit':
            send_request(conn, {'command': 'quit'})
            break

        else:
            print('Unknown command', cmd)
            continue

        resp = recv_message(conn)
        if resp is None:
            print('Server closed connection')
            break
        print('Server:', json.dumps(resp, indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Automatic Zoom TLS client')
    parser.add_argument('--host', default='127.0.0.1')
    parser.add_argument('--port', type=int, default=8443)
    parser.add_argument('--insecure', action='store_true', help='Do not verify server cert (self-signed)')
    args = parser.parse_args()

    context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    if args.insecure:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

    with socket.create_connection((args.host, args.port)) as sock:
        with context.wrap_socket(sock, server_hostname=args.host) as ssock:
            logging.info('Connected to %s:%s over TLS %s', args.host, args.port, ssock.version())
            try:
                interactive_loop(ssock)
            except KeyboardInterrupt:
                logging.info('Client terminated by user')
