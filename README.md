# Automatic Zoom - Jackfruit Mini Project

Secure networked application using low-level socket programming (TCP + SSL/TLS). This repo includes a TLS-secured server and multi-client client.

## Architecture

- `server.py`: TCP socket server on port `8443` with SSL/TLS from `ssl` module.
- `client.py`: TLS client connecting to server and supports the command protocol.
- Protocol is line-delimited JSON for control and data exchange.
- Concurrency: `threading.Thread` per client, supports many simultaneous connections.
- No high-level framework abstraction; direct sockets and SSL contexts used.

## Requirements

- Python 3.8+
- `openssl` binary (for cert generation)

## Generate self-signed cert/key

```bash
openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
  -keyout server.key -out server.crt \
  -subj "/CN=localhost"
```

## Run server

```bash
python3 server.py --host 0.0.0.0 --port 8443
```

## Run client (same machine)

```bash
python3 client.py --insecure --host 127.0.0.1 --port 8443
```

## Run client (wireless local network)

1. Determine server LAN IP (on Wi-Fi):

```bash
ip route get 8.8.8.8 | awk '{print $7; exit}'
# or `hostname -I` and pick the wlan interface IP
```

2. On another device in same Wi-Fi:

```bash
python3 client.py --insecure --host <SERVER_LAN_IP> --port 8443
```

Then use commands:
- `ping`
- `echo` (follow prompts)
- `time`
- `zoom` (set current and factor)
- `quit`

## Example request flows

- `{'command': 'zoom', 'payload': {'current': 1.2, 'factor': 1.5}}` -> server returns scaled zoom within [0.1,16.0].
- `{'command': 'ping'}` -> server returns `pong` timestamp.

## Performance evaluation

- The server uses thread-per-client and a 100-connection listen backlog.
- Measure concurrency with `ab`, `wrk`, or custom script (e.g., 100 clients each 100 requests) and capture throughput/latency.
- Handle abrupt disconnects (recv returned empty), SSL handshake failures caught and logged.

## Security

- TLS v1.2+ enforced (SSLv2/SSLv3/TLSv1.0/TLSv1.1 disabled).
- AESGCM cipher suite.
- `server.py` uses cert/key in PEM.
- `client.py --insecure` supports self-signed (non-prod).

## Notes

- This is purely networked; no shared memory/local IPC.
- Extend by adding authenticated users, HMAC, message counters, version negotiation.
