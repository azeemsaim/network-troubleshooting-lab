"""Resolve a name (optional) and attempt one TCP connection. Prints one JSON line."""
import json
import socket
import sys

target, port = sys.argv[1], int(sys.argv[2])
result = {"target": target, "port": port}
try:
    result["resolved"] = socket.gethostbyname(target)
except OSError:
    result.update(resolved=None, tcp="dns-failed")
    print(json.dumps(result))
    raise SystemExit(0)
try:
    with socket.create_connection((result["resolved"], port), timeout=2):
        result["tcp"] = "connected"
except socket.timeout:
    result["tcp"] = "timed-out"
except OSError as exc:
    import errno
    result["tcp"] = errno.errorcode.get(exc.errno, type(exc).__name__)
print(json.dumps(result))
