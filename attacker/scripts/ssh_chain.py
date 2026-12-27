"""S1: Real SSH connection to Target Server with clean session hold (post-SSH actions pluggable later)."""
import socket
import sys
from common import main, connect, event, result, check_stop, wait_stop, remote_json, validate_port


def execute(config):
    stages = []

    def record(stage, **data):
        stages.append({"stage": stage, **data})
        event(config, "progress", stage=stage, measurements=data)

    params = config.get("parameters") or {}
    hold_sec = params.get("hold_sec", 5)
    if type(hold_sec) is not int or not 0 <= hold_sec <= 30:
        raise ValueError("Invalid SSH hold_sec limit")

    ssh_port = validate_port(config["target"].get("ssh_port"), "ssh_port")
    with socket.create_connection((config["target"]["ip"], ssh_port), timeout=3) as sock:
        sock.settimeout(3)
        banner = sock.recv(256).decode(errors="replace").strip()
    record("1_SSH_BANNER", ssh_banner=banner)
    check_stop()

    client = connect(config)
    try:
        transport = client.get_transport()
        identity = remote_json(
            client,
            "import os, socket\nprint(json.dumps({'uid':os.getuid(),'gid':os.getgid(),'hostname':socket.gethostname()}))\n",
        )
        record(
            "2_SSH_CONNECTED",
            auth_method="password" if config["ssh"].get("password_file") else "key",
            server_version=transport.remote_version if transport else "",
            **identity,
        )
        check_stop()

        # Post-SSH actions hook: will be expanded once the post-SSH demo steps are specified.
        if hold_sec > 0:
            record("3_SESSION_HOLD", hold_sec=hold_sec)
            wait_stop(hold_sec)

        return result("SSH session established and closed cleanly", {"stages": stages})
    finally:
        if client:
            client.close()


if __name__ == "__main__":
    sys.exit(main("S1", execute))
