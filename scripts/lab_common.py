"""Shared SSH / lab helpers for the qeli scripts.

Centralizes the paramiko connection boilerplate and the lab/prod host constants that
were copy-pasted across ~97 scripts in this folder (each defined its own ``connect`` /
``ssh`` / ``run`` and hardcoded the VM IPs). See docs/*/archive/plans/REFACTOR-PLAN.md (R7).

Current lab VMs use the SSH key in ``QELI_LAB_SSH_KEY`` (default ~/.ssh/id_ed25519).

Usage:
    from lab_common import connect, run, LAB_SRV, LAB_CLI, PROD
    c = connect(LAB_SRV)
    print(run(c, "uptime"))
"""
import os

import ssh_hostkey
from ssh_command import run_ssh_command

# The build VM is separate from the server/client traffic pair.
LAB_SRV = (os.environ.get("QELI_LAB_SERVER", "192.168.50.84"), "root")
LAB_CLI = (os.environ.get("QELI_LAB_CLIENT", "192.168.50.83"), "root")
LAB_BUILD = (os.environ.get("QELI_LAB_BUILD", "192.168.50.81"), "root")
RETIRED_LAB_HOSTS = {"10.66.116.10", "10.66.116.11"}


def lab_ssh_key():
    return os.path.expanduser(os.environ.get("QELI_LAB_SSH_KEY", "~/.ssh/id_ed25519"))


def ssh_credentials(host, password=None):
    if host in RETIRED_LAB_HOSTS:
        raise ValueError(f"Retired Qeli lab address: {host}")
    if host in {LAB_SRV[0], LAB_CLI[0], LAB_BUILD[0]}:
        return {"key_filename": lab_ssh_key()}
    return {"password": password} if password else {"key_filename": lab_ssh_key()}
PROD = ("YOUR_PROD_HOST", "root")      # production server


def lab_password():
    """The lab/prod SSH password from the QELI_LAB_PASS environment variable."""
    return os.environ.get("QELI_LAB_PASS", "")


def connect(host, user="root", password=None, timeout=20, attempts=6):
    """Open a paramiko SSH client with the lab's standard policy.

    ``host`` may be a plain address string or a ``(host, user)`` tuple such as
    ``LAB_SRV`` / ``LAB_CLI`` / ``PROD``. The password defaults to ``QELI_LAB_PASS``.

    Retries a few times with backoff: the lab sshd occasionally drops a PRE-AUTH
    connection under connection churn / ``MaxStartups`` — paramiko then raises
    ``SSHException: Error reading SSH protocol banner`` (EOF before the banner). That is
    transient, so a single attempt would fail a whole build for no real reason. Also sets
    ``banner_timeout``/``auth_timeout`` so a momentarily-loaded host isn't cut off early.
    """
    import time
    import paramiko
    if isinstance(host, (tuple, list)):
        host, user = host[0], host[1]
    if password is None:
        password = lab_password()
    credentials = ssh_credentials(host, password)
    last = None
    for i in range(max(1, attempts)):
        client = paramiko.SSHClient()
        ssh_hostkey.harden(client)
        try:
            client.connect(host, username=user, timeout=timeout,
                           banner_timeout=max(timeout, 30), auth_timeout=max(timeout, 20),
                           look_for_keys=False, allow_agent=False, **credentials)
            return client
        except Exception as e:  # noqa: BLE001 — retry any connect failure (banner EOF, reset, timeout)
            last = e
            try:
                client.close()
            except Exception:
                pass
            if i < attempts - 1:
                time.sleep(min(2 + i * 2, 10))  # backoff on a transient banner drop
    raise last


def run(ssh, cmd, timeout=60, label=None):
    """Run ``cmd`` over an open client; return combined stdout+stderr (utf-8, rstripped)."""
    if label:
        print(f"  {label}...")
    output, _status = run_ssh_command(ssh, cmd, timeout)
    return output.rstrip()
