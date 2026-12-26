import asyncssh


def connect_runtime(host, ssh, SSH_KNOWN_HOSTS):
    asyncssh.connect(host, known_hosts=_known_hosts(ssh))
    asyncssh.connect(host, known_hosts=SSH_KNOWN_HOSTS)
