import asyncssh
import paramiko
from paramiko import AutoAddPolicy


def connect_insecure(host, client, client_factory):
    asyncssh.connect(host, known_hosts=None)
    asyncssh.create_connection(client_factory, host, known_hosts=None)
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.set_missing_host_key_policy(paramiko.WarningPolicy())
    client.set_missing_host_key_policy(AutoAddPolicy)
