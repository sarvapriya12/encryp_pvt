import sqlite3
import paramiko


def connect_safe(client, lookalike):
    sqlite3.connect("app.db")
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    lookalike.connect("example.com", known_hosts=None)
