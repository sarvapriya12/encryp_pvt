# Fixture for the signals tests. Intentionally insecure. Never run.
import ftplib
import jwt
import random
import requests
import ssl
import telnetlib

ENDPOINT = "http://api.corp.net/v1"
BACKUP = "ftp://files.corp.net/x"


def fetch():
    return requests.get("http://svc.corp.net/data", verify=False)


def session(url):
    s = requests.Session()
    return s.post(url, verify=False)


def raw():
    ftp = ftplib.FTP("files.corp.net")
    tn = telnetlib.Telnet("box.corp.net")
    return ftp, tn, "ldap://dir.corp.net:389"


def ctx():
    c = ssl._create_unverified_context()
    d = ssl.SSLContext(ssl.PROTOCOL_TLSv1)
    e = ssl.wrap_socket(None, cert_reqs=ssl.CERT_NONE)
    return c, d, e


def unsigned(payload, key):
    return jwt.encode(payload, key, algorithm="none")


def accept(token):
    return jwt.decode(token, algorithms=["HS256", "none"])


def session_token():
    return random.getrandbits(128)
