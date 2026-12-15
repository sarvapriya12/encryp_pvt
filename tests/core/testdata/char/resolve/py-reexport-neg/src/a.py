import requests
from pkg import REEXPORT_SSL
def f(url):
    requests.get(url, verify=REEXPORT_SSL)
