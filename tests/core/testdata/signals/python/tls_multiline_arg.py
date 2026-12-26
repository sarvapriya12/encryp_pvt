import requests
import aiohttp

def f():
    requests.get(
        'https://api.corp.net',
        verify=False,
    )
    aiohttp.ClientSession(
        ssl=AIOHTTP_CLIENT_SESSION_SSL,
    )
