import aiohttp
import requests

def f(ssl_context, FOOSSLBAR):
    aiohttp.ClientSession(ssl=ssl_context)
    requests.get('https://api.corp.net', verify=True)
    requests.get('https://api.corp.net', verify=get_verify())
    requests.get('https://api.corp.net', verify=FOOSSLBAR)
