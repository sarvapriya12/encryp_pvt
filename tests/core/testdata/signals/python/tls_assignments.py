import requests
import aiohttp

def f(self, session, kwargs, verify_ssl):
    kwargs['ssl'] = False
    kwargs['verify'] = False
    session.verify = False
    self.session.verify = verify_ssl
    kwargs['ssl'] = AIOHTTP_CLIENT_SESSION_SSL
