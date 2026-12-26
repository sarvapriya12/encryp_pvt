import aiohttp

async def f(p):
    session = aiohttp.ClientSession(connector=aiohttp.UnixConnector(path=p))
    await session.get("http://app.acme.org/data")
