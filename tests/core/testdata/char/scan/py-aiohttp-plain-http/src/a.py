import aiohttp

async def f():
    session = aiohttp.ClientSession()
    await session.get("http://app.acme.org/data")
