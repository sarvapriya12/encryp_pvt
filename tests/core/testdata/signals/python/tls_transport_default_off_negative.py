import os

a = os.getenv('CHROMA_HTTP_SSL', 'true')
b = os.getenv('SKIP_SSL', 'false')
c = os.getenv('DISABLE_TLS', 'false')
d = os.getenv('NO_SSL', 'false')
e = os.getenv('INSECURE_SSL', 'false')
f = os.getenv('FOO_SKIP_SSL', '0')
