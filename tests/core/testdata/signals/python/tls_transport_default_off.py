import os

a = os.getenv('CHROMA_HTTP_SSL', 'false')
b = os.environ.get('REDIS_USE_TLS', '0')
c = os.getenv('GRPC_TLS', 'no')
d = os.getenv('CLIENT_USE_SSL', default='off')
