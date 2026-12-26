import os

a = os.getenv('OPENSEARCH_CERT_VERIFY', 'true')
b = os.environ.get('X_VERIFY_SSL', 'True')
c = os.getenv('UNVERIFIED_FLAG', 'false')
d = os.getenv('VERIFY_EMAIL', 'false')
e = os.getenv('EMAIL_VERIFICATION', 'false')
