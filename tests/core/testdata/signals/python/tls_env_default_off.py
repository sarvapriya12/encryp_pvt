import os

a = os.getenv('OPENSEARCH_CERT_VERIFY', 'false')
b = os.environ.get('X_VERIFY_SSL', 'False')
c = os.getenv('VERIFY_SSL', default='false')
d = os.getenv('LDAP_VALIDATE_CERT', 'false')
