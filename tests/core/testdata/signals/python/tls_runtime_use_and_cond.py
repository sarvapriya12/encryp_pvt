import ldap3
import requests
import opensearchpy


def connect_tls(host, hosts, url, verify, ca_cert):
    ldap3.Server(host, use_ssl=verify)
    opensearchpy.OpenSearch(hosts, use_ssl=OPENSEARCH_SSL)
    ldap3.Server(host, use_tls=verify)
    ldap3.Server(host, use_tls=LDAP_USE_TLS)
    requests.get(url, ssl=ca_cert if ca_cert else False)
    requests.get(url, verify=ca_cert if ca_cert else False)
