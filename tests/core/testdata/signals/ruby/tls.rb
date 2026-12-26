require "net/http"
http.verify_mode = OpenSSL::SSL::VERIFY_NONE
Net::HTTP.start(h, p, use_ssl: true, verify: false)
http.verify_mode = OpenSSL::SSL::VERIFY_PEER
client.options(verify_ssl: false)
client.options(verify: true, verify_ssl: true)
