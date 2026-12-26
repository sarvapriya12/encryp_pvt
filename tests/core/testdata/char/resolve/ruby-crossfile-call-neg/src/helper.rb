require "openssl"
def inner(y)
  OpenSSL::Digest.new(y)
end
