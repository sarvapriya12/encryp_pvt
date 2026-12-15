require "openssl"
def inner(y)
  OpenSSL::Digest.new(y)
end
other.inner("MD5")
