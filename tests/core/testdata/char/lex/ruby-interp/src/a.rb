require 'digest'
def f(x)
  s = "#{Digest::MD5.digest(x)}"
end
