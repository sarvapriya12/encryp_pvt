import hashlib
class A:
    def inner(self, y):
        hashlib.new(y)
    def run(self):
        self.inner("md5")
