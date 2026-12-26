import hashlib
import cfg
import settings
from settings import ALGO


def from_import():
    return hashlib.new(ALGO)


def from_module():
    return hashlib.new(settings.ALGO)


def conflicting():
    return hashlib.new(cfg.MODE)
