#!/bin/bash
# Rehearsal only: stands in for Cloudflare Pages. Like Pages, a deployment replaces the whole site:
# the folder given as the argument is copied into the folder the stand-in web server serves.
set -e
find /pages -mindepth 1 -delete
cp -r "$1"/. /pages/
