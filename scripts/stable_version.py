"""Resolve only the official current RouterOS 7 stable release."""
import json
import re
import urllib.request
import time
from urllib.error import HTTPError, URLError


def version(value):
    if not re.fullmatch(r'7\.\d+(?:\.\d+)?', value):
        raise ValueError('Only stable RouterOS 7 versions are allowed; beta/rc are not supported')
    return value


def fetch_metadata(url):
    for attempt in range(3):
        try:
            with urllib.request.urlopen(url, timeout=30) as response:
                return response.read()
        except (URLError, TimeoutError, ConnectionError) as exc:
            if attempt == 2 or (isinstance(exc, HTTPError) and exc.code < 500 and exc.code != 429):
                raise
            time.sleep(2 ** attempt)


def resolve_version(value=''):
    if value:
        version(value)
    data = json.loads(fetch_metadata('https://upgrade.mikrotik.com/routeros/upgrade.json'))
    stable = version(data['upgradePaths']['NEWESTa7.stable']['version'])
    if value and value != stable:
        raise ValueError(f'Only the official current stable release is allowed: {stable}; requested {value}')
    return stable


if __name__ == '__main__':
    print(resolve_version())
