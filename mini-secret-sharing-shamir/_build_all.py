#!/usr/bin/env python3
import os, sys
BASE = os.path.dirname(os.path.abspath(__file__))
def w(relpath, content):
    path = os.path.join(BASE, relpath)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w', encoding='utf-8') as f:
        f.write(content)
    lines = content.count(chr(10))
    print(f'  {relpath}: {lines} lines')
    return lines

# GF_POLY_C will be defined via separate module
total = 0
print('Building all sources...')
