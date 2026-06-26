
import os
BASE = os.path.dirname(os.path.abspath(__file__))

def w(rel, content):
    path = os.path.join(BASE, *rel.split('/'))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w', encoding='utf-8') as f:
        f.write(content)

def hdr(g, e, d):
    i = '#include <stdint.h>\n#include <stddef.h>\n#include <stdbool.h>\n#include <math.h>\n#include <time.h>'
    if e: i += '\n' + '\n'.join(f'#include "{x}"' for x in e) + '\n'
    return f'#ifndef {g}\n#define {g}\n\n{i}\n{d}\n#endif\n'

def srcfile(hl, b):
    s = '#include <stdlib.h>\n#include <string.h>\n#include <stdio.h>\n#include <math.h>\n#include <assert.h>\n#include <time.h>\n'
    for x in hl: s += f'#include "{x}"\n'
    return s + '\n' + b

print("Builder loaded. BASE=", BASE)
