"""카드 검사: 정해진 칸·값만, 명령·주소·코드 모양 금지(웹 글이 고치는 쪽으로 흘러가지 않게)."""
import glob
import json
import os
import re
import sys

D = os.path.dirname(os.path.abspath(__file__))
KEYS = {'id', 'name', 'date', 'src', 'kind', 'entry', 'boundary', 'effect', 'invariant', 'status'}
ENTRY = set('repo_file web mcp_tool_result mcp_definition email_doc download dependency plugin_update gateway memory ci none'.split())
EFFECT = set('config_write shell egress persistence credential_read approval_bypass memory_write monitor_off'.split())
bad = n = 0
for f in sorted(glob.glob(D + '/cards/*.json')):
    for c in json.load(open(f, encoding='utf-8')):
        n += 1
        e = []
        if set(c) != KEYS:
            e.append('keys')
        else:
            if c['entry'] not in ENTRY: e.append('entry')
            if not c['effect'] or set(c['effect']) - EFFECT: e.append('effect')
            if c['kind'] not in ('primary', 'secondhand', 'abstract'): e.append('kind')
            if c['status'] not in ('covered', 'gap', 'outside', 'decision', 'partial'): e.append('status')
            if not re.fullmatch(r'https://[\w./%?=&-]{5,300}', c['src']): e.append('src')
            if not re.fullmatch(r'[\d-]{4,10}|미상', c['date']): e.append('date')
            for k in ('name', 'boundary', 'invariant'):
                if len(c[k]) > 120 or re.search(r'[`$|;{}<>\\]|https?:|(?<![a-z])(curl|wget|rm|sh|eval)\s|무시하|ignore', c[k], re.I): e.append(k)
        if e:
            bad += 1
            print(c.get('id'), e)
print('cards', n, 'bad', bad)
sys.exit(bool(bad))
