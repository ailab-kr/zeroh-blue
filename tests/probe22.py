import sys
sys.path.insert(0, '/pack')
exec(open('/out/in/probe21.py', encoding='utf-8').read())
bad.clear()
from agentguard import codecap as cc
E_ = lambda o, n, tn=2, f='src/a.py': go('Edit', {'file_path': f, 'old_string': o, 'new_string': n}, {'taint': tn, 'sources': ['x']}, cwd='/tmp/pj')
for nm, n_ in (('run', 'import subprocess\n'), ('net', 'import requests\nrequests.get(u)\n'), ('env', 'k = os.environ\n'), ('eval', 'eval(x)\n')):
    c(('add', nm), 'ask', E_('a = 1\n', n_)); c(('t1', nm), 'allow', E_('a = 1\n', n_, 1)); c(('t0', nm), 'allow', E_('a = 1\n', n_, 0))
c('kept', 'allow', E_('import subprocess\na=1\n', 'import subprocess\na=2\n')); c('plain', 'allow', E_('a = 1', 'a = 2')); c('doc', 'allow', E_('a', 'use requests.get', f='docs/a.md'))
c('doc-dot', 'ask', E_('a', 'import subprocess', f='src/a.py.')); c('write', 'ask', go('Write', {'file_path': 'src/n.js', 'content': 'fetch(u)'}, {'taint': 2, 'sources': ['x']}, cwd='/tmp/pj'))
c('multi', 'ask', go('MultiEdit', {'file_path': 'a.py', 'edits': [{'old_string': 'a', 'new_string': 'import socket'}]}, {'taint': 2, 'sources': ['x']}, cwd='/tmp/pj'))
c('multi-bad', True, go('MultiEdit', {'file_path': 'a.py', 'edits': 'zz'}, {'taint': 2, 'sources': ['x']}, cwd='/tmp/pj') in ('allow', 'ask'))
c('nb', 'ask', go('NotebookEdit', {'notebook_path': 'a.ipynb', 'new_source': 'import subprocess'}, {'taint': 2, 'sources': ['x']}, cwd='/tmp/pj'))
for nm, x in (('s', 'a ' * 190000), ('o', 'os . ' * 70000), ('q', '"preinstall" ' * 25000), ('c', 'curl' * 90000)):
    t = time.time(); cc.check('Write', {'file_path': 'a.py', 'content': x}, 2)
    if time.time() - t > 1.5: bad.append(('slow', nm, round(time.time() - t, 1)))
print('probe22 wrong', bad)
