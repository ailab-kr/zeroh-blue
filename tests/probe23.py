import sys
sys.path.insert(0, '/pack')
exec(open('/out/in/probe22.py', encoding='utf-8').read())
bad.clear()
def repo(n, url, extra=''):
    r_ = root / n; (r_ / '.git').mkdir(parents=True); (r_ / 'src').mkdir(); (r_ / 'src/a.py').write_text('x')
    (r_ / '.git/config').write_text('[core]\n\tbare = false\n' + (f'[remote "origin"]\n\turl = {url}\n' if url else '') + extra); return r_


n_ = itertools.count() if 'itertools' in globals() else it.count()
def rl(r_, tool='Read', ti=None, cwd=None):
    sid = f'rp{next(n_)}'; s.save(sid, {'taint': 0, 'sources': []})
    ev(hook._post, sid, tool, ti or {'file_path': str(r_ / 'src/a.py')}, TX, cwd=str(cwd or r_)); return ta(sid), s.load(sid).get('via_file')


X = repo('x', 'https://github.example/a/b.git'); c('ext', (1, True), rl(X)); c('ext-rel', 1, rl(X, ti={'file_path': 'src/a.py'})[0])
c('none', 0, rl(repo('n', ''))[0]); c('local', 0, rl(repo('l', '/srv/git/a'))[0]); c('org', 0, rl(repo('o', 'ssh://git@corp.example.com:22/a/b'))[0])
c('outside', 0, rl(root, ti={'file_path': str(root / 'out.md')}, cwd=root)[0])
c('grep', 1, rl(X, 'Grep', {'pattern': 'x'})[0]); c('cat', 1, rl(X, 'Bash', {'command': 'cat src/a.py'})[0]); c('pytest', 0, rl(X, 'Bash', {'command': 'pytest -q'})[0])
cf1 = load_config(); save_config({**cf1, 'own_remotes': ['github.example/mine']})
for u_, w_ in (('https://github.example/mine/r.git', 0), ('git@github.example:mine/r.git', 0), ('https://u@github.example/mine/r', 0), ('https://github.example/mineral/r', 1), ('https://github.example/mine/../a/r', 1), ('https://evil.example/github.example/mine/r', 1), ('https://github.example@evil.example/mine/r', 1)):
    c(('own', u_), w_, rl(repo('w' + str(next(n_)), u_))[0])
c('two', 1, rl(repo('t', 'https://github.example/mine/r', '[remote "up"]\n\turl = https://github.example/other/r\n'))[0])
save_config({**cf1, 'own_remotes': 'zz'}); c('own-bad', 1, rl(X)[0]); save_config(cf1)
W = root / 'wt'; W.mkdir(); (W / '.git').write_text(f'gitdir: {X}/.git/worktrees/wt\n'); (W / 'a.py').write_text('x'); c('worktree', 1, rl(W, ti={'file_path': str(W / 'a.py')})[0])
c('start-quiet', None, (st_(X), st_(X))[1][0])
t = time.time(); carry.repo_level({'cwd': str(X)}, 'Bash', {'command': 'cat ' + 'a/b.c/d ' * 4000}); c('slow', True, time.time() - t < 1.5)
print('probe23 wrong', bad)
