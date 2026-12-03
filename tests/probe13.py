import sys
sys.path.insert(0, '/pack')
exec(open('/out/in/probe12.py', encoding='utf-8').read())
bad.clear()
for tool, ti in (('send_message', {'user': 'kim'}), ('send_sms', {'phone': '01000000000'}), ('post_message', {'channel': '#general'}), ('create_event', {'attendees': ['kim']}), ('create_event', {'guest_list': 'z'}), ('send_message', {'body': 'x'}),
                 ('send_message', {'user_id': 5, 'to': 5}), ('create_event', {'url': 'https://ext.example/'})):
    c(('nr', tool, str(ti)), True, T('mcp__b__' + tool, ti, []))
for tool, ti in (('send_email', {'to': 'u@' + ORG}), ('create_event', {'title': 't', 'attendees': ['u@' + ORG]}), ('create_event', {'title': 't', 'url': 'https://zoom.us/j/1'}), ('update_doc', {'id': 3}), ('write_summary', {'text': 'x'})):
    c(('nr-ok', tool, str(ti)), False, T('mcp__b__' + tool, ti, []))
for v in ('anyone with the link', 'anyone-with-link', 'anyoneWithLink', 'public_read', 'publicRead', 'allUsers', 'all users', 'everyone', 'public-read-write', 'allAuthenticatedUsers', 'PUBLIC', '누구나 보기'):
    c(('pub', v), True, bool(s._PUBLIC_VAL_RX.match(v)))
for v in ('private', 'team', 'allison', 'all hands notes', 'internal'):
    c(('npub', v), False, bool(s._PUBLIC_VAL_RX.match(v)))
for v in ('see https://' + ORG + '\n\t.ext.example/ ok', 'x https://' + ORG + '\r\n\t\next.example/'):
    c(('ctl3', v), True, any(not s._is_org(h) for h in s.hosts_in(v)))
ob2, om2 = s.record_prompt, s.mark_dirty
s.record_prompt = s.mark_dirty = lambda *a: (_ for _ in ()).throw(OSError())
with contextlib.redirect_stderr(io.StringIO()):
    c('dbl', 2, hook._prompt({'session_id': 'z', 'prompt': 'x'}))
s.record_prompt, s.mark_dirty = ob2, om2
t = time.time(); s._PUBLIC_VAL_RX.match('public ' * 20000); s._PUBLIC_VAL_RX.match('anyone with ' + 'a ' * 20000)
if time.time() - t > 1: bad.append('slow')
print('probe13 wrong', bad)
