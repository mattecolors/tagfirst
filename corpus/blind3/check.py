"""Label check: one label per bad_ function, none per ok_ function, 3 per rule.
A file-scope label is credited to the function that uses the labelled array."""
import collections, glob, re, sys

DEF = re.compile(r'^(?:static )?[A-Za-z][\w *]*?\b(\w+)\([^;]*$')
rules, kinds, errs = collections.Counter(), collections.Counter(), []
for f in sorted(glob.glob('*.c')):
    cur, labels, body, arrays = None, collections.defaultdict(list), collections.defaultdict(str), {}
    for line in open(f):
        m = DEF.match(line)
        if m:
            cur = m.group(1)
        if cur:
            body[cur] += line
        x = re.search(r'// expect: ([\w-]+)$', line.rstrip())
        if x:
            rules[x.group(1)] += 1
            if cur:
                labels[cur].append(x.group(1))
            else:
                arrays[re.search(r'(\w+)\[', line).group(1)] = x.group(1)
        if line.startswith('}'):
            cur = None
    for a, r in arrays.items():
        for fn in body:
            if re.search(r'\b%s\b' % a, body[fn]):
                labels[fn].append(r)
    for fn in body:
        k = fn.split('_')[0]
        kinds[k if k in ('bad', 'ok') else 'helper'] += 1
        if len(labels[fn]) != (1 if k == 'bad' else 0):
            errs.append((f, fn, labels[fn]))
errs += [(r, n) for r, n in rules.items() if n != 3]
print('bad', kinds['bad'], 'ok', kinds['ok'], 'rules', len(rules), 'labels', sum(rules.values()), 'errors', errs)
sys.exit(bool(errs))
