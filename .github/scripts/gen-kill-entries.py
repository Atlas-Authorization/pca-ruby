# Regenerates scripts/pca-ci-workflows/pca-ruby/scripts/kill-entries.tsv: for every lib file the unit tests (test/test_*.rb) that exercise it,
# which the mutation shard runs as kill entries ("auto_<test>", first). Run from sdks/ruby-pca: python3 -I <this file> > <tsv>.
# Mapping, best first: a test that requires the file; test_<name>.rb / test_ref_<name>.rb; a test naming one of the file's modules
# (most mentions first). At most 4 per file. The shard drops an entry whose test file does not pass on the unmutated source.
import glob, os, re
tests = {p: open(p, encoding='utf-8', errors='replace').read() for p in sorted(glob.glob('test/test_*.rb'))}
req = {}
for p, s in tests.items():
    for m in re.finditer(r"require(?:_relative)?\s+['\"](?:\.\./lib/|atlas_pca/)?(?:atlas_pca/)?([\w/]+)['\"]", s):
        req.setdefault(m.group(1), []).append(p)
for f in sorted(glob.glob('lib/atlas_pca/**/*.rb', recursive=True)):
    rel = f[len('lib/atlas_pca/'):-3]
    base = rel.replace('/', '_')
    out = list(dict.fromkeys(req.get(rel, [])))
    out += [p for p in (f'test/test_{base}.rb', f'test/test_ref_{base}.rb') if p in tests and p not in out]
    if len(out) < 4:
        src = open(f, encoding='utf-8', errors='replace').read()
        score = {}
        for c in re.findall(r'^\s*(?:module|class)\s+([A-Z]\w*(?:::\w+)*)', src, re.M):
            short = c.split('::')[-1]
            if short == 'AtlasPca' or len(short) < 4:
                continue
            pat = re.compile(r'\b' + re.escape(short) + r'\b')
            for p, s in tests.items():
                n = len(pat.findall(s))
                if n and p not in out:
                    score[p] = score.get(p, 0) + n
        out += [p for p, _ in sorted(score.items(), key=lambda kv: (-kv[1], kv[0]))]
    out = out[:4]
    if out:
        print(f + '\t' + ' '.join(out))
