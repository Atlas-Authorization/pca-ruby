#!/usr/bin/env ruby
# frozen_string_literal: true

# Regenerates the mutation plan of workflows/mutation.yml from lib/: PLAN_FILES, the matrix rows (every file of lib/ gets rows;
# existing rows are kept as they are) and the shard jobs (one job per 250 rows: a matrix is capped at 256 jobs, the extra jobs
# are clones of `shard`). Mutant counts come from the mutator's own --list.
#   ruby gen-mutation-plan.rb <workflow.yml> <sdk root> <mutate.rb> [--target N] [--counts FILE] [--check]
#   ruby gen-mutation-plan.rb ... --resplit --costs mutation-costs.json --kills kill-entries.tsv [--budget SECONDS]
# --resplit: every row is rebuilt from a PREDICTED COST instead of a mutant count (see the cost model below); shards are renumbered.
# --counts FILE: "<count> <path>" lines (skips the listing); --check: write nothing, exit 1 when the plan is not current.
# New files: one file per slice group of about N mutants (a bigger file is cut into ceil(count/N) id-modulo slices, small files
# are packed together, `of` 1); shard numbers continue after the highest one.
require 'open3'

ROWS_PER_JOB = 250 # GitHub allows at most 256 rows per matrix job
wf, root, mutate, *rest = ARGV
abort 'usage: gen-mutation-plan.rb <workflow.yml> <sdk root> <mutate.rb> [--target N] [--counts FILE] [--check]' unless mutate
opt = ->(n) { (i = rest.index("--#{n}")) && rest[i + 1] }
target = (opt.call('target') || 400).to_i
resplit = rest.include?('--resplit')
text = File.read(wf)

# the shard jobs: from `  shard:` to `  merge:`
first = text.index(/^  shard:\n/) or abort 'no shard job'
last = text.index(/^  merge:\n/) or abort 'no merge job'
block = text[first...last]
jobs = block.split(/^(?=  shard(?:-\d+)?:\n)/).reject(&:empty?)
row_re = /^          - \{ shard: (\d+), files: (?:'([^']*)'|(\S+?)), slice: (\d+), of: (\d+)(, module: [\w-]+)? \}\n/
rows = jobs.flat_map { |j| j.scan(row_re).map { |s, q, u, k, m, mod| { shard: s.to_i, files: q || u, slice: k.to_i, of: m.to_i, mod: mod.to_s } } }
template = jobs.first.sub(/^        include:\n(?:#{row_re.source.sub('\A', '')})+/, "        include:\n@@ROWS@@")
abort 'matrix not found in the shard job' unless template.include?('@@ROWS@@')

plan_m = text.match(/^  PLAN_FILES: >-\n((?:    .*\n)+)/) or abort 'no PLAN_FILES'
plan = plan_m[1].split
have = rows.flat_map { |r| r[:files].split }.uniq
Dir.chdir(root) { (Dir.glob('lib/**/*.rb').sort - plan).each { |f| plan << f } }
lib = Dir.chdir(root) { Dir.glob('lib/**/*.rb').sort }
abort "plan names a file that is gone: #{plan - lib}" unless (plan - lib).empty?
todo = lib - have

counts = {}
if (cf = opt.call('counts'))
  File.readlines(cf).each { |l| c, f = l.split; counts[f] = c.to_i }
else
  todo.each { |f| out, = Open3.capture3('ruby', File.expand_path(mutate), File.join(root, f), '--list'); counts[f] = out.lines.count }
end

# Cost model (measured on mutation run 46061698078, 815 shards; see mutation-costs.json): a shard job costs SETUP seconds of checkout, toolchain
# and corpora, plus PER_FILE seconds per file (the unmutated baseline and the order probe), plus per mutant: a mutant a kill test catches
# costs KILL seconds, a survivor runs the whole oracle and costs SURV seconds (wall clock at --jobs 4). A file whose unit tests are wired as
# kill entries (kill-entries.tsv) is assumed to survive COVERED_P of its mutants (the measured rate of the files that already have kill
# tests: 10%); the next run's measurements replace the assumption (regenerate mutation-costs.json from it).
SETUP = 450
PER_FILE = 650
KILL = 5
SURV = 70
COVERED_P = 0.15
# With per-test selection (coverage.rb, mutate.rb MUT_COVERAGE) a non-module shard skips the baseline (taken once by the coverage job),
# runs only the units that execute a mutant's line, and never starts a process for a mutant no unit reaches: COV_PER_FILE seconds of
# per-file overhead and COV_UNIT seconds of wall clock per mutant (fork + re-evaluating the library ~3 s of CPU, the covering units,
# the sampled confirmation runs; an ASSUMPTION until a run measures it: --cov-unit overrides). Module shards (native libraries) have no
# coverage and keep the model above.
COV_PER_FILE = 60
# Run 46355704530 (29 shards cancelled at the 60-minute limit, 68 finished) measured what the 2.0 s / 450 s assumptions got wrong. A shard
# has ~930 s before its first mutant (333 s of job set-up + the clean baseline oracle it still runs, 375-594 s: COV_SETUP), then a
# per-file start-up and a per-mutant rate, fitted per file from the progress lines of the slices that printed several (elapsed = f + c*n,
# mutation-costs.json 'f' and 'c'): the start-up is paid once per SHARD (the first results wait on the slowest early mutants: control_evals
# 1183 s for the first 50 then 0.8 s each; sdjwt 1200 s), the finished slices ran 0.9-3.6 s per mutant (mean of the 15 fitted slopes 2.1: COV_UNIT). A file with no fitted
# measurement (its slices printed one progress line or none: doctor, dpop, signals, scitt_log) is sized at the default (COV_FIXED, COV_UNIT).
# Every measured value is multiplied by COV_MARGIN (1.3). The 'c' of a file is the mean over its measured slices.
COV_SETUP = 930
COV_FIXED = 300
COV_UNIT = 2.1
COV_MARGIN = 1.3
# Run 46441842511 (wallet_population.rb 1/2, 368 mutants, cancelled at 60 minutes) showed the part of the model the fits above cannot see: a
# mutant on a line the library executes while loading (a require, a constant, a class body: 'T' in mutation-costs.json 't', counted with
# the mutator's own def ranges) is not selected by coverage and runs the WHOLE oracle (the slice's 60 'run in full'). The first 32 mutants
# of the slice, all of that kind, took 2582 s of the 4 workers: 83 s of wall clock per mutant (heartbeat lines fitted, slope 83.0 s,
# cumulative mean 80.7 s), i.e. FULL_RATE, the same for any file (the clean oracle takes 580 s alone). Files with a 't' count are priced
# as t * FULL_RATE + (n - t) * their covering rate; the covering rate of these families has no measurement yet (none of the other slices
# had started), so it stays at the default. Every value x COV_MARGIN.
FULL_RATE = 83.0
if resplit
  require 'json'
  costs = JSON.parse(File.read(opt.call('costs') || abort('--resplit needs --costs')))
  killed = File.readlines(opt.call('kills') || abort('--resplit needs --kills')).to_h { |l| f, = l.split("\t"); [f, true] }
  budget = (opt.call('budget') || 2700).to_i # --budget 3000: set-up + start-up (~1250 s) + about 30 minutes of mutants, 50 minutes predicted of the 60 allowed
  cov_unit = (opt.call('cov-unit') || COV_UNIT).to_f
  cov_rate = ->(f) { ((costs[f] || {})['c'] || cov_unit).to_f * COV_MARGIN }
  cov_fixed = ->(f) { ((costs[f] || {})['f'] || COV_FIXED).to_f * COV_MARGIN }
  # module shards run the full oracle (run 46273489175: aggsig slices predicted 45 min took 40-62, attest/amd 132-159): a smaller budget
  mod_budget = (opt.call('module-budget') || 2100).to_i
  unit = lambda do |f|
    c = costs[f] || { 'n' => 400, 'p' => 0.1 }
    p = c['p'].to_f
    p = [p, COVERED_P].min if killed[f]
    return [c['u'].to_f, KILL].max if c['u'] && p < 0.5

    (p * SURV) + ((1 - p) * KILL)
  end
  count = ->(f) { (costs[f] || { 'n' => 400 })['n'].to_i }
  per_file = ->(f) { [(costs[f] || {})['b'].to_f + 100, PER_FILE].max }
  # one group per file; module rows keep their file group (the module's natives are built per group)
  groups = {}
  rows.each { |r| (groups[[r[:files], r[:mod]]] ||= []) << r }
  old_mods = groups.select { |(_, m), _| !m.empty? }
  singles = lib.reject { |f| old_mods.keys.any? { |(fs, _)| fs.split.include?(f) } }
  new_rows = []
  mutant_secs = lambda do |f|
    t = [(costs[f] || {})['t'].to_i, count.call(f)].min
    ((count.call(f) - t) * cov_rate.call(f)) + (t * FULL_RATE * COV_MARGIN)
  end
  cost_of = lambda do |fs, k, cov = true|
    next COV_SETUP + fs.map { |f| cov_fixed.call(f) }.max + ((fs.size - 1) * COV_PER_FILE) + (fs.sum { |f| mutant_secs.call(f) } / k) if cov

    SETUP + fs.sum { |f| per_file.call(f) } + (fs.sum { |f| count.call(f) * unit.call(f) } / k)
  end
  old_mods.each_key do |fs, m|
    files = fs.split
    k = 1
    k += 1 while cost_of.call(files, k, false) > mod_budget && k < 600
    (1..k).each { |i| new_rows << { files: fs, slice: i, of: k, mod: m, cost: cost_of.call(files, k, false) } }
  end
  pack = []
  singles.sort.each do |f|
    k = 1
    k += 1 while cost_of.call([f], k) > budget && k < 400
    if k > 1 then (1..k).each { |i| new_rows << { files: f, slice: i, of: k, mod: '', cost: cost_of.call([f], k) } }
    else pack << f end
  end
  cur = []
  flush = -> { new_rows << { files: cur.join(' '), slice: 1, of: 1, mod: '', cost: cost_of.call(cur, 1) } unless cur.empty?; cur = [] }
  pack.each do |f|
    flush.call if !cur.empty? && cost_of.call(cur + [f], 1) > budget
    cur << f
  end
  flush.call
  new_rows.each_with_index { |r, i| r[:shard] = i + 1 }
  rows = new_rows
  todo = []
  have = []
  warn "predicted: #{rows.size} shards, max #{rows.map { |r| r[:cost] }.max.round}s, mean #{(rows.sum { |r| r[:cost] } / rows.size).round}s, total #{(rows.sum { |r| r[:cost] } / 3600).round} runner-hours"
end

next_shard = rows.map { |r| r[:shard] }.max
groups = []
todo.each do |f|
  c = counts.fetch(f)
  abort "no mutants in #{f}, which has code (does the mutator parse it? run with LANG=C.UTF-8)" if c.zero? && File.read(File.join(root, f)).match?(/^\s*def /)
  if c > target
    n = (c.to_f / target).ceil
    (1..n).each { |k| groups << { files: f, slice: k, of: n } }
  else
    g = groups.last if groups.last&.key?(:size)
    if g && g[:size] + c <= target then g[:files] += " #{f}"; g[:size] += c
    else groups << { files: f, slice: 1, of: 1, size: c } end
  end
end
groups.each { |g| rows << { shard: (next_shard += 1), files: g[:files], slice: g[:slice], of: g[:of], mod: '' } }

fmt = lambda do |r|
  f = r[:files].include?(' ') ? "'#{r[:files]}'" : r[:files]
  "          - { shard: #{r[:shard]}, files: #{f}, slice: #{r[:slice]}, of: #{r[:of]}#{r[:mod]} }\n"
end
chunks = rows.each_slice(ROWS_PER_JOB).to_a
total = rows.map { |r| r[:shard] }.max
new_jobs = chunks.each_with_index.map do |ch, i|
  j = template.sub('@@ROWS@@') { ch.map(&fmt).join }.sub(/^  shard(?:-\d+)?:\n/, i.zero? ? "  shard:\n" : "  shard-#{i + 1}:\n")
  j = j.sub(/(name: shard \$\{\{ matrix\.shard \}\})\/\d+/, "\\1/#{total}")
  # the steps are written once (anchor on `shard`); the other jobs alias them, which keeps the workflow under 300 KB
  j = i.zero? ? j.sub(/^    steps:(?: &shard_steps)?\n/, "    steps: &shard_steps\n") : j.sub(/^    steps:(?: &shard_steps)?\n.*\z/m, "    steps: *shard_steps\n")
  # fair share: about 24 runners per repo in total, however many jobs the rows are split over (6 each was for 4 jobs)
  j.sub(/^      max-parallel: \d+/, "      max-parallel: #{(24.0 / chunks.size).ceil}")
end
out = text.dup
out[first...last] = new_jobs.map { |j| "#{j.rstrip}\n" }.join("\n") + "\n"
out.sub!(/^  PLAN_FILES: >-\n(?:    .*\n)+/) { "  PLAN_FILES: >-\n" + plan.each_slice(6).map { |s| "    #{s.join(' ')}\n" }.join }
out.sub!(/^  SHARDS: '\d+'/, "  SHARDS: '#{total}'")
names = chunks.each_index.map { |i| i.zero? ? 'shard' : "shard-#{i + 1}" }
out.sub!(/^  merge:\n    needs: .*\n/) { "  merge:\n    needs: [#{names.join(', ')}]\n" }
out.sub!(/^(  reuse-record:\n(?:    name: .*\n)?    needs: \[reuse, pool, natives, ).*?(, merge\])/) { "#{$1}#{names.join(', ')}#{$2}" }
if rest.include?('--check') then exit(out == text ? 0 : 1) end
File.write(wf, out)
puts "#{rows.size} rows in #{chunks.size} job(s), #{todo.size} new file(s) in #{groups.size} new row(s), SHARDS=#{total}"
