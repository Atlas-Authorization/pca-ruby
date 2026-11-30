# frozen_string_literal: true

# The oracle of an opt-in module's mutation shard: the module's own replay tests (Minitest files named in MUT_MODULE_TESTS, space
# separated, relative to the library root) as mutation-kill entries "mod_<file>". The mutation job copies this file into
# test/kill/ of its layout; the oracle loads it with the rest of the registry, and MUT_FIRST=mod_ runs these first.
#
# Each entry re-loads its test file from a clean constant table on every call: a test class binds the module under test in a
# constant (A = AtlasPca::Aggsig) and the oracle replaces AtlasPca with the mutant, so a class loaded once would keep testing
# the ORIGINAL. A run where every test skipped (a missing native library) FAILS: a skip must never read as a surviving mutant.
require 'minitest'

module ModuleKill
  ROOT = File.expand_path('../..', __dir__)

  # the test files require minitest/autorun: keep it from running them again at process exit
  Minitest.class_variable_set(:@@installed_at_exit, true)
  Minitest.seed = 0

  def self.load_file(path, names)
    names.each { |n| Object.send(:remove_const, n) if Object.const_defined?(n) }
    before = Minitest::Runnable.runnables.dup
    verbose, $VERBOSE = $VERBOSE, nil # constants a test file defines at top level are re-assigned per call
    begin
      load path
    ensure
      $VERBOSE = verbose
    end
    Minitest::Runnable.runnables - before
  end

  # One instance per test method (Minitest::Test#run returns its Result on minitest 5 and 6 alike; the class-level runner changed
  # arity in 6: Runnable.run(reporter, options) became run_suite, and run now takes (klass, method, reporter)).
  def self.run_file(path, names)
    # the frost one-shot nonce store is process state: a second replay of the same fixed nonces (the pre-check below, then the entry,
    # or two entries) must not find them spent
    if defined?(AtlasPca::Frost::SPENT)
      AtlasPca::Frost::SPENT_LOCK.synchronize { AtlasPca::Frost::SPENT.clear }
    end
    results = load_file(path, names).flat_map { |k| k.runnable_methods.map { |m| k.new(m).run } }
    bad = results.find { |r| !r.passed? && !r.skipped? }
    if bad && $mn_verbose # set by run_kill.rb and the oracle's baseline runs: an unmutated failure must say why
      f = bad.failures.first
      warn "  #{bad.klass}##{bad.name}: #{f&.message.to_s[0, 800]}\n    #{Array(f&.backtrace).first(8).join("\n    ")}"
    end
    !results.empty? && bad.nil? && !results.all?(&:skipped?)
  end
end

ENV.fetch('MUT_MODULE_TESTS', '').split.each do |rel|
  path = File.join(ModuleKill::ROOT, rel)
  # first load: defines the classes (and loads the module under test, which the oracle then re-evaluates per mutant)
  names = ModuleKill.load_file(path, []).map(&:name).compact
  MutationKill.t("mod_#{File.basename(rel, '.rb')}") { ModuleKill.run_file(path, names) }
end

# MUT_AUTO_TESTS: the unit tests of the mutated file (kill-entries.tsv), as kill entries "mod_<file>" like the module's own. Unlike
# MUT_MODULE_TESTS a test file that does not pass on the unmutated source (a missing native library, state it needs from another
# file) is dropped with a notice instead of failing the shard: it adds kills, it never decides a baseline.
seen = ENV.fetch('MUT_MODULE_TESTS', '').split.to_h { |r| [File.basename(r, '.rb'), true] }
# a file the registry already replays (9zz_mn_modules.rb: mn:<name>) is never loaded a second time: two loads of one test file in one
# process share its constants and class-level state (a frost nonce spent by the first replay is "already used" for the second), so the
# unmutated suite then fails in reverse order
if defined?(MutationKill::MnModules)
  MutationKill::MnModules::FILES.each { |f| seen["test_#{f}"] = true }
end
ENV.fetch('MUT_AUTO_TESTS', '').split.each do |rel|
  next if seen[File.basename(rel, '.rb')]

  path = File.join(ModuleKill::ROOT, rel)
  begin
    names = ModuleKill.load_file(path, []).map(&:name).compact
    unless ModuleKill.run_file(path, names)
      warn "::notice::kill entry #{rel} dropped: it does not pass on the unmutated source"
      next
    end
  rescue Exception => e # rubocop:disable Lint/RescueException
    warn "::notice::kill entry #{rel} dropped: #{e.class}: #{e.message.to_s[0, 200]}"
    next
  end
  seen[File.basename(rel, '.rb')] = true
  MutationKill.t("mod_#{File.basename(rel, '.rb')}") { ModuleKill.run_file(path, names) }
end
