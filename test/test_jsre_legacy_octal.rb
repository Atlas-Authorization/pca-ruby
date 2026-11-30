# frozen_string_literal: true

# A JS legacy octal escape is the leading 0 plus at most two more octal digits (ECMAScript Annex B); any further digit is literal text.
require_relative '../lib/atlas_pca'
require 'minitest/autorun'

class TestJsreLegacyOctal < Minitest::Test
  def m(pat, str) = AtlasPca::ActionsImportJsre.js_test(AtlasPca::ActionsImportJsre.compile_js(pat), str)

  def test_legacy_octal_is_the_leading_zero_plus_two_digits
    { '^\\0123$' => "\n3", '^\\0377$' => "\x1f7", '^\\0777$' => '?7', '^[\\0123]$' => '3',
      '^\\012$' => "\n", '^\\08$' => "\x008", '^\\0$' => "\x00" }.each { |pat, s| assert m(pat, s), pat }
    refute m('^\\0123$', 'S')
    assert m('^[\\0123]$', "\n")
    refute m('^[\\0123]$', 'S')
  end
end
