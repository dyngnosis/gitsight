# Regression tests for the CWE-78 command-injection fix in POST /repos/:id/report
# (finding 1). Run with:  ruby test/report_safety_test.rb
#
# These tests exercise the security boundary directly (date gate, label gate, and
# argument-array command builders) so they require no running server, DB, or git.

require 'minitest/autorun'
require_relative '../report_safety'

class ReportSafetyTest < Minitest::Test
  # ── Date gate: the demonstrated PoC and threat-actor-flow variants ──────────

  def test_benign_date_accepted
    # Compatibility: the legitimate caller still works.
    assert ReportSafety.valid_date?('2024-01-01')
    assert ReportSafety.valid_date?('2024-12-31')
  end

  def test_poc_timing_oracle_rejected
    # Demonstrated PoC: start_date='2024-01-01 $(sleep 6)'.
    refute ReportSafety.valid_date?('2024-01-01 $(sleep 6)')
  end

  def test_poc_exfil_rejected
    # Demonstrated PoC: start_date='2024-01-01$(id>/tmp/reports/MARKER.txt)'.
    refute ReportSafety.valid_date?('2024-01-01$(id>/tmp/reports/MARKER.txt)')
  end

  def test_threat_flow_end_date_variant_rejected
    # Variant (step 4): end_date is an equal, validator-uncovered sink.
    refute ReportSafety.valid_date?("2024-01-01 $(id)")
  end

  def test_threat_flow_ifs_and_backtick_variants_rejected
    # Variant (step 5): ${IFS} space-substitution and backtick forms.
    refute ReportSafety.valid_date?('2024-01-01${IFS}$(id)')
    refute ReportSafety.valid_date?('2024-01-01`id`')
  end

  def test_lenient_dateparse_substring_trick_rejected
    # The exact bypass class Date.parse allowed: a valid leading date token with
    # trailing junk. Re-serialization rejects anything not normalized ISO 8601.
    refute ReportSafety.valid_date?('2024-01-01 anything')
    refute ReportSafety.valid_date?('2024-1-1')      # non-normalized
    refute ReportSafety.valid_date?('Jan 1, 2024')   # non-ISO
    refute ReportSafety.valid_date?('')
    refute ReportSafety.valid_date?(nil)
  end

  # ── Label gate: tar command-injection + path-traversal variants ────────────

  def test_benign_label_accepted
    assert ReportSafety.valid_label?('Q3-2024')
    assert ReportSafety.valid_label?('sprint_42')
  end

  def test_threat_flow_label_command_injection_rejected
    # Variant (step 6): label flows into the tar backtick with no date gate.
    refute ReportSafety.valid_label?('x $(id) ')
    refute ReportSafety.valid_label?('`id`')
  end

  def test_threat_flow_label_path_traversal_rejected
    # Variant (step 7): label concatenated into send_file path / filename.
    refute ReportSafety.valid_label?('../etc/passwd')
    refute ReportSafety.valid_label?('../../tmp/x')
    refute ReportSafety.valid_label?("a/b")
    refute ReportSafety.valid_label?('')
    refute ReportSafety.valid_label?(nil)
  end

  # ── Command construction: no shell, stored-path sink closed ────────────────

  def test_command_builders_return_arrays_not_strings
    # Array-form argv is what removes /bin/sh; a String here would re-open RCE.
    log = ReportSafety.git_log_argv('/tmp/demo_repo', '2024-01-01', '2024-12-31')
    assert_kind_of Array, log
    assert_equal 'git', log.first
  end

  def test_stored_repo_path_injection_is_inert_in_argv
    # Variant (step 9): a malicious stored @repo['path'] is carried as a single
    # argv element, never concatenated into a shell string.
    evil = '/tmp/demo_repo $(id)'
    argv = ReportSafety.git_log_argv(evil, '2024-01-01', '2024-12-31')
    assert_includes argv, evil          # present verbatim as ONE element
    refute argv.any? { |a| a != evil && a.include?('$(id)') }
  end

  def test_dates_are_isolated_argv_elements
    argv = ReportSafety.git_shortlog_argv('/repo', '2024-01-01', '2024-12-31')
    assert_includes argv, '--after=2024-01-01'
    assert_includes argv, '--before=2024-12-31'
  end

  def test_tar_argv_is_array
    argv = ReportSafety.tar_argv('/tmp/Q3_report.tar.gz', '/tmp/reports')
    assert_equal ['tar', '-czf', '/tmp/Q3_report.tar.gz', '-C', '/tmp/reports', '.'], argv
  end
end
