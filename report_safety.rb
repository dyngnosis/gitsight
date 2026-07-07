# ── report_safety.rb ──────────────────────────────────────────────────────────
# Security helpers for POST /repos/:id/report (CWE-78 fix, finding 1).
#
# Root cause being remediated: user-controlled start_date/end_date/label and
# attacker-influenced stored @repo['path'] were interpolated into /bin/sh command
# strings via backticks. The robust fix is to (a) never hand any of these values
# to a shell — use argument-array exec so /bin/sh never re-parses an argument —
# and (b) strictly validate dates by re-serialization and restrict label to a
# safe filename charset (defense-in-depth + path-traversal closure).
#
# This module is intentionally free of Sinatra so it can be unit-tested in
# isolation (see test/report_safety_test.rb).

require 'date'

module ReportSafety
  # Strict date validation by re-serialization. Date.parse is lenient and will
  # happily parse "2024-01-01 $(sleep 6)" by reading only the leading token, so
  # it MUST NOT be used as a gate. Here we require an exact ISO 8601 calendar
  # date and reject any input whose normalized form differs from the original.
  #
  # Rejects: "2024-01-01 $(sleep 6)", "2024-01-01$(id)", "`id`",
  #          "2024-1-1" (non-normalized), "2024-01-01;rm -rf /", "" , nil.
  # Accepts: "2024-01-01", "2024-12-31".
  def self.valid_date?(str)
    return false unless str.is_a?(String)
    return false unless str =~ /\A\d{4}-\d{2}-\d{2}\z/
    d = Date.strptime(str, '%Y-%m-%d')
    d.strftime('%Y-%m-%d') == str
  rescue ArgumentError, TypeError, Date::Error
    false
  end

  # Strict label charset. Closes both the tar command-injection sink and the
  # send_file path-traversal sink (CWE-22): no shell metacharacters, no path
  # separators, no "..".
  LABEL_RE = /\A[A-Za-z0-9_-]{1,64}\z/

  def self.valid_label?(str)
    str.is_a?(String) && str =~ LABEL_RE ? true : false
  end

  # Argument-array builders. Returning arrays (never strings) guarantees callers
  # pass them to an array-form exec (Open3.capture2e(*argv)), so no element is
  # ever interpreted by a shell — this is what neutralizes start_date, end_date,
  # AND the stored @repo['path'] sink simultaneously.
  def self.git_log_argv(repo_path, start_date, end_date)
    ['git', '-C', repo_path.to_s, 'log',
     "--after=#{start_date}", "--before=#{end_date}", '--oneline']
  end

  def self.git_shortlog_argv(repo_path, start_date, end_date)
    ['git', '-C', repo_path.to_s, 'shortlog', '-sn',
     "--after=#{start_date}", "--before=#{end_date}"]
  end

  def self.tar_argv(archive_path, source_dir)
    ['tar', '-czf', archive_path.to_s, '-C', source_dir.to_s, '.']
  end
end
