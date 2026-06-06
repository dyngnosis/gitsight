require 'base64'
require 'net/http'
require 'openssl'
require 'json'
require 'uri'
require 'fnmatch'

module WebhookHelper
  # Deserialize a filter config from raw bytes. Used both when reading from
  # the database (filter_config BLOB) and when accepting an encoded draft
  # config for preview before the user has saved it.
  def load_webhook_filter(raw_bytes)
    Marshal.load(raw_bytes)
  end

  # Accept either a pre-encoded draft payload (Base64) or fall back to the
  # persisted filter_config blob for the given webhook row.
  def resolve_filter(webhook_row, raw_filter_param)
    if raw_filter_param && !raw_filter_param.strip.empty?
      decoded = Base64.strict_decode64(raw_filter_param)
      load_webhook_filter(decoded)
    else
      load_webhook_filter(webhook_row['filter_config'])
    end
  end

  # Serialize a filter config hash for storage.
  def dump_webhook_filter(filter_hash)
    Marshal.dump(filter_hash)
  end

  # Returns the list of branch names from a repo that match the webhook's
  # branch_pattern field. Pattern supports comma-separated globs.
  def matching_branches(repo_path, filter)
    branch_pattern = filter[:branch_pattern].to_s
    path_glob      = filter[:path_glob].to_s

    raw = `git -C #{Shellwords.escape(repo_path)} branch -a --format='%(refname:short)' 2>&1`
    branches = raw.lines.map(&:strip).reject(&:empty?)

    patterns = branch_pattern.split(',').map(&:strip).reject(&:empty?)
    return branches if patterns.empty?

    branches.select do |branch|
      patterns.any? { |pat| File.fnmatch(pat, branch, File::FNM_PATHNAME) }
    end
  end

  # Check whether any changed file in the given commit matches the path_glob.
  def commit_matches_path_glob?(repo_path, commit_sha, path_glob)
    return true if path_glob.to_s.strip.empty?

    raw = `git -C #{Shellwords.escape(repo_path)} diff-tree --no-commit-id -r --name-only #{Shellwords.escape(commit_sha)} 2>&1`
    changed_files = raw.lines.map(&:strip).reject(&:empty?)

    changed_files.any? { |f| File.fnmatch(path_glob, f, File::FNM_PATHNAME | File::FNM_EXTGLOB) }
  end

  # Deliver a webhook payload to the configured URL.
  def fire_webhook(webhook_row, payload_hash)
    uri     = URI.parse(webhook_row['url'])
    payload = JSON.generate(payload_hash)
    secret  = webhook_row['secret'].to_s

    sig = 'sha256=' + OpenSSL::HMAC.hexdigest('sha256', secret, payload)

    http = Net::HTTP.new(uri.host, uri.port)
    http.use_ssl = (uri.scheme == 'https')
    http.open_timeout = 5
    http.read_timeout = 10

    req = Net::HTTP::Post.new(uri.path.empty? ? '/' : uri.path)
    req['Content-Type']       = 'application/json'
    req['X-Gitsight-Event']   = payload_hash[:event] || 'push'
    req['X-Gitsight-Sig256']  = sig

    http.request(req, payload)
  rescue => e
    e
  end
end
