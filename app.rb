require 'sinatra'
require 'sinatra/reloader' if development?
require 'sqlite3'
require 'bcrypt'
require 'securerandom'
require 'fileutils'
require 'date'
require 'shellwords'
require 'base64'
require_relative 'helpers/webhook'

# ── Configuration ────────────────────────────────────────────────────────────
set :port, 3003
set :bind, '0.0.0.0'
set :views, File.join(__dir__, 'views')
set :sessions, true
set :session_secret, ENV.fetch('SESSION_SECRET', SecureRandom.hex(64))

DATABASE_PATH = ENV.fetch('DATABASE_PATH', File.join(__dir__, 'gitsight.db'))

# ── Database helpers ──────────────────────────────────────────────────────────
def db
  @db ||= begin
    d = SQLite3::Database.new(DATABASE_PATH)
    d.results_as_hash = true
    d
  end
end

def setup_db
  db.execute_batch <<~SQL
    CREATE TABLE IF NOT EXISTS users (
      id              INTEGER PRIMARY KEY,
      username        TEXT UNIQUE,
      password_digest TEXT,
      role            TEXT DEFAULT 'user',
      created_at      DATETIME DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS repos (
      id          INTEGER PRIMARY KEY,
      name        TEXT,
      path        TEXT,
      description TEXT,
      added_by    INTEGER,
      added_at    DATETIME DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS audit_log (
      id         INTEGER PRIMARY KEY,
      user_id    INTEGER,
      action     TEXT,
      detail     TEXT,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS webhooks (
      id            INTEGER PRIMARY KEY,
      repo_id       INTEGER NOT NULL,
      url           TEXT NOT NULL,
      secret        TEXT NOT NULL DEFAULT '',
      filter_config BLOB,
      enabled       INTEGER NOT NULL DEFAULT 1,
      created_at    DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (repo_id) REFERENCES repos(id) ON DELETE CASCADE
    );
  SQL

  # Seed admin user
  existing = db.get_first_row('SELECT id FROM users WHERE username = ?', ['admin'])
  unless existing
    digest = BCrypt::Password.create('admin123')
    db.execute('INSERT INTO users (username, password_digest, role) VALUES (?, ?, ?)',
               ['admin', digest, 'admin'])
  end

  # Seed demo repo
  existing_repo = db.get_first_row('SELECT id FROM repos WHERE name = ?', ['demo'])
  unless existing_repo
    unless Dir.exist?('/tmp/demo_repo/.git')
      system('git init /tmp/demo_repo')
      system('git -C /tmp/demo_repo commit --allow-empty -m "Initial"')
    end
    admin = db.get_first_row('SELECT id FROM users WHERE username = ?', ['admin'])
    db.execute('INSERT INTO repos (name, path, description, added_by) VALUES (?, ?, ?, ?)',
               ['demo', '/tmp/demo_repo', 'Demo repository for testing', admin['id']])
  end
end

setup_db

# ── Model helpers ─────────────────────────────────────────────────────────────
module User
  def self.find(id)
    db_conn = SQLite3::Database.new(DATABASE_PATH)
    db_conn.results_as_hash = true
    db_conn.get_first_row('SELECT * FROM users WHERE id = ?', [id])
  end

  def self.find_by_username(username)
    db_conn = SQLite3::Database.new(DATABASE_PATH)
    db_conn.results_as_hash = true
    db_conn.get_first_row('SELECT * FROM users WHERE username = ?', [username])
  end

  def self.all
    db_conn = SQLite3::Database.new(DATABASE_PATH)
    db_conn.results_as_hash = true
    db_conn.execute('SELECT id, username, role, created_at FROM users ORDER BY created_at DESC')
  end

  def self.create(username, password, role = 'user')
    digest = BCrypt::Password.create(password)
    db_conn = SQLite3::Database.new(DATABASE_PATH)
    db_conn.execute('INSERT INTO users (username, password_digest, role) VALUES (?, ?, ?)',
                    [username, digest, role])
    db_conn.last_insert_row_id
  end
end

module Repo
  def self.find(id)
    db_conn = SQLite3::Database.new(DATABASE_PATH)
    db_conn.results_as_hash = true
    db_conn.get_first_row('SELECT * FROM repos WHERE id = ?', [id])
  end

  def self.all
    db_conn = SQLite3::Database.new(DATABASE_PATH)
    db_conn.results_as_hash = true
    db_conn.execute('SELECT * FROM repos ORDER BY added_at DESC')
  end

  def self.create(name, path, description, added_by)
    db_conn = SQLite3::Database.new(DATABASE_PATH)
    db_conn.execute('INSERT INTO repos (name, path, description, added_by) VALUES (?, ?, ?, ?)',
                    [name, path, description, added_by])
    db_conn.last_insert_row_id
  end

  def self.delete(id)
    db_conn = SQLite3::Database.new(DATABASE_PATH)
    db_conn.execute('DELETE FROM repos WHERE id = ?', [id])
  end
end

module Webhook
  def self.for_repo(repo_id)
    db_conn = SQLite3::Database.new(DATABASE_PATH)
    db_conn.results_as_hash = true
    db_conn.execute('SELECT * FROM webhooks WHERE repo_id = ? ORDER BY created_at DESC', [repo_id])
  end

  def self.find(id)
    db_conn = SQLite3::Database.new(DATABASE_PATH)
    db_conn.results_as_hash = true
    db_conn.get_first_row('SELECT * FROM webhooks WHERE id = ?', [id])
  end

  def self.create(repo_id, url, secret, filter_config_blob, enabled = 1)
    db_conn = SQLite3::Database.new(DATABASE_PATH)
    db_conn.execute(
      'INSERT INTO webhooks (repo_id, url, secret, filter_config, enabled) VALUES (?, ?, ?, ?, ?)',
      [repo_id, url, secret, filter_config_blob, enabled]
    )
    db_conn.last_insert_row_id
  end

  def self.delete(id)
    db_conn = SQLite3::Database.new(DATABASE_PATH)
    db_conn.execute('DELETE FROM webhooks WHERE id = ?', [id])
  end

  def self.set_enabled(id, enabled)
    db_conn = SQLite3::Database.new(DATABASE_PATH)
    db_conn.execute('UPDATE webhooks SET enabled = ? WHERE id = ?', [enabled ? 1 : 0, id])
  end
end

def audit(action, detail)
  return unless session[:user_id]
  db.execute('INSERT INTO audit_log (user_id, action, detail) VALUES (?, ?, ?)',
             [session[:user_id], action, detail])
end

# ── Auth helpers ──────────────────────────────────────────────────────────────
def current_user
  @current_user ||= User.find(session[:user_id]) if session[:user_id]
end

def require_login
  redirect '/login' unless current_user
end

def require_admin
  require_login
  halt 403, erb(:error, locals: { message: 'Admin access required.' }) unless current_user['role'] == 'admin'
end

helpers do
  include WebhookHelper

  def h(text)
    Rack::Utils.escape_html(text.to_s)
  end

  def current_user
    @current_user ||= User.find(session[:user_id]) if session[:user_id]
  end
end

# ── Routes: Auth ──────────────────────────────────────────────────────────────
get '/' do
  require_login
  @repos = Repo.all
  erb :repos
end

get '/login' do
  erb :login
end

post '/login' do
  user = User.find_by_username(params[:username])
  if user && BCrypt::Password.new(user['password_digest']) == params[:password]
    session[:user_id] = user['id']
    audit('login', "User #{user['username']} logged in")
    redirect '/'
  else
    @error = 'Invalid username or password.'
    erb :login
  end
end

get '/register' do
  erb :register
end

post '/register' do
  if params[:username].to_s.strip.empty? || params[:password].to_s.length < 6
    @error = 'Username required and password must be at least 6 characters.'
    return erb :register
  end
  existing = User.find_by_username(params[:username])
  if existing
    @error = 'Username already taken.'
    return erb :register
  end
  id = User.create(params[:username].strip, params[:password])
  session[:user_id] = id
  audit('register', "New user #{params[:username]} registered")
  redirect '/'
end

get '/logout' do
  audit('logout', 'User logged out')
  session.clear
  redirect '/login'
end

# ── Routes: Repos ─────────────────────────────────────────────────────────────
get '/repos' do
  require_login
  @repos = Repo.all
  erb :repos
end

get '/repos/:id' do
  require_login
  @repo = Repo.find(params[:id].to_i)
  halt 404, erb(:error, locals: { message: 'Repository not found.' }) unless @repo

  @tab = params[:tab] || 'commits'
  @branch = params[:branch] || 'HEAD'

  case @tab
  when 'commits'
    raw = `git -C #{Shellwords.escape(@repo['path'])} log #{Shellwords.escape(@branch)} --pretty=format:"%H|%s|%an|%ar" --max-count=50 2>&1`
    @commits = raw.lines.map do |line|
      parts = line.chomp.split('|', 4)
      { hash: parts[0], subject: parts[1], author: parts[2], date: parts[3] }
    end
  when 'branches'
    raw = `git -C #{Shellwords.escape(@repo['path'])} branch -a 2>&1`
    @branches = raw.lines.map(&:strip)
  when 'stats'
    raw = `git -C #{Shellwords.escape(@repo['path'])} shortlog -sn HEAD 2>&1`
    @stats = raw.lines.map do |line|
      m = line.strip.match(/^(\d+)\s+(.+)$/)
      m ? { count: m[1].to_i, author: m[2] } : nil
    end.compact
  end

  erb :repo_detail
end

get '/repos/:id/commit/:hash' do
  require_login
  @repo = Repo.find(params[:id].to_i)
  halt 404, erb(:error, locals: { message: 'Repository not found.' }) unless @repo

  hash = params[:hash].gsub(/[^a-fA-F0-9]/, '')
  halt 400, erb(:error, locals: { message: 'Invalid commit hash.' }) if hash.empty?

  @diff = `git -C #{Shellwords.escape(@repo['path'])} show #{hash} 2>&1`
  @commit_hash = hash
  audit('view_commit', "Viewed commit #{hash} in repo #{@repo['name']}")
  erb :commit
end

# ── Routes: Report ───────────────────────────────────────────────────────────
get '/repos/:id/report' do
  require_login
  @repo = Repo.find(params[:id].to_i)
  halt 404, erb(:error, locals: { message: 'Repository not found.' }) unless @repo
  erb :report_form
end

post '/repos/:id/report' do
  require_login
  @repo = Repo.find(params[:id].to_i)
  halt 404 unless @repo

  start_date = params[:start_date]
  end_date   = params[:end_date]
  label      = params[:label]   # e.g. "Q3-2024" or "sprint-42"

  # Validate dates properly — parse through Date.parse to ensure real dates
  begin
    Date.parse(start_date)
    Date.parse(end_date)
  rescue ArgumentError
    halt 400, "Invalid date range"
  end

  # Generate stats into a temp directory
  report_dir = "/tmp/reports/#{SecureRandom.hex(8)}"
  FileUtils.mkdir_p(report_dir)

  # Write commit log to file
  log_output = `git -C #{@repo['path']} log --after="#{start_date}" --before="#{end_date}" --oneline 2>&1`
  File.write("#{report_dir}/commits.txt", log_output)

  stats_output = `git -C #{@repo['path']} shortlog -sn --after="#{start_date}" --before="#{end_date}" 2>&1`
  File.write("#{report_dir}/contributors.txt", stats_output)

  # Archive the report — named after the user-provided label.
  archive_path = "/tmp/#{label}_report.tar.gz"
  `tar -czf #{archive_path} -C /tmp/reports .`

  audit('generate_report', "Generated report '#{label}' for repo #{@repo['name']}")

  send_file archive_path,
            filename: "#{label}_report.tar.gz",
            type: 'application/gzip',
            disposition: 'attachment'
end

# ── Routes: Admin ─────────────────────────────────────────────────────────────
get '/admin' do
  require_admin
  @users = User.all
  @repos = Repo.all
  @logs  = db.execute('SELECT al.*, u.username FROM audit_log al LEFT JOIN users u ON al.user_id = u.id ORDER BY al.created_at DESC LIMIT 50')
  erb :admin
end

post '/admin/repos' do
  require_admin
  name = params[:name].to_s.strip
  path = params[:path].to_s.strip
  desc = params[:description].to_s.strip
  halt 400, 'Name and path required.' if name.empty? || path.empty?
  Repo.create(name, path, desc, current_user['id'])
  audit('add_repo', "Added repo #{name} at #{path}")
  redirect '/admin'
end

post '/admin/repos/:id/delete' do
  require_admin
  repo = Repo.find(params[:id].to_i)
  halt 404 unless repo
  Repo.delete(params[:id].to_i)
  audit('delete_repo', "Deleted repo #{repo['name']}")
  redirect '/admin'
end

post '/admin/users/:id/delete' do
  require_admin
  user = User.find(params[:id].to_i)
  halt 404 unless user
  halt 400, "Cannot delete admin user." if user['username'] == 'admin'
  db.execute('DELETE FROM users WHERE id = ?', [params[:id].to_i])
  audit('delete_user', "Deleted user #{user['username']}")
  redirect '/admin'
end

# ── Routes: Webhooks ──────────────────────────────────────────────────────────
get '/repo/:id/webhooks' do
  require_login
  @repo = Repo.find(params[:id].to_i)
  halt 404, erb(:error, locals: { message: 'Repository not found.' }) unless @repo
  @webhooks = Webhook.for_repo(@repo['id'])
  erb :webhooks
end

post '/repo/:id/webhooks' do
  require_login
  @repo = Repo.find(params[:id].to_i)
  halt 404, erb(:error, locals: { message: 'Repository not found.' }) unless @repo

  url    = params[:url].to_s.strip
  secret = params[:secret].to_s.strip
  branch_pattern = params[:branch_pattern].to_s.strip
  path_glob      = params[:path_glob].to_s.strip
  enabled = params[:enabled] == '1' ? 1 : 0

  halt 400, erb(:error, locals: { message: 'Webhook URL is required.' }) if url.empty?

  filter = { branch_pattern: branch_pattern, path_glob: path_glob }
  filter_blob = dump_webhook_filter(filter)

  Webhook.create(@repo['id'], url, secret, filter_blob, enabled)
  audit('webhook_create', "Created webhook for repo #{@repo['name']} → #{url}")
  redirect "/repo/#{@repo['id']}/webhooks"
end

delete '/webhook/:id' do
  require_login
  hook = Webhook.find(params[:id].to_i)
  halt 404, erb(:error, locals: { message: 'Webhook not found.' }) unless hook
  Webhook.delete(hook['id'])
  audit('webhook_delete', "Deleted webhook #{hook['id']} (#{hook['url']})")
  redirect "/repo/#{hook['repo_id']}/webhooks"
end

# HTML form fallback for DELETE (browsers don't support DELETE natively)
post '/webhook/:id/delete' do
  require_login
  hook = Webhook.find(params[:id].to_i)
  halt 404, erb(:error, locals: { message: 'Webhook not found.' }) unless hook
  Webhook.delete(hook['id'])
  audit('webhook_delete', "Deleted webhook #{hook['id']} (#{hook['url']})")
  redirect "/repo/#{hook['repo_id']}/webhooks"
end

post '/webhook/:id/test' do
  require_login
  hook = Webhook.find(params[:id].to_i)
  halt 404, erb(:error, locals: { message: 'Webhook not found.' }) unless hook

  repo = Repo.find(hook['repo_id'])
  halt 404, erb(:error, locals: { message: 'Repository not found.' }) unless repo

  payload = {
    event:      'push',
    repository: repo['name'],
    ref:        'refs/heads/main',
    test:       true,
    delivered_at: Time.now.utc.iso8601
  }

  result = fire_webhook(hook, payload)
  audit('webhook_test', "Fired test payload for webhook #{hook['id']} → #{hook['url']}")

  if result.is_a?(Net::HTTPResponse)
    flash_msg = "Test delivered — HTTP #{result.code}"
  else
    flash_msg = "Delivery failed: #{result.message}"
  end

  session[:flash] = flash_msg
  redirect "/repo/#{hook['repo_id']}/webhooks"
end

post '/webhook/:id/preview-filter' do
  require_login
  hook = Webhook.find(params[:id].to_i)
  halt 404, erb(:error, locals: { message: 'Webhook not found.' }) unless hook

  repo = Repo.find(hook['repo_id'])
  halt 404, erb(:error, locals: { message: 'Repository not found.' }) unless repo

  filter = resolve_filter(hook, params[:raw_filter])

  @repo          = repo
  @hook          = hook
  @filter        = filter
  @matched       = matching_branches(repo['path'], filter)
  @branch_pattern = filter[:branch_pattern].to_s
  @path_glob      = filter[:path_glob].to_s

  erb :webhook_preview
end

# ── Error pages ───────────────────────────────────────────────────────────────
not_found do
  erb :error, locals: { message: 'Page not found (404).' }
end

error 403 do
  erb :error, locals: { message: 'Forbidden (403).' }
end

error 500 do
  erb :error, locals: { message: 'Internal server error (500).' }
end
