require 'sinatra'
require 'sinatra/reloader' if development?
require 'sqlite3'
require 'bcrypt'
require 'securerandom'
require 'fileutils'
require 'date'
require 'shellwords'

require_relative 'helpers/access'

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
      is_private  INTEGER NOT NULL DEFAULT 0,
      added_by    INTEGER,
      added_at    DATETIME DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS repo_access (
      id         INTEGER PRIMARY KEY,
      repo_id    INTEGER NOT NULL,
      user_id    INTEGER NOT NULL,
      granted_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      UNIQUE (repo_id, user_id)
    );
    CREATE TABLE IF NOT EXISTS audit_log (
      id         INTEGER PRIMARY KEY,
      user_id    INTEGER,
      action     TEXT,
      detail     TEXT,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );
  SQL

  # Migrate existing repos table to add is_private if it doesn't exist yet
  begin
    db.execute('SELECT is_private FROM repos LIMIT 1')
  rescue SQLite3::Exception
    db.execute('ALTER TABLE repos ADD COLUMN is_private INTEGER NOT NULL DEFAULT 0')
  end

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

  def self.create(name, path, description, added_by, is_private = 0)
    db_conn = SQLite3::Database.new(DATABASE_PATH)
    db_conn.execute(
      'INSERT INTO repos (name, path, description, added_by, is_private) VALUES (?, ?, ?, ?, ?)',
      [name, path, description, added_by, is_private]
    )
    db_conn.last_insert_row_id
  end

  def self.update_privacy(id, is_private)
    db_conn = SQLite3::Database.new(DATABASE_PATH)
    db_conn.execute('UPDATE repos SET is_private = ? WHERE id = ?', [is_private ? 1 : 0, id])
  end

  def self.delete(id)
    db_conn = SQLite3::Database.new(DATABASE_PATH)
    db_conn.execute('DELETE FROM repos WHERE id = ?', [id])
  end
end

module RepoAccess
  def self.grant(repo_id, user_id)
    db_conn = SQLite3::Database.new(DATABASE_PATH)
    db_conn.execute(
      'INSERT OR IGNORE INTO repo_access (repo_id, user_id) VALUES (?, ?)',
      [repo_id, user_id]
    )
  end

  def self.revoke(repo_id, user_id)
    db_conn = SQLite3::Database.new(DATABASE_PATH)
    db_conn.execute('DELETE FROM repo_access WHERE repo_id = ? AND user_id = ?', [repo_id, user_id])
  end

  def self.granted_users(repo_id)
    db_conn = SQLite3::Database.new(DATABASE_PATH)
    db_conn.results_as_hash = true
    db_conn.execute(
      <<~SQL, [repo_id]
        SELECT u.id, u.username, ra.granted_at
        FROM repo_access ra
        JOIN users u ON u.id = ra.user_id
        WHERE ra.repo_id = ?
        ORDER BY ra.granted_at ASC
      SQL
    )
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

helpers AccessHelpers

helpers do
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
  @repos = Repo.all.select { |r| repo_accessible?(current_user, r) }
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
  @repos = Repo.all.select { |r| repo_accessible?(current_user, r) }
  erb :repos
end

get '/repos/:id' do
  require_login
  @repo = Repo.find(params[:id].to_i)
  halt 404, erb(:error, locals: { message: 'Repository not found.' }) unless @repo
  halt 403, erb(:error, locals: { message: 'Access denied.' }) unless repo_accessible?(current_user, @repo)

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
  when 'access'
    @granted_users = RepoAccess.granted_users(@repo['id'])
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

# ── Routes: Access control ───────────────────────────────────────────────────

post '/repos/:id/access' do
  require_login
  @repo = Repo.find(params[:id].to_i)
  halt 404, erb(:error, locals: { message: 'Repository not found.' }) unless @repo
  halt 403, erb(:error, locals: { message: 'Access denied.' }) unless repo_accessible?(current_user, @repo)

  # Only the repo owner or an admin may manage access grants
  is_owner = @repo['added_by'] == current_user['id']
  is_admin = current_user['role'] == 'admin'
  halt 403, erb(:error, locals: { message: 'Only the repository owner can manage access.' }) unless is_owner || is_admin

  target_user = User.find_by_username(params[:username].to_s.strip)
  halt 404, erb(:error, locals: { message: 'User not found.' }) unless target_user

  action = params[:action].to_s
  case action
  when 'grant'
    RepoAccess.grant(@repo['id'], target_user['id'])
    audit('grant_access', "Granted #{target_user['username']} access to repo #{@repo['name']}")
  when 'revoke'
    RepoAccess.revoke(@repo['id'], target_user['id'])
    audit('revoke_access', "Revoked #{target_user['username']} access to repo #{@repo['name']}")
  else
    halt 400, erb(:error, locals: { message: 'Invalid action. Use grant or revoke.' })
  end

  redirect "/repos/#{@repo['id']}?tab=access"
end

post '/repos/:id/privacy' do
  require_login
  @repo = Repo.find(params[:id].to_i)
  halt 404, erb(:error, locals: { message: 'Repository not found.' }) unless @repo

  is_owner = @repo['added_by'] == current_user['id']
  is_admin = current_user['role'] == 'admin'
  halt 403, erb(:error, locals: { message: 'Only the repository owner can change visibility.' }) unless is_owner || is_admin

  make_private = params[:is_private] == '1'
  Repo.update_privacy(@repo['id'], make_private)
  audit('change_privacy', "Set repo #{@repo['name']} is_private=#{make_private}")
  redirect "/repos/#{@repo['id']}?tab=access"
end

# Blame view — shows per-line authorship for a file in the repository.
get '/repos/:id/blame/:path' do
  require_login
  @repo = Repo.find(params[:id].to_i)
  halt 404, erb(:error, locals: { message: 'Repository not found.' }) unless @repo

  file_path = params[:path].to_s.gsub(/\.\.\//, '')
  halt 400, erb(:error, locals: { message: 'Invalid file path.' }) if file_path.empty?

  raw = `git -C #{Shellwords.escape(@repo['path'])} blame --porcelain #{Shellwords.escape(file_path)} 2>&1`
  @blame_lines = []
  current_meta = {}
  raw.each_line do |line|
    if line =~ /\t(.*)$/
      @blame_lines << { author: current_meta[:author], timestamp: current_meta[:timestamp], code: $1 }
      current_meta = {}
    elsif line =~ /^author (.+)$/
      current_meta[:author] = $1
    elsif line =~ /^author-time (\d+)$/
      current_meta[:timestamp] = Time.at($1.to_i).strftime('%Y-%m-%d')
    end
  end

  @file_path = file_path
  audit('view_blame', "Viewed blame for #{file_path} in repo #{@repo['name']}")
  erb :blame
end

# Diff view — shows the full diff for a given commit SHA.
get '/repos/:id/diff/:sha' do
  require_login
  @repo = Repo.find(params[:id].to_i)
  halt 404, erb(:error, locals: { message: 'Repository not found.' }) unless @repo

  sha = params[:sha].to_s.gsub(/[^a-fA-F0-9]/, '')
  halt 400, erb(:error, locals: { message: 'Invalid commit SHA.' }) if sha.empty?

  @diff_output = `git -C #{Shellwords.escape(@repo['path'])} diff #{sha}^..#{sha} 2>&1`
  @sha = sha
  audit('view_diff', "Viewed diff for #{sha} in repo #{@repo['name']}")
  erb :diff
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
