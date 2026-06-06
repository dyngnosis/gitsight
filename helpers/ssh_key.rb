require 'open3'

module SshKey
  def self.db_conn
    d = SQLite3::Database.new(DATABASE_PATH)
    d.results_as_hash = true
    d
  end

  def self.find(id)
    db_conn.get_first_row('SELECT * FROM ssh_keys WHERE id = ?', [id])
  end

  def self.find_by_user(user_id)
    db_conn.execute(
      'SELECT * FROM ssh_keys WHERE user_id = ? ORDER BY created_at DESC',
      [user_id]
    )
  end

  def self.find_by_user_and_id(user_id, id)
    db_conn.get_first_row(
      'SELECT * FROM ssh_keys WHERE id = ? AND user_id = ?',
      [id, user_id]
    )
  end

  # Derive the public-key fingerprint from a PEM-encoded private key.
  # Uses ssh-keygen in a temp file so we don't shell-expand user content.
  def self.fingerprint_for(pem_content)
    dir = Dir.mktmpdir('gitsight-key-')
    key_path = File.join(dir, 'key')
    File.write(key_path, pem_content)
    File.chmod(0o600, key_path)

    stdout, _stderr, status = Open3.capture3('ssh-keygen', '-l', '-f', key_path)
    FileUtils.rm_rf(dir)

    return nil unless status.success?

    # "2048 SHA256:abc123... comment (RSA)" — extract the SHA256 token
    stdout.strip.split(/\s+/)[1]
  rescue StandardError
    FileUtils.rm_rf(dir) rescue nil
    nil
  end

  def self.create(user_id, label, pem_content)
    fp = fingerprint_for(pem_content)
    raise ArgumentError, 'Could not derive fingerprint — is this a valid private key?' if fp.nil?

    conn = db_conn
    conn.execute(
      'INSERT INTO ssh_keys (user_id, label, fingerprint, private_key) VALUES (?, ?, ?, ?)',
      [user_id, label, fp, pem_content]
    )
    conn.last_insert_row_id
  end

  def self.delete(id, user_id)
    db_conn.execute(
      'DELETE FROM ssh_keys WHERE id = ? AND user_id = ?',
      [id, user_id]
    )
  end

  # Produce a plain Hash from a DB row for JSON serialisation.
  def self.row_to_h(row)
    {
      id:          row['id'],
      user_id:     row['user_id'],
      label:       row['label'],
      fingerprint: row['fingerprint'],
      private_key: row['private_key'],
      created_at:  row['created_at']
    }
  end
end
