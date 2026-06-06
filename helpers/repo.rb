module RepoHelpers
  REPOS_DIR = ENV.fetch('REPOS_DIR', File.join(__dir__, '..', 'repos')).freeze

  # Returns the on-disk root for a given repo record.
  def repo_root(repo)
    repo['path'] || File.join(REPOS_DIR, repo['id'].to_s)
  end

  # Reads a file from inside a repository and returns its content as a string.
  # repo_id is looked up in the DB so callers get a 404 if the repo is unknown.
  def read_repo_file(repo, relative_path)
    base = repo_root(repo)
    file_path = File.join(base, relative_path)
    raise Errno::ENOENT unless File.file?(file_path)
    File.read(file_path)
  end

  # Splits a relative path into breadcrumb segments for rendering.
  # Returns an array of { name:, path: } hashes so the view can build links.
  def path_breadcrumbs(relative_path)
    parts = relative_path.to_s.split('/')
    parts.each_with_object([]) do |part, acc|
      prefix = acc.empty? ? part : "#{acc.last[:path]}/#{part}"
      acc << { name: part, path: prefix }
    end
  end

  # Infer a language token from file extension for Rouge.
  def language_for(filename)
    ext = File.extname(filename).downcase.sub('.', '')
    {
      'rb'   => 'ruby',
      'js'   => 'javascript',
      'ts'   => 'typescript',
      'py'   => 'python',
      'go'   => 'go',
      'java' => 'java',
      'c'    => 'c',
      'cpp'  => 'cpp',
      'h'    => 'c',
      'sh'   => 'shell',
      'bash' => 'shell',
      'yml'  => 'yaml',
      'yaml' => 'yaml',
      'json' => 'json',
      'md'   => 'markdown',
      'html' => 'html',
      'erb'  => 'html',
      'css'  => 'css',
      'sql'  => 'sql',
      'xml'  => 'xml',
      'toml' => 'toml',
      'rs'   => 'rust',
      'php'  => 'php',
      'cs'   => 'csharp',
    }.fetch(ext, 'plaintext')
  end
end
