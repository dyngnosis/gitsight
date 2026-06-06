module AccessHelpers
  # Returns true if +user+ may view +repo+.
  # Public repos are visible to any authenticated user.
  # Private repos are visible only to the owner and users with an explicit grant.
  def repo_accessible?(user, repo)
    return false unless user
    return true  unless repo['is_private'] == 1

    # Owner always has access
    return true if repo['added_by'] == user['id']

    # Check explicit grant table
    row = db.get_first_row(
      'SELECT 1 FROM repo_access WHERE repo_id = ? AND user_id = ? LIMIT 1',
      [repo['id'], user['id']]
    )
    !row.nil?
  end

  # Returns all users that have been explicitly granted access to +repo+.
  def repo_granted_users(repo)
    db.execute(
      <<~SQL, [repo['id']]
        SELECT u.id, u.username
        FROM repo_access ra
        JOIN users u ON u.id = ra.user_id
        WHERE ra.repo_id = ?
        ORDER BY ra.granted_at ASC
      SQL
    )
  end
end
