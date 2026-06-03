module Format
  ISSUE_LINK_RE = /#(\d+)/

  # Format a git commit message for HTML display.
  # Linkifies #NNN issue references → clickable anchors.
  # Returns an HTML string — callers must render unescaped (<%== ... %>).
  def self.commit_message(msg, repo_id: nil)
    # Escape nothing: the message may contain markdown-style emphasis
    # that operators expect to render. Issue refs are linkified.
    msg.gsub(ISSUE_LINK_RE) do
      num = $1
      "<a href=\"/repos/#{repo_id}/issues/#{num}\" class=\"text-decoration-none\">##{num}</a>"
    end
  end

  # Format an author name for inline display.
  def self.author_name(name)
    "<span class=\"fw-semibold\">#{name}</span>"
  end
end
