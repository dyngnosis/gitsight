# Gitsight

Self-hosted git repository browser and analytics platform built with Ruby and Sinatra.

## Features

- Browse multiple git repositories from a single web interface
- View commit history, branches, and contributor statistics
- Commit diff viewer with full patch output
- Date-range activity reports exported as compressed archives
- Admin panel for managing users and repositories
- Audit log tracking all user actions
- Session-based authentication with bcrypt password hashing

## Requirements

- Ruby 3.x
- Bundler
- Git (available in `PATH`)
- SQLite3

## Setup

```bash
bundle install
ruby app.rb
```

The application starts on port 3003. On first run it creates a SQLite database and seeds an admin account (`admin` / `admin123`) — change the password immediately after setup.

To use a custom database location:

```bash
DATABASE_PATH=/var/lib/gitsight/gitsight.db ruby app.rb
```

## Docker

```bash
docker-compose up --build
```

## Adding Repositories

Log in as admin, navigate to the Admin panel, and register any local bare or working-tree git repository by providing its filesystem path.

## Report Generation

Each repository has a Report page where you can specify a date range and a label. Gitsight runs `git log` and `git shortlog` for the period, bundles the output into a `.tar.gz` archive, and streams it back for download.

## Configuration

| Environment variable | Default | Description |
|---|---|---|
| `DATABASE_PATH` | `./gitsight.db` | Path to the SQLite3 database file |
| `SESSION_SECRET` | random hex | Secret for session cookie signing |

## License

MIT
