FROM ruby:3.2-slim
RUN apt-get update && apt-get install -y git && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY Gemfile* ./
RUN bundle install
COPY . .
RUN mkdir -p /var/data /tmp/reports
ENV DATABASE_PATH=/var/data/gitsight.db
EXPOSE 3003
CMD ["ruby", "app.rb", "-o", "0.0.0.0", "-p", "3003"]
