
#!/bin/sh
set -e

if [ -z "$APP_KEY" ]; then
  echo "APP_KEY is empty. Set it in Render environment variables." >&2
  exit 1
fi

if [ "${DB_CONNECTION:-sqlite}" = "sqlite" ]; then
  touch "${DB_DATABASE:-database/database.sqlite}"
fi

php artisan package:discover --ansi >/dev/null
php artisan migrate --force
php artisan config:clear >/dev/null
php artisan view:clear >/dev/null

exec php artisan serve --host=0.0.0.0 --port="${PORT:-8001}"

