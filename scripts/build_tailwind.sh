#!/usr/bin/env bash
# Bangun ulang CSS Tailwind terkompilasi (app/static/css/tailwind.css).
# Memerlukan Node.js + npx. Jalankan setelah mengubah kelas di template.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p app/static/css
tmp=$(mktemp)
printf '@tailwind base;\n@tailwind components;\n@tailwind utilities;\n' > "$tmp"
npx --yes tailwindcss@3.4.16 -c tailwind.config.js -i "$tmp" -o app/static/css/tailwind.css --minify
rm -f "$tmp"
echo "Tailwind CSS built: app/static/css/tailwind.css"
