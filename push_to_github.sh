#!/usr/bin/env bash
# Push this artifact to a new GitHub repository.
#   1. Create an empty repo named "sikre" at https://github.com/new
#      (no README, no .gitignore, no license - this folder has them).
#   2. Run:  bash push_to_github.sh <your-github-username>
set -e
USER="${1:?usage: bash push_to_github.sh <github-username>}"
git remote remove origin 2>/dev/null || true
git remote add origin "https://github.com/${USER}/sikre.git"
git branch -M main
git push -u origin main
echo "pushed to https://github.com/${USER}/sikre"
