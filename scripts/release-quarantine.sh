#!/usr/bin/env bash
# Undo lab quarantines so Stratus (and terraform destroy) can delete its test users and roles.
# Removes: AWSDenyAll attached by iam_quarantine, and the revoke-sessions inline policy.
set -euo pipefail
DENY_ALL=arn:aws:iam::aws:policy/AWSDenyAll

for user in $(aws iam list-entities-for-policy --policy-arn "$DENY_ALL" --entity-filter User \
               --query 'PolicyUsers[].UserName' --output text); do
  if aws iam list-user-tags --user-name "$user" --query 'Tags[?Key==`lab-quarantine`]' --output text | grep -q .; then
    echo "releasing user $user"
    aws iam detach-user-policy --user-name "$user" --policy-arn "$DENY_ALL"
    aws iam untag-user --user-name "$user" --tag-keys lab-quarantine
  fi
done

for role in $(aws iam list-roles --query 'Roles[].RoleName' --output text); do
  if aws iam list-role-policies --role-name "$role" --output text | grep -q lab-quarantine-revoke-sessions; then
    echo "releasing role $role"
    aws iam delete-role-policy --role-name "$role" --policy-name lab-quarantine-revoke-sessions
  fi
done
echo "done"
