## Resource Policy Shared Access

A resource policy can grant access to principals in other AWS accounts. This benchmark checks that resource policies only grant access to the resource's own account and to the accounts in the `trusted_accounts` variable. Statements that grant access to everyone (`"*"`) are covered by the Resource Policy Public Access benchmark.
