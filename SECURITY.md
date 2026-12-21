# Security review checklist

- Use only approved test resources. Review the scope and all aliases locally.
  Treat fixtures, scope and Terraform files as sensitive and untrusted.
  Keep them outside the checkout or under the ignored inventory directory.
- Use short-lived tokens with only the required read permissions. Azure DevOps
  needs service endpoint and pipeline permission reads. Google needs
  iam.workloadIdentityPools.get, iam.workloadIdentityPoolProviders.get and
  iam.serviceAccounts.getIamPolicy. Never use admin credentials for this tool.
- Live mode sends HTTPS requests to dev.azure.com and iam.googleapis.com.
  Only getIamPolicy uses POST to request policy version 3. No redirects,
  cloud writes, token exchange, impersonation or Terraform execution.
- Reports use numbered labels and generated evidence. Their relationships
  may still be sensitive. Review output before sharing. Never paste tokens
  into flags, logs, issues or pull requests.
- A forged inventory can fabricate any result. Provenance labels are descriptive,
  not signed attestations. Check freshness and completeness independently.
  Do not grant access based on a scan. Investigate unknown results.
- Report suspected vulnerabilities privately to the maintainer with a minimal
  synthetic reproduction. Revoke exposed credentials immediately.
