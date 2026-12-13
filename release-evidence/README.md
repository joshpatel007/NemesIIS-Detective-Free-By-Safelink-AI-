# VirusTotal release evidence

For every published version, review the exact downloadable binaries. Compute SHA-256 after signing and packaging. Scan the final assets before publishing when possible, then verify that the published downloads match those SHA-256 values. Repeat for replacement assets.

Submit the approved public Community executable to standard VirusTotal. Upload only the public release executable. Keep source, keys, tenant data and customer evidence out of submissions.

The **VirusTotal release evidence** GitHub Actions workflow runs on publication and can be started manually with a published tag. Configure the repository Actions secret `VIRUSTOTAL_API_KEY` for standard VirusTotal. The job records missing credentials, unsupported or absent assets, HTTP errors, submitted analyses and available report counts in the release JSON. Rerun after analysis completes to refresh the result. Files larger than 32 MB require manual submission. The workflow downloads release binaries without executing them.

Attach `virustotal-evidence.json` to the GitHub release and keep a copy under `release-evidence/<tag>/virustotal-evidence.json` if a tracked record is needed. Use one entry per final artifact. Record the date, SHA-256, scan status and report link or analysis ID. After the scan completes, record the verdict counts when the service supplies them. Private links require access to the scanning account. Where credentials, service access or a supported binary are unavailable, record the actual status and update the evidence when a report is available.

```json
{
  "tag": "<release tag>",
  "recorded_utc": "<ISO 8601 UTC>",
  "assets": [
    {
      "name": "<release filename>",
      "sha256": "<64 hex characters>",
      "status": "not-submitted",
      "report_url": null,
      "analysis_id": null,
      "reason": "<why submission was unavailable>"
    }
  ]
}
```

A pending submission or a missing hash report says nothing about detection results. Keep evidence alongside the exact version and artifact digest.

[Standard upload](https://docs.virustotal.com/reference/files-scan) · [Private Scanning](https://docs.virustotal.com/docs/private-scanning)
