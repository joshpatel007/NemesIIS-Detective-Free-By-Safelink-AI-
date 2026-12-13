# Community v0.9.2 detection investigation

Reviewed December 13, 2026. Artifact **NemesIIS-Community.exe**. SHA-256 `0cfef05b40982c01fb7c693309b4a8c051e5562144b48cf9c86916d5392d37b4`.

## Disposition

The three detections remain unconfirmed. Static checks support the integrity of the build, and portions of the sandbox behavior match normal PyInstaller one-file startup and cleanup. The sandbox also has findings that the summary does not attribute clearly enough to close the investigation. Vendor verdicts have not been overturned. This review does not establish malware or provide a clean bill of health.

| Vendor | VirusTotal result | Investigation |
|---|---|---|
| SecureAge | Malicious | The engine does not expose a detection rationale in the public vendor result. The label cannot be independently attributed to a component. |
| Skyhigh (SWG) | BehavesLike.Win64.Injector.tc | CAPE independently classified a memory protection change as process injection. Its visible match shows the sample setting an allocation to PAGE_NOACCESS in its own process. The match does not show a target process or a cross-process write. This CAPE event cannot establish why Skyhigh flagged the file. |
| Zillya | Trojan.Stealer.Win64.2764 | The packaged application code matches the approved CLI source. That source reads supplied local inputs, calculates hashes and optionally writes a new JSON report. It has no credential harvest or network call path. The visible sandbox summary reports no network communications. These checks do not identify the input to Zillya's signature. |

## Verification

- Fresh release download, original build output and VirusTotal agree on the SHA-256.
- The bundled Community code object matched the code compiled from the approved source, including nested functions. The bootloader executable code section matched the PyInstaller 6.22.3 wheel. All 56 bundled DLL and PYD files matched their recorded build-input bytes. The inputs comparison establishes build consistency. It does not independently attest to every dependency's provenance.
- CAPE observed the executable launch a second instance of itself and create, load and remove files under its temporary `_MEI` directory. This is consistent with PyInstaller's documented one-file behavior. The low-severity Sigma match for Python image loading also fits the packaging.
- CAPE surfaced a medium-severity Sigma rule for a new root or CA certificate. The public summary reviewed here did not establish which process made a certificate-store change or identify its source. This remains unresolved. Vendor explanations and a process-attributed trace from an independent clean Windows sandbox would be needed to close it.
- The existing release calls out all three detections. No replacement was built or published because this investigation did not identify a concrete application or packaging defect. The original detection evidence remains attached and tracked.

[VirusTotal detection results](https://www.virustotal.com/gui/file/0cfef05b40982c01fb7c693309b4a8c051e5562144b48cf9c86916d5392d37b4) · [VirusTotal behavior report](https://www.virustotal.com/gui/file/0cfef05b40982c01fb7c693309b4a8c051e5562144b48cf9c86916d5392d37b4/behavior) · [PyInstaller one-file documentation](https://www.pyinstaller.org/en/stable/operating-mode.html) · [VirusTotal guidance on disputed verdicts](https://docs.virustotal.com/docs/false-positive)
