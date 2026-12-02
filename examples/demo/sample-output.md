# Demo: sample output

What `python examples/demo/demo.py ~/superscrubber104-demo` printed under WSL on AlmaLinux 10 with Python 3.12. The output is unedited, except that the working directory is shown as `/home/user/superscrubber104-demo`. Key ids and some finding ids change from run to run. The rule count changes as rules are added.

What happens, in brief:
1. The low side packs a delivery, and the high side accepts it.
2. Someone with access to the media changes a model shard, adds an undeclared file and plants a malicious pickle.
3. The high side verifies again and refuses the bundle (exit 3).

The hash mismatch and the undeclared files are final, so no policy or approval can override them. The pickle is found by reading its opcodes, never by loading it. Scanners the demo does not configure are reported as not assessed rather than left out. [The quick start](../../docs/quickstart-wsl.md) explains how to run it. For a report on a real delivery of public projects (3.5 GB), see [real-delivery.md](real-delivery.md).

```text
Working in /home/user/superscrubber104-demo

== 1. Keys: the build pipeline's packing key ==

$ superscrubber104 keygen -o keys --name pack --holder build-pipeline
  key id: ed25519:02212d110ea0a341a440e1c9326de467f2ec670a481263a6f94f9c85692c47a4
  
  To trust this key, add it to the receiving side's policy (publicKey is relative to the policy file):
  ... (9 more lines)
  [exit 0]

== 2. Low side: pack the delivery ==

$ superscrubber104 pack delivery --request request.yaml --key keys/pack.key --policy low/policy.yaml -o bundle
  WARN            inventory.artifact.unclassified  [2fa3f31c9b6ea09c]
                  app/.env: Content type was not recognised
  WARN            kb.embedding-model.unrecorded  [e63d460f69e659dc]
                  knowledge-base:rag/docs: Knowledge base does not record which embedding model built it
  WARN            not assessed: malware.detected  [f6490e189d646738]
                  bundle: the check did not run: no malware scanner is configured (plugins.clamav)
  WARN            not assessed: sast.finding  [a1e2942baaf74d8e]
                  bundle: the check did not run: no static analysis scanner is configured (plugins.semgrep or plugins.bandit)
  WARN            not assessed: skill.finding  [ea68ad2975feb1b6]
                  bundle: the check did not run: no agent-skill scanner is configured (plugins.skillspector)
  WARN            not assessed: vuln.component.advisory  [37c83c5b1435a658]
                  bundle: the check did not run: no local OSV copy is configured (plugins.osv): delivered packages were not matched against OSV advisories, malicious-package reports included
  ... (7 more lines)
  64 of 215 rules exercised, 260 checks passed; findings: 0 block, 0 need approval, 7 warn, 0 allowed
  verdict: PASSED
  [exit 0]

== 3. High side: verify the bundle as it arrived ==

$ superscrubber104 verify bundle --policy high/policy.yaml --state high/state --out import-1
  WARN            inventory.artifact.unclassified  [2fa3f31c9b6ea09c]
                  app/.env: Content type was not recognised
  WARN            kb.embedding-model.unrecorded  [e63d460f69e659dc]
                  knowledge-base:rag/docs: Knowledge base does not record which embedding model built it
  WARN            not assessed: malware.detected  [f6490e189d646738]
                  bundle: the check did not run: no malware scanner is configured (plugins.clamav)
  WARN            not assessed: sast.finding  [a1e2942baaf74d8e]
                  bundle: the check did not run: no static analysis scanner is configured (plugins.semgrep or plugins.bandit)
  WARN            not assessed: skill.finding  [ea68ad2975feb1b6]
                  bundle: the check did not run: no agent-skill scanner is configured (plugins.skillspector)
  WARN            not assessed: vuln.component.advisory  [37c83c5b1435a658]
                  bundle: the check did not run: no local OSV copy is configured (plugins.osv): delivered packages were not matched against OSV advisories, malicious-package reports included
  ... (9 more lines)
  80 of 215 rules exercised, 319 checks passed; findings: 0 block, 0 need approval, 7 warn, 0 allowed
  verdict: PASSED
  [exit 0]

$ superscrubber104 report import-1 --format html -o import-1/report.html
  wrote:    import-1/report.html
  [exit 0]

$ superscrubber104 report import-1 --format cyclonedx -o import-1/sbom.cdx.json
  wrote:    import-1/sbom.cdx.json
  [exit 0]

$ superscrubber104 report import-1 --format oscal -o import-1/oscal.json
  wrote:    import-1/oscal.json
  [exit 0]

== 4. In transit: someone with access to the media tampers with the bundle ==
  changed 16 bytes of bundle/payload/models/tiny-chat/model-00002-of-00002.safetensors
  added app/patch-notes.txt, which no one declared
  added models/tiny-chat/training_args.bin, a pickle that would run a shell command

== 5. High side: verify the tampered bundle ==

$ superscrubber104 verify bundle --policy high/policy.yaml --state high/state --out import-2
  REFUSE          integrity.entry.unexpected  [28acb79bd69f8e44]
                  app/patch-notes.txt: Payload contains content that is not in the manifest
  REFUSE          integrity.entry.unexpected  [24ac6f7ab16e6160]
                  models/tiny-chat/training_args.bin: Payload contains content that is not in the manifest
  REFUSE          integrity.hash.mismatch  [1f3451731f1bf6d0]
                  models/tiny-chat/model-00002-of-00002.safetensors: Content does not match the manifest
  REFUSE          replay.bundle.already-accepted  [c501d5f35b1d7013]
                  bundle: A bundle with this id and signed statement was already accepted
  BLOCK           model.pickle.dangerous-import  [d5085f50ae1334e7]
                  models/tiny-chat/training_args.bin: Pickle imports a dangerous callable
                  approvals: 0 of 2 required
  NEEDS APPROVAL  model.format.code-capable  [04c6860cbcbadba6]
                  models/tiny-chat/training_args.bin: Model or data file can run code when loaded
                  approvals: 0 of 1 required
  WARN            inventory.artifact.unclassified  [2fa3f31c9b6ea09c]
                  app/.env: Content type was not recognised
  WARN            inventory.artifact.unclassified  [349984220ad24520]
                  app/patch-notes.txt: Content type was not recognised
  WARN            kb.embedding-model.unrecorded  [e63d460f69e659dc]
                  knowledge-base:rag/docs: Knowledge base does not record which embedding model built it
  WARN            not assessed: malware.detected  [f6490e189d646738]
                  bundle: the check did not run: no malware scanner is configured (plugins.clamav)
  WARN            not assessed: sast.finding  [a1e2942baaf74d8e]
                  bundle: the check did not run: no static analysis scanner is configured (plugins.semgrep or plugins.bandit)
  WARN            not assessed: skill.finding  [ea68ad2975feb1b6]
                  bundle: the check did not run: no agent-skill scanner is configured (plugins.skillspector)
  WARN            not assessed: vuln.component.advisory  [37c83c5b1435a658]
                  bundle: the check did not run: no local OSV copy is configured (plugins.osv): delivered packages were not matched against OSV advisories, malicious-package reports included
  WARN            not assessed: vuln.component.known  [0cd93b81a6d98aa3]
                  bundle: the check did not run: no vulnerability scanner is configured (plugins.trivy)
  ... (7 more lines)
  84 of 215 rules exercised, 321 checks passed; findings: 5 block, 1 need approval, 8 warn, 0 allowed
  verdict: REFUSED - an integrity or authenticity check failed; this cannot be overridden
  [exit 3]

$ superscrubber104 report import-2 --format md -o import-2/report.md
  wrote:    import-2/report.md
  [exit 0]

$ superscrubber104 report import-2 --format html -o import-2/report.html
  wrote:    import-2/report.html
  [exit 0]

== Result ==
  tampered shard   caught: integrity.hash.mismatch on models/tiny-chat/model-00002-of-00002.safetensors
  undeclared file  caught: integrity.entry.unexpected on app/patch-notes.txt
  pickle payload   caught: model.pickle.dangerous-import on models/tiny-chat/training_args.bin
  clean import accepted (exit 0); tampered import refused (exit 3)
  and the ledger noticed the same signed bundle arriving a second time
  reports: /home/user/superscrubber104-demo/import-1/ and /home/user/superscrubber104-demo/import-2/
```

