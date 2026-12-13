# CVE-2026-125590: The Azure CLI aosm extension launches `helm` by bare name, and on Windows the package directory wins

**Published:** 2026-12-13 **Severity:** 7.8 High (Microsoft labels it *Important*) **Status:** Published by MSRC on 2026-12-08, CVE-2026-125590 **CWE:** CWE-427 (Uncontrolled Search Path Element) / CWE-426 (Untrusted Search Path)

---

On Windows, the Azure CLI `aosm` extension validates a CNF's Helm charts during `az aosm nfd build` by launching `helm` by bare name through `subprocess` with `shell=False`. Windows resolves a bare executable name by searching the current directory first and only then `PATH`, so a `helm.exe` sitting in the CNF package directory the victim builds from runs instead of the installed helm, with the CLI user's privileges, even when a legitimate helm is on `PATH`. An attacker who ships that file in a network function package — a partner or shared CNF package, a repository the victim clones, an archive they extract — achieves arbitrary code execution when the victim runs the build from that directory. It is the same class Microsoft already accepted as case MSRC 143779 (the `mysql flexible-server deploy` git/gh hijack), whose fix resolves the launched tool to an absolute path but only in the `mysql` module of core azure-cli. The `aosm` extension was left out. Assigned CVE-2026-125590, 7.8 High, RCE.

---

## The Windows shortcut that does all the work

The whole thing lives in one `CreateProcess` design decision. When you hand it a bare program name — no path, no `lpApplicationName` — Windows resolves it with a documented search order that starts at the **process current directory**, before any `PATH` directory, and appends `.exe`. POSIX doesn't do this: the current directory is not on the default search path, which is why this is Windows-only.

Python inherits that behaviour verbatim. `subprocess.run(["helm", ...])` with `shell=False` ends up in `CreateProcess(lpApplicationName=NULL, lpCommandLine="helm ...")`, and there `.\helm.exe` in the current directory beats any honest helm on `PATH`. No race, no second stage: it is enough for the file to exist in the directory you run the command from.

## The code path

Everything below is the Azure CLI `aosm` extension, in `Azure/azure-cli-extensions`, path `src/aosm/azext_aosm/`. From the registered command to the bare launch:

```
az aosm nfd build --definition-type cnf --config-file input.jsonc
  -> commands.py:13           g.custom_command("build", "onboard_nfd_build")   (group "aosm nfd")
  -> custom.py:39,48          onboard_nfd_build(...)  (no cmd/cli_ctx = offline) -> OnboardingCNFCLIHandler(...).build()
  -> onboarding_base_handler  build() -> pre_validate_build()   (first action, before any bicep/Azure call)
  -> onboarding_cnf_handler.py:160,165   pre_validate_build() -> _validate_helm_template()
     :122,126                 -> helm_processor.input_artifact.validate_template()
  -> inputs/helm_chart_input.py:160      check_tool_installed("helm")   (presence check only)
                             :163        helm_template_cmd = ["helm", "template", self.artifact_name, self.chart_path, ...]
                             :180        subprocess.run(helm_template_cmd, capture_output=True, check=True)   (shell=False)
```

Notice where the trigger lands. `build()` calls `pre_validate_build()` as its **first** action, before it touches bicep or Azure. `onboard_nfd_build` is constructed without `cmd` or `cli_ctx`, so it is fully offline: no sign-in, no network call. The planted binary runs inside the `helm template` validation itself, inside the `subprocess`, before the extension inspects the result or continues the build.

## The guard that looks the other way

The only defense on this path is `check_tool_installed("helm")`, at `common/utils.py:148`:

```python
def check_tool_installed(tool_name: str) -> None:
    if shutil.which(tool_name) is None:
        raise ... # "not installed"
```

It calls `shutil.which("helm")` only to confirm helm exists — it raises if absent — and **discards the result**. The resolved path never reaches `subprocess`, so the launch still receives the bare string `"helm"`.

And here is the fine print: this `validate_template` launch is the only external-tool launch in the whole extension that passes the bare name to `subprocess` with no resolution at all. The other helm/docker/az launches (`common/artifact.py`, `common/registry.py`, `common/utils.py`) at least call `shutil.which(...)` first. As I note in the fix, `shutil.which` by itself does not exclude the current directory on Windows either, so those sites warrant the same review, but the directly reachable case reported here is this bare name.

## A variant, not a new bug

This is a missed fix. Microsoft already accepted exactly this class as case **MSRC 143779**: the `git`/`gh` hijack in `az mysql flexible-server deploy`. That case's fix does the right thing — it resolves the launched tool to an absolute path, skips any directory that is the CWD, and passes the absolute path to `subprocess` — but it lives **only in the `mysql` module of core azure-cli**. The `aosm` extension launches `helm` by bare name on the `nfd build` validation path and is covered by none of it; it performs no executable resolution at that launch.

The bare name was introduced in the May 2024 extension refactor (PR #7429) and was left untouched by the September 2025 security hardening of the same file (PR #9234 / v2.0.0b3, which fixed an unrelated tar path-traversal / zip-slip on the same `nfd build` command). Every 2.x beta carrying the `validate_template` bare-name launch is affected, including the latest, `azext_aosm` 2.0.0b6 (the command group is marked preview).

## The attack scenario

1. The attacker publishes a CNF (containerized network function) package the victim will build from: a directory — shared/partner NF package, a cloned repository, or an extracted archive — containing a Helm chart, an aosm input config, and a `helm.exe` in the directory the build is run from.
2. A developer or operator on Windows runs `az aosm nfd build --definition-type cnf --config-file input.jsonc` from that directory to onboard the network function. This is the documented, intended way to build a CNF from its package.
3. The extension reaches the Helm-template validation step and calls `helm` by bare name. Windows resolves the name against the current directory first, so the planted `helm.exe` runs as the CLI user. Arbitrary code execution.

No Azure sign-in is required: `az aosm nfd build` runs entirely offline, and the Helm launch fires inside `pre_validate_build`, before any Azure or network call.

## PoC

End to end with the real `az` command on Windows (Azure CLI with the `aosm` extension).

1. Install the extension: `az extension add --name aosm`.

2. Prepare an attacker CNF package directory with a minimal Helm chart, an aosm input config, and a planted `helm.exe` (here a copy of the Windows Calculator as a harmless payload):

```
C:\Users\<user>\aosm_poc\
    chart\Chart.yaml          (apiVersion: v2, name: pocchart, version: 0.1.0)
    chart\values.yaml         ({})
    input.jsonc               (CNF config: location/publisher_name/publisher_resource_group_name/
                               acr_artifact_store_name/nf_name/version "1.0.0"/image_sources/
                               helm_packages:[{name: pocchart, path_to_chart: "chart"}])
    helm.exe                  (= System32\calc.exe, attacker-planted payload)
```

3. From that directory, run the real build (no Azure sign-in needed; the build is offline):

```console
C:\Users\user> cd C:\Users\user\aosm_poc
C:\Users\user\aosm_poc> az aosm nfd build --definition-type cnf --config-file input.jsonc
```

![PowerShell in C:\Users\josem\aosm_poc: ls shows the chart, a 49152-byte helm.exe and input.jsonc; az aosm nfd build starts and the Windows Calculator opens, the planted helm.exe running as the CLI user](img/azure-cli-aosm-helm-hijack.png "az aosm nfd build --definition-type cnf runs the helm.exe planted in the package directory: the Calculator opens as the CLI user, offline and with no Azure sign-in")

Observed: the Calculator opens during the build. The extension's Helm-template validation (`pre_validate_build` -> `validate_template`) runs the planted `helm.exe` from the current directory, demonstrating arbitrary code execution as the CLI user. Because the planted binary exits 0, the validation receives empty output and the build proceeds, after the attacker's code has already run; the command completes with no visible error. No real Azure resources, registry, or sign-in were involved.

The launch primitive, in isolation (no Azure or extension), is trivial to reproduce with Windows Python: plant `helm.exe` (Calculator) in a package directory, put a different legitimate `helm.exe` on `PATH`, change into the package directory, and run the exact `validate_template` launch:

```python
subprocess.run(["helm", "template", artifact_name, chart_path, ...], capture_output=True, check=True)
```

The current-directory binary runs instead of the one on `PATH`, the Calculator opens, and a `tasklist` check confirms the process started. The Windows-specific element is solely the CWD-before-PATH search order of `CreateProcess(lpApplicationName=NULL)`.

## Callstack

```
az aosm nfd build --definition-type cnf --config-file input.jsonc
  -> onboard_nfd_build                       azext_aosm/custom.py:39,48   (offline; no cmd/cli_ctx)
     -> OnboardingCNFCLIHandler.build()       -> pre_validate_build()     (first action, before any Azure call)
        -> _validate_helm_template()          azext_aosm/cli_handlers/onboarding_cnf_handler.py:160,165
           -> validate_template()             azext_aosm/inputs/helm_chart_input.py:160
              -> subprocess.run(["helm","template", artifact_name, chart_path, ...])   helm_chart_input.py:180
                 -> CreateProcess(lpApplicationName=NULL)   Windows: searches CWD before PATH, appends .exe
                    -> .\helm.exe (attacker-planted)   arbitrary code execution as the CLI user
```

## Severity

**CVSS 3.1:** 7.8 High, `CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H`. Untrusted search path / binary planting is scored Local; no privilege on the victim host; user interaction required (running the build from the seeded directory); arbitrary code execution as the CLI user. The attacker-supplied-package condition is a precondition captured by user interaction, not a barrier the attacker overcomes during the attack — once the victim runs the build the hijack is deterministic, no race — so AC stays Low. This matches the mechanism and score of case MSRC 143779.

Microsoft published it as *Important*, impact Remote Code Execution, same 7.8 vector.

## Fix

Resolve `helm` to an absolute path on `PATH` that excludes the current directory, and pass that absolute path to `subprocess`, in `azext_aosm/inputs/helm_chart_input.py` `validate_template`. The fix for case MSRC 143779 does exactly this for the `mysql` module: its helper searches `PATH`, skips any directory that is the CWD, and returns the absolute path.

Important: `shutil.which(name)` with a bare name is **not** sufficient by itself on Windows, because it searches the current directory by default (CPython inserts `os.curdir` at the front of the search unless the `NoDefaultCurrentDirectoryInExePath` environment variable is set), so it would itself return a current-directory `helm.exe`. The extension's other external-tool launches (`common/artifact.py`, `common/registry.py`, `common/utils.py`) call `shutil.which` and pass its result; those are safe only where they additionally reject a current-directory result (as the `acr` module does, comparing the resolved directory against the CWD and erroring) or where they run from a trusted directory, and they should be reviewed the same way. Setting `NoDefaultCurrentDirectoryInExePath`, or using a known absolute install path, are equally valid approaches.

## Takeaway

No line here is obviously wrong on its own. `subprocess.run(["helm", ...])` is how everyone launches an external tool, and `check_tool_installed` does what its name says: it checks that the tool is installed. The bug lives between the two, plus a third thing the Python code never sees: that on Windows a bare name resolves against the current directory first. Microsoft had already fixed that class once, in `mysql`, and the fix stayed in that module. The `aosm` extension launched the same primitive in a command that, by design, is run from a directory that may well come from a third party. Finding the sibling the previous fix left out is, once again, where the bug was.

## Links

- MSRC / CVE-2026-125590: https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-125590
- CVE record: https://www.cve.org/CVERecord?id=CVE-2026-125590
- aosm extension (source): https://github.com/Azure/azure-cli-extensions (`src/aosm/azext_aosm`)
- CWE-427: https://cwe.mitre.org/data/definitions/427.html
- CWE-426: https://cwe.mitre.org/data/definitions/426.html
