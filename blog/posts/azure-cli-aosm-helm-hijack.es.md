# CVE-2026-125590: el search-path hijack que Microsoft arregló en mysql y dejó vivo en la extensión aosm del Azure CLI

**Publicado:** 2026-12-13 **Severidad:** 7.8 Alta (Microsoft la rotula *Important*) **Estado:** Publicado por MSRC el 2026-12-08, CVE-2026-125590 **CWE:** CWE-427 (Uncontrolled Search Path Element) / CWE-426 (Untrusted Search Path)

---

En Windows, la extensión `aosm` del Azure CLI valida los charts de Helm de un CNF durante `az aosm nfd build` lanzando `helm` por su nombre, sin ruta, vía `subprocess` con `shell=False`. Windows resuelve un nombre de ejecutable sin ruta buscando primero en el directorio actual y después en el `PATH`, así que un `helm.exe` sentado en el directorio del paquete CNF desde el que la víctima buildea se ejecuta en lugar del helm instalado, con los privilegios del usuario del CLI, incluso con un helm legítimo en el `PATH`. Un atacante que meta ese archivo en un network function package —un paquete CNF de un partner o compartido, un repo que la víctima clona, un archivo que extrae— consigue ejecución de código arbitrario cuando la víctima corre el build desde ese directorio. Es la misma clase que Microsoft ya aceptó como el caso MSRC 143779 (el hijack de git/gh en `mysql flexible-server deploy`), cuyo fix resuelve la herramienta a ruta absoluta pero solo en el módulo `mysql` del core del azure-cli. La extensión `aosm` quedó afuera. Asignado CVE-2026-125590, 7.8 Alta, RCE.

---

## El atajo de Windows que hace todo el trabajo

Toda la gracia vive en una decisión de diseño de `CreateProcess`. Cuando le pasás un nombre de programa sin ruta —solo el nombre, sin `lpApplicationName`— Windows lo resuelve con un orden de búsqueda documentado que arranca por el **directorio actual del proceso**, antes que cualquier directorio del `PATH`, y le agrega `.exe`. En POSIX no pasa: el directorio actual no está en el search path por defecto, por eso esto es Windows-only.

Python hereda ese comportamiento tal cual. `subprocess.run(["helm", ...])` con `shell=False` termina en `CreateProcess(lpApplicationName=NULL, lpCommandLine="helm ...")`, y ahí el `.\helm.exe` del directorio actual le gana a cualquier helm honesto del `PATH`. No hay race, no hay segunda etapa: alcanza con que el archivo exista en el directorio desde el que corrés el comando.

## El path de código

Todo lo que sigue es la extensión `aosm` del Azure CLI, en `Azure/azure-cli-extensions`, path `src/aosm/azext_aosm/`. Del comando registrado al launch sin ruta:

```
az aosm nfd build --definition-type cnf --config-file input.jsonc
  -> commands.py:13           g.custom_command("build", "onboard_nfd_build")   (grupo "aosm nfd")
  -> custom.py:39,48          onboard_nfd_build(...)  (sin cmd/cli_ctx = offline) -> OnboardingCNFCLIHandler(...).build()
  -> onboarding_base_handler  build() -> pre_validate_build()   (primera acción, antes de cualquier bicep/Azure)
  -> onboarding_cnf_handler.py:160,165   pre_validate_build() -> _validate_helm_template()
     :122,126                 -> helm_processor.input_artifact.validate_template()
  -> inputs/helm_chart_input.py:160      check_tool_installed("helm")   (solo chequeo de presencia)
                             :163        helm_template_cmd = ["helm", "template", self.artifact_name, self.chart_path, ...]
                             :180        subprocess.run(helm_template_cmd, capture_output=True, check=True)   (shell=False)
```

Fijate dónde cae el disparo. `build()` llama a `pre_validate_build()` como **primera** acción, antes de tocar bicep o Azure. `onboard_nfd_build` se construye sin `cmd` ni `cli_ctx`, así que es 100% offline: no hay login, no hay llamada de red. El binario plantado corre en la validación del `helm template` misma, dentro del `subprocess`, antes de que la extensión inspeccione el resultado o siga con el build.

## El guard que mira para otro lado

La única defensa en este path es `check_tool_installed("helm")`, en `common/utils.py:148`:

```python
def check_tool_installed(tool_name: str) -> None:
    if shutil.which(tool_name) is None:
        raise ... # "no está instalado"
```

Llama a `shutil.which("helm")` solo para confirmar que helm existe —tira una excepción si falta— y **descarta el resultado**. La ruta resuelta nunca llega a `subprocess`, así que el launch sigue recibiendo el string `"helm"` a secas.

Y acá está el detalle fino: este launch de `validate_template` es el único lanzamiento de herramienta externa en toda la extensión que le pasa el nombre sin ruta a `subprocess` sin resolución alguna. Los otros launches de helm/docker/az (`common/artifact.py`, `common/registry.py`, `common/utils.py`) al menos llaman a `shutil.which(...)` antes. Como explico en el fix, `shutil.which` por sí solo tampoco excluye el directorio actual en Windows, así que esos sitios merecen la misma revisión, pero el caso directamente alcanzable que se reporta acá es este nombre sin ruta.

## Variant, no bug nuevo

Esto es un missed-fix. Microsoft ya aceptó exactamente esta clase como el caso **MSRC 143779**: el hijack de `git`/`gh` en `az mysql flexible-server deploy`. El fix de ese caso hace lo correcto —resuelve la herramienta lanzada a ruta absoluta, saltea cualquier directorio que sea el CWD, y pasa la absoluta a `subprocess`— pero vive **solo en el módulo `mysql` del core del azure-cli**. La extensión `aosm` lanza `helm` sin ruta en el path de validación de `nfd build` y no está cubierta por nada de eso; no hace ninguna resolución de ejecutable en ese launch.

El nombre sin ruta se introdujo en el refactor de la extensión de mayo de 2024 (PR #7429) y quedó intacto en el hardening de seguridad de septiembre de 2025 del mismo archivo (PR #9234 / v2.0.0b3, que arregló un path-traversal / zip-slip de tar no relacionado sobre el mismo comando `nfd build`). Todas las betas 2.x que llevan el launch sin ruta de `validate_template` están afectadas, incluida la última, `azext_aosm` 2.0.0b6 (el grupo de comandos está marcado preview).

## El escenario de ataque

1. El atacante publica un paquete CNF (containerized network function) desde el que la víctima va a buildear: un directorio —paquete NF de partner/compartido, un repo clonado, o un archivo extraído— que contiene un chart de Helm, un config de input de aosm, y un `helm.exe` en el directorio desde el que se corre el build.
2. Un dev u operador en Windows corre `az aosm nfd build --definition-type cnf --config-file input.jsonc` desde ese directorio para onboardear la network function. Esta es la forma documentada e intencional de buildear un CNF desde su paquete.
3. La extensión llega al paso de validación del template de Helm y llama a `helm` sin ruta. Windows resuelve el nombre contra el directorio actual primero, así que el `helm.exe` plantado corre como el usuario del CLI. Ejecución de código arbitrario.

No hace falta estar logueado en Azure: `az aosm nfd build` corre entero offline, y el launch de Helm dispara dentro de `pre_validate_build`, antes de cualquier llamada a Azure o a la red.

## PoC

End to end con el comando `az` real en Windows (Azure CLI con la extensión `aosm`).

1. Instalar la extensión: `az extension add --name aosm`.

2. Preparar un directorio de paquete CNF del atacante con un chart mínimo de Helm, un config de input de aosm, y un `helm.exe` plantado (acá una copia de la Calculadora de Windows como payload inofensivo):

```
C:\Users\<user>\aosm_poc\
    chart\Chart.yaml          (apiVersion: v2, name: pocchart, version: 0.1.0)
    chart\values.yaml         ({})
    input.jsonc               (config CNF: location/publisher_name/publisher_resource_group_name/
                               acr_artifact_store_name/nf_name/version "1.0.0"/image_sources/
                               helm_packages:[{name: pocchart, path_to_chart: "chart"}])
    helm.exe                  (= System32\calc.exe, payload plantado por el atacante)
```

3. Desde ese directorio, correr el build real (sin login de Azure; el build es offline):

```console
C:\Users\user> cd C:\Users\user\aosm_poc
C:\Users\user\aosm_poc> az aosm nfd build --definition-type cnf --config-file input.jsonc
```

![PowerShell en C:\Users\josem\aosm_poc: el ls muestra el chart, un helm.exe de 49152 bytes y input.jsonc; az aosm nfd build arranca y la Calculadora de Windows se abre, el helm.exe plantado corriendo como el usuario del CLI](img/azure-cli-aosm-helm-hijack.png "az aosm nfd build --definition-type cnf corre el helm.exe plantado en el directorio del paquete: la Calculadora se abre como el usuario del CLI, offline y sin login de Azure")

Observado: la Calculadora se abre durante el build. La validación del template de Helm de la extensión (`pre_validate_build` -> `validate_template`) corre el `helm.exe` plantado desde el directorio actual, demostrando ejecución de código arbitrario como el usuario del CLI. Como el binario plantado sale con 0, la validación recibe output vacío y el build sigue, después de que el código del atacante ya corrió; el comando termina sin error visible. Ningún recurso real de Azure, registry, ni login estuvo involucrado.

La primitiva del launch, aislada (sin Azure ni extensión), es trivial de reproducir con Python de Windows: plantás `helm.exe` (Calculadora) en un directorio de paquete, ponés un `helm.exe` legítimo distinto en el `PATH`, te metés en el directorio del paquete, y corrés el launch exacto de `validate_template`:

```python
subprocess.run(["helm", "template", artifact_name, chart_path, ...], capture_output=True, check=True)
```

El binario del directorio actual corre en vez del del `PATH`, la Calculadora se abre, y un `tasklist` confirma que el proceso arrancó. El elemento Windows-específico es únicamente el orden de búsqueda CWD-antes-que-PATH de `CreateProcess(lpApplicationName=NULL)`.

## Callstack

```
az aosm nfd build --definition-type cnf --config-file input.jsonc
  -> onboard_nfd_build                       azext_aosm/custom.py:39,48   (offline; sin cmd/cli_ctx)
     -> OnboardingCNFCLIHandler.build()       -> pre_validate_build()     (primera acción, antes de Azure)
        -> _validate_helm_template()          azext_aosm/cli_handlers/onboarding_cnf_handler.py:160,165
           -> validate_template()             azext_aosm/inputs/helm_chart_input.py:160
              -> subprocess.run(["helm","template", artifact_name, chart_path, ...])   helm_chart_input.py:180
                 -> CreateProcess(lpApplicationName=NULL)   Windows: busca CWD antes que PATH, agrega .exe
                    -> .\helm.exe (plantado por el atacante)   ejecución de código arbitrario como el usuario del CLI
```

## Severidad

**CVSS 3.1:** 7.8 Alta, `CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H`. El binary planting / search path no confiable se puntúa Local; sin privilegio en el host de la víctima; con interacción de usuario (correr el build desde el directorio sembrado); ejecución de código arbitrario como el usuario del CLI. La condición del paquete suministrado por el atacante es una precondición capturada por la interacción de usuario, no una barrera que el atacante supere durante el ataque —una vez que la víctima corre el build, el hijack es determinista, sin race—, así que AC queda en Low. Coincide con el mecanismo y el score del caso MSRC 143779.

Microsoft la publicó como *Important*, impacto Remote Code Execution, mismo vector 7.8.

## Fix

Resolver `helm` a una ruta absoluta en el `PATH` que excluya el directorio actual, y pasar esa ruta absoluta a `subprocess`, en `azext_aosm/inputs/helm_chart_input.py` `validate_template`. El fix del caso MSRC 143779 hace exactamente esto para el módulo `mysql`: su helper busca el `PATH`, saltea cualquier directorio que sea el CWD, y devuelve la absoluta.

Importante: `shutil.which(name)` con un nombre sin ruta **no** es suficiente por sí solo en Windows, porque busca el directorio actual por defecto (CPython inserta `os.curdir` al frente de la búsqueda salvo que esté seteada la variable de entorno `NoDefaultCurrentDirectoryInExePath`), así que devolvería él mismo un `helm.exe` del directorio actual. Los otros launches de herramienta externa de la extensión (`common/artifact.py`, `common/registry.py`, `common/utils.py`) llaman a `shutil.which` y pasan su resultado; son seguros solo donde además rechazan un resultado del directorio actual (como hace el módulo `acr`, comparando el directorio resuelto contra el CWD y erroreando) o donde corren desde un directorio confiable, y habría que revisarlos igual. Setear `NoDefaultCurrentDirectoryInExePath`, o usar una ruta de instalación absoluta conocida, son enfoques igualmente válidos.

## Conclusión

Ninguna línea acá está obviamente mal mirada sola. `subprocess.run(["helm", ...])` es cómo todo el mundo lanza una herramienta externa, y `check_tool_installed` hace lo que dice el nombre: chequea que esté instalada. El bug vive entre las dos, más una tercera cosa que el código Python no ve: que en Windows un nombre sin ruta se resuelve contra el directorio actual primero. Microsoft ya había resuelto esa clase una vez, en `mysql`, y el fix se quedó en ese módulo. La extensión `aosm` lanzaba la misma primitiva en un comando que, por diseño, se corre desde un directorio que bien puede venir de un tercero. Buscar el hermano que el fix anterior dejó afuera es, otra vez, donde estaba el bug.

## Links

- MSRC / CVE-2026-125590: https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-125590
- Registro CVE: https://www.cve.org/CVERecord?id=CVE-2026-125590
- Extensión aosm (código): https://github.com/Azure/azure-cli-extensions (`src/aosm/azext_aosm`)
- CWE-427: https://cwe.mitre.org/data/definitions/427.html
- CWE-426: https://cwe.mitre.org/data/definitions/426.html
