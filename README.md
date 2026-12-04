# op-absolute-audit

CLI en Go para auditar cabeceras HTTP, observar el tráfico que genera una página y revisar archivos de un repositorio local. Los tres comandos ofrecen salida para terminal y JSON.

| Comando | Entrada | Resultado |
| --- | --- | --- |
| `audit` | Una o más URLs HTTP(S) | Estado HTTP y hallazgos por endpoint |
| `observe` | Una URL HTTP(S) | Solicitudes registradas por Chrome durante la navegación |
| `repo` | Un directorio local | Hallazgos con archivo y línea, módulos Go y archivos omitidos por tamaño |

## Compilar y probar

Se requiere Go 1.23.6 o posterior. El módulo usa la biblioteca estándar de Go. Para `observe` también se necesita Chrome o Chromium.

Desde la raíz del proyecto:

```sh
go test ./...
go vet ./...
go build -o bin/op-absolute-audit ./cmd/op-absolute-audit
./bin/op-absolute-audit --help
```

Colocá los flags antes de los argumentos posicionales. Cada comando acepta `-h` para mostrar sus opciones.

## Auditar endpoints

```sh
./bin/op-absolute-audit audit https://example.com https://example.org
./bin/op-absolute-audit audit --targets endpoints.txt --concurrency 4 --timeout 10s --format json
```

El archivo de objetivos usa una URL por línea y admite líneas vacías y comentarios que empiezan con `#`. Si combinás ambos modos de entrada, primero se procesan las URLs posicionales y luego las del archivo. Las URLs deben ser absolutas y usar HTTP o HTTPS. Una entrada inválida se informa con su número de argumento o línea antes de iniciar las peticiones.

| Flag | Predeterminado | Descripción |
| --- | --- | --- |
| `--targets` | Sin archivo | Lee URLs de un archivo de texto |
| `--concurrency` | `4` | Límite global de peticiones simultáneas |
| `--timeout` | `10s` | Tiempo máximo por petición HTTP |

El cliente hace un GET por URL y evalúa la primera respuesta. Las redirecciones se reportan con su estado HTTP. Cada worker captura la respuesta y evalúa sus reglas en memoria. Un error de captura se registra en su endpoint y el lote continúa. El reporte conserva el orden de entrada independientemente del orden en que terminan los workers.

| Regla | Condición reportada |
| --- | --- |
| `http.hsts-missing` | Respuesta HTTPS sin cabecera HSTS |
| `http.nosniff-missing` | Respuesta HTML exitosa sin el valor `nosniff` en `X-Content-Type-Options` |
| `http.framing-policy-missing` | Respuesta HTML exitosa sin una directiva `frame-ancestors` detectada o un valor `DENY` o `SAMEORIGIN` en `X-Frame-Options` |

## Observar peticiones de una página

```sh
./bin/op-absolute-audit observe --duration 10s --format json https://example.com
```

Chrome se inicia en modo headless con un perfil temporal. La captura empieza al iniciar la navegación y puede incluir solicitudes a terceros que carga la página. El modo actual registra las solicitudes HTTP(S) de la sesión principal de la pestaña. Algunos iframes y workers pueden ejecutarse en otras sesiones. La captura tiene un máximo de 10.000 solicitudes y marca el reporte como truncado si se supera.

| Flag | Predeterminado | Descripción |
| --- | --- | --- |
| `--duration` | `10s` | Ventana de observación desde el inicio de la navegación |
| `--chrome` | Google Chrome en `/Applications` si está disponible, o `chromium` en el PATH | Ruta al ejecutable del navegador |

Cada solicitud puede incluir método, URL, tipo de recurso, estado HTTP, error de red y duración en milisegundos. El tiempo se registra cuando se observa la finalización, el fallo o la redirección. La salida conserva esquema, host y ruta de la URL. Se omiten parámetros de consulta, fragmentos, cabeceras y cuerpos. La ruta puede contener identificadores de la aplicación.

## Revisar un repositorio local

```sh
./bin/op-absolute-audit repo --format json /ruta/al/repositorio
```

El comando lee archivos del checkout sin ejecutar scripts del proyecto. Reporta los directorios que contienen un `go.mod` y aplica estas reglas:

| Regla | Cobertura inicial |
| --- | --- |
| `repo.possible-secret` | Marcadores de claves privadas y formatos de tokens de GitHub. El reporte omite el valor detectado. |
| `go.tls-skip-verify` | Literales `crypto/tls.Config` con `InsecureSkipVerify: true`, incluso cuando el import usa un alias. |

Se omiten los enlaces simbólicos y los subdirectorios `.git`, `node_modules`, `vendor` y `.venv`. Los archivos de más de 1 MiB se listan en `skipped`. La búsqueda de credenciales cubre archivos del checkout sin bytes nulos y aplica los patrones indicados, por lo que los hallazgos de secretos requieren confirmar si el valor corresponde a una credencial real.

## Reportes y códigos de salida

Los tres comandos aceptan `--format text` (predeterminado) o `--format json`. Los resultados van a stdout y los diagnósticos a stderr.

| Comando | Estructura JSON |
| --- | --- |
| `audit` | Lista de endpoints con `url`, `findings` y, según el resultado, `status` o `error` |
| `observe` | Objeto con `requests` y `truncated` |
| `repo` | Objeto con `findings`, `go_modules` y `skipped` |

Cada hallazgo incluye `rule_id`, `title`, `severity`, `confidence` y `remediation`. Los hallazgos de repositorio también incluyen `path` y `line`. La severidad describe el impacto potencial. La confianza describe la fuerza de la evidencia disponible.

| Código | Significado |
| --- | --- |
| `0` | Ejecución completada, incluso si hubo hallazgos |
| `1` | Entrada inválida o error de ejecución. Si falló algún endpoint, se emite el reporte del lote antes de salir. |
| `130` | Ejecución interrumpida con Ctrl+C |

## Arquitectura

| Paquete | Responsabilidad |
| --- | --- |
| [`cmd/op-absolute-audit`](cmd/op-absolute-audit/) | Flags, validación de entradas y cancelación con contexto |
| [`internal/capture`](internal/capture/) | Cliente HTTP compartido y captura de eventos de Chrome por un canal local |
| [`internal/audit`](internal/audit/) | Pool de workers, snapshots y modelo común de hallazgos |
| [`internal/rules`](internal/rules/) | Reglas pasivas sobre snapshots, comprobables en memoria |
| [`internal/repo`](internal/repo/) | Recorrido de archivos, detección de módulos y reglas de código |
| [`internal/report`](internal/report/) | Presentación en texto y JSON |

Las pruebas unitarias cubren la aplicación de reglas de cabeceras según el contexto de respuesta y la detección de hallazgos con archivo y línea. La compilación y los tres modos se probaron en macOS, incluyendo una página local que realiza una llamada `fetch`.

## Funcionalidades pendientes

- Consultar avisos de dependencias y distinguir la presencia de una versión afectada de un uso detectado en el código.
- Ampliar las reglas de código por lenguaje y framework, y agregar comprobaciones de CI e infraestructura.
- Observar recorridos con interacciones y cubrir sesiones adicionales de Chrome.
- Agregar un límite de concurrencia por host para lotes concentrados en un servicio.
