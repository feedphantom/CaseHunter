# CaseHunter

Gestión local de expedientes de investigación para la suite Hunter. Guarda evidencia, entidades, vínculos y notas en SQLite; distingue observaciones de conclusiones y no realiza atribución automática. Interfaz disponible en español e inglés.

## Inicio rápido en Windows

Requiere Python 3.11 o posterior. Desde PowerShell, en esta carpeta:

```powershell
.\run.ps1
```

El lanzador crea `.venv`, instala las versiones de `requirements.txt` si cambian y ejecuta Streamlit con la configuración de `.streamlit/config.toml`. La primera instalación requiere acceso a los paquetes de Python. La aplicación y la demo funcionan después sin red. Abre `http://127.0.0.1:8512` cuando el servidor esté listo. Para detenerlo, pulsa `Ctrl+C` en su terminal.

Preparación sin iniciar el servidor:

```powershell
.\run.ps1 -InstallOnly
```

Arranque manual si ya has instalado las dependencias:

```powershell
.\.venv\Scripts\python.exe -m streamlit run app.py --server.address 127.0.0.1 --server.port 8512
```

También puedes abrir esta carpeta en VS Code y usar el intérprete `.venv\Scripts\python.exe`.

## Recorrido de uso

1. Crea un expediente en el panel lateral o pulsa **Crear demo con datos sintéticos**. La demo genera un expediente, dos entidades, un vínculo, un hallazgo y una nota claramente identificados como ficticios. Cada pulsación crea una demo nueva.
2. Selecciona el expediente activo. En **Expediente**, actualiza título, descripción, prioridad y etiquetas, o cambia el estado entre abierto, en curso y cerrado. Un expediente puede reabrirse; cerrar registra la fecha de cierre.
3. En **Hallazgos**, añade observaciones manuales con fuente, URL opcional, evidencia JSON, severidad, confianza y estado de validación. Solo se aceptan enlaces HTTP(S) sin credenciales. La confianza y la corroboración las decide el analista. Puedes revisar esa valoración después.
4. En **Entidades**, registra dominios, direcciones IP, organizaciones, actores, URLs, hashes, palabras clave, CVE, productos, técnicas u otros elementos. El **grafo interactivo** permite seleccionar nodos y vínculos, consultar su fuente, confianza y evidencia, arrastrar, ampliar y filtrar. Azul representa entidades o valores mencionados sin clasificar; naranja, hallazgos; las líneas discontinuas indican una mención exacta y las sólidas una anotación del analista. Se muestran hasta 240 nodos, con aviso del total cuando se supera el límite. **Buscar en todo el grafo** busca también nodos omitidos e incluye vecinos directos; el filtro dentro del gráfico solo atenúa los nodos visibles. Todos los datos permanecen locales; el grafo no carga bibliotecas remotas. Añade vínculos con su justificación. Ningún vínculo implica automáticamente atribución o causalidad.
5. Añade **Notas** persistentes con fecha UTC. **Cronología** diferencia `event_at` (cuándo sucedió) de `observed_at` (cuándo se observó); las notas usan su fecha de creación. Ambas fechas del hallazgo pueden aparecer, aunque coincidan. Las fechas introducidas requieren ISO 8601 con zona horaria, por ejemplo `2026-01-15T10:00:00+00:00`.
6. Filtra hallazgos por texto, severidad y validación. Busca también en la cronología y elige sus tipos de entrada.
7. **Exportar** permite obtener un informe HTML autónomo, un bundle JSON y un CSV de hallazgos. El HTML incluye expediente, hallazgos, evidencia, entidades, vínculos, notas y cronología. El CSV antepone un apóstrofo a posibles fórmulas, incluso con espacios iniciales.

Para borrar un expediente, despliega la sección de eliminación y escribe su título exacto. Se eliminan también sus hallazgos, entidades, vínculos y notas mediante claves foráneas. Esta eliminación no se puede deshacer desde la interfaz: exporta o realiza una copia de la base antes si lo necesitas.

## Intercambio entre aplicaciones

La integración usa **`hunter.bundle/v1`**. El botón **Añadir al expediente** de las aplicaciones de la suite permite elegir un expediente abierto y deja un envío durable en el almacén compartido. CaseHunter consume el inbox al abrirse y comprueba nuevos envíos cada cinco segundos mientras su sesión está abierta. Al importar aplica la validación transaccional y deduplicación descritas abajo; reintentar un envío no duplica sus hallazgos. Un expediente eliminado o cerrado produce un error legible en la cola y conserva el envío. El Hub muestra el estado y permite revisar los errores. No es necesario mantener CaseHunter abierto en el momento del envío.

CaseHunter publica la lista completa de expedientes y un índice local de sus metadatos, notas y hallazgos para la búsqueda global del Hub. Los resultados incluyen el ID de expediente; los enlaces `?case_id=...` seleccionan ese expediente. Se eliminan del directorio y del índice los expedientes borrados. El almacén compartido es `HunterSuite/data/exchange.sqlite3` en la carpeta hermana por defecto; `HUNTER_SUITE_DIR` cambia su carpeta. No se envía este índice a servicios externos.

La indexación usa lotes acotados para admitir expedientes mayores que un bundle. Si un hallazgo tiene más de 256 KiB de evidencia, el índice guarda un aviso y el ID del expediente; la evidencia completa sigue disponible en CaseHunter y en sus exportaciones compatibles con el límite de tamaño del contrato.

Para exportaciones JSON/CSV anteriores u otras fuentes existe un modo de mapeo explícito con previsualización. Un PDF de InfoHunter no es un formato de importación soportado.

Formato del bundle:

```json
{
  "schema": "hunter.bundle/v1",
  "producer": "WatchHunter",
  "exported_at": "2026-01-20T12:00:00+00:00",
  "findings": [{
    "id": "stable-source-id",
    "title": "Observation title",
    "summary": "Source observation, not an attribution claim",
    "source": "Source name",
    "source_url": "https://example.com",
    "observed_at": "2026-01-20T12:00:00+00:00",
    "event_at": "2026-01-19T10:00:00+00:00",
    "entity_values": ["example.test"],
    "severity": "info",
    "kind": "observation",
    "evidence": {"synthetic": true}
  }],
  "entities": [{"type": "domain", "value": "example.test", "label": "Synthetic"}]
}
```

`producer`, `findings`, los ID y los títulos son obligatorios; el resto de campos de hallazgo tienen valores predeterminados en el contrato compartido. CaseHunter añade validación de fechas con zona horaria y exige los tipos de entidad indicados. Si falta `observed_at`, registra la hora de importación; `event_at` puede quedar vacío. La severidad admite `info`, `low`, `medium`, `high` o `critical`. `entities` es opcional. Se admiten archivos UTF-8 de hasta 10 MB y bundles de hasta 10.000 hallazgos.

La importación manual solo escribe después de pulsar **Confirmar e importar en este expediente**; los envíos explícitos desde otra app se incorporan automáticamente mediante el inbox. Se valida el conjunto y se importa en una única transacción; si ocurre un error se revierte todo. La clave de deduplicación es **expediente + producer + id**. Una repetición omite el hallazgo sin sustituir evidencia ni valoraciones. El mismo ID de otra procedencia o en otro expediente es independiente. Las entidades se deduplican por expediente, tipo y valor.

Los hallazgos importados comienzan con confianza **sin valorar** y estado **sin verificar**, aunque la fuente afirme otra valoración. Se conserva el registro original y sus metadatos en `evidence._casehunter_import`. Los campos originales `source`, `source_url`, `event_at`, `observed_at`, severidad y evidencia se mantienen. No se consultan ni descargan las URLs.

El bundle exportado por CaseHunter lleva `producer: "CaseHunter"` e IDs locales estables. Conserva la procedencia anterior en los campos adicionales y la evidencia. Incluye extensiones `case`, `notes` y `entity_links` para portabilidad documental. La importación incorpora **hallazgos y entidades** al expediente seleccionado; no crea ni fusiona automáticamente expedientes, notas o vínculos a partir de esas extensiones. El informe HTML es la exportación completa legible.

### JSON/CSV anteriores y mapeo

En **Importar**, elige el modo JSON/CSV. Se admiten CSV con cabecera única y JSON como lista de objetos o un objeto con una lista cuya clave debes seleccionar. No se aceptan filas de longitud distinta a la cabecera. La primera decena de registros se muestra antes del mapeo. Elige la procedencia y asigna las columnas para título, descripción, fuente, URL, ID, fechas, severidad, entidades y tipo. Los valores de entidades se separan por punto y coma. Revisa el resultado normalizado y confirma.

La plantilla **APTHunter** propone `Nombre` → título, `ID ATT&CK` → ID, `Descripción` → descripción y `MITRE` → URL. El resto de columnas originales, incluidos alias, países, sectores, tácticas y técnicas, se conserva íntegro dentro de la evidencia `legacy_record`; no se transforma en conclusiones. Puedes cambiar todas las asignaciones antes de importar. La plantilla **InfoHunter** solo propone nombres exactos del contrato cuando existen; debes adaptar el mapeo al JSON real exportado.

Sin ID se calcula un SHA-256 determinista del registro original. Sin fecha de observación se utiliza la hora de importación; sin severidad, `info`. Los datos originales y el mapeo se guardan como evidencia. Cambiar la procedencia o el contenido de un registro sin ID cambia la clave de deduplicación. Los CSV neutralizados exportados para hojas de cálculo pueden conservar apóstrofos si se vuelven a importar; utiliza el bundle para intercambios sin esa alteración.

Prueba los archivos sintéticos de `examples/`:

- `synthetic.bundle.json`: importar directamente en modo bundle.
- `apthunter-synthetic.csv`: mapeo con la plantilla APTHunter; su ID es deliberadamente ficticio.
- `infohunter-synthetic.json`: seleccionar la clave `results` y revisar el mapeo. Es una muestra didáctica, no una afirmación del formato real de InfoHunter.

## Datos, seguridad local y copias

### Enriquecimiento OSINT bajo petición

En **Entidades → Enriquecimiento OSINT explícito**, selecciona un indicador y pulsa **Consultar indicador elegido**. Solo se envía ese valor a la fuente pública indicada; no se consultan automáticamente todas las entidades. CIRCL y RIPEstat funcionan sin clave; AbuseIPDB requiere una API key. No se necesitan dependencias adicionales.

- [CIRCL Hashlookup](https://www.circl.lu/services/hashlookup/) admite hashes MD5, SHA-1 o SHA-256 y devuelve metadatos de archivos conocidos. Una coincidencia o su ausencia no establece si el archivo es malicioso o seguro. Se conserva la atribución a CIRCL y la fuente de sus metadatos.
- [RIPEstat Network Info](https://stat.ripe.net/docs/data-api/api-endpoints/network-info) devuelve el prefijo anunciado y los ASN asociados a una IP pública. Es contexto de enrutamiento; no demuestra propiedad del host, reputación ni atribución.
- [AbuseIPDB](https://docs.abuseipdb.com/#check-endpoint) permite consultar reputación comunitaria de una IP pública IPv4/IPv6: puntuación de abuso (0–100), reportes, informantes, último reporte, país y contexto de red disponibles. Selecciona una ventana entre 1 y 365 días (30 inicialmente). Cero reportes no establece que una IP sea segura; el país de la IP no atribuye al atacante.

Introduce la clave de AbuseIPDB en el campo oculto de la consulta (solo durante la sesión) o establece `ABUSEIPDB_API_KEY` antes de iniciar la app. La clave procede de tu [cuenta de AbuseIPDB](https://www.abuseipdb.com/account/api) y se envía en la cabecera `Key`; no se guarda en el expediente, el índice ni las exportaciones. Solo se utiliza CHECK, sin enviar denuncias. La cuota depende de tu cuenta; HTTP 429 indica que se ha alcanzado el límite. Las consultas guardadas se reutilizan por IP y ventana de días.

Las IP privadas, reservadas, locales o multicast se rechazan antes de cualquier petición. No se consultan dominios con estas fuentes; nunca se visitan URLs de indicadores ni direcciones `.onion`. Cada consulta es un único GET a un endpoint HTTPS fijo, verifica TLS, rechaza redirecciones, usa timeout de ocho segundos y limita la respuesta a 256 KiB. No hay reintentos automáticos. Un 404 de CIRCL o RIPEstat se guarda como «sin coincidencia»; los errores de AbuseIPDB no se convierten en reputación ficticia. Fallos de red, TLS, límite de peticiones o formato se muestran sin inventar evidencia.

La respuesta se guarda como hallazgo informativo sin verificar, con indicador, endpoint, documentación, fecha de consulta y contexto. La misma consulta se reutiliza dentro del expediente; para contactar de nuevo el proveedor debes activar **Volver a consultar esta fuente**. Un ID basado en contenido evita duplicar una respuesta idéntica y conserva cambios de contexto como evidencia separada. Los resultados OSINT se incluyen en el bundle, informe y CSV del expediente. Las pruebas utilizan respuestas simuladas identificadas como fixtures; la demo no consulta estas fuentes.

La base se guarda por defecto en **`data/casehunter.db` junto a `app.py`**, resuelta desde la ubicación del código, independientemente de la carpeta de trabajo desde la que se lance. Para usar otra ubicación:

```powershell
$env:CASEHUNTER_DATA_DIR = 'D:\HunterData\CaseHunter'
.\run.ps1
```

Se crea esa carpeta si no existe. No hay cuentas, autenticación, permisos por usuario ni cifrado propio: todos los usuarios que puedan acceder al archivo o al servidor tienen el mismo acceso. El aislamiento probado es entre expedientes dentro de la aplicación, no entre identidades o inquilinos. Mantén el enlace del servidor en `127.0.0.1`; publicar el puerto requiere diseñar autenticación y controles externos. Las URL de navegación de la suite pueden configurarse con `APTHUNTER_URL`, `INFOHUNTER_URL`, `WATCHHUNTER_URL` y `DETECTIONHUNTER_URL`.

La carpeta del Escritorio puede estar sincronizada por OneDrive según la configuración del equipo. Si necesitas mantener la evidencia fuera de esa sincronización, usa `CASEHUNTER_DATA_DIR` con una carpeta local adecuada. No uses la base SQLite como un archivo compartido que varios equipos editan simultáneamente.

No se ejecutan consultas de red al abrir la aplicación, cargar la demo, importar ni exportar. Los enlaces externos solo se abren al pulsarlos. Los informes escapan texto de usuario y solo generan enlaces HTTP(S) validados; no incluyen JavaScript ni recursos remotos. El HTML incorpora una política de contenido restrictiva.

Para una copia completa, detén CaseHunter y copia `data/casehunter.db` (o la ruta configurada). Para restaurarla, detén el servidor y coloca la copia en esa ubicación. Los informes y bundles son útiles para compartir, pero la base completa es la copia que conserva el estado exacto y los identificadores locales.

## Comprobaciones

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Las pruebas usan directorios temporales: creación/edición/cierre/reapertura, notas persistentes, separación de expedientes, vínculos cruzados rechazados, claves foráneas y borrado en cascada, deduplicación, importaciones inválidas sin escrituras, rollback de un fallo SQLite durante la transacción, conservación de procedencia, exportación HTML frente a XSS y enlaces peligrosos, neutralización CSV, mapeo explícito y navegación básica Streamlit en español/inglés con datos sintéticos.

## Estructura

`app.py` contiene la interfaz. `casehunter/storage.py` gestiona SQLite y la validación. `casehunter/interchange.py` implementa mapeo, cronología y exportaciones. `hunter_common.py` es la copia autocontenida del contrato y de la interfaz común de la suite. No se modifica ningún repositorio hermano.

## English quick start

Run `.\run.ps1` in this folder, then open `http://127.0.0.1:8512`. Choose **English** in the sidebar. Create a case or select **Create a synthetic demo**. Findings, entities, links, notes and analyst assessments persist in local SQLite. The interactive graph supports selection, evidence details, search, dragging and zoom without network access. Other suite apps can send bundles to the durable inbox; CaseHunter imports pending deliveries while open and publishes case metadata, notes and findings to the local suite search index. Older JSON/CSV files support explicit mapping and preview; PDF import is unsupported. Imported findings start unverified. Optional CIRCL known-file and RIPEstat routing queries run only after an explicit button click and preserve provenance without inferring reputation or attribution. Export standalone HTML, JSON or formula-neutralized CSV. Deletion requires the exact case title. Keep the server on loopback; protect the database and shared index files. Set `CASEHUNTER_DATA_DIR` for case storage and `HUNTER_SUITE_DIR` for suite index/inbox storage. Run the unittest command above to verify the app.
