# GT13 Check Point Check, una creación original de OVIA

## OVIA Inc Studio Lab

OVIA es un estudio y un laboratorio que diseña, construye y opera tecnología para cualquiera, en cualquier dominio: sistemas que responden, aprenden, crean, sumergen, aseguran y perduran, todo ello gestionado de principio a fin.

Este repositorio contiene el verificador de Check Point SmartConsole, construido por OVIA a partir de la vigilancia de CVE: un verificador local y sin conexión para CVE-2026-16232, la omisión de autenticación de SmartConsole puntuada con 9.8 por NVD, con CVE-2026-62144 como socio de clúster. Los veredictos proceden únicamente de los datos que aporta el operador, y nada de lo aportado al verificador sale de la máquina.

Este verificador es la puerta de entrada gratuita. La cobertura licenciada del parque, con versiones actualizadas y clasificación en todo un parque, es la capa de pago que se encuentra detrás.

## Historia

CVE-2026-16232 es la palanca de la campaña GT13 de GreyNoise: un token de aplicación aceptado donde corresponde una contraseña, frente a la consola de gestión que protege el parque de cortafuegos. Una falla tan central merece un verificador que consulte el parque en silencio, desde dentro, sin sondeos y sin llamadas de red, y esa es la forma construida aquí.

# Verificador de Check Point SmartConsole: CVE-2026-16232 (GT13)

Un verificador local y sin conexión para la omisión de
autenticación de Check Point SmartConsole, CVE-2026-16232 (NVD CVSS 3.1 **9.8**;
Check Point CVSS 4.0 **9.3**), la palanca de la campaña GT13
de GreyNoise, con CVE-2026-62144 como socio de clúster. Python 3,
solo biblioteca estándar.

**Local por diseño.** Las herramientas de ciberseguridad se ejecutan en el propio
parque del operador, y el verificador no realiza llamadas de red de ningún tipo: sin
sondeos, sin descargas, sin escaneos. Los veredictos proceden únicamente de los datos
que aporta el operador: indicadores de línea de comandos para una instancia, o
un archivo de inventario JSON/CSV aportado por el operador. Nada de lo aportado
al verificador sale de la máquina.

## La falla

### CVE-2026-16232: un token de aplicación en lugar de una contraseña (9.8)

- Aviso: Check Point sk185169 y el aviso de seguridad de
  Check Point del 22 de julio de 2026; debilidad CWE-287 (autenticación
  incorrecta)
- Detalle: una falla en el proceso de inicio de sesión de SmartConsole permite a un
  atacante remoto no autenticado obtener un token de inicio de sesión
  de aplicación e iniciar sesión a través de SmartConsole con derechos completos de administrador,
  y luego cambiar la política de seguridad y la configuración.
- Productos afectados: Check Point **Security Management Server**
  y **Multi-Domain Security Management Server (MDS)**,
  versiones **R77.30 a R82.10**. Smart-1 Cloud ya está
  protegido, según Check Point.
- Condiciones de explotación indicadas por el proveedor, ambas obligatorias: (1) el
  servidor de gestión es accesible desde internet, y (2)
  Trusted Clients (GUI clients) no están restringidos.
- Estado de explotación, dicho con claridad: la explotación en entornos reales
  está **confirmada**. CISA añadió el CVE al catálogo Known Exploited
  Vulnerabilities el 22 de julio de 2026, con una fecha límite
  federal del 25 de julio de 2026 y clasificación forense señalada.

### La campaña GT13 (GreyNoise, 23 de noviembre de 2026)

GreyNoise informa de que un actor rastreado como GT13 comprometió 24
Security Management Servers en 22 organizaciones de 17
países, con actividad confirmada del 17 de octubre al
2 de noviembre de 2026, y la campaña se considera en curso. El actor ejecutó 100+
tareas de gestión, copió bases de datos de cortafuegos y la Internal
CA, e intentó una descarga de política. Existe un exploit público;
GreyNoise informa de que el script del actor es supuestamente una adaptación
de un módulo de Metasploit. GreyNoise también afirma una creencia de que el
actor utilizó LLM y herramientas agénticas: una creencia, y los informes
del verificador etiquetan ese punto como una creencia dondequiera que
aparece la campaña.

### Socio de clúster: CVE-2026-62144

El mismo Jumbo Hotfix Accumulator que corrige
CVE-2026-16232 corrige también CVE-2026-62144, una segunda
omisión de autenticación de gestión en los mismos productos. CVE-2026-62144
no tiene registro en CISA KEV. Los veredictos de afectado del verificador
llevan una nota de clúster, e instalar la versión corregida cierra ambas
fallas a la vez.

### Versiones corregidas

| Línea de versión | Corregido en Jumbo Hotfix Accumulator |
|---|---|
| R82.10 | Take 36 y posteriores |
| R82 | Take 118 y posteriores |
| R81.20 | Take 158 y posteriores |

R81.10, R81 y anteriores están fuera de soporte: no existe corrección en esas
líneas, y la actualización es la única vía.

### Guía de búsqueda (sk185169)

La aplicación de parches no elimina a un actor que ya está dentro. Antes de
tratar un servidor como limpio, abra SmartConsole Logs & Monitor >
Audit Logs y busque inicios de sesión registrados como "Authentication
method: application token" y "Authentication method:
Password based application token". Los veredictos EXPOSED y AT RISK
del verificador llevan la nota de búsqueda completa.

## Uso

Modo de instancia única: datos desde indicadores:

```bash
python3 gt13_checkpoint_check.py --product sms --version R81.20 --jumbo-take 100 --internet-reachable true --trusted-clients-restricted false --name hq-sms-01
python3 gt13_checkpoint_check.py --product sms --version R82 --jumbo-take 118
python3 gt13_checkpoint_check.py --product smart1-cloud
```

Indicadores: `--product` (`sms` / `mds` / `smart1-cloud` / `other` /
`unknown`; los nombres completos de producto también se analizan), `--version` (versión de Check
Point, por ejemplo `R81.20`), `--jumbo-take` (versión instalada
del Jumbo Hotfix Accumulator, o `unknown`),
`--internet-reachable` (`true` / `false` / `unknown`),
`--trusted-clients-restricted` (`true` / `false` / `unknown`:
si Trusted Clients están restringidos a direcciones nombradas),
`--name` (etiqueta de la instancia), `--json` (salida legible por máquina).

Modo de inventario: un archivo JSON o CSV que aporta el operador:

```bash
python3 gt13_checkpoint_check.py --inventory samples/exposed-inventory.json
python3 gt13_checkpoint_check.py --inventory samples/exposed-inventory.csv
python3 gt13_checkpoint_check.py --inventory samples/patched-restricted-inventory.json
```

La forma JSON es una lista de objetos de instancia, o un objeto con una
lista `instances`. La forma CSV lleva una fila de encabezado. Claves reconocidas:
`name`, `product`, `version`, `jumbo_take` (alias `take`),
`internet_reachable` (alias `internet`),
`trusted_clients_restricted` (alias `trusted_clients`).
Los valores de tres estados aceptan booleanos y las grafías habituales
(`true/yes/enabled`, `false/no/disabled`, `unknown`); cualquier cosa
no reconocida cuenta como desconocida, nunca como falsa.

Códigos de salida: `1` cuando cualquier instancia comprobada devuelve EXPOSED, `0`
cuando ninguna lo hace, `2` ante un error de uso o de entrada.

Salida de ejemplo, modo de instancia única en una instancia expuesta:

```text
Instance: hq-sms-01
CVE: CVE-2026-16232 (Check Point SmartConsole authentication bypass)
VERDICT: EXPOSED
HUNT: patching does not remove an actor already inside. Before
treating the server as clean, open SmartConsole Logs & Monitor >
Audit Logs and search for logins recorded as "Authentication
method: application token" ...
```

## Veredictos

Clases de versión codificadas en el verificador:

- **Con soporte**: R81.20, R82, R82.10, las líneas con una versión
  Jumbo corregida registrada. El estado de parcheo depende de la versión para la
  línea exacta: las versiones se comparan por línea, nunca de forma global (Take 118
  corrige R82 y queda muy por debajo de la corrección de R81.20 en Take 158).
- **Fin de soporte**: R81.10 y anteriores, dentro del rango
  afectado sin corrección.
- **Por encima del rango**: más allá de R82.10. No se adivina ningún veredicto para
  versiones posteriores; el resultado es UNKNOWN-NEEDS-MANUAL-CHECK.
- **Desconocido**: versiones no analizables o ausentes, y líneas de
  versión que las fuentes nunca nombraron.

| Estado del producto / versión | Condiciones | Veredicto |
|---|---|---|
| Línea con soporte, versión igual o posterior a la versión corregida | cualquiera | PATCHED |
| Línea con soporte, versión por debajo de la versión corregida, o versión desconocida | accesible desde internet true Y Trusted Clients restringidos false | EXPOSED, con nota HUNT y contexto de la campaña GT13 |
| Línea con soporte, versión por debajo de la versión corregida, o versión desconocida | accesible desde internet false O Trusted Clients restringidos true | AT RISK: VENDOR CONDITIONS NOT BOTH MET |
| Línea con soporte, versión por debajo de la versión corregida, o versión desconocida | cualquier condición desconocida, ninguna condición incumplida de forma definitiva | AT RISK: NEEDS CONFIRMATION, nombrando el dato que falta |
| R81.10, R81, R80.x, R77.30 o anteriores | cualquiera | END OF SUPPORT: UPGRADE REQUIRED |
| Smart-1 Cloud | cualquiera | NOT AFFECTED (protegido según el proveedor) |
| Producto other | cualquiera | NOT AFFECTED (fuera de las clases de producto afectadas) |
| Producto desconocido, versión ausente o no analizable, versión posterior a R82.10 | cualquiera | UNKNOWN-NEEDS-MANUAL-CHECK |

Reglas en las que se apoya la matriz:

- Una versión aportada como desconocida cuenta como sin parchear. El estado de
  parcheo no puede resolverse, y un servidor afectado sin parchear
  nunca cuenta como limpio.
- Un dato de condición desconocido tampoco resuelve nunca un veredicto.
  Cuando una condición se incumple de forma definitiva, el veredicto es
  AT RISK: VENDOR CONDITIONS NOT BOTH MET y la salida sigue
  nombrando el dato desconocido; cuando ninguna condición se incumple de forma
  definitiva y al menos una es desconocida, el veredicto es AT RISK:
  NEEDS CONFIRMATION.
- Un servidor en fin de soporte con ambas condiciones cumplidas mantiene el
  veredicto END OF SUPPORT y gana la nota HUNT y el contexto
  de la campaña, con motivos que indican tratarlo como expuesto en
  la práctica hasta que llegue la actualización.

Corrección adjunta a cada veredicto:

- **EXPOSED**: instale la versión Jumbo corregida para la línea de
  versión de inmediato (la versión exacta se nombra en los motivos);
  restrinja Trusted Clients a direcciones de administrador nombradas,
  nunca Any; restrinja el acceso de gestión con reglas de cortafuegos para que
  el servidor no sea accesible desde internet; ejecute la
  búsqueda en los registros de auditoría antes de tratar el servidor como limpio.
- **AT RISK (ambas variantes)**: la aplicación de parches sigue siendo obligatoria en
  los mismos términos; mantenga Trusted Clients restringidos y el
  acceso de gestión protegido por cortafuegos; confirme cualquier dato que falte y
  vuelva a ejecutar; ejecute la búsqueda en los registros de auditoría como precaución.
- **PATCHED**: sin acción para la falla; permanezca en el ciclo
  Jumbo normal; ejecute la búsqueda en los registros de auditoría una vez como precaución,
  porque la aplicación de parches no elimina a un actor que ya está dentro.
- **END OF SUPPORT: UPGRADE REQUIRED**: actualice a una
  línea con soporte e instale la versión corregida para la nueva línea;
  restrinja Trusted Clients y proteja con cortafuegos el acceso de gestión
  hasta que llegue la actualización; ejecute la búsqueda en los registros de auditoría.
- **NOT AFFECTED**: sin acción según los datos aportados; mantenga el
  registro de producto y versión en archivo y vuelva a ejecutar si la
  instancia asume una función de gestión.
- **UNKNOWN-NEEDS-MANUAL-CHECK**: confirme la clase de producto,
  la versión exacta, la versión instalada, la accesibilidad desde internet y
  la restricción de Trusted Clients a mano, y luego vuelva a ejecutar; restrinja
  Trusted Clients y proteja con cortafuegos el acceso de gestión como
  precaución hasta que los datos se resuelvan.

## Límites

- **Solo datos aportados.** El verificador nunca sondea un servidor de
  gestión en funcionamiento. Un veredicto es exactamente tan bueno como los
  datos de producto, versión, versión instalada y condición aportados; un dato
  erróneo produce un veredicto erróneo sin que el verificador pueda
  detectar el error.
- **Las condiciones son un punto en el tiempo.** Las condiciones de explotación del proveedor
  describen los datos aportados en el momento de la comprobación. Un
  servidor protegido por cortafuegos hoy y expuesto mañana cambia de estado
  sin ningún cambio en la falla; los veredictos AT RISK lo indican.
- **La comparación de versiones es por línea y solo por suelo.** Una versión igual o
  posterior a la versión corregida para la línea de versión exacta cuenta como
  parcheada. Las versiones de una línea no dicen nada sobre otra línea,
  y no se codifica ninguna afirmación sobre regresión o calidad de la versión
  más allá del suelo de corrección del proveedor.
- **Las versiones posteriores a R82.10 no reciben ningún veredicto adivinado.** Las versiones
  posteriores devuelven UNKNOWN-NEEDS-MANUAL-CHECK hasta que la guía del proveedor
  para esas versiones se codifique desde una fuente.
- **Smart-1 Cloud se apoya en la afirmación del proveedor.** El
  veredicto NOT AFFECTED para Smart-1 Cloud codifica la afirmación de Check
  Point de que el servicio ya está protegido; el
  verificador no puede verificar un inquilino en la nube desde los datos aportados.
- **La creencia sobre GT13 sigue siendo una creencia.** Los informes de campaña de
  GreyNoise incluyen una creencia declarada sobre el uso de LLM y herramientas
  agénticas por parte del actor. Ninguna salida del verificador eleva
  la creencia a hecho.

## Pruebas

Las pruebas unitarias sin conexión cubren la matriz completa de veredictos (parcheado en
la versión corregida y por encima de ella en cada línea; una versión por debajo de la corrección
en cada línea; comparación de versiones por línea; expuesto con versión conocida
y desconocida; AT RISK en cada condición bloqueada; NEEDS
CONFIRMATION para cada combinación de datos desconocidos; líneas en fin de soporte
incluido el caso con ambas condiciones cumplidas; Smart-1 Cloud,
productos other y unknown; versiones por encima del rango y sin nombre),
el análisis de versión y de versión instalada, la normalización de producto y de tres estados,
el modo de inventario en JSON y CSV frente a ambos archivos de ejemplo, los códigos
de salida de la CLI, y una prueba de guarda que confirma que ningún módulo de red o de subproceso
aparece en el código fuente del verificador:

```bash
python3 -m unittest test_gt13_checkpoint_check -v
```

## Fuentes

- Check Point support: sk185169 (CVE-2026-16232): https://support.checkpoint.com/results/sk/sk185169
- Check Point: blog de aviso de seguridad, 22 de julio de 2026: https://blog.checkpoint.com/security/security-advisory-action-required-active-exploitation-of-check-point-smartconsole-authentication-bypass-cve-2026-16232/
- NVD: CVE-2026-16232: https://nvd.nist.gov/vuln/detail/CVE-2026-16232
- CISA: catálogo Known Exploited Vulnerabilities (CVE-2026-16232, añadido el 22 de julio de 2026): https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- GreyNoise: investigación GT13 (campaña de intrusión en Check Point Security Management Server), 23 de noviembre de 2026: https://www.greynoise.io/blog/check-point-security-management-servers-intrusion-campaign

¿Tiene preguntas?

Licencia: gratuito para ejecutar y leer. Cualquiera puede descargar, ejecutar y leer esta herramienta, incluso dentro de una empresa, sin coste alguno. La redistribución, la reventa, el alojamiento como servicio y la integración en un producto de pago requieren una licencia escrita de OVIA. La cobertura de parque bajo licencia, las versiones actualizadas y la clasificación en todo un parque son de pago. Copyright OVIA. Todos los demás derechos reservados.
