# Evaluación reproducible de Protective DNS (PDNS) para control parental

Práctica I de **Matías Vigneau Andrades**, Universidad Diego Portales. Profesor guía: Nicolás Boettcher.

**Práctica finalizada · Diciembre de 2026**

[Comparar los resultados en el portafolio](https://vigneauuu.github.io/portafolio/#proyecto-dns) · [Leer el informe final en PDF](https://vigneauuu.github.io/portafolio/assets/practica-i-matias-vigneau.pdf) · [Consultar la tabla 15](https://vigneauuu.github.io/portafolio/assets/practica-i-matias-vigneau.pdf#page=28)

El Índice Compuesto de Confiabilidad Parental combina cinco factores en una escala de 0 a 100. Entre los perfiles DNS, **DNS4EU Infantil** obtuvo el mayor puntaje global (**97,8**). Al considerar solo contenido adulto, **AdGuard Familiar** quedó primero (**98,9**). Las VPN se compararon por separado, sobre una muestra de 15 dominios comunes.

El proyecto evalúa comparativamente respuestas de servicios de *Protective DNS* (PDNS), VPN y proxies para control parental ante un corpus documentado. El inventario de phishing se conserva como antecedente separado, sin incorporarlo al estudio parental principal. Distingue señales de bloqueo, resolución observada, anomalías y errores de red. El acuerdo entre perfiles se informa por separado de la eficacia respecto de la política de filtrado declarada por cada proveedor.

## Resumen del estudio y resultados

- Informe final (`docs/informe/Practica1.tex`, 16 tablas, 12 figuras, 83 referencias) con nueve secciones: antecedentes y motivación, objetivos, alcances y limitaciones, resultados esperados, estado del arte, metodología de trabajo, desarrollo y resultados, conclusiones y trabajo futuro.
- Corpus auditable: revisión sintáctica de **1.960 filas** iniciales (94 entradas inválidas conforme a RFC 952/1123, 14 solapamientos, **1.852 dominios únicos**), exclusión verificada por SHA-256 de UT1 `agressif` (266 entradas de incitación al odio), corrección del sesgo de orden alfabético en extractos iniciales, reposición a **2.000 candidatos documentados** (`dataset/corpus-parental-repuesto-2026-11-19.csv`), verificación HTTPS de 199 portales educativos CRUCH/IPEDS (166 verificados) y conjunto principal de evaluación de **548 nombres** (`dataset/benchmark-pdns-2026-11-26.csv`: 42 apuestas Subtel, 22 adultos UE/Ofcom, 13 fabricantes oficiales de armas, 166 universidades verificadas, 300 candidatos comunitarios muestreados uniformemente A–Z desde las copias completas de UT1 y StevenBlack y 5 controles técnicos). [Reposición del corpus](docs/reposicion-corpus-2026-11-19.md) · [Diseño del estudio](docs/diseno_estudio.md)
- Paquete `pdns-lab` (UDP/TCP/53, controles de referencia, SQLite, módulo `metrics.py` para Índice de Consenso e Índice Compuesto de Confiabilidad Parental y **36/36 pruebas unitarias aprobadas**) más scripts reproducibles para DoH HTTP/2, DoT/853, ISP nativo, capturas `.pcapng`, VPN/proxy, reclasificación con huellas verificadas y consultas desagregadas a la API pública de OONI.
- Mediciones TCP/53: estudio piloto (50 dominios, 600 observaciones) y ampliación de 14 perfiles de 7 proveedores (4.200 observaciones, 9.600 consultas, 2 tiempos agotados aislados y no consecutivos en Control D Sin filtro), reclasificados sin alterar los registros originales con huellas verificadas por operador (`docs/evidencia/reclasificacion-ampliacion-tcp-2026-11-25.json`, 0/39 falsos positivos educativos en los 14 perfiles y 0/150 bloqueos adultos en perfiles de seguridad).
- Evaluación unificada DoH HTTP/2 (26-11-2026) y contraste con el ISP residencial chileno (`AS265675`, 09-12-2026): **43.840 consultas** en los **20 perfiles lógicos de los 9 proveedores PDNS** (`docs/evidencia/benchmark-pdns-2026-11-26.json`, 99,99 % recepción, 0 bloqueos educativos en 165–166 portales evaluables, 13/13 armas solo en DNS4EU Infantil, discrepancias en `estelarbet.cl`, `rik.vip` y 128 de los 129 candidatos adultos activos de UT1 A–Z) contrastados frente a **2.192 consultas UDP/53** al resolutor nativo chileno `143.255.106.238` (`docs/evidencia/isp-nativo-chile-2026-12-09.json`, 0 % de bloqueo en las tres categorías parentales y 0/42 en Subtel, con soporte de UDP/53, TCP/53, DoT/853, DoH y validación DNSSEC en 26 dominios firmados).
- Experimento pareado de 4 transportes y capturas de paquetes (`docs/evidencia/transportes-udp-tcp-doh-dot-2026-11-25.json`, `docs/evidencia/patrones-paquetes-dns-2026-12-09.json`, `docs/evidencia/pcaps/`): **100 % de paridad exacta** de filtrado parental entre TCP/53, DoH y DoT/853 (`960/960` TCP/DoH, `960/960` TCP/DoT, `1.152/1.152` DoH/DoT), `96/96` entre UDP/TCP/DoT en el ISP nativo `AS265675`, verificación a nivel de paquete de la ausencia de respuesta UDP/53 hacia `1.1.1.3` durante 10,50 s, huellas `SOA` (`fake-for-negative-caching.adguard.com`, `cleanbrowsing.rpz.noc.org` y `mullvad-blocklist-*` en `ADDITIONAL` de Mullvad) y 0/8 perfiles usando `EXTRA-TEXT` (RFC 8914) para declarar categoría.
- Intermediarios VPN y proxy: controles de laboratorio (OpenVPN con regla `dnsmasq` y proxy HTTP local con ACL `HTTP 403`), Cloudflare WARP (túnel MASQUE y SOCKS5), AdGuard VPN (túnel UDP y SOCKS5), RiseupVPN (2 perfiles DoH de DNS4EU + DNS interno UDP) y Tor SOCKS5, comparados de forma homogénea sobre los 15 dominios comunes (más 6 sitios Subtel adicionales en AdGuard VPN y RiseupVPN). [WARP](docs/warp-2026-11-18.md) · [Riseup y Tor](docs/riseup-tor-2026-11-19.md) · [AdGuard VPN](docs/adguard-vpn-2026-11-20.md)
- Contraste externo OONI Chile y campaña OONI Run ([https://run.ooni.org/v2/10453](https://run.ooni.org/v2/10453), `docs/evidencia/ooni-chile-detalle-asn-2026-12-09.json`, `docs/evidencia/ooni-run-10453-y-movistar-2026-12-15.json`, `docs/evidencia/capturas/`, `dataset/subtel-42-urls-ooni.txt`): muestra histórica de 194 mediciones en 7 ASN chilenos (`juegalo.com` con 37/44 anomalías = 84,1 % en Movistar, Telsur, Mundo y VTR frente a 146/150 mediciones `ok` = 97,3 % en `pornhub.com`, `xnxx.com` y `xvideos.com`, y 0/144 anomalías adultas en los seis ASN restantes), complementada por la campaña OONI Run 10453 (484 mediciones en cinco redes chilenas: 400 anomalías DNS en Movistar, Telmex y Entel y 84 accesos sin anomalía en REUNA y Artec) y verificaciones externas depuradas en un dispositivo móvil con línea Movistar Chile. [Campaña OONI Run 10453 y respaldo Movistar](docs/ooni-run-10453-2026-12-15.md)
- Síntesis de métricas (`src/pdns_lab/metrics.py`, `docs/evidencia/metricas-confiabilidad-2026-12-09.json`): Índice de Consenso ($CI_d$) por categoría e Índice Compuesto de Confiabilidad Parental ($I_{\text{conf}} \in [0, 100]$, bandas A–D, sensibilidad $\rho = 1{,}000$ en los tres cruces): líder PDNS global DNS4EU Infantil (97,8, Banda A), Mullvad Familiar (68,2, Banda B; aviso de retiro), líder solo adulto AdGuard Familiar (98,9, Banda A; 62,8 global en Banda B), líder VPN+PDNS en escala de 15 dominios RiseupVPN + DNS4EU Infantil DoH (98,2, Banda A), líder VPN con filtro nativo Cloudflare WARP MASQUE (63,3 global en Banda B; 100,0 solo adulto en Banda A, sobre AdGuard VPN con 62,4 / 99,1 por emitir EDE 17 en A y AAAA), Quad9 Seguro e ISP nativo en Banda D (35,0), y proxies SOCKS5 gratuitos clasificados directamente en Banda D sin puntaje compuesto.

## Trabajar en Linux

La carpeta del repositorio es el espacio de trabajo. El entorno virtual contiene las dependencias; el editor es opcional. El intérprete del proyecto es `.venv/bin/python`.

```bash
git clone https://github.com/vigneauuu/Practica_DNS_VPN.git
cd Practica_DNS_VPN
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'
pytest -q
```

Se requiere Python 3.11 o posterior. El entorno instalado en este equipo utiliza Python 3.14. Las versiones verificadas están en `requirements-dev.lock`. Para recrearlas: `python -m pip install -r requirements-dev.lock` y luego `python -m pip install -e . --no-deps`.

## Corpus y validación

```bash
pdns-lab corpus-audit
# Generar otra copia desde los snapshots heredados, sin sobrescribir revisiones:
pdns-lab corpus-build --output results/corpus-reconstruido.csv
```

`dataset/corpus.csv` tiene una fila por nombre, categorías separadas por `|`, procedencia y estado de revisión. No usa la palabra «reciente» como sinónimo de phishing. El generador conserva los rechazos en un informe de auditoría y no sobrescribe un corpus existente.

Después de revisar un caso con evidencia suficiente se registra, por ejemplo:

```bash
pdns-lab corpus-review --corpus dataset/corpus-parental-repuesto-2026-11-19.csv \
  --domain DOMINIO_REVISADO --categories CATEGORIA \
  --evidence 'DOCUMENTO_O_EVIDENCIA_REVISADA' --reviewer 'Matías Vigneau'
```

Las categorías admitidas son `popular`, `adultos`, `apuestas`, `armas`, `educativo`, `referencia_biblioteca`, `phishing` y `control_tecnico`. El programa exige evidencia, responsable y fecha para el estado validado; no sustituye la revisión del contenido. Usar `--exclude` para registrar una exclusión.

## Planificar y medir

```bash
# Solo calcula y muestra el plan; no transmite consultas:
pdns-lab run --include-unreviewed --limit 10 --dry-run

# Calibración técnica, usando dominios de ejemplo y prueba documentados:
pdns-lab run --corpus dataset/calibracion.csv \
  --select cloudflare_standard,cloudflare_family --rounds 1 --qtypes A

# Consultar avance hacia la meta, sin red:
pdns-lab study-plan
# Auditar el conjunto parental de 2.000 candidatos:
pdns-lab corpus-audit --corpus dataset/corpus-parental-repuesto-2026-11-19.csv
# Reconstruir el inventario anterior, antes de reponer candidatos:
pdns-lab corpus-parental-build --output results/parental-reconstruido.csv

# Solo cuando existan al menos 2.000 revisados en alcance:
pdns-lab corpus-select --output results/corpus-parental-2000.csv
# Después de comprobar composición, política de perfiles y calibración:
pdns-lab run --corpus results/corpus-parental-2000.csv --rounds 3
```

La ejecución normal selecciona únicamente entradas validadas. `--include-unreviewed` es una opción explícita para exploración; la ejecución queda identificada como tal. Los intervalos, límites, rondas, tipos, semilla, tiempo de espera y reintentos son configurables. Cada muestra conserva las consultas de control antes y después, cuando el perfil tiene referencia. No se infiere la edad de la caché a partir de un TTL aislado.

```bash
pdns-lab analyze --run-id IDENTIFICADOR_IMPRESO --output results/resumen.json
```

El análisis informa estados y denominadores, consistencia ante consultas repetidas, cobertura y acuerdo por pares. Kappa puede ser no definido. Una resolución observada no garantiza acceso web y una anomalía no equivale a bloqueo confirmado. La base nueva está en `results/mediciones.sqlite3`; el identificador evita mezclar rondas de ejecuciones diferentes.

## VPN, proxy y OONI

Para incorporar una VPN, copiar y completar los ejemplos de `config/` en una ubicación local, declarar su resolutor y registrar la configuración real. El programa verifica que la interfaz esté activa y la ruta al resolutor use esa interfaz. No inicia túneles ni cambia el DNS del sistema. Una extensión de navegador requiere comprobar su propio ámbito; una consulta en consola no demuestra que la atraviese.

```bash
pdns-lab run --profiles results/vpn-profiles.json --select PERFIL \
  --context results/vpn-context.json --corpus dataset/calibracion.csv --limit 1

# Proxy opcional: la URL y credenciales se toman de una variable local, no del repositorio.
pdns-lab http-probe --url https://example.com --proxy-env PDNS_PROXY_URL \
  --output results/proxy-prueba.json

# Lista de destinos validados e importación de mediciones ya disponibles:
pdns-lab ooni-export --output results/ooni-urls.txt
pdns-lab ooni-import RUTA_A_MEDICIONES_JSON_O_JSONL --output results/ooni-resumen.json
```

La prueba HTTP verifica TLS, limita la lectura, no sigue redirecciones ni ejecuta contenido. Un 403 no se etiqueta como bloqueo; las huellas se proporcionan en un JSON local con `--fingerprints`, como `[{"text": "HUELLA", "source": "EVIDENCIA_DE_CALIBRACION"}]`, después de verificarlas. OONI tiene su propio diseño y puede publicar resultados según la configuración: la herramienta de este repositorio solo intercambia archivos locales. Consultar su [documentación de interpretación](https://ooni.org/support/interpreting-ooni-data/).

## Informe, diseño y estructura

- [Fuentes del informe](docs/informe/Practica1.tex) y [bibliografía](docs/informe/referencias.bib).
- [Evaluación de la política infantil de DNS4EU](docs/politica-dns4eu-2026-11-19.md), [pruebas con Riseup y Tor](docs/riseup-tor-2026-11-19.md), [contraste del control con OONI](docs/ooni-control-2026-11-19.md) y [campaña OONI Run 10453 y respaldo Movistar](docs/ooni-run-10453-2026-12-15.md).
- [Comparación de los perfiles familiares de Cloudflare y AdGuard](docs/filtros-familiares-2026-11-19.md) y [contraste con AdGuard VPN](docs/adguard-vpn-2026-11-20.md).
- [Diseño del estudio](docs/diseno_estudio.md) e [inventario de servicios](docs/inventario_servicios.md).
- [Auditoría del corpus](dataset/corpus.audit.json) y [calibración limitada](docs/evidencia/calibracion-resumen.json).

`src/pdns_lab/` contiene la implementación actual; `tests/`, sus pruebas; `config/`, los perfiles públicos; `dataset/`, los candidatos y controles. `legacy/` conserva los scripts anteriores. `resultados.db` es la base histórica ya versionada: no se modifica ni se interpreta con las reglas nuevas. Los resultados detallados nuevos, el entorno virtual, credenciales y archivos privados quedan fuera de Git.
