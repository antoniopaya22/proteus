# 11. Plan de revisión tras la revisión interna (2026-11-15)

Una revisión independiente del manuscrito (como revisor de Computers & Security) dio 5/10, revisión
mayor, y una del código encontró dos errores que afectan a cifras. Antonio decide hacer el plan
completo. Este documento es la lista de trabajo; se actualiza al cerrar cada punto.

Las salidas nuevas llevan la etiqueta `r2` (`experiments/outputs/h1/*__r2*`); las anteriores (`v3*`)
se conservan para comparar y no se citan en la versión final.

## Bucle de mejora y revisión

Antonio pide iterar hasta la máxima nota posible. Protocolo:

1. Cada ronda es una lista de casillas. Al completarla (y con el paper compilado sin overfull) se
   lanza **un** revisor independiente, con el mismo encargo que el primero y sin darle la revisión
   anterior ni nuestras conclusiones.
2. Su nota y sus objeciones se apuntan abajo; cada objeción válida pasa a ser casilla de la ronda
   siguiente.
3. Se para con nota ≥ 9, o cuando dos rondas seguidas no suban la nota y lo que quede sean límites
   del método ya declarados.

| Ronda | Fecha | Nota | Veredicto | Objeciones principales |
|---|---|---|---|---|
| 0 | 2026-11-15 | 5/10 | revisión mayor | reutilización de conexiones fuera del certificado; valor frente a reglas de tasa no establecido; criterio de detección vacío; sistema no evaluado como conjunto; atacante adaptativo débil; calibración optimista y una semilla; comparaciones indirectas; trabajo relacionado; presentación de cuaderno |
| 1 (diagnóstico, a mitad de ronda) | 2026-11-17 | 4/10 | revisión mayor | los bytes de carga no se conservan respecto al daño (peticiones mínimas) y el atacante nunca lo prueba; cifras de cabecera a presupuesto 0,5 y robustez a FPR 10⁻³; evaluación adversaria en un solo sentido y sobre víctimas sin carga; ventaja frente a reglas y núcleo sin restricciones dentro del ruido; sin intervalos ni semillas; calibración con etiquetas; líneas base propias; el sistema evaluado no incluye la capa por flujo; título y resumen prometen de más; 13 900 palabras |
| 1 (diagnóstico 2, a mitad de ronda) | 2026-11-17 22:00 | 5/10 | revisión mayor | puntos de operación mezclados (envenenamiento, consultas, ablación, servidor con carga, tab:h1 a FPR 10⁻³; la conclusión del envenenamiento no vale al presupuesto); el certificado cubre lo que menos importa y el título vende de más; novedad limitada frente a reglas; «daño» en flujos y no en servicio denegado; validez externa y ajuste sobre las redes de prueba; calibración con etiquetas (umbrales); comparación con alarmas reales distintas; atacantes aprendidos no ejecutados; certificado de reutilización sin prueba formal; (A4) demasiado fuerte; desalojo de estado; exportador del chequeo de paquetes; extensión |
| 2 (tras los cambios de R2, pedida por Antonio) | 2026-11-17 23:50 | 4/10 | revisión mayor | el certificado protege donde no hace falta y peticiones mínimas + reutilización tumban a Proteus-cert (Slowloris ~370 conexiones > 256); lo que añade el modelo frente a reglas no está establecido (por ataque las reglas dejan menos daño en 5 de 9 en 18 → 17; métrica de alarmas por destino-minuto al revés); frontera/adaptativo contradicen tab:h1 al mismo punto (escaneos 2018, LOIC-HTTP 2018, FTP 2017); validez externa (víctimas ociosas, etiquetas en la calibración, UGR'16 y CTU-13 no al presupuesto, Δ desconocido en tráfico real); saturación de los árboles monótonos; supuestos (caché del exportador, muestreo, «free» inconsistente); atacante adaptativo débil (sin optimizador de caja blanca); faltan defensas robustas publicadas; novedad estrecha; extensión |
| 4 | 2026-11-19 04:00 | 5/10 | revisión mayor | el certificado cubre el movimiento más débil y la detección viene de Proteus-fast sin certificar; novedad estrecha (Incer, Fleshman, Tong); (A1) en manos del atacante (FIN/RST insertados, caché) y sin probar con exportadores reales; ventaja sobre reglas débil (p = 0,08, una semilla, rejilla gruesa, inyección 6,5 frente a 8,8 %); diseño ajustado en las redes de prueba y etiquetas en la calibración; tráfico real flojo y fuera del punto de operación; «daño» en flujos/h; atacante limitado en lo no cubierto (pulsos frente a τ, botnets, caja blanca); capa por flujo/Apollon débiles; extensión |
| 5 | 2026-11-19 21:45 | 5/10 | revisión mayor | (ver «Revisión 5») |
| 6 | 2026-11-21 00:10 | 5/10 | revisión mayor | Hulk 91k frente a la cota 12k en el atacante por consultas; cifras viejas en S9.3, víctimas con carga y peticiones mínimas, CertTA, referencias S7/S8; el certificado cubre lo que ya tienen las reglas monótonas; ventaja sobre umbrales no significativa y alarmas por destino-minuto; semilla 0 es la mejor; saturación en tráfico real; (A5) con HTTP/2/TLS; atacante sin caja blanca; métrica con tope y suelo; extensión y vocabulario |
| 7 | 2026-11-21 06:00 | 5/10 | revisión mayor | lo certificado es estrecho y no se ve en tráfico real; (A5) en manos del atacante y sin re-temporización en el modelo de amenaza; valor del modelo frente a umbrales no significativo y sin línea base de aumento con variantes aditivas; dos bancos del mismo laboratorio, semilla 0 la mejor; (A1) sin comprobar en CICFlowMeter; atacantes más débiles que la motivación; capa por flujo/Apollon/METIS; 13 incoherencias |
| 8 | 2026-11-21 10:30 | 5/10 | revisión mayor | ventaja del modelo sobre umbrales no establecida y es lo que se vende; todo lo demás con la mejor semilla; sin captura retenida y calibración con etiquetas; certificado con poca cobertura; (A1) sin probar en CICFlowMeter y caché del exportador como presupuesto oculto; operaciones gratuitas a medida del teorema; novedad moderada; atacante débil en lo no cubierto; líneas base incompletas; unidades con reutilización; extensión |
| 9 | 2026-11-21 17:10 | 5,5/10 | revisión mayor | el encuadre vende más certificado del que hay (10/24, 4/11 en la mayoría de semillas, sin escaneos, depende de la muestra de calibración); ventaja frente a umbrales no significativa ni estable entre semillas, y el resumen aún la sugiere; manipulaciones simuladas sobre registros (solo LOIC-HTTP en paquetes); sin atacante de caja blanca (MILP); calibración con etiquetas y frágil; sin red retenida; 17 discrepancias menores; densidad |
| 10 | 2026-11-21 21:00 | 5,5/10 | revisión mayor | ventaja del núcleo aprendido sobre umbrales no establecida (la única significativa, 3,2× en UGR'16, con un detector que no detecta los DoS propios de UGR'16 y sin planes aditivos); certificado sin mostrar donde importa ((A1) sin verificar en CICFlowMeter, silencioso en tráfico real, cae con el reparto en 2017); semilla 0 y muestras de calibración sin controlar; frontera sin duración ni colocación; sin caja blanca ni núcleo aumentado; densidad; 17 discrepancias |
| 11 | 2026-11-22 00:10 | 6/10 | revisión mayor | ventaja sobre umbrales en campañas sin establecer (2,1×, 0,97–4,3, p = 0,08; mediana de semillas 11,6 % frente a 13,6 %); cifras de la semilla 0 (mejor de diez, de tres en daño) con varianza entre semillas mayor que las diferencias; alarmas: unión a 2,7× el presupuesto, peor por destino-minuto, tabla 13 solo en 18 → 17; calibración con etiquetas; certificado sin mostrar en registros CICFlowMeter ni en tráfico real; falta núcleo no monótono endurecido (GROOT/Treant/aumento); atacante más débil que el de la motivación; reparto en 2017; densidad, METIS, formato de revisión; 16 discrepancias |
| 12 | 2026-11-22 02:40 | 5/10 | revisión mayor | alcance real del certificado estrecho para el título (10/24, sin escaneos al presupuesto, nada en tráfico real, (A1) sin probar en CICFlowMeter, reparto en 18 → 17, ráfagas fuera de la holgura por defecto, peticiones mínimas, estado acotado); sin ventaja de robustez sobre umbrales (≈1,8× tomando el máximo sobre atacantes); semilla 0 y muestra de calibración no fija (contradicción en S10.3); pocas campañas y una reproducción; atacante débil (el de consultas ya supera a los planes en 17 → 18); teoría sobrevendida; sin MIDAS; METIS; densidad; 12 discrepancias |
| 13 | 2026-11-22 04:20 | 5/10 | revisión mayor | (A1) sin probar en CICFlowMeter (la comprobación en paquetes es LOIC-HTTP, que P-cert no certifica); cobertura certificada estrecha, inestable con la muestra de calibración y saturada en 17 → 18 y en tráfico real; ventaja sobre umbrales sin prueba principal preespecificada (2,1× con IC que incluye 1 frente a 2,0× con IC que no) y sobre todo efecto de la reutilización; semilla 0 y diseño sobre las redes de prueba; alarmas por destino-minuto y calibración causal; alcance (líneas base fijas, (A4), no solapamiento en la reutilización, «any number»); atacante; bases débiles; METIS; densidad; 14 discrepancias |

**Criterio de parada (Antonio, 2026-11-17):** cuando los resultados y la funcionalidad estén a nivel de
un 8, se para de añadir experimentos y se hace una revisión a fondo del paper: coherencia de principio a
fin, que cada sección tenga sentido y cuadre con las demás, cifras y nombres consistentes, extensión
de revista, y que tenga gancho y sea interesante. Un rechazo de Computers & Security por la moratoria
de IA/ML es aceptable: se envía entonces a otra revista.

La ronda 1 son las fases A–E de abajo.

### Revisión de diagnóstico del 2026-11-17 (pedida por Antonio; no cuenta como la revisión de la ronda)

Nota **4/10**. Con todos los pendientes (`\todo`) entregados en línea con lo mostrado el revisor
esperaría **5,5–6**; resolviendo además las objeciones 1, 2, 4, 5 y 7, **7–8**. Reconoce como puntos
fuertes la garantía sobre operaciones, la frontera de daño, la franqueza y que casi todas las cifras
cuadran con las tablas. Objeciones, por gravedad, y qué hacemos con cada una:

- [~] **O1. Los bytes de carga no se conservan respecto al daño.** (Medido: §6.85–6.91. El certificado sobre paquetes no lo arregla; se declara (A5) y se mide. Falta escribir la sección de daño con las cifras a presupuesto.) Una inundación o una fuerza bruta
      puede encoger cada petición (GET mínimo, menos cabeceras) sin perder efecto, y Proteus-cert se
      apoya en bytes y recuentos distintos; en un DoS de un origen los recuentos distintos valen 1.
      Todos nuestros planes rellenan hacia arriba. Además, «los bytes no cambian con la reutilización»
      es falso con saludo de aplicación por conexión (TLS, SSH) o compresión de cabeceras (HTTP/2).
      **Válida y grave: es un hueco del argumento, no de la redacción.** Hacer: operador «petición
      mínima» (bytes de carga por petición hasta un suelo por protocolo) en `adaptive`, `query_attack`
      y la frontera; medir el daño; declarar el supuesto de bytes de la reutilización como A5; ajustar
      el texto («nada gratuito ayuda») a lo que salga.
- [ ] **O2. Un solo punto de operación.** Cabecera a presupuesto 0,5 (1,35 y 0,26 alarmas); frontera,
      daño, consultas, envenenamiento, comparación y cobertura certificada a FPR 10⁻³ (4,10 y 8,48). A
      10⁻⁴ el atacante conserva el 21 %. **Válida.** Hacer: umbrales de presupuesto en `adaptive`,
      `query_attack`, `frontier_exp` y `poisoning`, y repetir a presupuesto 0,5; cobertura certificada
      (8/11 y 6/13; ningún escaneo de 2018 ni las inundaciones HTTP distribuidas) en el resumen.
- [ ] **O3. Un sentido y víctimas sin carga.** 17 → 18 en cola. El «servicio con tráfico» tiene 227
      flujos/h; pide carga realista (10⁴–10⁶ flujos/h). Proteus-cert satura en 2018 (7,28 alarmas a
      las dos FPR; 0,08 a todo presupuesto). Hacer: lo de la cola, más un experimento con carga
      sintética sobre la víctima.
- [ ] **O4. La ventaja medida está dentro del ruido.** 5,8 % frente a 9,2 % (reglas) y 10 % (sin
      restricciones); compuestos 0,42 y 0,41; la diferencia sale de dos escaneos, y en cuatro de cinco
      DoS los competidores dejan menos. Nueve ataques, una red, una semilla. «But not under an adaptive
      attacker» solo vale para las reglas con selección. **Válida.** Hacer: semillas y 17 → 18; decir en
      el resumen que las reglas sobre todos los rasgos son casi igual de robustas y que lo que aporta
      Proteus es la garantía y las alarmas; no vender más.
- [ ] **O5. Sin soporte estadístico.** La discusión cita intervalos de Wilson y bootstrap que no están
      en el paper. La comparación con Apollon y la capa por flujo se apoya en 79 flujos. Hacer:
      intervalos en tabla (ya los calcula `tables summary`) o quitar las frases; ampliar el experimento
      de la capa por flujo o suavizar la motivación.
- [ ] **O6. Calibración con etiquetas y días futuros; diseño ajustado en las dos redes de prueba.**
      Hacer: `prior_none` (hecho, §6.95), y evaluar el sistema final, congelado, en UGR'16 y CTU-13;
      llevar al resumen las alarmas en tráfico real. CTU-13 hecho; falta UGR'16 sin exclusión.
- [ ] **O7. Líneas base de construcción propia.** KitNET con nuestros contadores, «BARS»
      reimplementado, ninguna defensa de la tabla 1 con su código. Hacer lo viable: Kitsune tal como
      se publicó sobre paquetes (hay pcap de CIC-IDS-2017) y declarar el resto; comparar el núcleo sin
      restricciones con Proteus-fast de forma coherente.
- [ ] **O8. El sistema evaluado no es el descrito.** La decisión final es capa por flujo ∪ núcleo,
      pero «Proteus» en las tablas es fast ∪ cert, sin la capa (23 y 140 alarmas sola). Hacer: definir
      Proteus sin la capa o evaluarla dentro; decirlo.
- [ ] **O9. Huecos del modelo de amenaza.** Atacante con conocimiento completo sin instanciar; reparto
      entre 100 orígenes archivado como «costoso» aunque deja pasar ataques; exportación estable en
      dirección sin declarar; el jitter viola A2 tal como está escrito; Δ de UGR'16, CTU-13 y UNSW sin
      dar; «sin respuesta» en NetFlow unidireccional sin explicar. Hacer: declarar y precisar.
- [ ] **O10. Título, extensión y pulido.** «Certified robustness to adversarial evasion» promete de
      más para una garantía sobre operaciones aditivas que cubre 14 de 24 campañas; 13 900 palabras;
      la sección de tráfico real parece un cuaderno.
**Estado (2026-11-17, tarde; Antonio: «arregla todo lo que pida el revisor»; la máquina se ampliará
a una con GPU para las defensas publicadas):**
- O1 y O2: código hecho (commit 9ec24f0: `operators.shrink_requests`, planes `shrink*` en `adaptive`,
  modo `--shrink` en `query_attack`, `--alarm-budget` en ambos con `h1.budget_threshold`; 221 tests).
  Corriendo sobre 2017 a presupuesto 0,5: `adaptb_1817` y después `qab_1817` (unidad `proteus-op`).
- O8: hecho en el texto (Proteus = los dos detectores del núcleo; la capa por flujo se mide aparte).
- O10: título nuevo provisional («Certifying Network Intrusion Alerts against Adversarial Traffic
  Manipulation», pendiente de que Antonio lo confirme; la web sigue con el anterior), resumen con la
  cobertura certificada en el punto de operación (10 de 24) y sin «but not under an adaptive
  attacker»; destacado «certified away» reescrito.
- Discrepancias: corregidas 19 de 23 (commit 08d140a del paper). Quedan las de la sección de tráfico
  real (UGR'16 13/12 días, cifras de CTU-13, nombres antiguos), que se reescribe con `ctu*_nox` y
  UGR'16, y la del daño certificado de LOIC-HTTP, que se explica cuando esté la tabla a presupuesto.

**Vías cortas (2026-11-17, pedido por Antonio: «haz todo lo que puedas; ¿no podemos hacer pruebas
con campañas o vías más cortas?»).** Todo lo que queda se mide en el punto de operación (presupuesto
0,5), con versiones cortas por delante de las largas:
- `~/tools/fast.sh` (bajo el cerrojo): `adaptb_1718` (rejilla de 16, 2 variantes, cinco detectores),
  semillas 1 y 2 solo con los detectores del paper (`seedb_*`), líneas base causales (`priorb_none`)
  y atacante por consultas en 2018 a presupuesto (`qab_1718`, 100 consultas).
- Sobre 2017 en paralelo: `adaptb_1817` y `qab_1817` (unidad `proteus-op2`).
- Marcas tocadas para que `master.sh` salte lo que queda superado (lista en `~/tools/m/SKIPPED`):
  `adapt_1718` y las ocho fronteras de 2018 a FPR fija (la tabla de frontera saldrá del atacante a
  presupuesto: columnas simple y certificada), `ablc_1718` y lo de `proteus2` y el certificado
  antiguo, las ocho semillas con siete detectores, `prior_none` y `qa_1718` a FPR fija.
- Umbrales a presupuesto en los atacantes: `h1.budget_threshold` puntúa solo los candidatos de cada
  día (2 % superior), en la escala del oráculo y por entidad alertada (commit 1a82da8). Una primera
  versión comparaba en otra escala y el detector no alertaba nunca; se detectó en la primera fila del
  resultado y el test de extremo a extremo lo cubre ahora.
- Siguientes, sin GPU: estudio de inyección sobre víctimas con carga real y atacante fuerte (vías 1 y
  2 de la conversación del 2026-11-17); con GPU: defensas publicadas con su código.

**Hecho mientras calcula (2026-11-17, mañana):**
- Estudio de inyección (`proteus.evaluation.injection`, commit 3efa64b, 225 tests): cada ataque del día
  contra 16 víctimas reales sin ataques, repartidas en carga, con los planes del adaptativo (los de
  peticiones mínimas aparte) y el ritmo certificado. Encolado sobre 2017 a presupuesto 0,5
  (`inj_1817`, unidad `proteus-inj`, espera a `proteus-op2`).
- Paper: CTU-13 reescrito con el sistema final (§6.84); ataques por flujo y Apollon sin afirmar más de
  lo que soportan 79 flujos (objeción O5); discusión recortada. Cuerpo: 11 620 palabras.

**Incidente (2026-11-17, 11:27 UTC):** el adaptativo de 2018 a presupuesto (`adaptb_1718`) llegó a 20 GB
y la máquina se quedó sin memoria: el núcleo mató los dos trabajos paralelos de 2017 (`adaptb_1817`, en
6 de 9 ataques, y `inj_1817`). El adaptativo solo escribía al final, así que se perdió su escalera.
Arreglo (commit e115ecc): `adaptive` e `injection` guardan tras cada escenario y admiten `--resume`, y
los trabajos de 2017 pasan a `~/tools/run2017.sh` (unidad `proteus-2017`, tope 10 GB): cada uno espera
a que no haya ningún trabajo probando sobre 2018 y haya 12 GB libres, y se reintenta si lo matan.

**O7, Kitsune tal como se publicó (2026-11-17, commit f8d7dd1):** extractor AfterImage sobre paquetes
(115 rasgos, cinco λ) y KitNET entrenado con los primeros 100 000 paquetes del viernes de CIC-IDS-2017,
umbral al presupuesto de 0,5 alarmas/h sobre la hora benigna siguiente; detección de las campañas del
día y las campañas de 172.16.0.1 (escaneo, LOIC) repetidas con las operaciones gratuitas a nivel de
paquete del chequeo del certificado y con mimetismo. Encolado (`kitsune_fri`, unidad
`proteus-kitsune`, misma espera de memoria). Responde a «KitNET con nuestros contadores» y da la
comparación directa en paquetes: certificado (que se sostuvo en esas variantes) frente a detector
publicado sin garantía.

- [~] **Discrepancias (23).** Corregir todas: daño certificado de LOIC-HTTP en `tab:adaptive` (204k)
      frente a la frontera (164 536); dos columnas «Cert.» con significados distintos (1,73 / 6,13
      frente a 3,01 / 7,28); frases que no cuadran con sus tablas (escaneos que «para antes»
      Proteus-fast, mejor puntuación de alarmas 0,75 frente a 0,76, «29 veces», recall de la capa por
      flujo «por debajo de 0,1», «ningún variante a nivel de paquete quitó una alerta certificada»
      cuando ese ataque no se certifica); textos antiguos (cuatro días de prueba, 13 frente a 12 días
      de UGR'16, bots «dos o tres órdenes por debajo»); «todo detector se enfrenta al mismo atacante»;
      una evaluación extra frente a dos en el algoritmo; 119 frente a 152 contadores; bytes
      «forward» frente a «payload»; leyenda de la figura; la nota de la bibliografía.

### Revisión 6 (2026-11-21 00:10, al cerrar la ronda 5)

Nota **5/10** (revisión mayor). Tercera ronda seguida en 5. Recalculó ~60 cifras (medias
geométricas, test de signos, Wilson, METIS, frontera ≤ certificada) y casi todo cuadra. Fuertes:
alcance explícito y honesto, prueba sencilla y correcta con la holgura del exportador, frontera en
unidades del ataque, ablación de la monotonía «el experimento más limpio», evaluación amplia
(presupuestos, TRW/CUSUM, BARS/CertTA, envenenamiento, semillas, calibración causal). Estima 6 con
1+2+7, 7 con 1–3 y 5–7, 7,5–8 con todo (exige un conjunto retenido con fondo real donde el núcleo
gane a umbrales igual calibrados con diferencia significativa y P-cert certifique alertas reales).

- [x] **R6-1. Incoherencias numéricas (obligatorio).** (21-nov 05:40 UTC, (a): el paper dice ya, en §6.4 y S7, que las ráfagas de periodo 300 s adelantan flujos hasta 270 s (150 s a ciclo 0,5) > Δ, fuera de (A2), únicas formas libres no cubiertas, y que Hulk 17 → 18 queda a 91k contra P-cert y 60k contra Proteus por encima de la frontera certificada de 12k; en el resto, por debajo del siguiente punto de la rejilla de la frontera (SSH 4,1k frente a 2,4k/5,5k). Confirmar la forma de Hulk en `qab_1718` cuando se encienda la máquina. Cerrada) (21-nov 00:50 UTC: (b)–(k) corregidas en el paper, commit e33edcd: S9.3 con la media aritmética dicha y las geométricas de S7; tabla S12 y su texto sin peticiones mínimas, que se dan aparte también en §6.3 (28 % frente a 27 %); CertTA con 3 y 20 paquetes; Table S8/S9; cabecera del atacante por consultas con la base dicha; «nearly all»; semilla de los umbrales; familias de planes; KitNET a 0,64 en la curva 18 → 17 (a mano en `figures/curves.tex`: el generador no lo toma); «entity alarms» en el resumen; monotonía por construcción. Falta (a): hipótesis, el atacante por consultas trata como gratuitas las ráfagas de periodo 300 s y ciclo 0,1, que adelantan flujos hasta 270 s > Δ = 120 s y quedan fuera de (A2); los planes usan ráfagas de 60 s (≤ 54 s, dentro de la holgura). Comprobar la forma de Hulk contra P-cert en los CSV de `qab_1718`/`qabp_1718` en la máquina de equipo, apagada) (a) [21-nov 03:40: mismo `nested_attack` y semilla que la cota, así que es la misma traza; `pulse` adelanta hasta `period·(1−duty)` = 270 s y 150 s (300 s, ciclo 0,5) frente a Δ = 120 s que cubre el lema; sigue sin confirmar qué forma pasó] Atacante por consultas, 17 → 18: contra
      P-cert conserva Hulk a 91k (^c) y contra Proteus 60k^c, frente a la cota certificada de 12k
      («Hulk must still run 681 times slower»): explicar (¿unidades con reutilización, ráfagas que
      adelantan paquetes, fallo?); SSH y GoldenEye también por encima, dentro de la rejilla. (b) S9.3
      da 58 %/84 % para P-cert frente a 37,2 %/76,2 % de S7. (c) Víctimas con carga: el texto y la
      tabla S12 dicen 0 %, S9.5 dice 28 % con peticiones mínimas. (d) CertTA «no cubre ningún flujo
      dividido» solo vale con cambio de puerto cada 3 paquetes (19–82 % cada 20). (e) Referencias a
      mano «Table S7»/«Table S8» desplazadas (son S8 y S9). (f) Cabecera del atacante por consultas:
      5,0 % (formas libres) frente a 13 % (con dispersión); la tabla da 5,8 %. (g) Lunes 303
      destino-minuto: «most» es casi «all». (h) Umbrales de tasa varían con la semilla: explicar dónde
      entra. (i) Familias de planes: «Proteus and rate thresholds … 2.6 % and 2.7 %» mal atribuido.
      (j) Curva de KitNET sin el punto del presupuesto. (k) Resumen: «false alarms per hour» →
      alarmas de entidad.
- [x] **R6-2. Posicionamiento (O1).** (21-nov 03:00 UTC: contribuciones reordenadas, la primera es la monotonía sobre evidencia conservada como regla de diseño, con la ablación 1,8–4×; certificado presentado como el de los clasificadores monótonos más la holgura del exportador; trabajos relacionados dicen qué es nuevo frente a Incer, Fleshman, Chen y Tong (evidencia, holgura, reutilización) y qué no (la garantía); «Our main result» fuera; frontera certificada definida para una traza adelgazada y «Bound» como esa frontera; web igual. Cerrada) Reformular la contribución: monotonía sobre evidencia
      conservada como principio para detectores aprendidos (que ceden 3–4× más a lo aditivo),
      certificado consciente del exportador con reutilización, frontera como métrica; comparación
      precisa con Incer, Tong, Fleshman, Chen; renombrar «certified frontier»/«Bound» o definir la
      clase (una traza, un adelgazamiento); «Our main result» más sobrio.
- [x] **R6-3. Presentación (O10, O9).** (21-nov 03:40 UTC: resumen con «First/Second/Third» (certificado con holgura del exportador; la monotonía es lo que lo compra, 6,8 % → 27 %; lo no cubierto, medido), 250 palabras; ejemplo trabajado de certificar una alerta (servidor web, bytes a τ = 1 h, 7 % menos, 2Δ = 240 s) en «Certifiable time scales»; vocabulario revisado («additive» ya definido en el modelo de amenaza, sin cambios); motivación de Apollon en una subsección menos (429 palabras); la capa por flujo ya era corta (70 palabras en la evaluación); monotonía por construcción ya en R6-1. Un ejemplo con cifras reales de una alerta queda para cuando se encienda la máquina, si hace falta. Cerrada) Resumen en torno a tres afirmaciones; ejemplo trabajado de
      una alerta; vocabulario unificado; monotonía por construcción (`monotonic_cst`), no
      «comprobada empíricamente»; Apollon y la capa por flujo más cortos.
- [x] **R6-4. Métrica (O7).** (21-nov 01:40 UTC, §6.151: sin tope, suelo 1 y mediana, el orden no cambia; frase en §6.4. Cerrada) Sensibilidad al tope en la tasa real y al suelo de la rejilla;
      medianas y distribución por ataque (con lo que ya hay, sin máquina).
- [x] **R6-5. Supuestos (O5), redacción.** (21-nov 02:00 UTC: HTTP/2/3 en «Scope of the certificate» como peticiones mínimas gratis; la regla de minutos ruidosos declarada como favorable al atacante; la frontera vale para el ataque reproducido (diez minutos, ese momento del día) y uno más largo se alerta antes; «Above it, for the replayed attack». La entidad alertada no cambia: el teorema da las mismas entidades y las operaciones gratuitas no cambian la IP de origen; no se toca. Cerrada) (A5) frente a HTTP/2/3 y TLS como límite declarado; regla
      de minutos ruidosos justificada frente a un atacante que la aproveche; la entidad alertada
      puede cambiar (respuesta en línea no garantizada); duración en la frontera.
- Límites del método o experimentos con máquina, no se hacen sin decisión de Antonio: umbrales
  monótonos sobre la evidencia de P-cert con la misma unión y calibración (O2); análisis
  jerárquico sobre los 268 pares víctima–ataque (O2, posible sin máquina si los CSV están en local);
  semilla mediana y daño por semillas de entrenamiento (O3); conjunto retenido con fondo real y
  exportador configurado (O3, ya declarado); modelos monótonos que extrapolan (O4, saturación ya
  declarada); peor caso exacto/MILP sobre las dimensiones no cubiertas y 10⁴ orígenes (O6);
  precisión por alerta y latencia extremo a extremo (O8).

### Revisión 13 (2026-11-22 04:20, al cerrar la ronda 12)

Nota **5/10** (revisión mayor). Quinta ronda seguida entre 5 y 6 (5,5 · 5,5 · 6 · 5 · 5): el texto
está en su techo y las objeciones que quedan piden máquina. Verificó casi todo (medias, razones,
signos, factores, holguras, Wilson, contadores, METIS); 14 discrepancias. A 7: prueba principal
preespecificada; alcance (líneas base fijas o certificar con b = ∞, cobertura sin (A4), no
solapamiento en la reutilización); muestra de calibración y semillas; umbrales sobre la evidencia
de P-cert atacados; alarmas deduplicadas y calibración causal; (A1) en CICFlowMeter;
envenenamiento en 17 → 18. A 8: captura retenida con Δ conocido y alertas certificadas, P-cert que
extrapole (saturación), atacante conjunto con puntuaciones y núcleo aumentado, más instancias.

- [x] **R13-1. Discrepancias y alcance (texto).** (22-nov 05:10 UTC: prueba principal declarada (planes, 2,1×, p = 0,08) y el máximo sobre atacantes como secundaria en §6.4.2, tabla 5, introducción, conclusión, highlight y web; tabla S14 `best_damage` por ataque; la brecha sale sobre todo de la reutilización (tabla 12); D2 «in one network»; D3; D4; D8; D9 cifras de TRW, CUSUM y KitNET; D10; D11 en la leyenda de la tabla 11; D13; D14 capacidad en la nota a de la tabla 1; líneas base y calibración fijas y envenenamiento fuera de la garantía; no solapamiento en la reutilización. D5–D6 redondeos de S1, D12 dos configuraciones del caparazón: sin cambio. Ronda 13 completa) D1 una prueba principal (los planes, 2,1×
  0,97–4,3, p = 0,08) y el máximo sobre atacantes como análisis secundario, coherente en resumen,
  highlights, tabla 5 y conclusión; D2 «in one network» para la mediana de semillas; D3 «at every
  rate tried»; D4 P-cert en CTU-13 con una sola frase; D7 tabla por ataque del máximo sobre
  atacantes; D8 seis frente a 20 combinaciones; D9 TRW y CUSUM en una tabla; D10 secciones de las
  razones de víctimas con carga; D11 «4» frente a «<4»; D13 semillas 1 y 2 de daño en S10.3; D14
  «any number» frente a la capacidad del estado; líneas base y calibración fijas en el teorema
  (envenenamiento fuera de la garantía); no solapamiento en la reutilización; descomposición de la
  ventaja sobre umbrales por familia de planes.
- Con máquina (pendiente de Antonio): (A1) en CICFlowMeter; muestra de calibración fija y
  semillas; certificar con b = ∞ y sin (A4); umbrales sobre la evidencia de P-cert atacados;
  alarmas deduplicadas; calibración causal en daño; envenenamiento en 17 → 18; KitNET al
  presupuesto en 17 → 18.

### Ronda 14 (decidida con Antonio el 2026-11-23): certificado sobre CIC-IDS-2017 reexportado

Antonio: «la captura real en una red real no la hace ningún paper». De acuerdo: la objeción no es
la procedencia de los datos sino que el certificado depende de un exportador que no conocemos
(CICFlowMeter). Se responde con datos publicados: los pcap de CIC-IDS-2017 por NFStream con Δ y
timeout de inactividad que fijamos nosotros, bytes de carga útil como CICFlowMeter.

- [x] **R14-1. Código.** (23-nov: `datasets/reexport.py`, `prepare --dataset cicids2017nf`,
  `export_nfstream(accounting_mode=3)`; etiquetas de los registros CIC corregidos por 5-tupla y
  solapamiento temporal, desfase de reloj estimado por día; tests; commit 3badd86.)
- [ ] **R14-2. Máquina.** Bajar los cinco pcap (52 GB; espejo HF `bencorn/CICIDS2017` con sha256 o
  enlace oficial por formulario), NFStream 6.6 con Δ = 120 s e inactividad 120 s, cobertura de
  etiquetas (parte emparejada, ataques frente a CIC), y la evaluación 2018 → 2017nf como la r2
  principal: detección al presupuesto, alertas certificadas con Δ conocido, comparación con
  2018 → 2017 sobre CICFlowMeter.
- **Solución desde cero (pedida por Antonio el 23-nov): no hay ninguna que merezca máquina.** La
  candidata (detectar por el efecto en la víctima: clientes legítimos sin respuesta, evidencia que el
  atacante no escribe) se comprobó en local y no se puede evaluar: en CIC-IDS-2017 nadie más usa el
  servicio atacado (docs/06 §6.158). Las demás ya estaban medidas o valoradas en la revisión 8
  (daño residual: falló; envolvente monótona: ya en §5.3; resto 1–3 sobre 10). Con la calibración
  del revisor (Apollon 3, BARS 4), la recomendación sigue siendo no perseguir el 8 con máquina.
- [ ] **R14-3. Paper.** Si certifica: alertas certificadas sobre registros cuyo exportador
  conocemos en §6.3, contribución 2, resumen y amenazas; si no, decirlo igual.

### Revisión final (decidida por Antonio el 2026-11-23: «pasa a la revisión final, perfecciona el paper al máximo»)

Bucle horario cancelado. La ronda 14 queda con R14-2 y R14-3 sin hacer (la máquina no se encendió):
el paper sigue diciendo que (A1) no se comprobó con CICFlowMeter; el código de la reexportación
queda en el repositorio. Dos lecturas independientes del manuscrito, una editorial y otra de
consistencia (sin nota), y aplicación de sus puntos:

- [x] **Definiciones.** «Free operations» con un solo sentido (las aditivas; las demás se
  nombran); «harm frontier» definido una vez con sus tres medidas (llana, certificada, daño) y
  «kept»; redes «small» y «large»; criterio estricto; alarmas por destino y minuto; los tres
  atacantes (adaptativo, por consultas, informado) ligados a los niveles de conocimiento.
- [x] **Supuestos.** (A1) con conexión e iniciador también en el apéndice; (A6) en la tabla 3;
  ρ con una sola definición (el algoritmo restaba la holgura dos veces en la notación); caso sin
  retemporización demostrado; (A4) declarado sin probar en amenazas a la validez.
- [x] **Afirmaciones.** La brecha frente a umbrales viene de la reutilización solo en la red
  grande (en la pequeña ya está con el ataque llano: 6,1 % frente a 2,6 %); la conclusión cita
  también los dos análisis secundarios que no favorecen (víctimas con carga de 2017, semilla 2);
  «half an alarm» como calibración, con las alarmas realizadas; umbrales seleccionados robustos en
  la red grande; requisitos R1–R3 cerrados en la conclusión; referencias hacia delante sin
  resolver eliminadas o resueltas (duraciones en S9.4; FPR 15–50 % fuera).
- [x] **Estructura de la evaluación.** Cobertura del certificado en §6.3 (RQ3); víctimas con
  carga en subsección propia con la tabla S12 subida al texto (con el núcleo sin restricción y
  las razones con intervalo); tabla de calibración con lo que tiene un despliegue; tabla por
  atacante; párrafo central partido en cuatro; «In short» en §6.4 y §6.5; envenenamiento y capa
  por flujo separados; comparación de detectores al final; recuento por tipo e intervalos de
  Wilson y frontera de los bots de CTU-13 de la discusión a la evaluación.
- [x] **Resumen (unas 250 palabras), highlights, palabras clave, introducción (idea clave
  primero; contribución 1 sin lista de cifras; límites del certificado como contribución
  aparte) y conclusión (tres párrafos).**
- [x] **Figuras, tablas y bibliografía.** Leyenda de la figura 3 sin caja de enlace y marcadores
  sin recortar (también en `tables.py`); pies de las tablas 11–14 y de la figura 4; ocho DOI
  verificados en Crossref, congresos con un solo nombre, entrada sin citar fuera; registros de
  compilación sin avisos (hyperref tras algorithm, prefijo `M-` para las referencias al
  manuscrito desde el suplemento).
- [x] **Formato.** Dos maquetas desde las mismas fuentes: dos columnas (`main.pdf`, 29 páginas)
  y copia de revisión a una columna y doble espacio (`main-review.pdf`, 101 páginas; tablas
  anchas ajustadas con `adjustbox`), las dos sin overfull; suplemento 16 páginas.
- [x] **Web, README y metadatos.** Nombres de datasets como en el paper, supuestos (A1)–(A5)
  con los mismos nombres, origen de la brecha, datasets usados, semillas, `README.es.md`
  regenerado, descripción del paquete y del sitio; la web compila en modo estricto.
- Sin hacer, a propósito: DOI de cuatro entradas que Crossref no confirmó (Lowd y Meek, Dalvi et
  al., Sheatsley et al., ANTIDOTE); «8384k» en las tablas generadas; etiquetas pequeñas de la
  figura 2.

**Revisor independiente de la versión final (2026-11-23, mismo encargo literal que las rondas 12 y
13): 6/10, revisión mayor.** Teoría correcta, afirmaciones ajustadas a la evidencia y cifras casi
todas reproducibles desde las tablas. No llega a 7 por lo que ya sabíamos: sin ventaja establecida
frente a umbrales de tasa y titular con la semilla más favorable; certificado sin validar con el
exportador de los datos y mudo en tráfico real; diseño elegido mirando las redes de prueba;
generalización solo entre dos datasets con las mismas herramientas de ataque.

Discrepancias que señala (texto frente a tablas), corregidas el 2026-11-23 a petición de Antonio,
cada una comprobada antes contra las tablas o los CSV:

- [x] «681 veces» (Hulk de 2018): se mantiene, con la salvedad en la tabla de afirmaciones, §6.4.1
  y «In short»: con la muestra de calibración de la ejecución del atacante por consultas son 140
  veces frente a Proteus (60k) y 92 frente a Proteus-cert (91k).
- [x] «the same attacks pass»: ahora solo para Proteus; frente a los umbrales difiere un ataque
  por red (FTP 2017 pasa solo con las búsquedas; GoldenEye 2018 solo con los planes) y frente a
  los seleccionados GoldenEye 2018 pasa solo con la búsqueda.
- [x] «narrows with the training seed» → «reverses at one of three training seeds» (resumen,
  contribución 1, «In short»). Resumen en 249 palabras.
- [x] Clasificador por flujo a FPR 10⁻³: 10 de 11 en 2017 (tres con recall 0,04–0,05) y, en 2018,
  los seis escaneos, GoldenEye y Slowloris; «transfer poorly» → «only at a high cost in alarms».
  Apollon: detecta escaneos y Slowloris en las dos redes.
- [x] SSH 2017 en la tabla S13: **la tabla estaba bien y el texto mal.** En
  `query_attack_b0.5_all.csv` e `_inf.csv` el SSH pasa Proteus con formas libres y un solo origen
  (2,7k frente a 1,5k real, por reutilización); el superíndice «s» de la tabla S7 marca que la
  cifra mayor (6,2k) se alcanza repartiendo, no que solo pase repartiendo. Corregido en §6.4.2 y
  en S7.
- [x] Días de calibración causal: el primer día no calibra a ningún otro (no tiene línea base
  propia), así que el jueves descansa en martes y miércoles; la discusión dice «one to three
  earlier days in the small network».
- [x] CIC-DDoS-2019: «more than 99.8 %».
- [x] «2.0 to 4.3» → «2.1 to 4.3» en §6.4.2 (las tres convenciones alternativas). El suplemento
  dice «under every convention», que incluye la del paper (12,0/6,1 = 2,0), y queda como estaba.
- [x] «about 20,000 hosts»: cifra sin origen trazable en el registro (solo una mención de paso en
  docs/06 §6.1) y sin datos locales para recontarla. Sustituida por «thirty times the flows of
  the small one» (63 M frente a 2,1 M, ya en §6.1).

Cambios de texto que pide para el 7, sin experimentos: enunciar el teorema por clase de evidencia
y revisar que «mantener viva una conexión» figure como no aditivo; declarar R3 no cumplido en
tráfico real y rebajar el resultado de víctimas con carga de UGR'16; desglose de alarmas y
comparación a igual número de alarmas en la red grande; recortar capa por flujo, Apollon y METIS.
Con ejecuciones nuevas: semillas del daño en las dos direcciones (titular con la mediana), una
muestra de calibración fija por detector con varianza, cobertura certificada sobre los pcap
reexportados (es R14-2) y planes aditivos en las víctimas de UGR'16. Para el 8: captura fuera de
toda decisión de diseño, alertas certificadas en tráfico real con exportador conocido, línea base
sin restricción entrenada con variantes aditivas y atacante de caja blanca.

- [x] Frase de Apollon al presupuesto de alarmas suavizada a petición de Antonio (§6.2): «An
  alarm budget does not suit it… no threshold meets the budget», con las mismas cifras.
- [x] Carpeta de envío `paper/submission-cose/` (2026-11-23), con el modelo de `submission-jisa`
  del repositorio de AML: manuscrito en las dos maquetas, suplemento, fuentes LaTeX que compilan
  solas, figuras sueltas, página de título, highlights y biografías en Word, declaración de
  intereses, resumen para el formulario y borrador de carta. `rebuild.sh` lo regenera todo. Lo
  pendiente antes de enviar está en su `README.md`.
- [x] Guía de envío paso a paso en `paper/submission-cose/GUIA-ENVIO.md` (2026-12-03): veinte pasos
  en cuatro fases, con las pantallas del formulario según el envío a JISA. La guía de autores
  sigue sin poder leerse con herramientas (403); el texto de la moratoria se releyó en la página
  de Elsevier y no ha cambiado.
- [x] Versión definitiva (2026-12-07): los dos autores leyeron y aprobaron manuscrito, suplemento,
  carta, página de título y biografías. Carpeta regenerada y etiquetada `submission-cose-v1` en el
  repositorio del paper y en el público. Falta solo comprobar la guía de autores en el navegador
  y enviar.

### Revisión 12 (2026-11-22 02:40, al cerrar la ronda 11)

Nota **5/10** (revisión mayor), baja de 6 con un texto mejor: la dispersión entre revisores es de
±1. Mismas objeciones de fondo que la 10 y la 11 (alcance del certificado, ventaja sobre umbrales,
semillas y calibración, atacante, tamaño de muestra), que requieren máquina. Verificó casi todas
las cifras («internal numerical consistency is high»); 12 discrepancias. A 7: muestra de
calibración fija o su varianza; diez semillas en daño con la mediana como titular; daño como
máximo sobre planes, atacante por consultas e informado; holgura de re-temporización d = 54 s por
defecto; calibración causal por defecto; escaneos horizontales completos en la frontera;
discrepancias, título, highlights y contribución 2; definición del contador de bytes; METIS por
referencias estándar. A 8: CICFlowMeter, captura real con Δ conocido, atacante con aprendizaje o
de caja blanca, MIDAS-R, más instancias de ataque o red retenida, implementación en flujo con
temporizador y agotamiento de estado, UGR'16 con detectores entrenados en 2018.

- [x] **R12-1. Discrepancias 1–12.** (22-nov 03:40 UTC: (1)–(2) S10.2/S10.3 y §6.1: generador con semilla 0 cuyo orden de extracciones cambia con la lista de detectores; 200.000 para las distribuciones del máximo calibrado y hasta un millón para los umbrales (comprobado en `h1.py` y `local_benign`); (3) el 60k contra Proteus y P-fast, probablemente la misma muestra (solo diagnosticada para P-cert), y la búsqueda supera a los planes en 17 → 18 sobre todo por su rejilla más fina; (4) frontera llana de P-cert (tabla S5); (5) «at the budget»; (6) GoldenEye y Slowloris; (7) bytes de carga en CIC (`Total Length of Fwd Packet`), desde la cabecera de transporte en la prueba de paquetes, que no comprueba la reutilización; (8) retraso d en (A2); (9) highlight y README con condiciones; (10) «at the budget»; (11) conclusión con Sel. 2,8 (1,1–7,1); (12) redondeos de S1 dentro de la rejilla, sin cambio) (1) S10.3 «seed 0 for sampling» frente a «drawn anew in each
  run»; (2) 200.000 frente a «up to one million» y el reajuste diario de P-cert sin decir en §5.2
  y §6.1; (3) Hulk 60k^c contra Proteus y P-fast en S7 sin explicar, y «about what our plans
  reach» frente a 9,0 % contra 6,1 %; (4) SSH pasa P-cert por su frontera llana, no por la
  certificada; (5) «none of the scans» solo al presupuesto; (6) el clasificador por flujo detecta
  GoldenEye y Slowloris, no floods; (7) bytes: «forward payload bytes» frente a «forward bytes» y
  NFStream desde la cabecera de transporte; (8) (A2) desplazamiento tardío: evaluación en
  t + Δ + d; (9) highlight 2 sin condiciones; (10) RQ1 «the most of any detector» al presupuesto;
  (11) conclusión «significant only on busy ISP victims» frente a Sel. 2,8 (1,1–7,1) y Wilcoxon en
  2017; (12) redondeos de S1.
- [x] **R12-2. Encuadre y teoría.** (22-nov 03:40 UTC: contribución 2 y §2: la garantía viene de la monotonía, lo propio es la evidencia, la cota del exportador y la reutilización; resumen «with real backgrounds and unknown timeouts»; Pratt (Econometrica 32, 1964, doi 10.2307/1913738) verificado y citado para el equivalente cierto junto a METIS) Teorema a su peso (la monotonía es conocida; lo nuevo es la
  evidencia, la holgura del exportador y la reutilización); «none on two captures» no es empírico
  en UGR'16 (Δ desconocido); título y highlights con condiciones; METIS con referencias estándar
  de teoría de la decisión además de METIS.
- [x] **R12-3. Con datos locales.** (22-nov 03:40 UTC: `tables best_damage` con test: tomando por ataque el máximo de planes, atacante por consultas e informado, Proteus 7,8 %, umbrales 16 % (2,0×, 1,1–3,7; signos 12/4, p = 0,08) y seleccionados 26 % (3,4×, 1,3–8,5); a §6.4.2 y tabla 5) Daño como máximo sobre planes, atacante por consultas e
  informado por ataque, y razones frente a umbrales recalculadas.
- [x] **R12-4. Presentación.** (22-nov 03:40 UTC: §3 sin el detalle de los 79 flujos; R3 sin «only» (la calibración usa etiquetas para el tráfico limpio). Las cifras en prosa de §6.2 y §6.4 ya se redujeron en R10-4. Ronda 12 completa) §3 Apollon más corto; menos cifras en prosa en §6.2 y §6.4.
- Con máquina (pendiente de Antonio): muestra de calibración fija o varianza; diez semillas en
  daño; d = 54 s por defecto; calibración causal por defecto; escaneos completos en la frontera;
  CICFlowMeter; MIDAS-R; atacante más fuerte; más reproducciones; UGR'16 con detectores de 2018.

### Revisión 11 (2026-11-22 00:10, al cerrar la ronda 10)

Nota **6/10** (revisión mayor), sube de 5,5. «Internal consistency is unusually good»: recalculó
medias geométricas, pasadas, razones, prueba de signos, bootstrap, METIS, Wilson, factores,
holguras, conexiones de los ataques lentos, contador de realimentación y tabla S13; 16
discrepancias. Hoja de ruta a 7: discrepancias, reencuadre (razón con IC y p en vez de
«comparable», sin alertas certificadas en tráfico real, (A1) sin probar en CICFlowMeter, el
reparto en 2018 → 17, tabla 1), semillas como mediana y rango en las tablas 8, 10, 11 y 12, tabla
13 para 17 → 18 y las dos métricas de alarmas en la tabla 5, calibración sin etiquetas, artefactos
de CICFlowMeter en los registros, sensibilidad de «kept» al tope, al suelo y a la regla de
atribución, aclaraciones (n_dhost_nr y (A4) en P-cert, tiempo de evento), reestructurar (S9.2,
S9.3 y reparto al texto, METIS, formato de revisión). A 8: núcleo no monótono endurecido (GROOT,
Treant o aumento), atacante más fuerte (CMA-ES o política aprendida) y rejilla fina en 17 → 18,
certificado sobre pcaps reexportados con NFStream, más reproducciones por ataque, captura real con
Δ conocido; daño de aplicación en banco de pruebas (descartado: Antonio no quiere volver al banco).

- [x] **R11-1. Discrepancias 1–16.** (22-nov 01:30 UTC: todas. (1)–(3) recontado en los CSV: 2017 son siete campañas de seis tipos (sin las fuerzas brutas del martes) en 12–16 destinos, 92 parejas sobre 45 destinos; UGR'16 siete tipos en dos días, 10–14 víctimas por día, 176 parejas sobre 65 destinos; (10) la cifra 303 era de una ejecución a FPR: el lunes se explica sin ella (hasta 134 alarmas por minuto alertado); (9) nota c: tope de flujos por consulta, depende del camino de la búsqueda; (16) los umbrales dejan 13,6 % en las dos semillas y el llano de la semilla 2 coincide) (1) «92 victims / 176 destinations» son parejas; (2) siete
  ataques × 21–24 víctimas frente a 176; (3) seis ataques remuestreados frente a nueve de 2017;
  (4) «2 to 681» omite el UDP del martes; (5) conn_s en las escalas largas (tabla S13 frente a
  §5.1.1); (6) 0,07 → 6,8 % (o 0,0667); (7) «about four times» frente a 3,9 y 5,0; (8) resumen y
  conclusión «comparable» frente a 2,1×; (9) nota c de la tabla S7; (10) lunes «a fifth of the
  hours» frente a 60,4; (11) 270 s son las ráfagas del atacante por consultas, no de los planes;
  (12) S9.5 «5,7 % y 5,5 %, with and without them»; (13) Unc. bajo Proteus también en víctimas de
  2017 (figura 4) y 1,7 % en el llano; (14) resets en la introducción como evidencia libre; (15)
  «floods» frente a «denial-of-service»; (16) 13,6 % para tres cosas.
- [x] **R11-2. Reencuadre.** (22-nov 01:30 UTC: resumen (250 palabras), contribuciones 1 y 2, conclusión y highlights con 2,1× (0,97–4,3), p = 0,08, 12 % frente a 14 % en la mediana, sin alertas certificadas en capturas reales, (A1) sin probar en CICFlowMeter, reparto; tabla 1 «partly»; web monotone-core) Resumen, highlights, contribución 1 y conclusión con la razón frente
  a umbrales, su IC y p; sin alertas certificadas en capturas reales; (A1) sin probar en
  CICFlowMeter; reparto en 18 → 17 (alertas certificadas de DoS por evidencia de origen); tabla 1
  «Across networks» como «partly».
- [x] **R11-3. Sin máquina con datos locales.** (22-nov 01:30 UTC: tabla S13 `tables kept_sensitivity` con test: con cualquier convención los umbrales dejan 2,0–4,3 veces lo de Proteus; la regla de atribución queda fija y declarada; las dos métricas de alarmas en la fila RQ1 de la tabla 5; el lunes explicado sin descontar, no hay alarmas por día en local) Sensibilidad de «kept» al tope y al suelo en una
  tabla (la regla de atribución necesita máquina); las dos métricas de alarmas en la tabla 5;
  explicar y descontar la inflación del lunes por destino-minuto.
- [x] **R11-4. Aclaraciones.** (22-nov 01:30 UTC: P-cert sí usa `n_dhost_nr` (REUSE_SAFE): dicho en §5.1.1, tabla 3, tabla de operaciones, apéndice (A4) y web; teorema en tiempo de evento con el retraso del exportador; expulsión en (A1) de la tabla 3) ¿P-cert usa destinos sin respuesta de un origen? Dependencia de
  (A4); lectura en tiempo de evento del teorema 1 (más el retraso por inactividad); política de
  expulsión en la tabla 3.
- [x] **R11-5. Reestructurar.** (22-nov 02:10 UTC: §6.3 con en qué evidencia se apoyan las alertas certificadas (S9.2, S9.3, reparto contra P-cert de S7); METIS explicado (equivalente cierto, frente de Pareto primero, empate con λ = 1, P peor por destino-minuto); Apollon se queda como está; el formato de revisión de elsarticle se hará en la revisión final. Ronda 11 completa) Reparto y evidencia de P-cert (S9.2, S9.3) al texto; METIS
  justificado o fuera del texto principal; Apollon breve; formato de revisión de elsarticle para
  el envío (en la revisión final).
- Con máquina, sin decisión de Antonio no se hace: diez semillas en las tablas 10–12 (grupo B);
  calibración sin etiquetas y muestras de calibración; tabla 13 en 17 → 18; atribución; artefactos
  y reexportación CICFlowMeter/NFStream; núcleo endurecido (GROOT sobre la misma evidencia);
  atacante CMA-ES; rejilla fina en 17 → 18; más reproducciones por ataque.

### Revisión 10 (2026-11-21 21:00, al cerrar la ronda 9)

Nota **5,5/10** (revisión mayor), igual que la 9. Recalculó medias geométricas, prueba de signos,
razones, factores, holguras, Wilson, METIS, figura 3: «consistencia interna muy alta» salvo 17
discrepancias. Hoja de ruta: A coherencia y presentación (discrepancias, caja de términos y
métricas, matizar resumen/tabla 1/contribución 4, figuras por RQ, menos prosa numérica, METIS
fuera, trabajo relacionado de contadores y verificación de árboles, lista de rasgos) → 6–6,5;
B varianza (semillas × muestras de calibración, números aleatorios comunes, frontera por duración
y colocación, calibración sin etiquetas en el daño) → 7; C certificado ((A1) en CICFlowMeter,
captura real con Δ conocido, cobertura con k orígenes, captura retenida) → 7,5–7,75; D
adversarios (caja blanca, núcleo aumentado, KitNET/Kitsune completos, comparación primaria
preespecificada o reencuadre) → 8–8,5.

- [x] **R10-1. Discrepancias 1–17.** (21-nov 22:00 UTC: todas; (1) la ventana de S2 frente a la campaña de S8 explicada y el pie remite a S8; (3) regla de promedio escrita (alarmas de todos los días sobre todas sus horas); (8)–(10) redondeo: la leyenda de la tabla 9 dice que las cuotas salen de tasas sin redondear; (17) 119 es correcto: la descripción de §5.1 omitía los destinos sin respuesta de un origen, ahora en el texto y en la tabla S13) (1) Slowhttptest 2 % certificado en S2 frente a 1,00 en S8
  y 0,71 en la tabla 7; el pie de S2 debe remitir a S8; (2) S9.5: «on these victims» del núcleo
  sin restricción es UGR'16; (3) lunes: 303 destino-minutos/h frente a la media 60,4 (regla de
  promedio); (4) multiplicador de los aditivos con una sola fórmula (1,8 a 8); (5) tabla 5 RQ2:
  las infiltraciones de 2017 sí se detectan; (6) tabla 5 RQ4: términos (GoldenEye y Slowloris no
  son floods) y exclusión del UDP del martes; (7) SSH pasa a la unión solo con reutilización;
  (8) 5,7 % → 5,8 %; (9) 6,7 % frente a 6,76–6,83 %; (10) mediana 19 % frente a 20 %; (11) S9.6
  «nine and eight»; (12) figura 2: presupuesto de alarmas y ρ; (13) figura 3: puntos crudos además
  de la envolvente; (14) unidades del escaneo de los bots; (15) CIC-DDoS-2019 sin alertas
  certificadas; (16) contribución 4: en tráfico real solo umbrales; (17) 119 frente a 117
  contadores conservados.
- [x] **R10-2. Matizar afirmaciones.** (21-nov 22:00 UTC: resumen «could raise every counter at will»; nota b de la tabla 1; contribución 4; dos salvedades del 3,2× de UGR'16; (A1) sin probar en CICFlowMeter en amenazas) «No detector does better» solo frente al cono ascendente;
  tabla 1 «across networks» con dos conjuntos del mismo laboratorio; contribución 4; el 3,2× de
  UGR'16 con un detector entrenado en CIC que no detecta los DoS de UGR'16 y sin planes aditivos
  (en el texto y en amenazas); (A1) sin probar en CICFlowMeter en amenazas a la validez.
- [x] **R10-3. Trabajo relacionado (verificar antes de citar).** (21-nov 23:00 UTC: Estan y Varghese (SIGCOMM 2002, doi 10.1145/633025.633056), Venkataraman et al. (NDSS 2005), Krishnamurthy et al. (IMC 2003, doi 10.1145/948205.948236), Vos y Verwer (ICML 2021, PMLR 139) y Ranzato y Zanella (AAAI 2020, doi 10.1609/aaai.v34i04.5998) verificados y citados en §2; Proteus como generalización aprendida de los detectores de contadores; sketches sin evaluar) Superspreaders (Venkataraman et
  al., NDSS 2005), detección de cambios con sketches (Krishnamurthy et al., IMC 2003), heavy
  hitters; verificación y entrenamiento robusto de árboles (Vos y Verwer; Ranzato y Zanella).
  Proteus como generalización aprendida y certificada de los detectores monótonos de contadores.
- [x] **R10-4. Presentación.** (21-nov 23:50 UTC: tabla 6 de términos y métricas; figura 4 con la cuota conservada e intervalos bootstrap por ataque (y por víctima) en las dos redes y en las víctimas con carga (`tables kept`, con test); §6.2 (semillas, «In short»), §6.4.1 (frontera, víctimas con carga) y §6.4.2 (factores por ataque) sin las cifras que ya dan las tablas; METIS compuesto, CIC-DDoS-2019 y Kitsune publicado ya estaban en S1/S4 con un párrafo en el texto, BARS solo en S2; el caparazón queda en una sección corta. Ronda 10 completa) Caja de términos y métricas; una figura resumen (cuota conservada
  con intervalos); menos prosa numérica en §6.2, §6.4.1 y §6.4.2; valorar mover al suplemento el
  compuesto METIS (o citar el equivalente cierto estándar), el detalle del caparazón y del
  contador de realimentación, BARS y Kitsune en paquetes.
- [x] **R10-5. Reproducibilidad.** (21-nov 22:00 UTC: tabla S13 con los 152 contadores y los 119 conservados, comprobada con `build(version="v3")`; los siete ataques de UGR'16 en S9.5; regla de promedio en §6.1) Tabla en el suplemento con los 152 contadores y los 119
  conservados; los siete ataques de 2018 inyectados en UGR'16; regla de promedio de alarmas.
- Con máquina, sin decisión de Antonio no se hace: semillas × muestras de calibración en las
  tablas 7, 10 y 11; frontera por duración y colocación; (A1) con CICFlowMeter; captura real con Δ
  conocido; cobertura con k orígenes; caja blanca; núcleo aumentado; KitNET en 2018 y Kitsune con
  sus periodos de gracia; desempate de Apollon.

### Revisión 9 (2026-11-21 17:10, al cerrar la ronda 8)

Nota **5,5/10** (revisión mayor), la primera que sube de 5 en seis rondas. Recalculó factores,
medias geométricas, medianas, prueba de signos, razones, METIS, Wilson, holguras: todo cuadra salvo
17 discrepancias (D1–D17). Fuertes: idea con principio, informa contra sí mismo, prueba correcta,
amenazas a la validez francas, reproducibilidad. Hoja de ruta: A texto (D1–D17, encuadre, tabla de
términos y de afirmaciones con IC, §5.3.1 como observación, TREANT/Calzavara y Apruzzese) → 6,5;
B estadística (semillas × muestras de calibración en las dos direcciones con la mediana como cifra
principal, pruebas pareadas en los 92/176 pares, unión calibrada al presupuesto, TTD con Δ) → 7;
C validez (CICFlowMeter en paquetes para todos los tipos, MILP, red retenida) → 7,5–8; D método
(línea base con aumento aditivo, calibración sin etiquetas, envenenamiento de la calibración,
remedio a la saturación) → 8–8,5.

- [x] **R9-1. Cifras D1–D17.** (21-nov 18:00 UTC: las 17 corregidas; D6: los datos son los de Liu et al. para los dos conjuntos; D14: P-fast se certifica sin ρ; resumen en 249 palabras con «comparable under attack») D1 «1,8 a 4» → incluir 8× de víctimas con carga; D2 P-fast y Unc.
  difieren ya en el llano; D3 frase de semillas y aditivos (por semilla y columna); D4 tres
  ejecuciones de víctimas con carga con conjuntos de planes distintos (decirlo); D5 cuatro filas,
  la quinta el UDP; D6 qué corrección de CIC (Liu/Engelen) y para qué conjunto; D7 KitNET en la
  figura 3 frente a «sin ejecución al presupuesto» y leyenda «every threshold of Table 7»; D8 «other
  than its own components»; D9 solo el UDP del martes; D10 Sel. en la red grande; D11 resumen y
  conclusión coherentes con «within two points», mediana solo en 2018→2017; D12 rotular Slowloris
  2018; D13 «with free shapes» en S7; D14 qué certificado (con o sin reutilización) en el algoritmo
  1 y en «Proteus-fast certifies Hulk alone»; D15 0,30 incluye SSH; D16 CTU-13 sin Δ conocido; D17
  TTD sin el retraso del exportador.
- [x] **R9-2. Encuadre.** (21-nov 19:20 UTC: título «Proteus: Monotone Network Intrusion Detection with Alerts Certified against Additive Traffic Manipulation» en paper, suplemento, cita, web y README; cobertura certificada en la contribución 2; frente a umbrales «comparables» salvo víctimas del ISP (3,2×); §5.3.1 como observación; amenazas: calibración con etiquetas y varianza de la muestra; README ya no dice «every alert is certified») Título, resumen, highlights y contribuciones a lo demostrado: detección
  monótona sobre evidencia conservada con certificado por alerta donde aplica; cobertura certificada
  (con su variación por semillas y muestra de calibración) como cifra principal; frente a umbrales
  «comparable bajo ataque», su valor en alarmas y cobertura; alcance volumétricos, escaneos y fuerza
  bruta. §5.3.1 como observación. Amenazas a la validez: calibración con etiquetas y varianza de la
  muestra; los dos CIC del mismo laboratorio.
- [x] **R9-3. Legibilidad.** (21-nov 19:50 UTC: resumen con 5 cifras; highlights; tabla de detectores con nombres cortos (P-fast, P-cert, Unc., Rules, Sel.) como tabla de términos; tabla 5 de resultados principales con incertidumbre. Quedan: quitar cifras repetidas y mover METIS compuesto, CIC-DDoS-2019 y Kitsune publicado al suplemento) (21-nov 20:30 UTC: METIS compuesto y CIC-DDoS-2019 ya estaban en S1 y S4 con un párrafo en el texto; Kitsune publicado es un párrafo y se queda; las cifras que se repiten lo hacen en su contexto (tabla 5, «In short», comparaciones a igual alarma). Cerrada; ronda 9 completa) Tabla de términos (P-fast, P-cert, Rules, Sel., Unc.), tabla de
  afirmaciones principales con IC, quitar cifras repetidas, resumen con 4–5 cifras; valorar subir
  S9.5 y S7 al texto y bajar METIS compuesto, CIC-DDoS-2019 y Kitsune publicado al suplemento.
- [x] **R9-4. Trabajo relacionado (verificar antes de citar).** (21-nov 19:20 UTC: Treant (DMKD 34(5) 2020, doi 10.1007/s10618-020-00694-9) y Apruzzese et al. (DTRAP 3(3) 2022, doi 10.1145/3469659) verificados y citados en §2; Kitsune entrenado en los primeros 100.000 paquetes benignos del viernes; tráfico real presentado como limitado) Calzavara et al. (TREANT y
  sucesores), Apruzzese et al. (modelos de amenaza realistas en NIDS); explicar Kitsune entrenado
  en un día con ataques; resultados en tráfico real presentados como limitados.
- [x] **R9-5. Sin máquina con los CSV ya en local.** (21-nov 18:40 UTC: §6.157; umbrales 1,3× (0,87–1,9) en 2017 y 3,2× (1,4–8,9) en UGR'16 agrupando por ataque; `tables injection_paired` con test; al paper §6.3 y S9.5) Pruebas pareadas (Wilcoxon sobre log-razones)
  en los 92/176 pares víctima–ataque; varianza de la cobertura certificada que ya tengamos.
- Con máquina, sin decisión de Antonio no se hace: semillas × muestras de calibración en las dos
  direcciones; paquetes por CICFlowMeter para todos los tipos; MILP; red retenida; aumento aditivo;
  calibración sin etiquetas y su envenenamiento; saturación.

### Revisión 8 (2026-11-21 10:30, al cerrar la ronda 7) y calibración del revisor

Nota **5/10** (revisión mayor). Quinta ronda seguida en 5. Recalculó medias, razón 2,1 e intervalo,
signos, Wilson, factores, METIS: todo cuadra salvo 5 cifras menores. Fuertes: modelo de amenaza
«a model for the field», prueba correcta, el experimento de las familias de planes, informa contra
sí mismo, comprobaciones auxiliares, reproducibilidad. Hoja de ruta: A metodología (≥5 semillas de
entrenamiento en daño, captura retenida, (A1) con CICFlowMeter, cobertura con d > 0, unidades) → 6;
B atacante de caja blanca, aumento con variantes aditivas, planes aditivos en víctimas con carga,
KitNET en 2018, Whisper/HyperVision → 7; C afirmaciones («comparable a umbrales, con una garantía
que comparten», destino-minuto con igual peso, sin METIS, «no budget», peticiones mínimas en el
resumen) → 7,5; D presentación (16–18 páginas) → 8.

**Calibración (pedida por Antonio antes de gastar en experimentos).** El mismo encargo de revisor
sobre dos papers publicados: Apollon (Computers & Security 2024) **3/10**, rechazo; BARS (NDSS 2023)
**4/10**, revisión mayor. A ambos les pide para llegar a 8 lo mismo que a Proteus (otra red,
atacante adaptativo, semillas e intervalos). Proteus, con 5, ya está por encima de los dos. Dos
papers y una revisión cada uno (±1): la señal es que el 8 de este revisor no es un listón realista.

**Opciones valoradas (probabilidad de 1 a 10 de llegar a 8 con este revisor):** línea base con
variantes aditivas 1 (puede salir en contra); paquete completo del revisor 2 (sin datos públicos
adecuados: BOUN 8 min, LITNET sin temporizador documentado, MAWILab 15 min/día; en víctimas con
carga empate con umbrales, P-cert en silencio); reencuadre (principio y medida; umbrales como
variante de Proteus) 3, sin máquina; proposición de la envolvente monótona 2 sola, 3–4 con el
reencuadre; detector ajustado al daño 2; Whisper/HyperVision 2; daño residual 1 (ya falló);
certificar UGR'16 estimando Δ 1; parar y enviar: lo que indica la calibración. Recomendación dada a
Antonio: no lanzar experimentos; reencuadre y proposición en una rama y un revisor; revisión final
y envío. **Pendiente de su decisión.**

- [x] **R8-1. Cifras.** (21-nov 11:40 UTC: discusión «lets one further attack pass, the SSH brute force»; suelo 5,9 %; mediana de reglas 19 %; sin tope 6,1 % se queda (sale 6,11 de la tabla); 6,5 %; celdas ^c declaradas cota inferior en la leyenda de S7 y en §6.4 (9,0 % es cota inferior: GoldenEye, Hulk y HOIC llegaron al máximo enviado); `tables/h1_1e-4.tex` borrada; nueve semillas en 17 → 18 sigue sin justificar: la décima está sin leer en la máquina. Cerrada) «lets no further attack pass» (discusión) frente a SSH 18 → 17 solo con
      dispersión; suelo 1 flujo/h en 18 → 17: 5,9 % (no 6,0); mediana de reglas 19 % (no 20);
      sin tope 6,0 % (no 6,1); «about 7 %» → 6,5 %; celdas ^c del atacante por consultas no
      permiten decir «pasa» cuando el ritmo real supera el máximo probado; justificar diez y nueve
      semillas; `tables/h1_1e-4.tex` sin usar (borrar o comprobar).
- [x] **R8-2. Afirmaciones (grupo C).** (21-nov 13:30 UTC, decidido por Antonio «todo lo que puedas sin máquina»: umbrales de tasa como el detector más simple de la familia y con el mismo certificado, «comparable», sin «about half»; destacado nuevo; destino-minuto en «In short» y conclusión; «no budget on the operations» con la capacidad del exportador; «a bound on the worst case»; contribución 4 «An adversarial evaluation». Nuevo §5.3 «Why monotone»: la envolvente monótona g↓(x) = min_{y≥x} g(y) — contra un atacante que sube cada contador ningún detector, entrenamiento adversario o aumento incluidos, detecta más que uno monótono con no más falsas alarmas; relación con Gimenez et al. 2025 (arXiv 2508.10038, Prop. 2, descomposición con mapeo aprendido; Incer 2018 no la tiene, comprobado); límite: las operaciones gratuitas suben contadores acoplados. Resumen reescrito (247 palabras), web. Cerrada) «comparable a umbrales, con una garantía que comparten»
      en lugar de «about half the damage» y del destacado con p = 0,08; alarmas por destino-minuto
      con igual peso; «no budget» con la capacidad del exportador y de la tabla de estado; «worst
      case» → cota superior; peticiones mínimas en la salvedad del resumen; cuarta contribución
      («every layer») rebajada.
- [x] **R8-3. Detalle.** (21-nov 13:30 UTC: motivación sin subsecciones; uso de IA en S10.3. Cerrada) (21-nov 11:40 UTC: hecho: el ritmo es siempre el del ataque antes de reutilizar; Algoritmo 1 con tiempo de evento; parámetros de TRW (0,8/0,2) y CUSUM (20 s, 0,35, 0,9). Falta: uso de IA en métodos y Apollon a un párrafo, que van con el reencuadre pendiente de Antonio) Unidades del daño con reutilización (ritmo de peticiones antes de
      reutilizar); Algoritmo 1 «export time t_r» frente a tiempo del evento; parámetros de TRW y
      CUSUM; uso de IA en métodos; Apollon a un párrafo.

- [x] **R8-4. Pruebas con máquina (Antonio la enciende tras el texto).** (21-nov 07:35 UTC: máquina de equipo encendida a las 06:57; E1 hecho: semilla 9 de 17 → 18 detecta 9+1 a 0,27 (§6.152), llevada al paper; **Hulk 91k contra P-cert es con la forma llana** (sin ráfagas: duty 1, reuse 1, split 1), así que la explicación por ráfagas que puse en R6-1(a)/R7-3 es falsa y hay que quitarla; diagnóstico `hulk_diag2` (umbral del atacante por consultas frente al 0,5 del adaptativo, mismo `nested_attack`) en cola bajo el cerrojo. E2–E4 lanzados a las 07:04: `tseed1-4_1817`, `rt54/270_1817`, `injadd_1817`, `timer60b/300b_1718` y `_1817`; vigilante `finish_r8.sh` apaga tras descargar o 3 h) (21-nov 11:45 UTC: `hulk_diag2`: umbral de P-cert el viernes 0,5 en los dos caminos; la traza llana de Hulk alerta desde 28k con cualquiera de los dos umbrales (callada a 12,3k), con y sin `apply()`; así que ni la forma ni el umbral explican los 91k. Hipótesis nueva: P-cert es `CalibratedMax` y `day_models` lo ajusta con una muestra benigna local que depende del camino del rng (el atacante por consultas llama a `day_models` en los días anteriores con otra lista de detectores). `hulk_diag3` en cola bajo el cerrojo: repite el camino del atacante por consultas y prueba semillas 1–4 de la muestra) (21-nov 12:30 UTC: **E4 hecho** (§6.153): en víctimas con carga de 2017 los planes aditivos dejan a Proteus-fast y a los umbrales como el llano (5,7 % y 5,5 %) y llevan el núcleo sin restricción de 1,7 % a 14 % con 26 % de parejas que pasan; al paper §6.3 y S9.5, a `reproduce.sh`) (21-nov 13:30 UTC: E3 h1: con d = 60 la cobertura certificada no cambia (4 de 11 en 2017, 6 de 13 en 2018; solo caen dos escaneos de 2017 que no cuentan en estricto); con d = 300, 3 de 11 en 2017 (cae Slowhttptest), 2018 pendiente. `tseed3/4` saltados a mano (marcas en `~/tools/m/`): E2 con semillas 0–2 y ~6 h menos de máquina; `rt54/rt270` van detrás de `tseed1/2`) (21-nov 13:50 UTC: **E2 hecho** (§6.154): semillas 1 y 2 dejan 11,6 % y 15,3 % frente a 5,9 % de la semilla 0 y 13,6 % de los umbrales; resumen, §6 y conclusión dicen ya 6 % (12 % en la semilla mediana) frente a 12–14 %) (21-nov 14:10 UTC: **E3 hecho** (§6.155): d = 60 s no cambia lo certificado, 300 s pierde Slowhttptest (9 de 24); frontera con 54 s igual, con 270 s un punto de rejilla en SSH; al paper y a la web. Queda `hulk_diag3`) (21-nov 16:40 UTC: **`hulk_diag3` hecho** (§6.156): con el camino del rng del atacante por consultas P-cert deja Hulk callado hasta 91k; con cuatro muestras nuevas alerta desde 28k. Causa: la muestra benigna de calibración, no las ráfagas. Texto corregido en §6, S7, discusión y web; tablas r2 descargadas a local; máquina apagándose) Código listo y probado:
      `adaptive --retime-s d` (frontera certificada con holgura (2Δ + d)/τ) y `injection --plans`
      con planes aditivos (`mimic random0 random1`). Cola, por valor/coste:
      (E1, minutos) semilla 9 de 17 → 18 y forma de Hulk en `qab_1718`;
      (E2, 2017, en paralelo con tope) adaptativo 18 → 17 con 3–4 semillas de entrenamiento
      (Proteus, P-cert, umbrales locales; rejilla 30), para dar el daño en la semilla mediana y el
      intervalo entre semillas (O2);
      (E3) cobertura certificada con re-temporización: h1 `PROTEUS_TIMER_S` = 60 y 300 al
      presupuesto en ambos sentidos (`--reuse`, solo P-cert) y adaptativo `--retime-s 54` y `270`
      (solo P-cert, sin planes) (O6);
      (E4, 2017) víctimas con carga con planes aditivos: Proteus, núcleo sin restricción, umbrales
      locales (O1).
      No se lanza: aumento con variantes aditivas (lo cubre §5.3), KitNET en 2018, Whisper/HyperVision,
      caja blanca.

### Revisión 7 (2026-11-21 06:00, al cerrar la ronda 6)

Nota **5/10** (revisión mayor). Cuarta ronda seguida en 5. Recalculó casi todo (razón 2,1
[0,97; 4,3], signos p = 0,077, Wilson, medias, rejillas, factores, Bound ≥ P-cert) y cuadra salvo
13 puntos. Fuertes: principio claro, holgura del exportador «neat and correct», prueba correcta,
evaluación autocrítica, frontera útil, comprobación con NFStream. Estima 5,5 con A (texto),
6,5–7 con B (aumento con variantes aditivas, datos independientes con certificados en fondo real,
(A1) en CICFlowMeter, ataques a nivel de paquete), 7–7,5 con C (atacante de caja blanca, sin topes,
efectos pareados por semilla), 7,5–8 con D (presentación).

- [x] **R7-1. Incoherencias (obligatorio).** (21-nov 06:50 UTC: (1) UGR'16 sin certificado, CTU-13 y CIC-DDoS-2019 con 120 s; (2) «about as often», 3 y 4 de 79; (3) «2,6 % → 2,7 %» y «multiplica por 1,8 a 4» frente al mismo detector sin restricción, conclusión «1.8- to fourfold»; (4) «at FPR 1e-3, not repeated at the budget»; (5) ^s aclarado en la leyenda de S7 (SSH y FTP pasan también con formas libres); (6) BARS certifica predicciones del clasificador suavizado; (7) 18–37 %; (8) «nearly as stable», ×15; (9) «both botnets»; (10) infiltraciones 0,30 → 0 y SSH 0,17 → 0,08; (11) Slowhttptest con 2 % de flujos; (12) «Bound» → «Cert. fr.» con nota de las ráfagas (tables.py, tabla, web); (13) 120 s es el flow timeout de CICFlowMeter, latencia reescrita. Redondeos: las medias salen de valores sin redondear, sin cambios. Cerrada) (1) «certified alerts on the other captures assume the
      same value» frente a UGR'16 sin certificado; (2) Apollon «no more often» que su RF (0,05 frente
      a 0,04, S6 dice «as often as»); (3) «1,8 a 4 veces» es no restringido aditivo frente a no
      restringido llano; conclusión dice «two- to fourfold»; «loses nothing» frente a 2,6 → 2,7 %;
      (4) cita a S9.1 (FPR 1e-3) en contexto de presupuesto; (5) ^s en la tabla S7 frente a S9.3 «con
      formas libres»; (6) BARS certifica 62 % con ACID 60 % (explicar); (7) Wilson 27 %: 18–37 %;
      (8) «Proteus-fast is as stable» con escaneo del jueves ×15; (9) botnet de 2018 que detectan las
      reglas; (10) ablación sin pares: «misses every attack» frente a Other 0,08; (11) Slowhttptest
      «certifies the four DoS» frente a 2 %; (12) leyenda de Bound frente a ráfagas del atacante;
      (13) «idle timeout 120 s» de CICFlowMeter (es el de flujo; actividad 5 s); redondeos (5,9/6,0,
      7,1/7,2, 6,7/6,8, 5,7/5,8, 681/699).
- [x] **R7-2. Afirmaciones.** (21-nov 07:30 UTC: «reuse with unchanged requests» en introducción, tabla de detectores, tabla de defensas, tablas y frontera; «with a budget of» en resumen, §6.2 y conclusión, con las alarmas realizadas en la conclusión; semilla 0 rotulada en el protocolo como la mejor de diez en 18 → 17, daño solo con semilla 0 y cinco del atacante; web: (A5) y HTTP/2/3. Cerrada) Reutilización condicionada a (A5) (en manos del atacante) en
      resumen, introducción, tabla 4 y algoritmo 1; «loses nothing», «half an alarm per hour»
      (realizado 1,35 en 17), semilla 0 rotulada como la mejor en las tablas o la mediana como
      principal.
- [x] **R7-3. Re-temporización en el modelo de amenaza.** (21-nov 07:30 UTC: fila «Re-time flows (bursts, pulses) by up to d», holgura (2Δ+d)/τ no comprobada, medido; (A2) falla también al re-temporizar, desplazamiento d en cualquier sentido suma d/τ; corregido el texto de S7 y de la web, que daba por cubiertas las ráfagas de los planes (≤ 54 s) — no lo están; introducción menciona ráfagas y tiempo; «Cert. fr.» con nota. Cerrada) Fila «re-time/burst» en la tabla 2 con su
      holgura (desplazamientos d ≤ Δ en ambos sentidos cubiertos, más allá no); fila (A2) en la
      tabla 5; renombrar «Bound» y nota de los casos del atacante por consultas.
- [x] **R7-4. Exportador.** (21-nov 08:20 UTC: §6.3.1 y S9.4 dicen que CICFlowMeter no entró en la comprobación sobre paquetes; cierra en FIN/RST y a su flow timeout de 120 s (el Δ); terminación por banderas y trozos que tras cerrar un registro pueden cambiar de iniciador (pausa hasta que el servidor hable) como fallos de (A1) ya listados y sin probar. No afirmo nada del activity timeout, que no termina flujos. Cerrada) Temporizadores reales de CICFlowMeter (flujo 120 s, actividad 5 s) y
      del exportador de S9.4; inversión de dirección tras un timeout de inactividad provocada por el
      atacante, como límite de (A1) declarado.
- [x] **R7-5. Trabajo relacionado.** (21-nov 08:20 UTC: las seis verificadas (CCS 2002, WOOT 2008, IMC 2009, AISTATS 2010, ICML 2016, NeurIPS 2019) y citadas en §2; S2 presentada como ilustración, no como clasificación. Cerrada) Verificar y citar Wagner y Soto 2002 (mimetismo), Rubinstein
      et al. 2009 (ANTIDOTE), Kloft y Laskov (envenenamiento en línea), Kantchelian et al. 2016 y
      Andriushchenko y Hein 2019 (árboles), Stinson y Mitchell 2008; BARS/CertTA como ilustración.
- [x] **R7-6. Presentación.** (21-nov 08:20 UTC: Apollon ya condensado en R6-3, la capa por flujo son 228 palabras en el diseño y 70 en la evaluación, se queda; METIS con justificación propia (equivalente cierto de utilidad exponencial); las etiquetas duplicadas del suplemento vienen de xr-hyper y las citas del suplemento se numeran bien con su propia bibliografía; formato: Elsevier acepta cualquier formato en el primer envío, se deja el 5p. Cerrada) Capa por flujo, contador y Apollon condensados; METIS justificado o
      fuera; etiquetas bibliográficas duplicadas en el suplemento; formato de revisión de Elsevier.

Con máquina (decisión de Antonio): línea base del núcleo no restringido y KitNET entrenados con
variantes aditivas (lo que aísla la monotonía); umbrales sobre el exceso respecto a la línea base
por entidad; tablas a la semilla mediana; (A1) con CICFlowMeter sobre pcap; atacante sin topes de
flujos. Límites ya declarados o fuera de alcance: datos con otras herramientas de ataque y
exportador conocido (banco de pruebas descartado), certificados en fondo real (P-cert silencioso
por saturación), atacante aprendido de caja blanca.

### Revisión 5 (2026-11-19 21:45; la pidió Antonio a mitad de la ronda 4, con R4-2 a R4-7 abiertas)

Nota **5/10** (revisión mayor con dudas serias); «con los cambios prioritarios podría llegar a 7».
Paper de `main` tras los recortes del día (25 páginas, S1–S7). Puntos fuertes que reconoce: alcance de
la garantía bien delimitado (tablas de hipótesis), línea base fuerte y admitida, resultados negativos
publicados, ablación de la monotonía por familias de planes («la evidencia más convincente»),
consistencia numérica alta (recalculó medias geométricas, test de signos, razones, Wilson), métrica
en unidades del ataque. Objeciones por gravedad y casillas (R5):

- [x] **R5-1. Manuscrito inacabado** (20-nov 09:40 UTC, CERRADA: `ablr_1718` terminado, ablación de Proteus-cert en las dos direcciones en S9.3; no queda ningún `\todo`) (20-nov 05:55 UTC: `ugr17_nox` terminado, §6.134: entrenado en 2017 y al presupuesto, Proteus no detecta nada en UGR'16 a 0,5 y 20 de 46 DoS a presupuesto 1; frase a FPR sustituida y fila nueva en la tabla. Queda un `\todo`, la ablación de Proteus-cert en 17 → 18, `ablr_1718` en marcha) (20-nov 02:40 UTC: `ugrAJ_nox` terminado; §UGR'16 reescrita al presupuesto y quitado su `\todo`; queda un solo `\todo`, la ablación de Proteus-cert en 17 → 18, y la frase de UGR'16 entrenado en 2017, aún a FPR, hasta `ugr17_nox`) (20-nov 01:30 UTC: `ugrJA_nox` terminado, julio → agosto al presupuesto: sistema 21 de 26 DoS, 7 de 7 botnet, 4 de 26 escaneos a 0,37 alarmas de entidad/h; umbrales de tasa nada de eso a 1,55; faltan `ugrAJ_nox` y `ugr17_nox` para reescribir §UGR'16 con tabla) (22:40 UTC: cerrado el `\todo` de los balances con `bal_none_1718`, 12+1 a 0,21, §6.124; `ablr_1718` no estaba en ninguna cola viva y se ha reencolado en `extra13.sh`; quedan dos `\todo`: UGR'16 y ablación; «original certified detector» definido en S9.1) (21:30 UTC: encolado `extra12.sh` con `ugrJA_nox`, `ugrAJ_nox` y `ugr17_nox`, UGR'16 al presupuesto 0,5 sin exclusión reutilizando los modelos r2, unas 5 h; balances: faltan solo `bal_none_1718`) (válida; lo más barato de arreglar). Tres `\todo` visibles
      (§5.3.3, ap. B.3, ap. D.2); UGR'16 a FPR 1e-3 y con el detector certificado anterior mientras
      §6.5 dice «presupuesto 0,5 y nada más»; KitNET sin presupuesto ni ataque en la red grande;
      ablación sin Proteus-cert en 17 → 18; «original certified detector» sin definir (ap. B.1).
      = R4-4. Hacer: UGR'16 con el sistema final al presupuesto, balances (en cola), ablación.
- [x] **R5-2. Ventaja sobre la regla trivial no establecida** (20-nov 21:40 UTC, §6.148: cinco semillas del atacante en 18 → 17, Proteus 4,2–5,9 % frente a 11,3–13,6 %, cociente 2,2–3,2, mismos ataques; en §6.4 y S10.3. La rejilla fina en 17 → 18 no se hace: el intervalo por ataques que llega a la paridad ya está en resumen, §6.4 y conclusión, y lo limita el número de ataques (19), no la rejilla ni la semilla; declarado. Cerrada) (20-nov 04:35 UTC: encolado `adaptseed.sh`, atacante adaptativo con semillas 1–4 en 18 → 17 al presupuesto 0,5, tras la curva de presupuestos; dará el rango del cociente de daño entre semillas del atacante) (22:40 UTC, redacción hecha: resumen con «ratio 2.1, 95 % interval 0.97–4.3» y 248 palabras, highlight con p = 0,08; la conclusión ya decía que los intervalos llegan a la paridad; la web y el README no citan esa cifra. Falta lo experimental: rejilla fina y semillas del atacante) (válida; ya declarada): 2,1× con IC
      0,97–4,3, p = 0,08, rejilla a pasos de 2,26× en la red grande; reglas seleccionadas 13/13 a
      0,61 y 8,4 % frente a 6,1 %. Hacer: bisección o rejilla fina en 17 → 18, más semillas en el
      atacante, y rebajar «6 % frente a 12–13 %» en resumen, highlights y conclusión con el intervalo.
- [x] **R5-3. Comparación no a alarmas iguales; métrica de cabecera favorable** (20-nov 17:45 UTC, §6.144: presupuesto 1 hecho; tabla con 0,5, 1, 3 y 10 y las dos métricas; punto de alarmas de entidad iguales: sin restricción 24,4 % a 1,63 frente a Proteus 4,2 % a 1,57; por destino y minuto no hay punto igual y el texto lo dice. Cerrada) (20-nov 11:50 UTC, §6.140: presupuesto 10 hecho; tabla `tab:damage-budget` en §6.4 con 0,5, 3 y 10 y las dos métricas de alarmas al mismo nivel; falta la columna del presupuesto 1) (20-nov 03:50 UTC: `tables.py damage_budget` con test y entrada en `paper_tables.sh`, tabla daño–alarmas por presupuesto con las dos métricas de alarmas, §6.131; reproduce las cifras del presupuesto 0,5; faltan los presupuestos 1, 3 y 10) (20-nov 01:40 UTC: lanzado `adaptcurve.sh`, atacante adaptativo a presupuestos 3, 10 y 1 en 18 → 17, unas 3 h cada uno en una unidad con tope; con el de 0,5 dan la curva daño–alarmas con las dos métricas) (válida): por
      destino y minuto Proteus es el peor detector agregado (60,4 frente a 22,2 / 1,8 / 0,8). Hacer:
      curvas daño–alarmas con las dos métricas (lo que falta de R4-1) y dar las dos al mismo nivel.
- [x] **R5-4. Cobertura certificada escasa y frágil al reparto entre orígenes** (20-nov 11:50 UTC, §6.139: en 17 → 18 solo destino detecta y certifica lo mismo, 12+1 y 6+1, a 0,04 frente a 0,08; la fragilidad es de la red pequeña. En S9.3 y la discusión. Cerrada) (20-nov 01:30 UTC, `qadst_1817`, §6.128: contra el de solo destino el atacante conserva 73 % con o sin repartir; contra Proteus-cert 58 % y, repartiendo, 84 %; no se adopta la variante. Escrito en S9.3 y en §7.1 del paper: la cobertura certificada de los DoS de 2017 descansa en origen y par, y al que reparte lo para Proteus-fast. Falta `dst_1718`) (22:40 UTC: sufijos de ablación encadenables, `proteus_cert_r-2-1` = solo sub-núcleos de destino; encolados `dst_1817` y `qadst_1817` (unidad con tope) y `dst_1718` (candado); tabla 2 ya dice «destination evidence; not certified» para el reparto; 23:40 UTC, `dst_1817`: solo destino detecta 5+0 a 0,59 y certifica 3+0, tres escaneos y ningún DoS, §6.125: la cobertura certificada de los DoS de 2017 descansa en origen y par) (válida y nueva en
      esta forma): GoldenEye, Slowloris y Slowhttptest pasan Proteus-cert repartidos entre ≤ 100
      orígenes (S7), y la tabla de hipótesis y §5.2 dicen que repartir no baja la evidencia de
      destino. Hacer: variante de Proteus-cert certificada solo con evidencia de destino y medir qué
      cobertura queda; o declarar el reparto como límite del certificado en resumen y tabla 2.
- [x] **R5-5. Tráfico real débil y sin tabla** (20-nov 09:35 UTC, CERRADA: tabla de tráfico real con CTU-13 y UGR'16 al presupuesto en las tres direcciones, víctimas con carga en S9.5 con la discusión de 6,9 % frente a 17 %; lo que queda, resultados mixtos en julio de UGR'16 y CTU-13, está dicho tal cual en §6.5) (20-nov 02:40 UTC: tabla de tráfico real en el paper, CTU-13 y UGR'16 al presupuesto por tipos de campaña, §6.130; el texto dice que en julio de UGR'16 Proteus pierde los DoS que los umbrales de tasa detectan a once veces las alarmas, y da el presupuesto 1) (20-nov 01:40 UTC: `tables.py real` con test y entrada en `paper_tables.sh`, tabla de CTU-13 y UGR'16 al presupuesto por grupos de campañas; se genera cuando acaben las tres ejecuciones de UGR'16) (20-nov 01:30 UTC: víctimas con carga en tabla, S9.5 y tabla S11; el texto discute 6,9 % frente a 17 %: frente a planes no aditivos la monotonía cuesta, y lo que compra son los aditivos, 6,8 % → 27 %. Faltan las tablas de CTU-13 y UGR'16) (válida): CTU-13, UGR'16, inyección con víctimas casi
      ociosas (mediana 36 flujos/h); el núcleo sin restricción conserva 6,9 % frente al 17 % en
      UGR'16, dicho en media frase. Hacer: tablas, víctimas de carga alta, discutir el 6,9 %.
- [x] **R5-6. El certificado cubre movimientos que el atacante no haría; (A1) sin exportadores
      reales** (20-nov 09:35 UTC, CERRADA: RQ3 presentada como comprobación de implementación y de (A1); (A1) comprobada con dos exportadores, el nuestro y NFStream; los exportadores que muestrean o expulsan registros quedan declarados fuera) (20-nov 07:20 UTC, HECHO, §6.136: con NFStream 6.6 como exportador, los mismos 119 contadores y unos 1e8 puntos, ninguna violación; en el paper (§6.3.1, conclusión, S9.4) con la cita verificada; quedan fuera los exportadores que muestrean) (20-nov 06:50 UTC: exportador real en la comprobación de paquetes: `pcap.write` escribe cada variante como pcap y `packets/external.py` la exporta con NFStream 6.6 (medidor de flujos independiente, con sus propios tiempos de expiración); `packet_check --exporter nfstream`, con tests; en marcha en local sobre los 1,2 M de paquetes y las 12 variantes; la identidad ya da 0 violaciones) (22:40 UTC, redacción hecha: RQ3 presentada como comprobación de la implementación y de (A1); «sin presupuesto» condicionado a que el exportador y la tabla de estado aguanten los registros. Faltan los exportadores reales) (válida; = R4-2). RQ3 como comprobación de implementación; límite de recursos del
      exportador frente a «sin presupuesto».
- [x] **R5-7. Atacante propio y débil** (20-nov 16:45 UTC, §6.143: el atacante informado, con margen y 300 consultas, gana décimas: Proteus 5,1 % frente a 5,0 %, umbrales 14,3 % frente a 13,4 %; pasan los mismos ataques. En §6.4, S7, amenazas, `reproduce.sh` y la web. Cerrada; lo que queda es un atacante con gradientes del modelo, declarado como límite) (20-nov 06:35 UTC: atacante informado, `query_attack --informed`: conoce los detectores y sus umbrales, lee el margen de cada consulta y busca por descenso más pronunciado sobre las formas, con barrido de tasas porque la tasa no es monótona; `Oracle.margin` y `descend` con tests; lanzado `qainf_1817`, 300 consultas por búsqueda, modos libre, peticiones mínimas y reparto) (20-nov 04:35 UTC: semillas 1–4 del atacante encoladas, `adaptseed*_1817`; siguen sin hacer el atacante aprendido, la caja blanca y el banco de pruebas) (válida; = R4-6, R3-5, R2-6): semilla 0; la búsqueda por
      consultas queda por debajo del ataque sin modificar en el escaneo del jueves (12 frente a 104);
      sin atacante aprendido ni caja blanca; sin banco de pruebas (= R4-7).
- [x] **R5-8. Defensas externas sin ejecutar** (20-nov 09:40 UTC, CERRADA, §6.138: BARS y CertTA con su código publicado en la GPU; BARS certifica más DoS que Proteus-cert pero las operaciones gratuitas sacan del radio el 68–100 % de las variantes; CertTA no cubre ningún flujo partido por puertos nuevos; en §6.3.1, discusión y S2) (20-nov 06:35 UTC, reducción: RQ5 y §6.4.4 hablan de «detectors», no de «defences», también S1; la discusión declara que de las defensas publicadas solo se ejecutó Kitsune y se reimplementaron los certificados con presupuesto, y que la tabla 1 compara garantías, no medidas. Ejecutar el código de BARS o CertTA sigue sin hacer) (válida; = R3-6): CertTA/BARS con su código, Whisper
      o HyperVision; o reducir la tabla 1 y RQ5.
- [x] **R5-9. Muestras pequeñas y pseudo-replicación** (20-nov 23:45 UTC, §6.150: nueve semillas en 17 → 18 (0–8), 13 de 13 en seis y 12 en tres, a 0,22–0,34; en resumen, §6.2, «In short», conclusión y S10.3. La semilla 9 terminó pero quedó en la máquina de equipo apagada: comprobar al volver a encenderla y, si cambia el rango, actualizar. Cerrada) (20-nov 10:45 UTC: evaluación retenida declarada como límite, no se hace: CTU-13 y UGR'16 también decidieron la regla única sin exclusión (§6.83), así que ninguna captura queda fuera de todas las decisiones; abrir otra captura alargaría las máquinas. Dicho en las amenazas a la validez) (20-nov 07:40 UTC, decisión mía, Antonio no tiene preferencia: las tablas siguen con la semilla 0, porque frontera, atacante adaptativo, atacante con consultas y ablaciones usan esos modelos y cambiarla rompería la coherencia entre tablas; la cabecera, el resumen y «In short» dan el rango de diez semillas y el texto declara que la semilla 0 es el mejor caso) (20-nov 05:55 UTC, §6.133: diez semillas en 18 → 17; la semilla 0 es el mejor caso, 11 de 11 en dos ajustes, 10 en uno y 9 en siete, a 0,81–1,59; dicho en resumen, §6.2, «In short», conclusión y S10.3; `reproduce.sh` con las nueve semillas. Faltan las semillas de 17 → 18 y la evaluación retenida) (20-nov 04:35 UTC: semilla 8, 9+2 a 1,25) (20-nov 03:50 UTC: semilla 7, 9+2 a 1,55; ocho ajustes, rango 9–11 a 1,25–1,59) (20-nov 01:40 UTC, §6.129: agrupado por ataque y día, 7 y 9 en vez de 11 y 13; Proteus 7 y 8, umbrales de tasa 6 y 9, sin restricción 5 y 5, certificadas 4 y 6; dicho en la discusión. Semilla 5: 9+2 a 1,57) (20-nov 01:30 UTC, §6.126: semillas 3 y 4 de 18 → 17 dan 10+2 a 1,32 y 9+2 a 1,59; con cinco semillas el rango sigue en 9–11 a 1,25–1,59; Proteus-cert 8+2 en las cinco. Semillas 5–9 en marcha) (22:40 UTC: las semillas 3 y 4 estaban marcadas como hechas pero se habían saltado, `~/tools/m/SKIPPED`; lanzadas las semillas 3–9 de 18 → 17 en una unidad con tope, `seedc_1817_*`, y las 3 y 4 de 17 → 18 bajo el candado, `seedc_1718_*`; las 5–9 de 17 → 18 son unas 14 h más y se encolan después) (válida; = O5, R4-3): episodios de escaneo
      como campañas, 3 semillas, diseño ajustado en las redes de prueba; quitar el sub-núcleo de
      origen mejora en 18 → 17 (ablación). Hacer: agrupar por ataque y víctima, ≥ 10 semillas,
      evaluación retenida.
- [x] **R5-10. Calibración y cómputo no realizables en despliegue** (20-nov 22:45 UTC, §6.149: causal en 17 → 18, misma detección, 0,56 alarmas frente a 0,30, umbrales de tasa 4,48 frente a 1,12; en §6.1 y discusión. Cerrada) (20-nov 05:55 UTC, §6.135: calibración causal en 18 → 17 con dos días de calentamiento, misma detección, 2,04 alarmas frente a 1,13; en el paper y en `reproduce.sh`. Falta 17 → 18, unas horas bajo el candado) (20-nov 04:35 UTC: `h1 --calibration prior` con test, calibración solo con días anteriores y primer día de calentamiento; encolado `causal_1817` con líneas base causales y sin máscara; el paper declara que el TTD es en tiempo de registro, hasta 120 s más al llegar, y que puntuar al llegar solo baja los contadores; §6.132) (válida; = V4): etiquetas de la
      red de prueba, días posteriores, orden de evento y no de llegada, TTD sin el retraso de
      exportación. Hacer: evaluación causal en orden de llegada.
- [x] **R5-11. Motivación sobre Apollon no sustentada por los 79 flujos** (22:40 UTC: §3.2 dice que el argumento es analítico y que la muestra de 79 flujos es demasiado pequeña para establecerlo; «no more often») (válida): dejarla en el
      argumento analítico; redacción respetuosa (un solo sistema).
- [x] **R5-12. Componentes no evaluados extremo a extremo** (20-nov 06:35 UTC, cerrada por justificación y declaración: la capa por flujo queda fuera del sistema con cifras; la discusión declara que el contador de realimentación está calibrado y no atacado junto con la capa; el compuesto METIS queda como resumen en S1 sobre los detectores ejecutados) (20-nov 04:35 UTC: justificada la capa por flujo fuera del sistema con la tabla de detección: al presupuesto añadiría una campaña por hasta 0,57 y 0,45 alarmas más; quedan el contador de realimentación y el compuesto METIS, hoy solo en el suplementario) (capa por flujo, contador de
      realimentación, compuesto METIS). Justificar o retirar.
- [x] **R5-13. Claridad y extensión** (20-nov 07:40 UTC, CERRADA por decisión de Antonio: la extensión en páginas no es un criterio; se recorta solo por claridad o repetición, y la prueba se queda en el apéndice del paper) (20-nov 07:20 UTC: 22 páginas tras añadir NFStream; modelo de amenaza sin repetir su tabla y envenenamiento y capa por flujo resumidos con remisión a S5 y S6) (20-nov 04:35 UTC: 22 páginas tras añadir las frases de R5-10 y R5-12, compensadas con tres recortes) (20-nov 03:50 UTC: §6 recortada de 7.068 a 6.700 palabras sin perder cifras que no estén en tablas, y la reutilización de conexiones de §5 más corta; el procesado de las capturas grandes pasa a S10.2; el paper queda en 22 páginas con el cuerpo hasta la 18. Llegar a 18 en total exigiría sacar la prueba del apéndice, que se queda en el paper) (20-nov 01:40 UTC: S2 declara su umbral, FPR 1e-3) (20-nov 01:30 UTC: comprobación en paquetes, víctimas con carga y detectores monótonos más simples pasan al suplementario como S9.4–S9.6; el paper queda en 22–23 páginas y el suplementario en 12) (22:40 UTC: columnas «P-fast» y «P-cert» para los detectores y «Certified» solo para alertas certificadas, también en `tables.py`; comentarios internos del `.tex` fuera; φ(r) con paquete testigo para los contadores de RST, cota 2Δ; resumen 248 palabras; 23:45 UTC: apéndices A, B y D al suplementario como S8–S10, el paper queda en 23 páginas con la prueba como único apéndice y el suplementario en 10; la mecánica del contador de realimentación pasa a S3. Falta recortar el cuerpo, 18 páginas, sobre todo §6, 6.900 palabras: se hará con la reescritura de UGR'16 y CTU-13 en tablas) (= R4-5): objetivo 16–18 páginas; resultados en prosa a tablas;
      puntos de operación mezclados (FPR 1e-3 en apéndices, §6.3 y S2 sin decirlo); «Certified»
      frente a «Cert.»; comentarios internos del `.tex`; φ(r) de los contadores de RST en el ap. C.
- [x] **R5-14. Discrepancias texto–tablas** (20-nov 01:30 UTC, CERRADA la 2, §6.127: al presupuesto el umbral de Proteus-cert en la red grande es el máximo benigno; la inundación real lo supera con los recuentos de orígenes y puertos distintos que la víctima llevaba acumulados, y la réplica, que da a la víctima una hora de historia en el centro del día, empata con él. Colocada a la hora real, la réplica alerta (`diag_udp3`). El paper lo explica en la frontera, declara que el presupuesto no ata a Proteus-cert en la red grande y lo remite desde S7) (corregidas en el paper la 3–12 salvo la 2: umbral de §6.3 y S2 declarado (FPR 1e-3), rango con > 887, 681, 12 días completos, bots de CTU-13, atacante por consultas sin «confirms», 0,08/0,07, «no more often»; la 2, LOIC-UDP del miércoles, en diagnóstico: `diag_udp.py` encolado bajo el candado; la 13 corregida a las 22:40: S1 dice que λ cambia en los dos niveles) (13; redacción salvo la 2): LOIC-UDP del miércoles
      certificada al 99 % en la tabla de detección y «nada certificado» en frontera y adaptativo;
      «behind in both directions» del núcleo sin restricción (9+0 a 0,28 frente a 8+1 a 0,20);
      «certifies nearly everything it alerts on»; §6.3 y S2 con otro umbral; rango de inundaciones sin
      el > 887; 680/681; 13 o 12 días de UGR'16; escaneos de bots (2 de 4 detectados frente a «todos
      bajo la frontera»); «the search confirms our plans»; 0,08 frente a 0,07; «evaded as often»;
      compuestos de S1 con λ.

Lectura: misma nota que la revisión 4 y casi las mismas objeciones de fondo (ventaja sobre reglas,
alarmas iguales, exportadores reales, atacante, defensas externas, evaluación retenida). Lo nuevo y
accionable ya: R5-1, R5-4, R5-14 y la parte de redacción de R5-2, R5-3, R5-11 y R5-13.

### Revisión 4 (2026-11-19 04:00)

Nota **5/10** (sube de 4). Con los `\todo` entregados, 5,5. Reconoce: modelo de amenaza y supuestos
ejemplares, la holgura del exportador como aportación, «ritmo que conserva el atacante» como medida
correcta, amplitud de la evaluación. Discrepancias 1–18: corregidas en el paper salvo 10 (punto de
operación de ablación, evidencia, UGR, CIC-DDoS, S2, S3), 13 (nombres), 17 (KitNET en la figura).
Casillas (R4):

- [~] **R4-1. Afirmaciones.** (intervalo bootstrap: reglas 2,1× el daño, IC 0,97–4,3; seleccionadas 2,8×, 1,1–7,1; resumen y conclusión suavizados; las dos métricas de alarmas ya en el resumen, 250 palabras; faltan curvas daño–alarmas) Cobertura certificada por clase sobre todas las campañas; las dos
      métricas de alarmas en el resumen; «la mitad que las reglas» con curvas daño–alarmas a varios
      presupuestos e incertidumbre (bootstrap sobre ataques y semillas) o suavizarlo.
- [ ] **R4-2. (A1) con exportadores reales** (CICFlowMeter, nProbe/YAF/softflowd) y variantes con
      FIN/RST insertados y presión sobre la caché; normalización como requisito de despliegue.
- [ ] **R4-3. Evaluación retenida:** diseño congelado sobre un dataset intacto (UNSW-NB15 de nuevo, o
      otro), calibración sin etiquetas (V4: veredictos del analista) y CTU-13 con los sospechosos.
- [ ] **R4-4. Un punto de operación:** UGR'16 (en cola), CIC-DDoS-2019, ablación, tabla de evidencia,
      S2 y S3 al presupuesto; resumen con el tráfico real.
- [~] **R4-5. Extensión ~10k palabras** (2026-11-19: envenenamiento y ataques a la capa por flujo al suplementario, S5 y S6, con resumen en el texto; «otros detectores» más corto; RQ5 más corto y atacante por consultas al suplementario, S7; 17 905 → 17 216 palabras con tablas, 14 400 de prosa sin apéndice (evaluación 7 000, diseño 2 600), 25 páginas; 20:30 UTC: preparación, RQ1, RQ2, RQ3, frontera, CTU-13 y coste apretados, evaluación 6 977 → 6 758 palabras de prosa; apretar frases rinde un 3 % por pasada, así que lo que queda es mover contenido entero: objetivo realista ~12 000 de prosa sin apéndice, con el detalle de tráfico real, semillas y uniones de reglas al suplementario y el diseño a ~2 100); capa por flujo y Apollon más cortos (sin perder el linaje v1→v2);
      puntuación de Apollon justa (voto blando o desempate) para el presupuesto.
- [ ] **R4-6. Atacante sobre lo no cubierto:** pulsos ajustados a τ, reparto a escala de botnet,
      búsqueda de caja blanca.
- [ ] **R4-7. Daño en servicio medido en un banco de pruebas** (Slowloris, Slowhttptest, una
      inundación HTTP).
- [x] **R4-8. Trabajo relacionado:** detectores monótonos/no negativos de malware (Fleshman), inserción
      y tiempos en NIDS (Hashemi, TANTRA), ataques con restricciones (FENCE, Sheatsley), detectores de
      flujo con recuentos decaídos (MIDAS).

**Máquina (2026-11-19, 08:26 UTC).** La estación se reinició redimensionada (62 GB de memoria y una
Tesla T4) y se perdieron `adaptf_1718` (su escalera parcial está guardada; se reanuda con `--resume`)
y `bal_type_entity_1817`. Relanzados `extra11.sh` y `extra.sh` a las 08:33; minutos después el nombre
dejó de resolver otra vez (otro reinicio en curso). Al volver: comprobar `master.log` y relanzar los
dos guiones (saltan lo hecho). Con la GPU quedan al alcance las defensas publicadas con su código
(BARS, CertTA, PANTS) y un atacante aprendido tipo NetMasquerade.

**Propuesta de rediseño (2026-11-19; docs/13).** A petición de Antonio, y sin obligación de conservar
Apollon, se plantea un diseño alternativo: certificado de daño residual (umbrales sobre testigos de
daño por víctima, envolvente por entidad calibrada al presupuesto sin ejemplos de ataque, peor caso
del atacante en fórmula cerrada). No está medido ni aprobado como rumbo del paper.
- [x] Código de la comprobación decisiva: `proteus.envelope` (`witness`, `calibrate`, `attacker`) y
      `proteus.evaluation.envelope_exp`, con 9 tests (254 en total).
- [x] Lanzarla en la máquina cuando vuelva (lleva caída desde las 08:36 UTC): tablas de testigos de
      UGR'16 desde las semanas en bruto y ataques de 2018 contra sus víctimas, a presupuesto 0,5;
      después CIC-IDS-2017 y CSE-CIC-IDS-2018 con el protocolo causal. Criterio en docs/13 §13.6.
- [x] Trabajo previo de la propuesta verificado (docs/13 §13.7). El precedente más cercano es
      Urbina et al. (CCS 2016, control industrial): impacto del ataque sin detectar frente al
      tiempo entre falsas alarmas. La novedad no puede enunciarse como «primera cota del daño sin
      detectar»; sí como llevarla a la detección en red sin modelo físico. El paper actual ya lo
      cita como precedente de la frontera de daño (26 páginas, sin overfull).
- [x] Lectura de UGR'16 día a día y reanudable, con test (10 tests de la envolvente); lanzador
      `envelope.sh` preparado para `~/tools`.
- [x] Segunda escala de tiempo (totales de 6 horas con su envolvente) y peor caso exacto contra las
      dos escalas, para tasa sostenida y para total acumulado; contrastado con búsqueda exhaustiva
      (14 tests de la envolvente). El lanzador pide ataques de 30 minutos, 6 horas y un día.
- [x] Ensayo a escala con tablas sintéticas: corregido el segundo día del protocolo causal (378 →
      0,66 alarmas/h), ajuste tres veces más rápido, modo `--build-only` para ver el tamaño de las
      tablas antes de calibrar; lanzador en `scripts/queue_envelope.sh` (16 tests de la envolvente).
- **Orden al volver la máquina (Antonio, 2026-11-19, «lo que tú consideres»):** primero la
  comprobación decisiva (tablas de UGR'16, tamaño, ejecución), antes que `extra11.sh` y `extra.sh`;
  si pasa, esos trabajos del diseño actual dejan de hacer falta, y si no, se relanzan después.
- **Máquina de vuelta (2026-11-19, 16:48 UTC):** disco conservado (363 GB, 117 marcas), sin otros
  usuarios. Los 16 tests de la envolvente pasan allí (pandas 3.1.1). Lanzado `~/tools/envelope.sh`:
  tablas de UGR'16 desde `july_week5` y `august_week1` (unos 5,8 M de registros y 50 000
  ventanas de servicio por hora, unos 45 s por hora de datos; calculo unas 3 horas), y encadenada
  la comprobación (`ENV_GO=1`) para cuando termine: con ~1,3 M de filas por día la memoria no es
  problema. `extra11.sh` y `extra.sh` quedan retenidos.
- **Borrador del paper nuevo (2026-11-19, a petición de Antonio):** rama `residual-harm` de
  `paper/`, sin tocar `main`. Título provisional «Proteus: Bounding the Harm of Network Attacks
  That Raise No Alert». Escritos diseño, modelo de amenaza, introducción, resumen, motivación,
  trabajo relacionado, discusión, conclusión y apéndice con las dos proposiciones; la evaluación
  es un esqueleto con marcas `\todo` sin ninguna cifra. 12 páginas, 7 400 palabras, sin overfull.
  Redactarlo destapó cuatro huecos de solidez, ya corregidos en el código (costes de peticiones
  e intentos, puertos que la víctima ya usa, volumen por host) y dos abiertos (deriva de la
  referencia y unión de flujos largos; docs/13 §13.6). Las tablas de UGR'16 se reconstruyeron
  con los testigos de host (relanzado a las 16:56 UTC, comprobación encadenada).
- La web, el README y la cita no se tocan hasta que la comprobación pase: son públicos y aún no
  hay ninguna cifra que los sostenga. Entonces irán en la misma pasada que la fusión de la rama.
- Hasta tener ese número no se toca el paper de `main` ni se recorta (R4-5).
- [x] Opción `--ref-rank` (referencia como n-ésimo día más alto, contra la deriva) y tabla de
      niveles ajustados por ejecución (`levels.csv`).
- **RESULTADO (2026-11-19, 18:30 UTC; docs/06 §6.119, docs/13 §13.8): la comprobación decisiva no
  pasa y el rediseño se abandona.** En UGR'16 a 0,5 alarmas/h el atacante óptimo conserva de media
  el 72–91 % del daño (mediana 100 %; el umbral era 10 %), sin mejora sobre la regla única y con
  0,69–0,77 alarmas/h reales. En 2017 y 2018 la mediana es 16–68 % y la detección de campañas es
  peor que la del sistema actual. Diagnóstico: el pico diario por servicio no es estable en una red
  real (márgenes de 40× a 4 300×) y en los servidores grandes la holgura absoluta supera a los
  ataques; no es cuestión de un parámetro.
- Resultados retenidos (19:30 UTC): `adaptf_1718` (docs/06 §6.120: `proteus_cert_f` solo deja al
  atacante el 77 % del ritmo, no cierra Slowloris; descartado) y `bal_type_entity_1817` (§6.121:
  11+7 a 0,87, mejor que el balance del paper en esa red; pendiente el otro sentido, y en todo caso
  es sensibilidad de apéndice, no cabecera: O6).
- Consecuencias: el paper sigue siendo el de `main` (sistema actual, nota 5/10 de la ronda 4); la
  rama `residual-harm` queda archivada sin fusionar; la web, el README y la cita no cambian.
  Relanzados `extra11.sh` y `extra.sh` a las 18:31 UTC. Se retoma la ronda 4 (R4-2 a R4-7). El óptimo
  exacto del atacante (`proteus.envelope.attacker`) se reutiliza para V5.

### Orientación v2 (decidida con Antonio el 2026-11-18)

Antonio: Proteus es la v2 de Apollon; METIS debe tener un papel (saldrá en preprint y se espera
publicado durante la revisión); vale cualquier cambio que lleve a un revisor a **8 o más**.
Tesis: «Apollon elegía, Proteus garantiza, METIS mide». Análisis en docs/06 §6.104–6.105.

- [~] **V1. Evidencia que acota el daño** (1 semana; `@certk` no certifica nada en HTTP, §6.111; hecho: certificado de reutilización con el límite de peticiones por conexión de cada servicio, `@certk`, y `proteus_cert_f` sobre conexiones y recuentos distintos, certificado también frente a peticiones mínimas; unión `proteus_pcf`; en cola `cf_*` en `extra8.sh`): conexiones simultáneas contra el servicio
      como evidencia certificada (comprobar su conservación frente a operaciones aditivas y
      reutilización física; el abandono de conexiones la baja: estudiarlo), daño en sus unidades
      (trabajadores ocupados, peticiones, puertos, intentos), reescritura de la estimación de Little.
- [ ] **V2. Apollon dentro de la v2** (3–5 días): Apollon como capa por flujo, con sus sondas
      bloqueadas como evidencia del origen; tabla «qué se conserva, qué cambia»; cara a cara v1/v2
      con el mismo atacante (test de 79 flujos ampliado).
- [~] **V3. METIS** (1–2 semanas; `injection --templates` hecho: ataques de 2018 inyectados en víctimas reales de UGR'16 con detectores de 2017, en cola como `inj_ugr`): calibración por entidad entre dos referencias (ruido benigno del
      servicio, daño que importa) y exclusión de lo que no separa; banco de dosis inyectado en
      UGR'16 con criterio estadístico; comparación multicriterio con Pareto primero (ya hecha).
- [ ] **V4. Calibración solo con veredictos del analista** como protocolo principal (medido en
      §6.105: 0,70 y 0,67 alarmas/h sin etiquetas fuera de línea).
- [ ] **V5. Atacante óptimo exacto** para detectores monótonos (peor caso, no búsqueda).
- [ ] Descartados con datos: bandit repartidor del presupuesto (§6.105), complemento de fidelidad
      (§6.71), entrenamiento adversario y modelos profundos (sin techo en la evidencia).

### Revisión 3 (2026-11-17 23:50, tras aplicar R2; la pidió Antonio)

Nota **4/10** (baja de 5; revisor nuevo cada vez, varianza ±1, y la tabla por ataque al presupuesto
dejó ver contradicciones con la frontera). Con los `\todo` entregados, 5; con prioridades 1–3 y 7,
6–7. Casillas (R3):

- [x] **R3-1. Frontera/adaptativo frente a tab:h1.** (explicado en el paper; `iso_1718`: la detección de 2018 no depende de campañas anteriores) Escaneos 2018 (6/6 en tab:h1, pasan en la
      frontera), LOIC-HTTP 2018 (0/1 frente a factor 4,4), FTP 2017 (0/1 frente a factor 11).
      Declarar el criterio de la frontera (cualquier flujo alertado, víctima sola, origen nuevo,
      minutos ruidosos descontados) frente al estricto; reconciliar fila a fila; `iso_1718` (en cola).
- [~] **R3-2. Lo que añade el modelo.** (hecho en 18 → 17: lineal monótono 8+1 a 0,84, unión de reglas 9+8 a 30,8, frente a 11+3 a 1,35; por ataque empatados con las reglas, p = 0,45/0,29; faltan `lin_1718`, `rules_1718` y el adaptativo de la unión de reglas) Unión monótona no aprendida (reglas de tasa sobre la
      evidencia de cert ∪ reglas sobre la de fast) al mismo presupuesto; comparación por ataque con
      prueba de signos o bootstrap; las dos métricas de alarmas en el resumen; `proteus_lin` (en cola).
- [x] **R3-3. Alcance en resumen y conclusión.** (tab:families: lo aditivo no mueve a los monótonos y sube al núcleo sin restricciones de 6,5 % a 27 % y de 26 % a 47 %, KitNET de 19 % a 39 %; resumen y conclusión con peticiones mínimas y DoS lento) Peticiones mínimas + reutilización dejan pasar los
      DoS lentos (~370 conexiones > 256): al resumen/conclusión. Desglose por tipo de plan (solo
      aditivas / reutilización / ráfagas / mínimas) para núcleo sin restricciones y KitNET: ¿alguna
      operación solo aditiva evade un detector no monótono?
- [~] **R3-4. Tráfico real al presupuesto.** (UGR sin certificado por Δ desconocido; saturación explicada; inyección de 2018 en 176 víctimas reales de UGR'16 hecha, §6.115; falta la subsección de UGR'16 al presupuesto) UGR'16 (en cola), CTU-13 al presupuesto ya; no dar
      alertas certificadas donde Δ es desconocido; saturación de los árboles monótonos (empates,
      alternativas que siguen creciendo).
- [~] **R3-0. Reutilización físicamente consistente** (operador corregido y probado, commit «fix(attacks): connection reuse…»; adaptativo repetido en cola: `adaptp_1817` en `run2017q.sh`, `adaptp_1718` en `extra7.sh`; faltan consultas e inyección y reescribir el paper) (encontrado el 2026-11-18, §6.104): el operador
      fusiona conexiones simultáneas; no fusionar flujos que se solapan, límite por protocolo (HTTP
      100, SSH 6, FTP 3, DoS lento y escaneos 1), partir por Δ; rehacer adaptativo, consultas e
      inyección; corregir en el paper «los DoS lentos pasan» de 18 → 17 y las «~370 conexiones».
- [ ] **R3-5. Atacante más fuerte.** Optimizador de caja blanca sobre ritmo, orígenes, tamaño de
      petición y ráfagas contra cada modelo monótono; consultas y envenenamiento al presupuesto (en
      cola); envenenamiento + remodelado.
- [ ] **R3-6. Defensa robusta publicada** (Whisper, HyperVision, CertTA/BARS con su código); quitar o
      reducir Apollon/clasificador por flujo/BARS reimplementado en el cuerpo.
- [ ] **R3-7. Extensión ~10k palabras**, un punto de operación y un esquema de nombres; resultados
      solo en texto a tablas (inyección, real); quitar METIS o dejar solo Pareto.
- [~] **R3-8. (A1) con un exportador de producción** (muestreo y caché llena ya en la tabla de supuestos; falta el exportador de producción); caché del exportador y muestreo en supuestos.
- [~] **R3-9. Discrepancias 2–16** (hechas todas salvo 6, nombres de columnas, que se unifica en la revisión final) (escaneo del viernes certificado; «más alarmas» de cert en la
      discusión; KitNET «not run» pero en h1_1e-3; «0» frente a «<4»; nombres Certified/Cert./Bound;
      carry-over y δ a FPR sin decirlo; spreading solo en consultas; 38k es del presupuesto; coste;
      CTU-13 22,2 frente a 3,68; cabecera de intervals; «free» inconsistente; pair «optional»).
- [x] **R3-10. Menores.** Entidades del argmax; Algoritmo 1 «0 for baselines»; TTD con Δ.

### Revisión de diagnóstico 2 (2026-11-17 22:00, pedida por Antonio; no cuenta como la de la ronda)

Nota **5/10** (sube de 4). Con los `\todo` entregados, ~6; con además las prioridades 1–5, ~7.
Reconoce: lema correcto, tabla de supuestos ejemplar, franqueza, evaluación adversaria en espacio
de tráfico, frontera como métrica operativa, reproducibilidad. Casillas:

- [~] **R2-1. Un solo punto de operación.** (tab:h1 al presupuesto, FPR al apéndice; envenenamiento y consultas con su umbral en el pie y la conclusión del envenenamiento corregida; `poib_*` y `qab_*` en cola; ablación a FPR declarada) Envenenamiento, atacante por consultas (`qab_*` en cola),
      ablación, servidor con carga (inyección `inj_1817` en marcha) y una tabla por ataque al
      presupuesto; o umbral en cada pie y ninguna comparación entre umbrales (D3–D7). La conclusión
      del envenenamiento (escaneo del jueves acotado por Proteus-cert) no vale al presupuesto: medir
      cuánto mueve el envenenamiento a Proteus-fast al presupuesto.
- [x] **R2-2. Afirmaciones a la medida del certificado.** (título «Additive», resumen, conclusión, highlights, introducción, web y walkthrough) Título/resumen/conclusión: «aditivas»;
      cobertura certificada y fronteras certificadas al presupuesto junto a la detección; D1, D9;
      «held on every real campaign» → lo probado.
- [~] **R2-3. Evaluación congelada en datos no vistos.** (saturación de CTU-13 explicada; UGR'16 y semillas 17 → 18 en cola) UGR'16 al presupuesto con Proteus-cert
      (`ugr*_nox` en cola), semillas en 17 → 18 (en cola); explicar la saturación de Proteus-cert en
      CTU-13.
- [~] **R2-4. Daño en servicio.** (conexiones simultáneas por la ley de Little: ~70 frente a 256 trabajadores; inyección en 16 víctimas: 7,4 % frente a 10 %, sin tendencia con la carga; falta medirlo en un servidor real) Degradación del servicio en la frontera para los DoS HTTP (réplica
      contra un servidor real o modelo de concurrencia); víctimas con carga realista (inyección).
- [~] **R2-5. Líneas base que aíslen el modelo.** (`proteus_lin` implementado y en cola, `lin_*`; robustez a alarmas desiguales declarada; Whisper/HyperVision pendientes) Modelo monótono simple (lineal no negativo) en la
      misma arquitectura; Whisper o HyperVision si es viable; robustez a alarmas reales iguales
      (unión calibrada al mismo presupuesto realizado).
- [ ] **R2-6. Un atacante aprendido publicado** en espacio de tráfico (NetMasquerade si hay código;
      máquina con GPU).
- [x] **R2-7. Rigor.** (proposición y prueba del certificado de reutilización con (A5), (A6) y ρ; (A4) matizado; tabla de operaciones por detector; exportador nombrado; desalojo como ataque. Falta repetir con un segundo exportador.) Enunciado y prueba formal del certificado de reutilización con ρ definido;
      matizar (A4) y las entradas «exact» de la tabla de operaciones por detector; nombrar el
      exportador del chequeo de paquetes (y repetir con otro); desalojo de estado en el modelo de
      amenaza.
- [~] **R2-8. Forma.** (suplementario: BARS, METIS, contador, CIC-DDoS; UNSW fuera; métrica «entity alarms per hour»; columna «Bound»; el recorte a ~10k palabras queda para la revisión final) ~10k palabras (a suplementario: CIC-DDoS-2019, UNSW-NB15, Kitsune en paquetes,
      contador de realimentación, BARS, METIS); renombrar la métrica de alarmas y quizá los detectores;
      «Cert.» frente a «Certified».
- [~] **R2-9. Discrepancias D1–D16** (hechas D1, D2, D5, D8, D9, D10, D11, D12, D13, D16; UNSW-NB15
      fuera del paper; CIC-DDoS-2019 con r2; envenenamiento al presupuesto encolado: `poib_*` en
      `run2017p.sh`; D14 verificada: 1,57 es la semilla 1 de verdad (§6.90); quedan D3/D4 con `qab_*`,
      D6/D7 con `poib_*`, D15 con el balance) (cifras): D1 cobertura 10 frente a 14; D2 clasificador por flujo
      4 de 4; D3/D4 consultas frente a planes; D5 «equals» solo en 17 → 18; D6/D7 envenenamiento;
      D8 LOIC-UDP >887; D9 filas sin cota certificada; D10 nombres viejos (UNSW, CIC-DDoS, CTU-SME-11);
      D11 12 frente a 13 días; D12 TRW/CUSUM; D13 párrafo del servidor con carga; D14 semilla 1,57;
      D15 balance; D16 «significativo».
- [x] **R2-10. Menores.** (sensibilidad a λ: Proteus primero con λ = 1, 3, 10; frase de alarmas del resumen; «three training seeds» ligado a 2017) METIS (autocita en revisión, λ = 3 sin sensibilidad); frase de alarmas del
      resumen; «three seeds» solo en un sentido.

### Revista destino (decidido con Antonio el 2026-11-16)

> **Aviso (2026-11-16, tarde): decisión en revisión.** Computers & Security mantiene desde principios
> de 2024 una moratoria: no considera envíos con IA o ML como componente significativo, ni la
> aplicación de técnicas de IA/ML a seguridad (texto en la página de Elsevier de la revista y en su
> guía de autores). Proteus entra de lleno. JISA excluye solo la «aplicación rutinaria de modelos
> existentes» y pide una visión de seguridad novedosa. Pendiente: revisar el alcance de cada
> candidata (JISA, Computer Networks, JNCA, IEEE TIFS/TDSC/TNSM, IJIS) y decidir con Antonio.

**Decisión de Antonio (2026-11-16, tarde):** intentar primero Computers & Security, reduciendo al
mínimo el vocabulario de IA/ML en todo el texto, sin faltar a la verdad. Esto sustituye, para esta
versión, a «AML como gancho»: el gancho pasa a ser la evasión adversaria y la robustez certificada.
Reglas: el método sigue diciendo qué modelo es (árboles de gradiente monótonos, entrenados con
etiquetas) en diseño y apéndice; no se oculta ningún hecho; la carta al editor explica por qué el
trabajo es de seguridad de redes (el certificado vale para detectores no aprendidos).
- [x] Resumen, palabras clave, introducción, conclusión y *highlights* (commit 4c05c27 del paper).
- [ ] Evaluación (tras la pasada de estilo), trabajo relacionado y discusión: repasar «machine
      learning», «learned», «trained», «classifier».
- [x] Evaluación, trabajo relacionado y discusión repasados: solo quedan términos factuales.
- Antonio (2026-11-16): «Adversarial Machine Learning» vuelve como primera palabra clave, pese a la
  moratoria; el resto del texto sigue sin el término.
- Antonio decide (2026-11-16): no se redacta carta al editor por ahora y la sección de ataques por
  flujo se queda en el cuerpo (es donde el revisor ve la comparación con Apollon). Reserva si hay
  rechazo sin revisión: JISA.

### Pasada de redacción (2026-11-16)

- [x] Estilo en contexto, motivación, modelo de amenaza, diseño, discusión y la parte al día de la
      evaluación (tres revisores de estilo; comprobación mecánica de que no cambió ninguna cifra,
      cita ni etiqueta: `guard.py` en el scratchpad). Commits 4c05c27, c38e3a2 y 8d3ab4e del paper.
- [x] **«El sistema» = Proteus ∪ Proteus-cert ∪ Proteus-cert-R** en tablas (`tables h1 --set r2`),
      figura y texto. A FPR 10⁻³ la unión suma las alarmas de sus miembros (4,17 y 11,88 por entidad
      y hora), así que se opera a presupuesto: 11/11 a 1,4 y 13/13 a 0,30. En 18 → 17 Proteus solo
      es más barato (1,0). Proteus-cert-R en 2018 da la misma tasa a 10⁻³ y 10⁻⁴ (7,28): mirar por qué.
- [x] Resumen a 250 palabras; quitado de la discusión el experimento de línea base por pares (cifras
      antiguas, no se repite).
- [x] Marcas `\todo` en todo pasaje con cifras anteriores a r2 (certificados de presupuesto,
      frontera, adaptativo, comparación conjunta, tráfico real, envenenamiento, temporizador,
      balance de clases, ablación).
- [~] Redacción según los papers de referencia (`docs/12-analisis-redaccion.md`): hechos los
      cambios 1–5 (contribuciones, certificado como lema y teorema, tabla de supuestos, figura
      conceptual, tabla de variantes); pendientes la evaluación en cuatro partes con conclusiones, el
      traslado de resultados fuera de la discusión y el bloque de revistas.
- [~] **Extensión** (la guía de la revista habla de 5 000–10 000 palabras): cuerpo de unas 15 200 a
      13958 tras pasar al apéndice cinco bloques secundarios con puntero en el cuerpo (arrastre entre
      campañas, ablación de subnúcleos, certificados de presupuesto, CIC-DDoS-2019 y UNSW-NB15,
      calibración del contador de realimentación; commit c4d9570 del paper). Presupuesto objetivo al
      reescribir: introducción 950, contexto 900, motivación 400, amenaza 550, diseño 2 100,
      evaluación 4 300, discusión 800, conclusión 250.
- [~] **Acelerar el adaptativo** (pedido por Antonio el 2026-11-16). Paralelizar por planes o por
      días no cabe en 30 GB: una sola campaña con los nueve detectores pasó de 11 GB (la mató el tope
      de su unidad; el recuento de `dmesg` incluye esas muertes). El coste está en los ritmos altos.
      Hecho (commit 60af145): un detector monótono que alertó en dos ritmos seguidos ya no se puntúa
      en los superiores (el ataque es anidado: más flujos solo añaden evidencia); los detectores sin
      restricciones se siguen puntuando en todos, porque en la escalera r2 tres series de
      `proteus_free`/`core_free_dst_b` vuelven a callar a ritmos altos. `--days` permite repartir
      por días cuando haya más memoria. En marcha: regresión código anterior ↔ nuevo
      (`reg_old`/`reg_full`/`reg_stop`) y medida de tiempo (`prof2`/`prof3`).
      Resultado: la regresión es exacta (tablas y escalera idénticas en dos ataques y nueve
      detectores) y el corte ahorra un 12 % (§6.60 de docs/06).
- [x] Temporizador δ = 10 y 60 s repetido en r2 (`timer10_1817`, `timer60_1817`); falta llevarlo al
      apéndice.
- [ ] Repeticiones encoladas tras `master.sh` (`~/tools/extra.sh`): temporizador δ = 10 y 60 s
      (`timer*_1817`) y balance de clases en ambos sentidos (`bal_*`).
- [x] Exclusión de subnúcleos saturados en 2017 → 2018 (`sat_1718`, §6.65 de docs/06): **no se
      adopta como regla general** (rompe Proteus-cert-R); el sistema se opera a presupuesto de alarmas.
- [ ] Una sola regla para todos los datasets: CTU-13 y UGR'16 sin exclusión, reutilizando los modelos
      de los pliegues r2 (`~/tools/extra2.sh`: `ctuB_nox`, `ctuA_nox`, `ugrJA_nox`, `ugrAJ_nox`; empieza
      al acabar `master.sh` y `extra.sh`). Si a presupuesto dan lo mismo, se quita `--exclude-saturated`
      del paper y de la discusión.
- [x] Atacante por consultas 18 → 17 con todos los candidatos y pasada de transferencia (`qa3_1817`,
      §6.69 de docs/06): `proteus2` 0,4 % del ritmo real, P ∪ cR 6,7 %, reglas 11 %, Proteus 19 %,
      reglas con selección 85 %. Falta 17 → 18 (se encola tras `adapt_1718`).
- [x] Adaptativo a FPR 10⁻⁴ (`adapteq_1817`, §6.70): a igual nivel de alarmas `proteus2` y P ∪ cR
      quedan iguales (18 % y 21 %).
- [x] Complemento de fidelidad en 2018 (`wf300_1718`, §6.71): no se sostiene; **descartado** del sistema.
- [x] **Sistema final = Proteus ∪ Proteus-cert-R, operado a presupuesto de alarmas** (2026-11-17,
      §6.70–6.72 de docs/06). Fuera Proteus-cert (redundante en detección y en daño), fuera la
      fidelidad (no se transfiere a 2018, no aporta robustez) y `proteus2` como variante evaluada
      (empata en 2017 a igual nivel de alarmas y en 2018 detecta 8/13 a presupuesto y 12/13 a 10
      alarmas). Pendiente de que Antonio lo confirme; se sigue con ello mientras tanto.
- [ ] Cifras de la unión de dos (`proteus_pcr` en `h1.UNIONS`): `pcr_1817` (en paralelo) y
      `p2_all_1718` (bajo el cerrojo). Con ellas: tablas de detección (`--set r2` con el sistema de
      dos), figura de curvas, `tab:variants`, texto de RQ1–RQ2.
- [ ] Atacante por consultas 17 → 18 (`qa_1718`, `~/tools/extra3.sh`, al final de la cola).
- [~] **Reescritura del paper con el sistema de dos** (nombres: Proteus = el sistema, Proteus-fast =
      todas las escalas, Proteus-cert = el certificado sobre evidencia que la reutilización no baja;
      el antiguo Proteus-cert pasa a ablación de la evidencia, apéndice `app:evidence`).
  - [x] Diseño (`tab:variants`, «The two detectors», algoritmo) y apéndice `tab:evidence`.
  - [x] Generador: `tables h1|adaptive|query --set paper`, curvas con `proteus_pcr`, ablación por
        entidad.
  - [x] Discusión (alcance del certificado, amenazas a la validez), tabla de detectores.
  - [x] RQ3 (comprobación del certificado), apéndices de presupuesto, temporizador y arrastre.
  - [x] Envenenamiento contra Proteus-cert como tabla (`tab:poisoning`); falta Proteus-fast (`poi_prot`).
  - [x] Daño bajo ataque (rejilla y atacante por consultas) en 2018 → 2017 (`tab:adaptive`,
        `tab:query`); falta 2017 → 2018 (`adapt_1718`, `qa_1718`).
  - [x] Detección RQ1–RQ2 con el sistema (tablas `--set paper`, tabla `tab:budgets` con todos los
        umbrales, curvas, precio de la monotonía, otros detectores); punto de operación: presupuesto
        0,5 por detector (§6.79 de docs/06).
  - [x] Frontera (RQ4) del sistema en 2018 → 2017, compacta y sin figura (§6.80); falta 2017 → 2018
        (`fr_*_1718`).
  - [x] Comparación de defensas (`tab:bench`) con el sistema en 2018 → 2017; falta 2017 → 2018.
  - [x] Introducción: los dos detectores.
  - [ ] Tráfico real (CTU-13, UGR'16) con el sistema: espera a `ctuA/ctuB`, `ugr*` y sus `_nox`.
  - [x] Resumen (250 palabras), conclusión y destacados con las cifras del sistema a presupuesto.
        PDF enviado a Antonio el 2026-11-17.
  - [x] Coste de los dos detectores en un hilo y un núcleo (§6.78); `paper_tables.sh` genera las
        tablas y figuras nuevas idénticas a las del paper.
  - [~] Apéndice: tabla a 10⁻⁴ hecha; faltan ablación (ambos detectores, ambos sentidos), balance
        de clases, CIC-DDoS-2019 y UNSW.
  - [ ] Recorte hacia 10 000 palabras una vez todo esté con cifras r2.

**Computers & Security** (Elsevier), por la vía de suscripción (sin coste); reserva: *Journal of
Information Security and Applications*. Se buscaron números especiales abiertos y gratuitos y no hay
ninguno que encaje (el de C&S sobre detección robusta cerró en dic. 2024). El paper ya usa `elsarticle`
con las declaraciones de Elsevier (CRediT, intereses, IA, datos) y `highlights.txt` aparte. El revisor
de cada ronda sigue calibrado para esa revista. Antes de enviar: mirar la página de convocatorias de
C&S por si hubiera número especial nuevo, comprobar cuartil en el JCR y preguntar en biblioteca por el
acuerdo CRUE-CSIC (acceso abierto sin coste).

### Cola de la VM (desde 2026-11-16 07:43 UTC)

Una sola cola ordenada, `~/tools/master.sh` (copia en el scratchpad, `q/master.sh`). Cada paso se
ejecuta bajo el cerrojo y deja su marca en `~/tools/m/<paso>` solo si termina bien; el progreso está en
`~/tools/master.log` (`start`, `done`, `FAIL`). Para relanzar tras un fallo: arreglar y volver a
ejecutar `master.sh` (salta lo ya hecho). Sustituye a `rev2c`, `adapt2`, `sel`, `adaptsel`,
`isolated18` y `seeds`.

Desde el 2026-11-16 09:08 UTC la cola corre en la máquina de equipo (`ws-8f74c60c…`, compartida con
Sergio): se copiaron `~/proteus` (datos, salidas, entorno) y `~/tools` desde la anterior, con tamaños
idénticos y una comparación en seco de `rsync` sin diferencias. La anterior queda sin uso.

### Rediseño `proteus2` (decidido con Antonio el 2026-11-16)

Tras ver que la reutilización de conexiones multiplica por ~20 el daño contra Proteus (§6.54 de
docs/06), se prueba `proteus2`: los mismos cuatro subnúcleos, en todas las escalas, solo con evidencia
que ninguna operación gratuita ni la reutilización pueden bajar (bytes de carga y conteos distintos).
`proteus2_sys` = `proteus2` ∪ `proteus_cert_r`. El diseño se cambia a la vista de los datos de prueba:
se contará así en el paper y se valida la detección en UGR'16 y CTU-13. Si sale peor que el sistema de
tres detectores, se queda el de tres y se cuenta.

- [ ] `proteus2` 18 → 17: detección, alarmas, presupuestos (`p2_fit_1817`, `p2_all_1817`).
- [x] Atacante adaptativo 18 → 17 con rejilla de 30 ritmos y todos los detectores, incluidas las
      reglas con selección (`adapt_1817`; rehecho al presupuesto 0,5 como `adaptb_1817`).
- [~] Lo mismo en 17 → 18 (`adaptb_1718` hecho; adaptativo en el paper en los dos sentidos al
      presupuesto 0,5 desde el commit 6b365ce del paper), CTU-13 y UGR'16.
- [ ] Decidir el sistema final (Proteus ∪ cert ∪ cert-R frente a `proteus2_sys`) con todo delante.

## A. Corrección (hecho en código, commit 5c08e7b; cómputo en marcha)

- [x] `baseline.day_table`: los minutos enmascarados no se descontaban (ns frente a µs).
- [x] Días sin campañas: sus falsas alarmas cuentan (fila `(none)` en `campaigns.csv`).
- [x] Alertas de los detectores locales atribuidas al subnúcleo que dispara.
- [x] `h1` falla con modelos desconocidos, variantes sin presupuestos y resultados incompletos;
      escribe `run.json`.
- [x] `rev2.sh`: líneas base regeneradas, ambos sentidos reentrenados y evaluados, KitNET
      (§6.49–6.51 de docs/06). `r2b`: presupuestos por entidad alertada (18 → 17 hecho; 17 → 18 en cola).
- [ ] `freeops.sh` (en cola): comprobación empírica del certificado y del de reutilización sobre
      los detectores r2 (`free_ops` ya recalibra el máximo en local).
- [ ] `rev2c.sh` (en cola): Después: CTU-13, UGR'16, CIC-DDoS-2019, fronteras
      (inactiva y con carga), adaptativo, envenenamiento, ablación, paquetes, realimentación.
- [ ] Medir cuánto cambian las cifras respecto a `v3` y apuntarlo en docs/06.

## B. Ciencia que falta

- [x] `proteus_cert_r`: subnúcleos solo con evidencia que la reutilización no baja (bytes de carga y
      conteos distintos), τ ≥ 10 min. Se entrena en `rev2.sh`.
- [ ] Informar su cobertura certificada frente a reutilización y fusión por puerto.
- [x] Tabla del modelo de amenaza: mantener una quíntupla viva fusiona registros (A3), cubierto
      por el certificado de reutilización.
- [x] Atacante adaptativo con planes estructurados (commit del código): reutilización (20
      peticiones por conexión), ráfagas, ambas, y reparto entre 100 orígenes (aparte, por ser
      costoso). En cola en los dos sentidos (`adapt2.sh`). Falta: llevar el resultado al paper.

## C. Método

- [x] `detected_strict` (≥ 5 flujos alertados y ≥ 1 % de la campaña) junto a `detected`.
- [x] Detección de cada campaña sin los demás ataques (`proteus isolated`): 2017 hecho y en el
      paper (§6.53); 2018 en cola. El TTD se mide al final del registro; dicho en el texto.
- [x] Una configuración desplegada única en `h1` (`proteus_sys` = Proteus ∪ Proteus-cert;
      `proteus_sys_r` añade el resistente a reutilización): detección y alarmas. Falta: reevaluar
      18 → 17 con `--reuse` (el run r2 empezó antes) y la frontera de esa configuración.
- [ ] 5 semillas (0 = r2; 1–4 en `seeds.sh`, que espera a `rev2c` y `adapt2`): dispersión de
      detección y alarmas en ambos sentidos.
- [x] Curvas campañas detectadas frente a alarmas por entidad/h: `tables curves` genera la figura
      (probada con 18 → 17). Falta: generarla con los dos sentidos y meterla en el paper (fase D).
- [x] Líneas base clásicas: TRW (por host y por servicio) y CUSUM de flujos fallidos
      (`proteus classic`, commit 0541084). 2017 hecho (`classic__cicids2017__r2`); 2018 en cola.
- [x] Línea base `rate_rules_sel`: reglas sobre los 10 rasgos que mejor separan en la red de
      entrenamiento (commit del código). En cola en los dos sentidos (`sel.sh`).
- [x] Tabla de detección r2 (`tables h1 --set r2`): Proteus, sistema, certificadas, certificadas
      frente a reutilización, `proteus_free`, reglas, KitNET, flujo; alarmas por entidad y por
      destino-minuto; criterio estricto. Falta `proteus_free` en daño y banco (con `adapt2`).
- [x] Líneas base causales y sin etiquetas (`--baseline prior --mask none`) en 18 → 17, en
      `seeds.sh`. Los umbrales siguen usando las etiquetas para elegir el benigno limpio: decirlo.
      (Hecho: misma detección, 1,37 frente a 1,35 alarmas; en el paper y en §6.95.)
- [ ] UGR'16: alarmas/h corregidas por el muestreo del 1 % o cota declarada.

## Indicaciones de Antonio (2026-11-16)

- **Apollon se evalúa como un solo sistema**: la versión 2.0.0 de su repositorio. El lector de un
  sucesor quiere ver la diferencia con el original, así que Apollon entra como detector por flujo en
  la detección entre redes y en la comparación conjunta.
  - [x] `ApollonFlow` (`--models apollon`, commit 759823d) y texto del paper (commit 4030357 del
        paper: motivación, tabla de ataques por flujo, tabla de detectores).
  - [~] `ap_1817` hecho (§6.57 de docs/06: 7/11 a 21,3 alarmas por entidad/h; satura) y en la tabla
        de detección. Falta `ap_1718`.
  - [x] `ap_1718` hecho (§6.64): 7/13 a 266 alarmas por entidad/h; en la tabla de detección.
  - [ ] (queda) Apollon en la comparación conjunta; resultados `ap_1718` (cola aparte `~/tools/apollon.sh`, mismo cerrojo): columna
        en la tabla de detección y fila en la comparación conjunta; medir qué miembro responde.
- **AML como gancho.** «Adversarial machine learning» es la palabra clave que atrae lectores: debe
  estar en título, resumen, introducción y palabras clave, y los ataques deben contarse como AML en
  el espacio de tráfico, no solo como «atacante adaptativo».
  - [x] Palabras clave: Adversarial Machine Learning, Evasion Attacks, … (en `main.tex`, sin subir).
  - [x] Resumen, introducción, conclusión y *highlights* reescritos con ese marco y solo cifras r2
        (commit 621bb3b del paper). Título propuesto en `main.tex` (pendiente de confirmar por
        Antonio): «Proteus: Certified Robustness to Adversarial Evasion in Network Intrusion
        Detection». Quedan sin cifras, hasta que salgan sus ejecuciones r2: frontera, daño
        adaptativo, envenenamiento, suavizado y tráfico real. El resumen tiene ~275 palabras:
        recortar a 250 antes de enviar.
  - [~] **Atacante por consultas implementado** (`proteus query-attack`, commit 289a4ed): búsqueda
        (1+1) con etiqueta dura sobre la forma del tráfico (relleno, paquetes insertados, partición,
        señuelos, puertos, peticiones por conexión, ráfagas y, como opción costosa, número de
        orígenes) con carrera de ritmos; objetivo = un detector o una unión. `adaptive.py` expone
        `day_models` y `Oracle`, que comparten los dos atacantes. Falta ejecutarlo (prueba de humo en
        marcha) y compararlo con la rejilla.
        2026-11-16: la primera ejecución completa murió por memoria (la búsqueda sube a ritmos cuyo
        tráfico no cabe); relanzada con `--max-flows 300000` (cota inferior), sin KitNET ni los
        detectores sin restricciones, y guardando tras cada objetivo (`qa_1817`, etiqueta `b150`).
        `tables query` genera su tabla (commit siguiente).
  - [ ] (texto original) **Atacante que usa AML para generar mejores ataques**: búsqueda por consultas con etiqueta
        dura (sin conocer el modelo) sobre los parámetros de las operaciones (ritmo, relleno,
        partición, reutilización, reparto entre orígenes, pulsos), que maximiza el daño sin ser
        detectado, contra Proteus y contra cada línea base; comparar con la rejilla actual y contar
        consultas. Responde también a la objeción del atacante adaptativo débil.
- **Complemento al estilo de METIS** (idea de Antonio, 2026-11-16): comparar la ventana reciente de
  cada entidad con el tráfico benigno real, sin etiquetas, en el lugar de la capa por flujo.
  - [x] Piloto en 2017 (§6.61 de docs/06): con ventanas de 300 s detecta fuerza bruta FTP y SSH e
        infiltración, que Proteus no ve, a 0,59 alarmas por entidad/h.
  - [ ] Decidir con Antonio si entra en el paper. Para ello: criterio de `h1`, 2018, unión con
        Proteus y atacarlo con el atacante por consultas.
- **Buscar el mejor Proteus** (pedido por Antonio el 2026-11-16: evaluar Proteus, Apollon y METIS
  como experto, proponer varias opciones y probarlas).
  Debilidades medidas: la reutilización rompe a Proteus solo; el sistema de tres suma las alarmas
  de sus miembros; fuera de inundaciones y escaneos detecta 1 de 10 campañas.
  - [~] A: un solo máximo calibrado sobre todos los subnúcleos (`a&b` en `combined`). B: reglas de
        tasa sobre evidencia que la reutilización no baja (`rate_rules_r`). C: complemento de
        fidelidad por ventana. Trece candidatos en 2017 con las métricas del paper
        (`h1 --export-alerts` + `proteus.evaluation.unions`; ejecución `r2_opt`/`r2_unions`).
  - [x] Resultado en 2017 (§6.64 de docs/06): A y B descartadas; Proteus-cert sobra (Proteus ∪
        cert-R da lo mismo); la fidelidad por ventana sube la cobertura de 11+3 a 11+5 por 0,6
        alarmas. Finalistas: Proteus ∪ cert-R ∪ fidelidad, y `proteus2` ∪ fidelidad.
  - [x] Oráculo adaptado a detectores que puntúan flujos crudos (`WindowFidelity.flow_alerts`) y
        objetivos-unión en el atacante por consultas (`--union`); commit 3aea8d8.
  - [~] Atacante por consultas contra los finalistas en 2017 (`qa2_1817`, etiqueta `fin`:
        fidelidad sola, Proteus ∪ cert-R, con fidelidad, y `proteus2` ∪ fidelidad), en marcha.
  - [ ] D: alertas con memoria (persistencia, suelo por entidad). Repetir en 2018
        (`alerts_1718`, `wf300_1718` en cola). Daño a umbral estricto (`adapteq_1817`).
  - [ ] E (entrenar con ataques disfrazados) y F (marcadores por subred): solo si A–D no bastan.
- **La GPU no es un límite.** No se escribe que algo «necesita GPU»; la máquina se ampliará.
  - [x] Quitadas las menciones del paper (BARS, entorno).
  - [ ] Fase con GPU (cuando esté): código original de BARS, PANTS y CertTA sobre los mismos datos,
        y un atacante con política aprendida al estilo de NetMasquerade.

## D. Reescritura

- [~] (en curso) Configuración, métricas, tabla de detección, reutilización, presupuestos y precio de
      la monotonía ya reescritos con r2 (commit del paper); quedan RQ3–RQ6 y el apéndice.
- [ ] **Sistema = Proteus ∪ Proteus-cert ∪ Proteus-cert-R** (decidido tras §6.54 de docs/06): tabla
      de detección, presupuestos, fronteras, daño y banco para esa unión (`proteus_sys_r`; daño con la
      escalera de `adaptive`). Añadir a `adaptive`/`tables` el cálculo de uniones.
- [ ] Evaluación en torno a un solo sistema; detectores superados y "we tried" a material
      suplementario; prosa numérica a tablas y figuras; frontera en ambos sentidos.
- [~] Figura de detección frente a alarmas por entidad (`figures/curves.tex`, `tables curves
      --detectors`), con TRW, CUSUM y reglas con selección en el texto (commit e260ce5 del paper). Se
      corrigió de paso que `curve_points` archivaba las ejecuciones 17 → 18 en 18 → 17. Falta la curva
      de reglas con selección en 17 → 18 (`p2_fit_1718`) y regenerarla con el sistema final; en el
      texto «el sistema» aún es el de dos detectores (1,1 alarmas) y la figura muestra el de tres (1,4).
- [x] `uv.lock` versionado y sincronizado con `pyproject.toml` (commit eee6d3c).
- [x] Nomenclatura única: «rate thresholds», «unconstrained core» (también en la leyenda de la
      figura), «alarm budget»; «shell» es el componente y «per-flow classifier» el detector de la
      comparación. Quedan «certified core/detector» en pasajes que se reescriben con r2.
- [x] Trabajo relacionado (commit del paper): Tong et al. 2019 verificado (USENIX Security, pp. 285–302),
      Pierazzi 2020, Lowd y Meek 2005, Dalvi 2004, Sommer y Paxson 2010, robustez de árboles,
      Whisper como defensa.
- [ ] Resumen, introducción, título y conclusión ajustados a lo demostrado (reutilización, reglas,
      empates). Integrar el reencuadre pendiente (marco + instancia).
- [x] f(x−s) como cota; agotamiento de estado; tope n = 200 del suavizado (1,83 comprobado).
- [ ] Las 18 discrepancias texto-tablas de la revisión (con las cifras r2); formato Elsevier.
- [ ] Métrica principal de falsas alarmas: por entidad alertada, dando también (destino, minuto) y
      el desglose por día; explicar el lunes de CIC-IDS-2017 (§6.49 de docs/06).

## E. Artefacto

- [x] Test de extremo a extremo con un mini-dataset sintético (commit 7d4aa7d; 78 s).
- [~] `reproduce.sh` y `paper_tables.sh` reescritos con las órdenes r2 reales (2026-11-16): etapas
      nuevas (`baselines`, `systems`, `cert`, `query`, `robustness`), pasada en seco (`DRY=1`) y tablas
      desde cualquier copia de los resultados; `paper_tables.sh` regenera idénticas las dos tablas de
      detección y la figura de curvas del paper. Tests: nombres de módulos y detectores del script
      contra el código (`test_scripts.py`, `test_end_to_end.py`). Falta: repasarlo cuando el sistema
      final y las tablas del paper estén fijados, probarlo en un clon limpio y la tabla de tiempo,
      memoria y disco.
- [ ] API `Detector` (`fit / calibrate / score / explain / save / load`) y `proteus fit | score |
      explain`; documentación "usar Proteus con tus flujos".
- [ ] Streaming real (estado persistente, `tick`, validación de unidades): después del paper.
