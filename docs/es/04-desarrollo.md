# 04 Desarrollo

## Reglas de layout

- El parseo puro vive bajo `src/parse/<fuente>/<concern>.rs`.
- La recolección por plataforma vive bajo `src/platform/<os>/`; cada módulo de
  SO expone las mismas funciones de recolección.
- Los modelos compartidos viven bajo `src/model/<concern>.rs`.
- Las reglas viven bajo `src/review/<concern>.rs`.
- Las llamadas de red activas viven bajo `src/probe/` y `src/dns/`.
- Mantené archivos pequeños y agregá `tests.rs` hermano junto al módulo al
  sumar tests unitarios. Los fixtures de integración pueden vivir en `tests/`.

## Chequeos locales

```bash
bash scripts/ci.sh
```

El gate ejecuta formato, clippy con warnings como errores, tests, package y
chequeo de cero dependencias; `cargo-audit` corre si está instalado.

## Dependencias

`netsrs` no tiene dependencias externas y usa `#![forbid(unsafe_code)]`.
Agregar una dependencia requiere una decisión explícita; el código de
plataforma usa llamadas a procesos std acotadas y lecturas de archivos en lugar
de crates adicionales.
