# 04 Desarrollo

## Reglas de layout

- El parseo puro vive bajo `src/parse/<fuente>/<concern>.rs` (`procfs`, `etc`,
  `iproute`, `firewall`, `windows`, `macos`).
- La recolección por plataforma vive bajo `src/platform/<os>/`; cada módulo de
  SO expone las mismas funciones de recolección. Windows y macOS están
  divididos por dominio (`interfaces`, `routes`, `neighbors`, `sockets`, `dns`,
  `traffic`, `firewall`, `wireless`). Los bindings y todo bloque `unsafe` de
  Windows viven bajo `src/platform/windows/ffi/`; macOS además tiene
  `command.rs` para el ejecutor acotado de subprocesos y `fsutil.rs` para
  lecturas acotadas de `/etc`. Linux conserva sus archivos por dominio.
  `platform/mod.rs` selecciona el backend y expone la etiqueta de origen de
  resolvers usada por los diagnósticos de revisión (`/etc/resolv.conf` en Linux,
  `GetAdaptersAddresses` en Windows, `scutil --dns` en macOS).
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

`netsrs` no tiene dependencias externas. El crate declara
`#![deny(unsafe_code)]`; solo `src/platform/windows/ffi/` permite `unsafe` para
las declaraciones FFI de Win32 escritas a mano y sus wrappers seguros. Agregar
una dependencia requiere una decisión explícita; el código Unix usa llamadas a
procesos std acotadas y lecturas de archivos en lugar de crates adicionales.
