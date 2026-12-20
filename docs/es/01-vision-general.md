# 01 Visión general

`netsrs` concentra la lógica reutilizable para monitorización de red local:
modelos compartidos, parsers puros de snapshots de red del sistema,
recolectores por plataforma, reglas de revisión, constructores de resumen y
reporte, sondeos TCP acotados y un cliente DNS wire sin dependencias.

## División de responsabilidades

| Capa | Responsabilidad |
| --- | --- |
| `rscluster/netsrs` | Modelos, parsers, recolección por plataforma, reglas, sondeos, esquema de reporte |
| `xfetch-layers/net` | Protocolo de capa, flags CLI, ayuda gradual, render JSON/texto |

`netsrs` nunca depende de xfetch ni del crate de la capa. No tiene dependencias
externas y deniega código unsafe fuera del módulo aislado
`platform/windows/ffi`.

## Mapa de módulos

- `address`: versión de IP, CIDR, normalización de MAC y helpers hex de procfs.
- `model`: interfaces, rutas, vecinos, sockets, DNS, tráfico, firewall,
  wireless, diagnósticos, alcance de revisión y snapshot.
- `parse`: parsers puros de procfs, `/etc`, salida de `ip`/`iw`, texto de
  firewall, fixtures JSON de Windows y texto de utilidades de macOS
  (`ifconfig`, `netstat`, `scutil`, `arp`, `ndp`, `pfctl`, `socketfilterfw`,
  `ipconfig`).
- `platform`: recolectores por SO (`linux/`, `windows/`, `macos/`, `unsupported`).
- `review`: reglas de listeners, configuración e higiene.
- `dns`: encode/decode DNS wire y consulta UDP acotada.
- `probe`: resolución de host e intento TCP connect.
- `snapshot`, `summary`, `report`, `traffic`: ensamblado, agregación y tasas.

## Política de plataformas

Linux está implementado con procfs/sysfs, `/etc` y llamadas acotadas a `ip`,
`iw`, `nft` e `iptables-save`. Windows 10+ está implementado con llamadas
directas a APIs Win32 a través del módulo aislado `platform/windows/ffi`:
IP Helper (`GetAdaptersAddresses`, `GetIpForwardTable2`, `GetIpNetTable2`,
`GetExtendedTcpTable`, `GetExtendedUdpTable`, `GetIfTable2`), WLAN
(`WlanOpenHandle`, `WlanEnumInterfaces`, `WlanQueryInterface`), COM
(`INetFwPolicy2`), snapshots de procesos con Toolhelp y el registro para sufijos
de búsqueda DNS. macOS está implementado con llamadas acotadas y de solo lectura
a `ifconfig`, `netstat`, `scutil`, `arp`, `ndp`, `networksetup`, `ipconfig`,
`pfctl` y `socketfilterfw`, más `/etc/hosts` y un respaldo DNS en
`/etc/resolv.conf`, parseados por parsers puros bajo `src/parse/macos/`. Otras
plataformas exponen errores explícitos de no soportado para que los callers
anoten y degraden con gracia.
