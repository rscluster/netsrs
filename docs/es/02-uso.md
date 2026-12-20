# 02 Uso

## Snapshot

```rust
let snapshot = netsrs::collect_snapshot();
let summary = netsrs::summarize(&snapshot);
println!("{}", netsrs::compact_summary(&summary));
```

`collect_basic_snapshot()` colecta interfaces, rutas, vecinos, sockets y DNS
para hooks. `collect_snapshot_with_processes(true)` resuelve dueños de sockets.

## Recolectores por feature

```rust
let interfaces = netsrs::collect_interfaces()?;
let routes = netsrs::collect_routes()?;
let neighbors = netsrs::collect_neighbors()?;
let sockets = netsrs::collect_sockets(false)?;
let dns = netsrs::collect_dns()?;
let hosts = netsrs::collect_hosts()?;
let traffic = netsrs::collect_traffic()?;
let firewall = netsrs::collect_firewall(false)?;
let wireless = netsrs::collect_wireless()?;
```

## Revisión

```rust
let diagnostics = netsrs::review(&snapshot, netsrs::ReviewScope::All);
```

Alcances: `Listeners`, `Config`, `Hygiene`, `All`. Los hallazgos llevan código
estable, severidad, categoría, mensaje y target.

## Tasas

```rust
let before = netsrs::collect_traffic()?;
std::thread::sleep(std::time::Duration::from_millis(500));
let after = netsrs::collect_traffic()?;
let rates = netsrs::traffic_rates(&before, &after, 500);
```

## Llamadas activas opt-in

```rust
let report = netsrs::probe(&netsrs::ProbeTarget {
    host: "127.0.0.1".to_string(),
    port: Some(443),
    timeout_ms: 1000,
})?;

let dns = netsrs::dns_query("example.com", netsrs::RecordType::A, 2000)?;
```

Ambas requieren una acción explícita del caller y nunca corren durante la
recolección de snapshot.

## Notas y limitaciones

- La recolección de snapshot registra fallos por recolector en
  `Snapshot.notes`; nunca entra en pánico cuando una fuente de plataforma no
  está disponible.
- `collect_sockets(true)` resuelve `pid`/`process` de forma best-effort desde
  `/proc/<pid>/fd` en Linux, desde los nombres de `Get-Process` en Windows y
  desde la columna `process:pid` de `netstat -anv` en macOS; sin privilegios o
  en procesos protegidos esos campos quedan en `None` mientras la lista de
  sockets se devuelve igual.
- La recolección de firewall intenta comandos y archivos locales acotados en
  Linux, `INetFwPolicy2` vía COM en Windows y `socketfilterfw` más `pfctl` en
  macOS; las reglas ilegibles producen `readable = false` y una `note`, nunca
  escalada de privilegios. Windows informa `backend = WindowsFirewall`
  (`windows-firewall`) y mapea cada perfil a políticas inbound/outbound. macOS
  informa `backend = MacosFirewall`
  (`macos-firewall`) con políticas global/stealth y reglas de aplicaciones del
  Application Firewall, ampliadas con políticas y reglas PF cuando `pfctl` es
  legible.
- `probe` devuelve `success = false` cuando falla la resolución o fallan todos
  los intentos TCP. `dns_query` es una llamada de red explícita e informa el
  `rcode` DNS aun cuando no haya registros (por ejemplo NXDOMAIN).
- Linux, Windows 10+ y macOS son las plataformas implementadas; otros targets
  devuelven errores explícitos de no soportado que el ensamblado de snapshot
  convierte en notas.
- Los recolectores de Windows llaman a APIs nativas Win32 (IP Helper, WLAN,
  firewall por COM, Toolhelp y el registro) a través de `platform/windows/ffi`;
  no lanzan comandos externos, por lo que los snapshots tardan milisegundos.
  Leen `%SystemRoot%\System32\drivers\etc\hosts` para los hosts. Los estados de
  vecinos se normalizan a minúsculas y se omiten entradas sintéticas
  multicast/broadcast. La señal wireless es el porcentaje de calidad de la API
  WLAN; SSID y canal salen de `WlanQueryInterface` cuando hay conexión.
- La recolección de macOS ejecuta utilidades de sistema acotadas y de solo
  lectura por ruta absoluta (`ifconfig`, `netstat`, `scutil`, `arp`, `ndp`,
  `networksetup`, `ipconfig`, `pfctl`, `socketfilterfw`) y lee `/etc/hosts` con
  respaldo DNS en `/etc/resolv.conf`. `netstat -anv` trunca endpoints IPv6
  largos con scope en sus columnas de ancho fijo, por lo que las filas cuyos
  endpoints no se pueden parsear se omiten; `netstat -inb` no informa paquetes
  descartados por separado, así que los contadores de descarte son `0`. Los
  enlaces wireless llevan estado y SSID cuando macOS no lo redacta
  (`ipconfig getsummary`, con respaldo `networksetup -getairportnetwork`);
  canal, señal, ruido y calidad quedan en `None` sin una fuente lenta o
  privilegiada. Las reglas PF suelen requerir root, así que los snapshots sin
  privilegios devuelven el estado del Application Firewall y `readable = true`;
  `readable = false` con `note` solo ocurre cuando ninguna fuente de firewall es
  legible.
- `WirelessLink.ssid` es dato crudo y los consumidores deben redactarlo por
  defecto.
