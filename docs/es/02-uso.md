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
  `/proc/<pid>/fd`; sin privilegios esos campos quedan en `None` mientras la
  lista de sockets se devuelve igual.
- La recolección de firewall intenta comandos y archivos locales acotados; las
  reglas ilegibles producen `readable = false` y una `note`, nunca escalada de
  privilegios.
- `probe` devuelve `success = false` cuando falla la resolución o fallan todos
  los intentos TCP. `dns_query` es una llamada de red explícita e informa el
  `rcode` DNS aun cuando no haya registros (por ejemplo NXDOMAIN).
- Linux es la plataforma implementada; otros targets devuelven errores
  explícitos de no soportado que el ensamblado de snapshot convierte en notas.
- `WirelessLink.ssid` es dato crudo y los consumidores deben redactarlo por
  defecto.
