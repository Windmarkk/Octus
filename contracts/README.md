# contracts/

| Dosya | Durum | Kaynak |
|---|---|---|
| `events.schema.json` | **Güncel sözleşme** (Rust ➜ Python NDJSON olayları) | Rust tiplerinden üretilir |
| `scan_request.schema.json` | Frontend ➜ FastAPI isteği (Faz 8–9) | El yazımı |
| `draft/scan_event.schema.json` | Taslak: Faz 3–6 olaylarını (PortResult, TlsInfo, PassiveAlert) da içeren hedef tasarım | El yazımı, henüz uygulanmadı |
| `draft/core_config.schema.json` | Taslak: `--config <dosya>` arayüzü, çekirdekte henüz yok | El yazımı |

## events.schema.json'u yenileme

Rust tipleri tek doğruluk kaynağıdır; dosyayı elle düzenlemeyin.

```bash
cd core
UPDATE_CONTRACTS=1 cargo test --test schema_contract
```

`cargo test` şema ile Rust tiplerinin ayrışmasını yakalar (`tests/schema_contract.rs`).
Yeni olay tipi (ör. `PortResult`) eklendiğinde ilgili taslak bölümü `draft/`tan
alınıp Rust tipine dönüştürülür ve şema yeniden üretilir.
