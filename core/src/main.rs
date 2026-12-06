//! Octus çekirdek motoru CLI'si.
//!
//! Sözleşme: stdout = NDJSON olay akışı, stderr = insan-okunur loglar.
//! Çıkış kodları için bkz. `octus_core::exit`.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};
use octus_core::{banner, discovery, passive, portscan, tls};
use octus_core::events::{
    generate_scan_id, run_with_lifecycle, validate_scan_id, Envelope, VerifiedTarget,
};
use octus_core::{exit, CoreError, Event, EventSink, Limits, Module, ScopedTarget, Throttle};

#[derive(Parser)]
#[command(name = "octus-core", version, about = "Octus çekirdek ağ motoru (yalnızca RFC 1918)")]
struct Cli {
    /// Tarama kimliği; verilmezse otomatik üretilir.
    #[arg(long, global = true)]
    scan_id: Option<String>,

    /// Eşzamanlı işlem üst sınırı.
    #[arg(long, global = true, default_value_t = 128)]
    concurrency: usize,

    /// Saniyedeki en fazla paket/bağlantı denemesi.
    #[arg(long, global = true, default_value_t = 500)]
    pps: u32,

    /// Her ağ işlemi için zaman aşımı (ms).
    #[arg(long, global = true, default_value_t = 1500)]
    timeout_ms: u64,

    /// Log seviyesi (stderr): error, warn, info, debug, trace.
    #[arg(long, global = true, default_value = "warn")]
    log_level: String,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Hedeflerin kapsam kilidini geçip geçmediğini doğrular; ağa paket göndermez.
    CheckScope {
        /// IP adresi veya IPv4 CIDR (hostname kabul edilmez).
        #[arg(required = true)]
        targets: Vec<String>,
    },
    /// M1: canlı host keşfi (ARP + ICMP + TCP-connect).
    Discover {
        /// IP adresi veya IPv4 CIDR (hostname kabul edilmez).
        #[arg(required = true)]
        targets: Vec<String>,
        /// ARP taramasını atla.
        #[arg(long)]
        no_arp: bool,
        /// ICMP echo taramasını atla.
        #[arg(long)]
        no_icmp: bool,
        /// TCP-connect taramasını atla.
        #[arg(long)]
        no_tcp: bool,
    },
    /// M2: TCP-connect port taraması (open / closed / filtered).
    ScanPorts {
        /// IP adresi veya IPv4 CIDR (hostname kabul edilmez).
        #[arg(required = true)]
        targets: Vec<String>,
        /// Port ifadesi: 22,80,443 | 1-1024 | top100 (karışık kullanılabilir).
        #[arg(long, default_value = "top100")]
        ports: String,
        /// Kapalı portlar için de port_result olayı yayınla.
        #[arg(long)]
        include_closed: bool,
        /// host × port deneme sayısı üst sınırı.
        #[arg(long, default_value_t = portscan::MAX_PROBES)]
        max_probes: u64,
    },
    /// M3: açık portlardan banner toplar ve servisi tespit eder.
    DetectServices {
        /// ip:port listesi (virgülle ayrılmış), ör. 192.168.1.10:22,192.168.1.10:80
        #[arg(long, value_delimiter = ',')]
        endpoints: Vec<String>,
        /// stdin'den scan-ports çıktısını (NDJSON) oku; yalnızca açık TCP portları alınır.
        #[arg(long)]
        from_stdin: bool,
        /// Uç nokta sayısı üst sınırı.
        #[arg(long, default_value_t = banner::MAX_ENDPOINTS)]
        max_endpoints: u64,
    },
    /// M4: TLS el sıkışması, sertifika ve eski protokol (TLS 1.0/1.1) denetimi.
    AuditTls {
        /// ip:port listesi (virgülle ayrılmış), ör. 192.168.1.10:443,192.168.1.10:8443
        #[arg(long, value_delimiter = ',')]
        endpoints: Vec<String>,
        /// stdin'den detect-services (service=tls) veya scan-ports (open TCP) NDJSON çıktısını oku.
        #[arg(long)]
        from_stdin: bool,
        /// Uç nokta sayısı üst sınırı.
        #[arg(long, default_value_t = tls::MAX_ENDPOINTS)]
        max_endpoints: u64,
        /// Eski TLS 1.0/1.1 ek probunu atla.
        #[arg(long)]
        no_legacy_check: bool,
        /// İsteğe bağlı SNI alan adı (iç ağ sanal sunucuları için).
        #[arg(long)]
        sni: Option<String>,
    },
    /// M5: pasif ARP/DHCP izleme (ağa paket göndermez; CAP_NET_RAW gerekir).
    MonitorPassive {
        /// Dinlenecek ağ arayüzü (verilmezse ilk uygun IPv4 arayüz seçilir).
        #[arg(long)]
        interface: Option<String>,
        /// Dinleme süresi (saniye; 0 = Ctrl+C gelene kadar).
        #[arg(long, default_value_t = passive::DEFAULT_DURATION_SECS)]
        duration_secs: u64,
        /// İzlenecek ağ geçidi IPv4 adresi (verilmezse DHCP Option 3'ten öğrenilir).
        #[arg(long)]
        gateway: Option<String>,
        /// Yetkili DHCP sunucuları (virgülle ayrılmış IPv4 listesi).
        #[arg(long, value_delimiter = ',')]
        allowed_dhcp: Vec<String>,
    },
    /// Olay sözleşmesinin JSON Schema'sını üretir (varsayılan: stdout).
    Schema {
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    init_logging(&cli.log_level);
    match run(cli).await {
        Ok(()) => ExitCode::from(exit::OK),
        Err(e) => {
            tracing::error!(code = e.code(), "{e}");
            ExitCode::from(e.exit_code())
        }
    }
}

fn init_logging(level: &str) {
    let filter = tracing_subscriber::EnvFilter::try_new(level)
    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn"));
    tracing_subscriber::fmt()
    .with_env_filter(filter)
    .with_writer(std::io::stderr)
    .init();
}

async fn run(cli: Cli) -> Result<(), CoreError> {
    let limits = Limits {
        max_concurrency: cli.concurrency,
        packets_per_sec: cli.pps,
        timeout: Duration::from_millis(cli.timeout_ms),
    };
    // Sınırlar geçersizse hiçbir şey başlamadan reddedilir.
    let throttle = Throttle::new(&limits)?;

    match cli.command {
        Command::Schema { out } => write_schema(out),
        Command::CheckScope { targets } => {
            let sink = EventSink::stdout(resolve_scan_id(cli.scan_id)?);
            run_with_lifecycle(&sink, Module::Core, || async { check_scope(&sink, &targets) })
            .await
        }
        Command::ScanPorts {
            targets,
            ports,
            include_closed,
            max_probes,
        } => {
            let parsed = parse_targets(&targets)?;
            let port_list = portscan::ports::parse_ports(&ports)?;
            let opts = portscan::Options {
                include_closed,
                max_probes,
            };
            opts.validate()?;
            let sink = EventSink::stdout(resolve_scan_id(cli.scan_id)?);
            run_with_lifecycle(&sink, Module::PortScan, || async {
                sink.emit(Event::ScopeVerified {
                    targets: verified(&parsed),
                })?;
                portscan::scan(&parsed, &port_list, opts, &throttle, &sink)
                    .await
                    .map(|_| ())
            })
            .await
        }
        Command::DetectServices {
            endpoints,
            from_stdin,
            max_endpoints,
        } => {
            if endpoints.is_empty() && !from_stdin {
                return Err(banner::BannerError::NoEndpoints.into());
            }
            let mut eps = Vec::new();
            for e in &endpoints {
                eps.push(banner::input::parse_endpoint(e)?);
            }
            if from_stdin {
                eps.extend(banner::input::read_port_results(std::io::stdin().lock())?);
            }
            let opts = banner::Options {
                max_endpoints,
                ..banner::Options::default()
            };
            opts.validate()?;
            let sink = EventSink::stdout(resolve_scan_id(cli.scan_id)?);
            run_with_lifecycle(&sink, Module::Banner, || async {
                banner::detect(&eps, opts, &throttle, &sink).await.map(|_| ())
            })
            .await
        }
        Command::AuditTls {
            endpoints,
            from_stdin,
            max_endpoints,
            no_legacy_check,
            sni,
        } => {
            if endpoints.is_empty() && !from_stdin {
                return Err(tls::TlsError::NoEndpoints.into());
            }
            let mut eps = Vec::new();
            for e in &endpoints {
                eps.push(tls::input::parse_endpoint(e)?);
            }
            if from_stdin {
                eps.extend(tls::input::read_stdin_endpoints(std::io::stdin().lock())?);
            }
            let opts = tls::Options {
                max_endpoints,
                check_legacy: !no_legacy_check,
                sni,
            };
            opts.validate()?;
            let sink = EventSink::stdout(resolve_scan_id(cli.scan_id)?);
            run_with_lifecycle(&sink, Module::Tls, || async {
                tls::audit(&eps, opts, &throttle, &sink).await.map(|_| ())
            })
            .await
        }
        Command::MonitorPassive {
            interface,
            duration_secs,
            gateway,
            allowed_dhcp,
        } => {
            let parsed_gw = match gateway {
                Some(raw) => Some(raw.parse::<octus_core::ScopedIp>()?),
                None => None,
            };
            let mut parsed_dhcp = Vec::with_capacity(allowed_dhcp.len());
            for raw in &allowed_dhcp {
                parsed_dhcp.push(raw.parse::<octus_core::ScopedIp>()?);
            }
            let opts = passive::Options {
                interface,
                duration: (duration_secs > 0).then(|| Duration::from_secs(duration_secs)),
                gateway: parsed_gw,
                allowed_dhcp: parsed_dhcp,
            };
            // Yapılandırmayı (örn. IPv6 reddi) ve arayüzü yayın başlamadan doğrula.
            let _ = opts.to_detector_config()?;
            let sink = EventSink::stdout(resolve_scan_id(cli.scan_id)?);
            run_with_lifecycle(&sink, Module::Passive, || async {
                passive::monitor(opts, &sink).await.map(|_| ())
            })
            .await
        }
        Command::Discover {
            targets,
            no_arp,
            no_icmp,
            no_tcp,
        } => {
            let parsed = parse_targets(&targets)?;
            let opts = discovery::Options {
                arp: !no_arp,
                icmp: !no_icmp,
                tcp: !no_tcp,
            };
            let sink = EventSink::stdout(resolve_scan_id(cli.scan_id)?);
            run_with_lifecycle(&sink, Module::Discovery, || async {
                sink.emit(Event::ScopeVerified {
                    targets: verified(&parsed),
                })?;
                discovery::discover(&parsed, opts, &throttle, &sink)
                .await
                .map(|_| ())
            })
            .await
        }
    }
}

fn resolve_scan_id(given: Option<String>) -> Result<String, CoreError> {
    match given {
        Some(id) => {
            validate_scan_id(&id)?;
            Ok(id)
        }
        None => Ok(generate_scan_id()),
    }
}

/// Hepsi-ya-da-hiçbiri: tek bir hedef bile kapsam dışıysa hata döner.
fn parse_targets(raw: &[String]) -> Result<Vec<ScopedTarget>, CoreError> {
    raw.iter()
    .map(|t| t.parse::<ScopedTarget>().map_err(CoreError::from))
    .collect()
}

fn verified(parsed: &[ScopedTarget]) -> Vec<VerifiedTarget> {
    parsed
    .iter()
    .map(|t| VerifiedTarget {
        target: t.to_string(),
         host_count: t.host_count(),
    })
    .collect()
}

fn check_scope(sink: &EventSink, raw: &[String]) -> Result<(), CoreError> {
    let parsed = parse_targets(raw)?;
    sink.emit(Event::ScopeVerified {
        targets: verified(&parsed),
    })?;
    Ok(())
}

fn write_schema(out: Option<PathBuf>) -> Result<(), CoreError> {
    let schema = schemars::schema_for!(Envelope);
    let mut json = serde_json::to_string_pretty(&schema)?;
    json.push('\n');
    match out {
        Some(path) => {
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(path, json)?;
        }
        None => print!("{json}"),
    }
    Ok(())
}
