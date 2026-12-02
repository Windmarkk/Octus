# Literatür Taraması: Ağ Güvenlik Denetimi ve Keşif Framework'ü

**Faz 0 çıktısı** · `docs/literatur.md` · Son erişim tarihi: 1 Aralık 2026

## 1. Amaç, kapsam ve yöntem

Bu belge, M1–M6 modüllerinin teorik temelini, mevcut araçların yaklaşımlarını ve bunlardan çıkan tasarım kararlarını belgeler. Kapsam RFC 1918 blokları ve 127.0.0.0/8 ile sınırlıdır [1]. Framework yalnızca tespit ve raporlama yapar.

**Yöntem.** Bu bir sistematik derleme değil, hedefli (anlatısal) literatür taramasıdır.

- **Birincil kaynak:** IETF RFC'leri, NIST yayınları, mevzuat, hakemli konferans/dergi makaleleri, protokol sahibinin veya aracın resmî dokümanı.
- **Seçim ölçütü:** Bir modülün tasarım kararını doğrudan etkilemesi.
- **Doğrulama işareti:** Kaynakçada **✓** bulunan kayıtların varlığı veya ilgili bilgisi 1 Aralık 2026'da web aramasıyla görüldü; bu, tam metnin okunduğu anlamına gelmez. İşaretsiz kayıtlar yerleşik bilgiye dayanır. **Rapora girmeden önce her kaynağı ekipten biri açıp okumalıdır.**

```mermaid
flowchart LR
    S[Scope Lock<br/>RFC 1918] --> M1[M1 Host keşfi<br/>RFC 826, 792, 9293]
    M1 --> M2[M2 Port tarama<br/>ZMap, Nmap]
    M2 --> M3[M3 Banner<br/>LZR, RFC 9110]
    M3 --> M4[M4 TLS<br/>RFC 9846, SP 800-52]
    S --> M5[M5 Pasif gözlem<br/>Bro/Zeek, RFC 2131]
    M3 --> M6[M6 Güvensiz protokol<br/>SP 800-115]
    M4 --> M6
    M5 --> R[Rapor]
    M6 --> R
```

## 2. İlgili çalışmalar (rapora uyarlanabilir metin)

**Aktif tarama.** Nmap, host keşfi, port tarama ve servis/sürüm tespitini tek araçta birleştiren referans uygulamadır [2], [3]. ZMap, durum tutmayan paket üretimiyle İnternet ölçeğinde taramayı pratik hâle getirmiştir [4]. On yıllık değerlendirmesinde aracın hem araştırmada hem güvenlik sektöründe yaygınlaştığı, kötü niyetli kullanımının da görüldüğü raporlanmıştır [5]. Bu çalışma ters yönde bir hedef güder: en yüksek hız yerine, küçük bir yerel ağda kontrollü ve sınırlandırılmış tarama.

**Servis tanımlama.** LZR çalışması, servislerin sıklıkla beklenmedik portlarda çalıştığını ve bu servislerin güvenlik durumunun daha zayıf olma eğiliminde olduğunu göstermiştir [6]. Ölçümler İnternet geneline aittir; yerel ağa doğrudan genellenemez. Yine de port numarasının tek başına servis kanıtı sayılmaması gerektiğini ortaya koyar.

**Pasif izleme.** Bro (bugünkü adıyla Zeek), trafiği olaylara dönüştürüp politika katmanında değerlendiren mimariyi tanımlamıştır [7], [8]. Suricata kural tabanlı IDS/IPS yaklaşımını temsil eder [9]. Framework'teki "Rust olay üretir, Python kuralla değerlendirir" ayrımı bu olay/politika ayrımına benzer.

**TLS ekosistemi.** Holz vd. sertifika altyapısındaki yaygın yapılandırma sorunlarını ölçmüştür [10]. Kotzias vd. 2012–2018 arasında TLS dağıtımının eski sürüm ve şifrelerden uzaklaştığını, ancak güvensiz seçenekleri sunan yazılımların uzun süre kaldığını göstermiştir [11]. Heninger vd. ağ cihazlarında zayıf anahtarların yaygınlığını ortaya koymuştur [12]. Yerel ağlardaki gömülü cihazlar bu "uzun kuyruk" için doğal adaydır (bizim çıkarımımız).

**ARP güvenliği.** ARP kimlik doğrulama içermez [13]. Literatürdeki çözümler protokolü değiştiren yaklaşımlar (S-ARP [14]) ve ağdaki davranışı izleyip doğrulayan yaklaşımlar (aktif doğrulama [15]) olarak ayrılabilir. Framework, protokol veya istemci değişikliği gerektirmeyen pasif tespiti seçer; bunun bedeli daha zayıf kesinliktir.

## 3. Modül bazlı kaynak matrisi

### M1: Host keşfi

| Kaynak | Ne öğrendik | Framework'te kullanımı |
|---|---|---|
| ARP, RFC 826 [13] | Aynı yayın alanında IP→MAC çözümlemesi; kimlik doğrulama yok | Yetkili modda ARP sweep (`CAP_NET_RAW`) |
| ICMP, RFC 792 [16] | Echo isteği/yanıtı canlılık göstergesidir | Mevcut planda ICMP uygulaması yok; sınırlılık olarak yazılmalı veya eklenmeli |
| Host gereksinimleri, RFC 1122 [17] | Hostların temel ARP, ICMP ve TCP davranışları | Yanıt yorumlamada temel |
| TCP, RFC 9293 [18] | Kapalı port bağlantıyı RST ile reddeder | `ECONNREFUSED` da "host canlı" sayılmalı |
| Nmap dokümanı [2] | Birden çok keşif tekniği birbirini tamamlar | Doğruluk karşılaştırmasında referans |

**Tasarım kararı:** Varsayılan mod yetkisiz TCP-connect keşfidir. Zaman aşımı "host yok" anlamına gelmez; güvenlik duvarı paketi düşürmüş olabilir. ARP sweep **aktif** bir tekniktir ve M5'in pasif gözleminden ayrı tutulmalıdır.

### M2: TCP port tarama

| Kaynak | Ne öğrendik | Framework'te kullanımı |
|---|---|---|
| RFC 9293 [18] | Üçlü el sıkışma ve RST davranışı | `open` / `closed` / `filtered` sınıflaması |
| Nmap Network Scanning [3] ve man sayfası [2] | Connect taraması ayrıcalık istemez; SYN taraması ham soket ister; hız ve zamanlama ayarlanabilir | Connect taraması; `timeout_ms`, `max_rate_pps` |
| ZMap [4], [5] | Yüksek hız mümkündür; sorumlu tarama uygulamaları gerekir | Token bucket ve eşzamanlılık sınırı |
| NIST SP 800-115 [19] | Test planlama, yetkilendirme ve keşif adımları | `authorized` alanı, audit log |

**Tasarım kararı:** `Semaphore` aynı anda açık bağlantı sayısını, token bucket saniyedeki deneme sayısını sınırlar; ikisi farklı şeylerdir. Connect taramasında uygulama paket sayısını değil bağlantı denemesini denetler, çünkü SYN yeniden gönderimlerini işletim sistemi yapar. `max_rate_pps` raporda bu şekilde tanımlanmalıdır.

### M3: Banner ve servis parmak izi

| Kaynak | Ne öğrendik | Framework'te kullanımı |
|---|---|---|
| Nmap servis tespiti [3] | Önce bekle, sonra protokole özgü sonda gönder, yanıtı eşle | Pasif okuma, ardından hafif tetikleyici |
| LZR [6] | Port numarası servisi garanti etmez | Eşleme porta değil yanıt içeriğine dayanmalı |
| HTTP Semantics, RFC 9110 [20] | `HEAD` gövdesiz yanıt döndürür; `Server` başlığı isteğe bağlıdır | HTTP sondası; başlık yoksa sürüm "bilinmiyor" |
| SSH, RFC 4253 [21] | Kimlik satırı `SSH-protoversion-softwareversion` biçimindedir | SSH ayrıştırma kuralı |
| FTP, RFC 959 [22] | Sunucu bağlantıda yanıt kodlu karşılama gönderir | FTP `220` satırı kuralı |

**Tasarım kararı:** Banner güvenilmeyen girdidir: 1024 bayt sınırı, kayıplı UTF-8 dönüşümü, HTML raporunda kaçışlama. Banner değiştirilebildiği için sürüm bilgisi "beyan edilen sürüm" olarak raporlanmalıdır. `nmap-service-probes` dosyasını kopyalamadan önce Nmap lisansı incelenmelidir; kendi YAML kurallarınızı yazmak daha güvenlidir.

### M4: TLS yapılandırma denetimi

| Kaynak | Ne öğrendik | Framework'te kullanımı |
|---|---|---|
| TLS 1.3, RFC 9846 [23] | Temmuz 2026'da RFC 8446'nın yerini aldı; sürüm numarası aynı | Kaynakçada 8446 yerine 9846 |
| NIST SP 800-52 Rev.2 [24] | TLS sunucu yapılandırma ölçütleri | Önem derecesi dayanağı |
| NIST revizyon duyurusu [25] | Rev.2 revize edilecek; TLS 1.0/1.1 genel olarak izinli olmayacak; TLS 1.2'de SHA-1 ve RSA anahtar değişimi gibi seçenekler kaldırılacak | Kurallar YAML'da tutulmalı, dayanak sürümü kayda yazılmalı |
| RFC 8996 [26] | TLS 1.0 ve 1.1 kullanım dışı | `TLS_LEGACY_VERSION` |
| RFC 7465 [27] | TLS'te RC4 yasak | `TLS_RC4` |
| Sweet32 [28] | 64 bit bloklu şifreler (3DES) uzun oturumlarda risklidir | `TLS_3DES` |
| RFC 6151 [29], RFC 9155 [30], SHAttered [31] | MD5 ve SHA-1 imzalar için güvenli değildir | `CERT_WEAK_SIGNATURE` |
| X.509 profili, RFC 5280 [32] | `notBefore` / `notAfter` geçerlilik aralığı | Süre dolumu ve henüz geçerli olmama kontrolleri |
| BCP 195, RFC 9325 [33]; Mozilla önerileri [34] | Güncel güvenli yapılandırma profilleri | Öneri (remediation) metinleri |
| `rustls` özellik belgesi [35] | SSL, TLS 1.0/1.1, RC4 ve 3DES **desteklenmez** | Bkz. aşağıdaki karar |
| testssl.sh [36] | Eski protokolleri sınayan yerleşik açık kaynak araç | Doğrulama referansı |

**Kritik tasarım kararı.** `tokio-rustls` ile eski sürüm ve zayıf şifre desteği ölçülemez; istemci bunları teklif edemez. Seçenekler:

| Seçenek | Artı | Eksi |
|---|---|---|
| **Rust'ta elle `ClientHello` sondası (öneri)** | Eski sürüm/şifre tespiti mümkün; yalnız `ServerHello` veya alert okunur; ek C bağımlılığı yok | Ayrıştırıcı yazılıp sınanmalı |
| `openssl` crate | Hazır kütüphane | Modern OpenSSL derlemeleri eski protokolleri kısıtlayabilir; sonuç derlemeye bağlı |
| `testssl.sh` alt süreç | Kapsamlı | Scope guard ve hız sınırı çekirdeğin dışında kalır |

Öneri: sürüm ve şifre sondası elle `ClientHello` ile, sertifika ayrıştırma `x509-parser` ile yapılsın. TLS 1.3'te sertifika şifreli iletildiğinden, yalnızca TLS 1.3 sunan hedefte sertifikayı almak için `rustls` kullanılmaya devam edilmelidir. Self-signed sertifikayı okuyabilmek için doğrulayıcı yalnız bu denetim yolunda gevşetilmeli ve bağlantıdan uygulama verisi gönderilmemelidir.

### M5: Pasif ARP ve DHCP gözlemi

| Kaynak | Ne öğrendik | Framework'te kullanımı |
|---|---|---|
| RFC 826 [13] | ARP yanıtı doğrulanmaz | `arp_conflict`, `gateway_mac_change` |
| IPv4 adres çakışması, RFC 5227 [37] | Meşru adres çakışması tespiti de ARP ile yapılır | Her çakışma saldırı değildir |
| DHCP, RFC 2131 [38] | Birden çok sunucu `DHCPOFFER` gönderebilir | `rogue_dhcp` için izinli sunucu listesi |
| DHCP seçenekleri, RFC 2132 [39] | Seçenek 54 sunucu kimliğini taşır | Sunucu ayırt etme |
| S-ARP [14], aktif tespit [15] | Güçlü doğrulama protokol değişikliği veya aktif sorgu gerektirir | Pasif yöntemin sınırı |
| Bro/Zeek [7], [8] | Olay üretimi ve politika ayrımı | `PassiveAlert` → Python ilişkilendirme |
| arpwatch [58] | IP–MAC eşleşmelerini tutar; yeni eşleşme ve değişimde uyarı verir | `arp_conflict` / `gateway_mac_change` mantığına öncül |
| `libpnet` [40] | Rust'ta veri bağı katmanı erişimi | `passive.rs` |

**Tasarım kararı ve sınırlılıklar:**

- "Birden fazla DHCP sunucusu" tek başına sahte sunucu kanıtı değildir; yedekli kurulum olabilir. İzinli liste (allowlist) gerekir.
- MAC değişimi cihaz değişimi veya yedeklilik protokollerinden de kaynaklanabilir. Bulgu dili "şüpheli" olmalıdır.
- Anahtarlamalı ağda dinleyici çoğunlukla yayın, çoklu yayın ve kendine gelen trafiği görür. Başka hosta giden tekil ARP yanıtları ve DHCP teklifleri, SPAN/mirror portu yoksa görünmeyebilir. Lab testi buna göre kurulmalıdır.
- Pasif modda scope guard, gözlenen kapsam dışı adresleri kaydetmeden elemelidir.

### M6: Güvensiz protokol ve yapılandırma tespiti

| Kaynak | Ne öğrendik | Framework'te kullanımı |
|---|---|---|
| NIST SP 800-115 [19] | Gereksiz ve güvensiz servislerin belirlenmesi, raporlama | Kural motoru çerçevesi |
| Telnet, RFC 854 [41] | Temel protokol şifreleme sağlamaz | `TELNET_OPEN` |
| FTP [22] ve FTP over TLS, RFC 4217 [42] | FTP, `AUTH TLS` ile korunabilir | Port 21 açık olması "şifresiz" demeye yetmez |
| FTP ölçüm çalışması [43] | Açık FTP sunucularında ciddi yapılandırma sorunları görülmüştür | FTP kuralının gerekçesi |
| HTTP Basic, RFC 7617 [44] | Kimlik bilgisi yalnızca kodlanır, şifrelenmez | HTTP + `WWW-Authenticate: Basic` bulgusu |
| SNMPv1 [45], SNMPv2c [46], SNMPv3 USM [47] | v1/v2c community tabanlıdır; v3 kimlik doğrulama ve gizlilik ekler | SNMP kuralı (aşağıdaki sınıra bakın) |
| MS-SMB [48], Microsoft SMB1 uyarısı [49] | SMBv1 eski ve terk edilmesi gereken sürümdür | `SMBV1_ENABLED` |
| CIS Benchmarks [50] | Sertleştirme önerileri | Remediation metinleri |
| CVSS v4.0 [51] | Standart önem derecesi metriği | Kullanılmıyorsa "CVSS puanı" denmemeli |

**Mevcut planla yapılamayan tespitler:**

1. **SNMP** esas olarak UDP 161 kullanır; planlanan tarayıcı yalnız TCP'dir. `public` gibi community değerleri denemek kimlik bilgisi tahminine girer ve proje kapsamıyla çelişir. Öneri: SNMPv1/v2c'yi yalnız pasif gözlemle tespit edin veya sınırlılık olarak yazın.
2. **SMBv1**, 445 portunun açık olmasından anlaşılamaz; kimlik doğrulama içermeyen bir SMB Negotiate sondası gerekir.
3. **HTTP form** tespiti `HEAD` ile yapılamaz; sınırlı boyutlu `GET` gerekir. İlk sürümde yalnız Basic başlığı denetlenebilir (kök yol 401 döndürüyorsa).

**Öneri:** `Finding` modeline kanıt düzeyi eklensin. LZR bulgusu [6] ile uyumlu olarak port numarasına dayanan tahmin, protokol yanıtıyla doğrulanmış bulgudan ayrılır:

```json
{
  "rule_id": "TELNET_OPEN",
  "severity": "high",
  "confidence": "port_only | protocol_confirmed",
  "evidence": { "port": 23, "banner": null }
}
```

`TELNET_OPEN` için `high` derecesi korunabilir; `port_only` kanıtı raporda açıkça gösterilmelidir.

## 4. Mimari gerekçe: neden Rust ve Python?

| Kaynak | Ne öğrendik | Framework'te kullanımı |
|---|---|---|
| RustBelt [52] | Rust'ın güvenlik garantileri için biçimsel temel | Güvenilmeyen ağ verisini işleyen katman Rust |
| NSA/CISA bellek güvenli diller rehberi [53] | Bellek güvenli diller bir zafiyet sınıfını azaltır | Dil seçimi gerekçesi |
| `libpnet` [40] | Düşük seviye paket erişimi | ARP/DHCP |

Python tarafı kural geliştirme hızı, Pydantic doğrulaması ve FastAPI ile OpenAPI üretimi için seçilmiştir; bu bir mühendislik tercihidir. Rust bellek güvenliği mantık hatalarını (örneğin yanlış kapsam kontrolü) önlemez. Bu nedenle scope guard her iki katmanda ayrıca test edilmelidir. Alt süreç + NDJSON, FFI'ye göre süreç yalıtımı ve basit iptal sağlar; ayrıca yetki yalnız çekirdek ikilisine verilebilir.

## 5. Hukuk ve etik

> Bu bölüm hukuki görüş değildir. Metinler resmî kaynaktan (mevzuat.gov.tr, Resmî Gazete) kontrol edilmeli ve danışmana onaylatılmalıdır.

| Kaynak | Ne öğrendik | Framework'te kullanımı |
|---|---|---|
| TCK m.243 [54] | Bilişim sistemine hukuka aykırı girme veya orada kalma suçtur | Yalnız sahibi olunan veya yazılı izinli ağ |
| TCK m.244 [54] | Sistemi engelleme, bozma, veri yok etme/değiştirme suçtur | Hız sınırı; yıkıcı sonda yok |
| KVKK, 6698 [55] | Kişisel veri işlemede amaç sınırlılığı ve ölçülülük | MAC, IP ve banner kayıtları için asgari veri ve saklama süresi |
| Siber Güvenlik Kanunu, 7545 [56] | 19 Mart 2025'ten beri yürürlükte; m.16/2 gerekli onay veya izin olmadan faaliyet yürütmeye ceza öngörür | Proje hizmete veya ürüne dönüşecekse yetkilendirme yükümlülükleri danışılmalı |
| Menlo Report [57] | Bilişim araştırmasında zarar-yarar ve hukuka saygı ilkeleri | Etik bölümü |

**RFC 1918 adresi yetki anlamına gelmez.** Okul, yurt veya kafe ağı da özel adres kullanır. Scope guard teknik bir sınırdır; hukuki izin ayrıca gerekir. Testler izole lab ağında yapılmalıdır.

## 6. Araç karşılaştırması

| Özellik | Nmap | Zeek | Suricata | testssl.sh | Bu framework (hedef) |
|---|---|---|---|---|---|
| Temel yaklaşım | Aktif tarama | Pasif analiz | IDS/IPS | Aktif TLS denetimi | Aktif + sınırlı pasif |
| Host/port keşfi | Güçlü | Trafikten çıkarım | Ana amaç değil | Yok | Temel düzey |
| TLS denetimi | Betiklerle | Gözlenen trafik | Gözlenen trafik, kurallar | Derin | Temel kural seti |
| ARP/DHCP | Aktif keşif betikleri | DHCP analizi güçlü | Sınırlı | Yok | Temel anomali tespiti |
| Özel ağ kilidi | Yerleşik zorunluluk yok | Uygulanmaz | Uygulanmaz | Yerleşik zorunluluk yok | Çift katmanlı, zorunlu |
| Web paneli, tarama geçmişi | Çekirdek araçta yok | Çekirdek araçta yok | Çekirdek araçta yok | Yok | Var |

Tablo genel konumlandırmadır, ölçüm sonucu değildir. Teslimden önce kullanılan sürümlerin dokümanlarıyla doğrulanmalıdır.

**Katkı iddiası (ölçülü):** Framework bu araçlardan daha kapsamlı veya daha hızlı olduğunu iddia etmez. Katkısı; kapsam kilidi, ortak veri sözleşmesi, açıklanabilir YAML kuralları ve tek raporu eğitim ölçeğinde birleştirmesidir.

**Değerlendirme önerisi:** Docker lab ağında bilinen doğru yanıtlar (ground truth) kurun. Port ve servis tespitini Nmap, TLS bulgularını testssl.sh ile karşılaştırın. Precision, recall, tarama süresi ve ölçülen deneme hızını raporlayın.

## 7. Faz planında düzeltilmesi gerekenler

| # | Konu | Önerilen değişiklik |
|---|---|---|
| 1 | Faz 5: `rustls` eski protokolleri desteklemiyor | Elle `ClientHello` sondası ekleyin |
| 2 | Faz 0 ve 5: RFC 8446 | RFC 9846 kullanın |
| 3 | SP 800-52 Rev.2 revizyonda | "Rev.2 (revizyonu duyuruldu)" yazın; teslimden önce kontrol edin |
| 4 | "RFC 3530 (SMB yerine referans)" | RFC 3530 NFSv4 belgesidir; MS-SMB ve MS-SMB2 kullanın |
| 5 | Faz 7: SNMP, SMBv1, HTTP form | Bölüm 3, M6'daki sınırlara göre daraltın veya sonda ekleyin |
| 6 | Frontend çelişkisi | Dosya yapısı **React**, faz planı **Vue.js** diyor; birini seçin |
| 7 | `analysis/services.py` | Faz 4'te var, dosya yapısında yok; ekleyin |
| 8 | Faz 6 testi | Gözlem noktasının trafiği gördüğü lab topolojisini tanımlayın |

## 8. Kaynakça

IEEE benzeri biçim. ✓: bu taramada web aramasında görüldü.

[1] Y. Rekhter et al., "Address Allocation for Private Internets," RFC 1918, 1996.

[2] Nmap Project, "Nmap Reference Guide." https://nmap.org/book/man.html ✓

[3] G. F. Lyon, *Nmap Network Scanning*. Insecure.com LLC, 2009. https://nmap.org/book/

[4] Z. Durumeric, E. Wustrow, and J. A. Halderman, "ZMap: Fast Internet-wide Scanning and Its Security Applications," in *Proc. USENIX Security*, 2013.

[5] Z. Durumeric et al., "Ten Years of ZMap," in *Proc. ACM IMC*, 2024. https://doi.org/10.1145/3646547.3689012 ✓

[6] L. Izhikevich, R. Teixeira, and Z. Durumeric, "LZR: Identifying Unexpected Internet Services," in *Proc. USENIX Security*, 2021, pp. 3111–3128. https://www.usenix.org/conference/usenixsecurity21/presentation/izhikevich ✓

[7] V. Paxson, "Bro: A System for Detecting Network Intruders in Real-Time," *Computer Networks*, vol. 31, no. 23–24, 1999.

[8] Zeek Project, "Zeek LTS release v9.0.0," 2026. https://community.zeek.org/t/zeek-lts-release-v9-0-0/8070 ✓

[9] Open Information Security Foundation, "Suricata." https://suricata.io ✓

[10] R. Holz, L. Braun, N. Kammenhuber, and G. Carle, "The SSL Landscape: A Thorough Analysis of the X.509 PKI Using Active and Passive Measurements," in *Proc. ACM IMC*, 2011.

[11] P. Kotzias et al., "Coming of Age: A Longitudinal Study of TLS Deployment," in *Proc. ACM IMC*, 2018, pp. 415–428. https://doi.org/10.1145/3278532.3278568 ✓

[12] N. Heninger, Z. Durumeric, E. Wustrow, and J. A. Halderman, "Mining Your Ps and Qs: Detection of Widespread Weak Keys in Network Devices," in *Proc. USENIX Security*, 2012.

[13] D. Plummer, "An Ethernet Address Resolution Protocol," RFC 826, 1982.

[14] D. Bruschi, A. Ornaghi, and E. Rosti, "S-ARP: A Secure Address Resolution Protocol," in *Proc. ACSAC*, 2003.

[15] V. Ramachandran and S. Nandi, "Detecting ARP Spoofing: An Active Technique," in *Information Systems Security*, Springer, 2005, pp. 239–250. https://doi.org/10.1007/11593980_18 ✓

[16] J. Postel, "Internet Control Message Protocol," RFC 792, 1981.

[17] R. Braden, Ed., "Requirements for Internet Hosts: Communication Layers," RFC 1122, 1989.

[18] W. Eddy, Ed., "Transmission Control Protocol (TCP)," RFC 9293, 2022.

[19] K. Scarfone, M. Souppaya, A. Cody, and A. Orebaugh, "Technical Guide to Information Security Testing and Assessment," NIST SP 800-115, 2008. https://nvlpubs.nist.gov/NISTpubs/Legacy/SP/NISTspecialpublication800-115.pdf ✓

[20] R. Fielding, M. Nottingham, and J. Reschke, Eds., "HTTP Semantics," RFC 9110, 2022.

[21] T. Ylonen and C. Lonvick, Eds., "The Secure Shell (SSH) Transport Layer Protocol," RFC 4253, 2006.

[22] J. Postel and J. Reynolds, "File Transfer Protocol," RFC 959, 1985.

[23] E. Rescorla, "The Transport Layer Security (TLS) Protocol Version 1.3," RFC 9846, 2026. https://www.rfc-editor.org/info/rfc9846/ ✓

[24] K. McKay and D. Cooper, "Guidelines for the Selection, Configuration, and Use of TLS Implementations," NIST SP 800-52 Rev. 2, 2019. https://csrc.nist.gov/pubs/sp/800/52/r2/final ✓

[25] NIST, "NIST to Revise SP 800-52 Rev. 2," 2026. https://csrc.nist.gov/News/2026/nist-will-revise-tls-guidelines ✓

[26] K. Moriarty and S. Farrell, "Deprecating TLS 1.0 and TLS 1.1," RFC 8996, 2021.

[27] A. Popov, "Prohibiting RC4 Cipher Suites," RFC 7465, 2015.

[28] K. Bhargavan and G. Leurent, "On the Practical (In-)Security of 64-bit Block Ciphers," in *Proc. ACM CCS*, 2016.

[29] S. Turner and L. Chen, "Updated Security Considerations for the MD5 Message-Digest and the HMAC-MD5 Algorithms," RFC 6151, 2011.

[30] L. Velvindron, K. Moriarty, and A. Ghedini, "Deprecating MD5 and SHA-1 Signature Hashes in TLS 1.2 and DTLS 1.2," RFC 9155, 2021.

[31] M. Stevens et al., "The First Collision for Full SHA-1," in *Proc. CRYPTO*, 2017.

[32] D. Cooper et al., "Internet X.509 Public Key Infrastructure Certificate and CRL Profile," RFC 5280, 2008.

[33] Y. Sheffer, P. Saint-Andre, and T. Fossati, "Recommendations for Secure Use of TLS and DTLS," RFC 9325, 2022.

[34] Mozilla, "Security/Server Side TLS." https://wiki.mozilla.org/Security/Server_Side_TLS (güncel sürüm numarası kontrol edilmeli)

[35] rustls, "Features and non-features." https://docs.rs/rustls/latest/rustls/manual/_04_features/index.html ✓

[36] testssl.sh Project. https://testssl.sh

[37] S. Cheshire, "IPv4 Address Conflict Detection," RFC 5227, 2008.

[38] R. Droms, "Dynamic Host Configuration Protocol," RFC 2131, 1997.

[39] S. Alexander and R. Droms, "DHCP Options and BOOTP Vendor Extensions," RFC 2132, 1997.

[40] libpnet. https://github.com/libpnet/libpnet ✓

[41] J. Postel and J. Reynolds, "Telnet Protocol Specification," RFC 854, 1983.

[42] P. Ford-Hutchinson, "Securing FTP with TLS," RFC 4217, 2005.

[43] D. Springall, Z. Durumeric, and J. A. Halderman, "FTP: The Forgotten Cloud," in *Proc. IEEE/IFIP DSN*, 2016.

[44] J. Reschke, "The 'Basic' HTTP Authentication Scheme," RFC 7617, 2015.

[45] J. Case et al., "A Simple Network Management Protocol (SNMP)," RFC 1157, 1990.

[46] J. Case et al., "Introduction to Community-based SNMPv2," RFC 1901, 1996.

[47] U. Blumenthal and B. Wijnen, "User-based Security Model (USM) for SNMPv3," RFC 3414, 2002.

[48] Microsoft, "[MS-SMB]: Server Message Block (SMB) Protocol" ve "[MS-SMB2]," Open Specifications. https://learn.microsoft.com/openspecs/

[49] N. Pyle, "Stop using SMB1," Microsoft, 2016. https://techcommunity.microsoft.com/blog/filecab/stop-using-smb1/425858 ✓

[50] Center for Internet Security, "CIS Benchmarks." https://www.cisecurity.org/cis-benchmarks

[51] FIRST, "Common Vulnerability Scoring System v4.0: Specification," 2023. https://www.first.org/cvss/ ✓

[52] R. Jung, J.-H. Jourdan, R. Krebbers, and D. Dreyer, "RustBelt: Securing the Foundations of the Rust Programming Language," *Proc. ACM Program. Lang.*, vol. 2, POPL, 2018.

[53] NSA and CISA, "Memory Safe Languages: Reducing Vulnerabilities in Modern Software Development," 2025. https://www.cisa.gov/news-events/alerts/2025/06/24/new-guidance-released-reducing-memory-related-vulnerabilities ✓

[54] 5237 sayılı Türk Ceza Kanunu, m.243–244. https://www.mevzuat.gov.tr

[55] 6698 sayılı Kişisel Verilerin Korunması Kanunu, 2016. https://www.mevzuat.gov.tr

[56] 7545 sayılı Siber Güvenlik Kanunu, Resmî Gazete sayı 32846, 19 Mart 2025. Görülen metin (resmî olmayan kopya): https://www.alomaliye.com/2025/03/19/7545-sayili-siber-guvenlik-kanunu/ ✓

[57] D. Dittrich and E. Kenneally, "The Menlo Report: Ethical Principles Guiding Information and Communication Technology Research," U.S. DHS, 2012.

[58] Lawrence Berkeley National Laboratory Network Research Group, "arpwatch(8) - keep track of ethernet/ip address pairings." https://man.archlinux.org/man/arpwatch.8.en (Bu kayıt arama sonucunda görüldü, içeriği okunmadı; kullanmadan önce man sayfası açılıp doğrulanmalı.)
