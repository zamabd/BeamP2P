# Operasi pipeline keamanan BeamP2P

[Workflow](../../.github/workflows/security.yml) · [Skrip kebijakan](../../scripts/security/scan.mjs) · [Praktikum PowerShell](../learning/14a-devsecops-pipeline.md) · [CI integrasi](../ci/docker-integration.md)

## Arsitektur dan batas kepercayaan

`Security` berjalan sendiri pada PR menuju `main`, push ke `main`, pemicu manual serta Selasa 03.17 UTC (10.17 WIB) di branch default. Pemindaian mingguan bisa menemukan advisori baru atau perubahan base image walau Git tetap sama. Jadwal GitHub bisa terlambat. Pastikan workflow ada di branch default dan Actions tetap aktif.

Lima job matriks masing-masing memakai VM GitHub `ubuntu-24.04` terpisah, batas 25 menit, maksimum tiga sekaligus. Kegagalan satu job tidak membatalkan saudara matriksnya. Run PR lama dibatalkan bila ada revisi baru. Push, manual dan jadwal memiliki grup konkurensi terpisah. CI Go, TypeScript, Compose dan Chromium tetap berjalan independen.

| Target | Yang diperiksa | Batas |
|---|---|---|
| secrets | Gitleaks CLI 8.30.1 memeriksa patch `base..head` pada PR, `--all` pada event lain, lalu isi checkout dengan `dir` | Seluruh ref yang diambil, bukan fork atau clone lain. Satu deteksi bisa dihitung dua kali di patch dan pohon. Pola dan entropi tidak membuktikan kredensial aktif. |
| filesystem | Trivy CLI 0.77.0 `fs` dengan scanner vuln, termasuk devDependencies npm | Wajib mendeteksi `server/go.mod` dan `client/package-lock.json`. Go memakai metadata modul bersama go.sum bila relevan. go.sum bukan inventaris mandiri. Paket OS memerlukan metadata OS yang didukung. |
| config | Trivy `config` di akar, kedua Dockerfile wajib ditemukan | Pada versi ini pemindai IaC mencakup Dockerfile, Kubernetes, Helm, Terraform, CloudFormation, Azure ARM dan Ansible. Di repo ini dua Dockerfile dikenali. Tidak ada pemeriksaan semantik Compose atau nginx.conf. |
| backend | Build `server` → `beamp2p-backend:security` lalu Trivy `image` | Alpine, paket terpasang, metadata binary Go bila terbaca, konfigurasi image dan indikasi secret pada konfigurasi. |
| frontend | Build `client` → `beamp2p-frontend:security` lalu Trivy `image` | Nginx dan Alpine. Bundel JS statis tidak menyimpan seluruh graph npm. Tahap builder tidak dipindai sebagai image akhir. |

Build memakai `--pull` dan Dockerfile asli pada checkout event (umumnya merge sintetis pada PR). Kegagalan build menghentikan target sebelum membaca tag lama. `--image-src docker` hanya membaca Docker lokal. Tidak ada push, login registry, container privileged, mount socket ke scanner, deployment atau akses cloud. Tag dasar bergerak sehingga dua build dengan commit sama dapat berbeda. Pemindaian konfigurasi image memakai rekonstruksi metadata, tidak membuktikan hak efektif ketika dijalankan.

Trivy melewati `.git`, dependensi terpasang, dist, cache Vite, coverage klien, laporan dan hasil Playwright, bin dan tmp server. Daftar persis ada di skrip. Pertahankan manifest di luar direktori hasil tersebut. Gitleaks tetap menggunakan aturan bawaan, mengabaikan komentar penonaktifan dan menolak penambahan konfigurasi atau ignore lokal tanpa perubahan kebijakan yang direview.

### Tinjauan manual Compose

1. Periksa `privileged`, kapabilitas, host network, bind mount, Docker socket, user, akses tulis dan pembatasan sumber daya. Saat ini kedua service berbagi bridge, tanpa mount host atau privileged. Belum ada read-only root filesystem atau batas CPU/memori eksplisit.
2. Hanya frontend dipublikasikan di `127.0.0.1:8081`. Backend mendengarkan port 8080 dalam jaringan. `EXPOSE` sendiri tidak memublikasikan port. Periksa ulang perubahan bind, origin, proxy tepercaya dan isolasi antarservice.
3. Backend memakai UID 10001. Frontend memakai user nginx dengan PID di `/run/nginx` dan berkas sementara di `/var/cache/nginx`. Keduanya mendengar di port 8080 dalam container masing-masing dan memiliki HEALTHCHECK. Hindari nilai rahasia pada ENV, ARG, layer atau YAML.
4. `docker compose config --quiet` memvalidasi bentuk dan interpolasi. CI integrasi menguji UID backend, port dan koneksi aktual. Keduanya tidak menggantikan tinjauan keamanan Compose.

## Kebijakan awal

| Kondisi | Keputusan | Tindakan |
|---|---|---|
| Deteksi Gitleaks atau secret konfigurasi image | BLOCK | Perlakukan sebagai kemungkinan paparan sampai ditriase secara privat. |
| Kerentanan HIGH/CRITICAL dengan `FixedVersion` terisi | BLOCK | Tinjau advisori, patch paket langsung, induk dependensi transitif atau base image, rebuild dan uji. |
| HIGH/CRITICAL tanpa versi perbaikan | Tinjauan manual terpisah | Catat pemilik, jalur paparan, mitigasi sementara, tenggat dan pantau advisori. |
| Konfigurasi HIGH/CRITICAL | BLOCK | Hak berlebih dan konfigurasi berbahaya dapat memperbesar dampak kompromi walau belum ada CVE. |
| LOW, MEDIUM dan UNKNOWN | Dilaporkan | Prioritaskan berdasarkan paparan dan dampak. UNKNOWN berarti data kurang. |
| Scanner gagal, JSON tidak valid, target wajib hilang, metadata DB tidak tersedia, build gagal | ERROR | Pulihkan pemeriksaan sebelum mengambil keputusan keamanan. |

`FixedVersion` menunjukkan informasi yang tersedia dari vendor. Versi kosong bisa berarti belum diketahui, paket sudah EOL atau vendor belum menyediakan patch. Versi terisi bisa memerlukan migrasi besar. Tingkat vendor, hasil distribusi yang melakukan backport dan skor umum dapat berbeda. Hitungan per kemunculan, bukan CVE unik. Tidak ada filter `--ignore-unfixed`, baseline atau pengecualian aktif.

Sebelum scan kerentanan, Trivy menjalankan `fs --download-db-only` dengan GHCR sebagai sumber utama dan mirror GCR sebagai cadangan jika pengambilan gagal. Perintah ini mengikuti aturan kedaluwarsa Trivy. Setiap job mendapat direktori sementara baru tanpa pemulihan cache Actions. Scan memakai direktori dan urutan sumber yang sama. Bundle pemeriksaan konfigurasi diperbarui terpisah.

Bandingkan `database.downloaded` (waktu pengambilan lokal), `updated` (waktu publikasi) dan `nextUpdate` (jadwal berikutnya). Jika `overdue` tetap benar setelah unduhan baru, penerbit atau mirror mungkin belum menyediakan snapshot baru. Peringatan tetap terlihat dan kegagalan pengambilan fatal menghasilkan ERROR. Untuk menguji cache kosong secara lokal, arahkan `$env:TRIVY_CACHE_DIR` ke direktori kosong baru sebelum menjalankan skrip. Jangan mengubah metadata waktu secara manual.

## Pemeliharaan runtime

Digest runtime menetapkan isi image dasar. Versi minimum APK mengizinkan patch berikutnya dalam cabang Alpine yang sama. Build dapat berubah ketika indeks APK diperbarui. Saat memperbarui digest, tinjau versi Alpine, nama paket, jalur PID Nginx dan hasil scan ulang. Gunakan build tanpa cache untuk menyegarkan lapisan APK lokal jika perlu. Runner baru tidak memulihkan cache Docker dari job lain.

Pada PR #23, tiga paket dari sumber BusyBox (`busybox`, `busybox-binsh`, `ssl_client`) memerlukan setidaknya 1.37.0-r35. Dua pustaka OpenSSL backend (`libcrypto3`, `libssl3`) memerlukan 3.5.10-r0. Frontend sudah memuat versi OpenSSL itu. Kedua runtime juga memerlukan zlib 1.4-r0. Temuan dihitung per paket dan CVE sehingga satu pembaruan sumber bisa menyelesaikan beberapa baris.

## Akses dan rantai pasok

- Aktifkan Actions pada runner Linux GitHub, izinkan `actions/checkout` dan `actions/upload-artifact`, baca konten dan akses keluar ke GitHub Releases, registry DB Trivy, Docker Hub, npm serta sumber modul Go. Node tersedia pada runner. Tidak perlu PAT, secrets, izin tulis atau mesin sendiri.
- Repositori GitHub publik milik akun pribadi saat peninjauan. [CLI Gitleaks](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1) dapat digunakan langsung tanpa kunci lisensi Action. [Ketentuan Action](https://github.com/gitleaks/gitleaks-action#readme) membedakan akun pribadi dan organisasi. [Trivy](https://github.com/aquasecurity/trivy/releases/tag/v0.77.0) juga dijalankan sebagai binary native.
- SHA action dipatok dengan komentar versi. Saat memperbarui, tinjau rilis dan commit tag di upstream, periksa digest SHA-256 aset Linux x64 terhadap metadata rilis tepercaya, perbarui versi dan hash bersama, uji fixture serta kelima target. Hash melindungi unduhan setelah pemilihan aset. Tinjau kepercayaan pada penerbit secara terpisah.
- PR dapat mengubah workflow, skrip, Dockerfile dan skrip instalasi. Pertahankan persetujuan kontributor eksternal, review perubahan itu sebelum menjalankan kode asing. Hindari runner persisten atau secrets. Checkout tidak menyimpan token. Hanya SHA tervalidasi yang masuk argumen Git, tanpa interpolasi input PR ke shell.
- [GitHub menerima SARIF pada repo publik](https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/uploading-a-sarif-file-to-github). Akses code scanning, kebijakan organisasi dan izin unggah tiap event belum diverifikasi. Workflow ini hanya meminta `contents: read`, tanpa `security-events: write`. Gunakan JSON di Actions untuk semua event, termasuk fork. Tidak ada publikasi ke Security tab.
- Setelah run nyata, pilih lima nama check `Security / secrets`, `filesystem`, `config`, `backend` dan `frontend` sesuai tampilan Rulesets untuk main. Pertahankan check CI yang ada. Job merah baru mencegah merge bila diwajibkan oleh aturan branch. Tidak ada pengaturan otomatis.

## Menjalankan lokal dan membaca laporan

Gunakan PowerShell dari root repo, Git dengan riwayat penuh, Node 22 atau lebih baru, kedua CLI di PATH dan Docker Desktop Linux untuk image. Lihat [lab](../learning/14a-devsecops-pipeline.md#8-praktikum-powershell) untuk verifikasi unduhan dan penjelasan perintah.

```powershell
node scripts/security/scan.mjs secrets
node scripts/security/scan.mjs filesystem
node scripts/security/scan.mjs config
node scripts/security/scan.mjs backend
node scripts/security/scan.mjs frontend
```

Periksa `$LASTEXITCODE` segera setelah setiap perintah. Lokal `secrets` memeriksa riwayat, sedangkan Actions menambahkan pemeriksaan direktori checkout bersih. Gunakan `gitleaks dir` secara privat untuk pekerjaan belum di-commit. Untuk simulasi PR, set `BASE_SHA` dan `HEAD_SHA` pada proses dengan dua SHA lengkap yang tersedia lokal.

- `0 PASS` berarti tidak ada pemblokir pada cakupan yang terbaca. `1 BLOCK` berarti temuan kebijakan. `2 ERROR` dari skrip berarti pemeriksaan tidak lengkap. Error startup Node atau langkah setup juga menggagalkan job. Trivy mengembalikan 0 untuk temuan yang sukses dibaca. Skrip menghitung keputusan dari semua baris JSON. Gitleaks memakai 10 untuk temuan. Kode lain yang tidak diharapkan menggagalkan pemeriksaan.
- Actions → Security → run → Summary dan Artifacts. Unduh `security-<target>-<attempt>` dalam tiga hari. Lokal lihat `security-<target>.json` di `RUNNER_TEMP` atau direktori sementara OS. Run lokal berikutnya mengganti laporan target sama. Jangan gunakan laporan lama jika proses gagal sebelum membuat laporan.
- Hanya hitungan, keputusan dan metadata terbatas keluar dari proses. JSON sengaja menghilangkan cuplikan, pesan scanner, data konfigurasi mentah, nama paket bebas dan nilai rahasia. Cari ID advisori di laporan lokal untuk menemukan versi paket. Untuk Gitleaks gunakan hanya rule, file dan baris secara privat. Jangan lampirkan output mentah pada issue.
- Ringkasan parsial saat ERROR tidak menyatakan target bersih. Upload setelah BLOCK/ERROR tidak mengubah status langkah sebelumnya. Kegagalan upload sendiri menggagalkan job.

## Respons dan pemecahan masalah

1. **Kredensial** — segera cabut di penerbit, buat pengganti berhak minimum, ganti di konsumen, cek log akses dan sesi sejak awal paparan. Informasikan penanggung jawab secara privat. Hapus isi sensitif dari sumber, log, cache dan artefak yang dapat dijangkau. Koordinasikan pembersihan riwayat, fork dan clone dengan maintainer setelah revokasi. Jangan menulis ulang riwayat otomatis. Riwayat lama tetap dapat memblokir full scan setelah rotasi.
2. **False positive** — verifikasi konteks dan versi aktual tanpa mencoba menggunakan kredensial. Periksa advisori vendor, backport, tahap builder dan keterjangkauan kode. Reproduksi privat. Ajukan review terpisah dengan ID, alasan dan bukti aman, cakupan sekecil mungkin, pemilik, tanggal review atau kedaluwarsa dan saran remediasi. Uji bahwa kasus lain tetap terdeteksi. Cabut pengecualian ketika kedaluwarsa. Jangan abaikan direktori atau seluruh kelas temuan.
3. **Konfigurasi** — jika DS-0002 atau DS-0026 muncul kembali, periksa USER dan HEALTHCHECK pada tahap akhir, izin direktori PID/cache, lalu jalankan integrasi dan browser. Compose mewarisi probe kedua image.
4. **Setup / izin** — periksa checkout, persetujuan fork, kebijakan Actions, PATH dan digest. Hentikan penggunaan aset bila hash berubah. Jangan mengganti hash tanpa verifikasi.
5. **DB / jaringan** — periksa waktu mesin, DNS, proxy, TLS, rate limit, ruang disk dan akses registry. Ulangi setelah layanan pulih. Pembedaan pesan error berdasarkan pola stderr bersifat perkiraan. Bila ambigu, reproduksi lokal di lingkungan privat.
6. **Build / scanner** — cek daemon Linux, akses Docker, versi alat, ketersediaan tag dasar, manifest dan konteks. Batas buffer 64 MiB melindungi runner. Keluaran terlalu besar, timeout dan perubahan skema perlu investigasi. Jika setup gagal sebelum scanner, gunakan log langkah yang gagal.
7. **Cakupan** — pemindaian tidak membuktikan keamanan WebRTC, integritas signaling, kebijakan TLS, logika aplikasi, perilaku jaringan, kerentanan yang belum diketahui atau semua secret. Tetap jalankan CI dan review [backend](backend-security.md) serta [klien](client-security.md).

## Catatan validasi lokal fase 14A

Pada 2 Januari 2027, Gitleaks tidak mendeteksi pola pada riwayat lokal. Trivy membaca dua manifest tanpa temuan pada snapshot DB 31 Desember 2026 yang sudah lewat jadwal pembaruan di mirror maupun GHCR. Konfigurasi memblokir satu HIGH DS-0002 di klien dan melaporkan dua LOW DS-0026. Docker Desktop tidak menyediakan daemon Linux sehingga build, evaluasi image dan integrasi browser belum tervalidasi. GitHub-hosted run dan izin code scanning belum diverifikasi. Catatan ini tidak menggantikan hasil run terbaru.
