# 14A — Belajar DevSecOps lewat BeamP2P

Bayangkan kamu mengubah satu tombol kirim. Semua tes lulus. Semalam, pengelola sebuah pustaka menerbitkan peringatan keamanan untuk versi yang dipakai proyek. Bagaimana tim mengetahuinya jika besok tidak ada orang yang mengubah kode?

Di akhir pelajaran ini kamu bisa mengikuti perjalanan sebuah commit sampai keputusan keamanan, membaca laporan, dan menjelaskan mengapa sebuah job merah. Buka [workflow](../../.github/workflows/security.yml), [program pemindai](../../scripts/security/scan.mjs) dan [panduan operasional](../security/security-pipeline.md) di tab terpisah.

## 1. Dasar DevSecOps

**DevOps** menghubungkan pekerjaan pengembang dan pengelola sistem. Pengembang membuat fungsi kirim, pengelola memastikan proses bisa dibangun, dijalankan dan dipulihkan. Keduanya perlu mengetahui jika sebuah perubahan merusak koneksi. Tes yang dapat diulang memberi mereka bahasa yang sama.

**DevSecOps** menambahkan tanggung jawab keamanan sepanjang proses itu. Dalam BeamP2P, browser mengirim data melalui WebRTC. Server Go membantu mempertemukan peer melalui signaling. Frontend disajikan oleh Nginx. Meskipun file tidak disimpan server, kode JavaScript yang bermasalah masih dapat memengaruhi pengguna, dan kredensial bocor dapat memberikan akses ke layanan lain.

1. Saat menulis kode, hindari menyimpan token di berkas dan tinjau paket baru.
2. Saat membuka pull request (PR), mesin menjalankan tes dan scanner. Memindahkan pemeriksaan sedini ini disebut **shift left**. Biaya perbaikan biasanya lebih kecil ketika perubahan masih mudah diingat.
3. **Continuous Integration** (CI) memeriksa hasil penggabungan perubahan secara rutin. CI proyek ini memeriksa Go, TypeScript, dua container dan browser Chromium.
4. **Continuous Delivery** menyiapkan hasil yang siap dirilis. **Continuous Deployment** dapat menerbitkan perubahan otomatis setelah pemeriksaan. Keduanya sering disingkat CD. Fase ini berhenti pada laporan dan keputusan.
5. Setelah penggabungan, pemindaian mingguan mengulang pemeriksaan dengan informasi baru. Inilah jawaban untuk pertanyaan pembuka.

**Security gate** adalah aturan yang mengubah hasil pemeriksaan menjadi keputusan. Bayangkan fungsi Python yang mengembalikan benar bila ada temuan yang harus diselesaikan. Scanner menyediakan data, fungsi kebijakan memutuskan status, dan aturan branch GitHub menentukan apakah status merah mencegah merge.

**Rantai pasok perangkat lunak** mencakup kode sendiri, pustaka, pengelola paket, image dasar, alat build, action dan scanner. Jika pengunduh scanner menerima program yang berubah diam-diam, pemeriksaan itu sendiri bisa menjadi sumber risiko. Karena itu proyek mencocokkan hash unduhan sebelum menjalankan program.

## 2. Memahami kerentanan

**Kerentanan** adalah kelemahan yang dalam kondisi tertentu dapat mengganggu kerahasiaan, keutuhan atau ketersediaan. Contoh rekaan, pembaca pesan menerima ukuran yang tidak dibatasi lalu menghabiskan RAM. Dampaknya adalah pengguna lain tidak bisa terhubung.

Jika pernah memakai `import` di Python, kamu sudah mengenal **dependensi**, yaitu kode yang diandalkan program. Di `server/go.mod` ada `github.com/gorilla/websocket`. Di `client/package.json` ada `qrcode`. Keduanya dipilih proyek secara langsung. Pustaka tambahan yang dibutuhkan qrcode merupakan dependensi **transitif**. Perbaikan paket transitif kadang memerlukan pembaruan paket induknya.

`package-lock.json` mencatat versi hasil resolusi npm. `go.mod` menyatakan modul dan versi yang dibutuhkan Go. `go.sum` menyimpan checksum untuk memverifikasi konten modul yang pernah diperlukan. Baris di go.sum saja belum membuktikan bahwa modul itu ikut binary produksi.

| Istilah | Pertanyaan yang dijawab | Contoh ilustratif |
|---|---|---|
| CVE | Masalah spesifik mana yang dimaksud? | ID seperti `CVE-YYYY-NNNN` menyatukan referensi beberapa vendor. |
| CWE | Termasuk jenis kelemahan apa? | Validasi masukan yang tidak memadai. |
| CVSS | Seberapa parah karakteristik teknis masalah menurut metode penilaian tertentu? | Skor dasar 8,1 pada CVSS 3.1 tergolong HIGH. |
| Risiko | Apa akibatnya dalam sistem kita? | Apakah komponen menerima pesan publik, memiliki hak tulis, atau hanya dipakai ketika build? |

Untuk CVSS 3.1, 0 berarti None, 0,1–3,9 LOW, 4,0–6,9 MEDIUM, 7,0–8,9 HIGH, dan 9,0–10 CRITICAL. Trivy dapat memakai penilaian vendor distribusi. Gunakan kolom severity hasil scanner untuk membaca gate. UNKNOWN berarti penilaian belum tersedia. Skor konfigurasi juga dapat berasal dari aturan, tanpa CVE.

**Fixable** berarti penasehat keamanan menyebut versi perbaikan. **Unfixed** di pipeline ini berarti kolom versi perbaikan kosong. Bisa jadi patch belum diterbitkan atau datanya belum lengkap. **False positive** terjadi ketika temuan tidak benar-benar berlaku. Contohnya, distribusi mengadaptasi patch ke versi lama (backport) tetapi catatan versi umum masih menandainya rentan. Periksa bukti vendor. Kerentanan yang nyata namun sulit dijangkau tetap perlu penilaian risiko.

Latihan berpikir dengan data rekaan berikut.

| Paket | Severity | Terpasang | Perbaikan | Keputusan |
|---|---|---|---|---|
| A | HIGH | 1.2 | 1.3 | BLOCK, uji pembaruan ke versi aman |
| B | CRITICAL | 2.0 | kosong | Tinjau segera, batasi paparan dan pantau vendor |
| C | MEDIUM | 3.0 | 3.1 | Jadwalkan perbaikan |

Hasilnya tiga temuan, satu pemblokir, dua nonpemblokir dan satu anggota daftar tinjauan mendesak. Jangan menjumlahkan daftar tinjauan sekali lagi. Untuk **remediasi**, cari paket induk, baca advisori untuk cabang versi yang benar, buat perubahan kecil, perbarui lockfile melalui alat resmi, jalankan tes dan scan ulang. Pisahkan upgrade mayor untuk review kompatibilitas.

## 3. Secret scanning

**Secret** adalah informasi yang memberi akses bila diketahui orang lain. API key dapat mengidentifikasi dan mengizinkan pemakaian layanan. Access token memberi hak tertentu selama masa berlakunya. Private key digunakan, misalnya, untuk membuktikan identitas. Public key pasangannya memang dirancang untuk dibagikan.

**Environment variable** adalah pasangan nama dan nilai yang diterima proses dari lingkungan. Di PowerShell namanya ditulis `$env:NAMA` dan pada Bash `$NAMA`. Variabel lingkungan dapat berisi port biasa ataupun kredensial. Isinya bisa bocor melalui log, proses anak atau konfigurasi image. Nilai yang dimasukkan ke bundel frontend dapat dibaca pengguna browser.

Anggap Git menyimpan rangkaian foto proyek.

1. Commit pertama memasukkan berkas lokal.
2. Commit kedua menghapusnya. Foto pertama tetap dapat dibaca.
3. Menambahkan pola ke `.gitignore` membantu mencegah penambahan berkas baru yang belum dilacak. Berkas yang sudah dilacak dan commit lama tetap ada.
4. Gitleaks memeriksa perubahan teks (patch) dalam riwayat. Mode direktori membaca kondisi berkas sekarang. Keduanya saling melengkapi.

Gitleaks mengenali pola, konteks kata dan pada beberapa aturan tingkat keacakan karakter (entropi). String acak bisa berupa data contoh. Sebaliknya, kata sandi pendek mungkin tidak cocok aturan. Pemeriksaan tidak mencoba login. Redaksi menyembunyikan nilai pada keluaran. Pipeline juga membuang pesan mentah karena teks di sekitar nilai dapat sensitif.

**Jika terdeteksi** hentikan penyebaran, kabari pemilik melalui jalur privat dan cabut akses lama (revokasi). Buat pengganti dan pindahkan konsumen ke nilai baru (rotasi). Periksa aktivitas, batasi dampak, bersihkan sumber dan koordinasikan penanganan salinan lama. Catat ID aturan dan lokasi seperlunya. Jangan menyalin nilai ke chat, PR, screenshot atau tiket publik. Jangan menguji token dengan menghubungi layanan.

## 4. Keamanan container dan jaringan

Image seperti resep yang sudah diwujudkan menjadi sistem berkas beserta pengaturan. Container adalah proses yang dijalankan dari image itu. **Base image** berasal dari baris `FROM`. Instruksi seperti `COPY` dan `RUN` dapat menambahkan lapisan perubahan. Menghapus berkas pada lapisan selanjutnya masih dapat menyisakan isi pada lapisan lama. Jangan menyalin private key ke proses build.

1. Backend membangun binary Go dalam tahap pembangun. Tahap akhir memakai Alpine, memasang sertifikat CA dan menyalin binary. `USER 10001:10001` memilih UID dan GID numerik non-root.
2. Frontend menjalankan npm dan Vite di tahap Node. Tahap akhir membawa aset hasil build dan konfigurasi ke Nginx Alpine. Dependensi pengembangan masih berpengaruh saat build meski hilang dari image akhir.
3. Runtime minimal mengurangi jumlah alat dan paket OS yang perlu dirawat. Perpustakaan sistem dan program seperti Nginx tetap dapat memiliki kerentanan.
4. Linux mengidentifikasi root dengan UID 0. Hak proses root di container bergantung pula pada namespace, capability dan mount. Batasi hak dan direktori tulis. Menambahkan USER sembarangan dapat membuat Nginx gagal membuka port atau menulis PID. Uji ulang.
5. `127.0.0.1:8081:8080` meneruskan koneksi dari loopback host port 8081 ke port 8080 frontend. Di bridge Compose, frontend dapat mencari nama `backend` lewat DNS internal dan membuka TCP ke port 8080. `EXPOSE` mendokumentasikan port. Publikasi ke host ditentukan terpisah.
6. Periksa penggunaan privileged, mount direktori host, socket Docker, port yang terikat ke semua antarmuka, izin tulis dan akses antarservice. Scanner Dockerfile tidak melihat semua pengaturan saat container hidup.

Jika penerbit Alpine merilis patch, image lokal lama tetap berisi berkas lama. Build dengan `--pull` meminta Docker memeriksa versi dasar di registry. Lakukan scan lagi, uji integrasi dan bandingkan hasil. Perintah ini tidak menjamin paket yang dikunci ikut berubah.

## 5. Membaca Trivy

Trivy menginventarisasi komponen yang dikenali, lalu mencocokkan jenis paket dan versi terhadap basis data advisori. Untuk konfigurasi, Trivy memakai aturan pemeriksaan. Kedua sumber informasi itu diperbarui secara terpisah.

| Mode | Pertanyaan di BeamP2P | Keterbatasan |
|---|---|---|
| fs | Paket Go dan npm apa yang dapat diketahui sebelum build? | Belum melihat OS image akhir. |
| image | Paket OS, metadata aplikasi dan konfigurasi apa yang benar-benar ikut runtime? | JavaScript yang sudah dibundel sulit dipetakan kembali ke seluruh paket npm. |
| config | Adakah instruksi Dockerfile yang perlu ditinjau? | Dua Dockerfile terdeteksi. Periksa Compose dan konfigurasi Nginx secara terpisah. |

Baca hasil secara berurutan. Cari **target**, lalu ID, paket, versi terpasang, severity dan versi perbaikan. Lihat tanggal DB sebelum menyimpulkan. Jika `overdue` bernilai benar, snapshot sudah melewati jadwal pembaruan. Periksa akses registry dan ulangi. Waktu unduh hari ini tidak menjamin isi dibuat hari ini.

**Filter severity** memilih sebagian hasil. Pipeline mengambil semuanya, kemudian menghitung pemblokir di program Node. Menyaring hanya HIGH sejak awal akan menghilangkan data lain dari ringkasan. Kolom `manualReview` memuat ID HIGH/CRITICAL yang belum memiliki versi perbaikan.

**Exit code** adalah bilangan yang diberikan program kepada pemanggilnya ketika selesai. Biasanya nol menyatakan perintah berhasil dijalankan. Trivy bisa selesai dengan nol sambil menemukan CVE. Skrip memeriksa JSON dan menentukan kode akhir. Kesalahan unduh basis data berbeda dari hasil nol temuan. Saat ERROR, hentikan penafsiran jumlah dan perbaiki alat dulu.

## 6. GitHub Actions yang aman

Sebuah **workflow** berisi job. Setiap job mendapat **runner**, komputer sementara yang menjalankan rangkaian step. Step dalam satu job berbagi berkas. Job berbeda pada VM GitHub tidak otomatis berbagi image. Karena itu build dan scan image yang sama dilakukan dalam satu job. CI lain memakai `needs` agar integrasi menunggu tes Go dan frontend. Lima job keamanan tidak saling menunggu hasil.

- **GITHUB_TOKEN** adalah kredensial sementara untuk berinteraksi dengan repository sesuai izin job. `contents: read` cukup untuk checkout. Skrip scanner tidak diberi token secara eksplisit. Jangan mencetak seluruh environment.
- **Action pihak lain** adalah program yang berjalan di mesin kita. Nama tag versi bisa digeser. SHA commit menetapkan revisi tertentu. Baca perubahan sebelum menggantinya. Hal serupa berlaku untuk digest binary.
- **PR dari fork** dapat mengubah program pengujian maupun Dockerfile. Tinjau sebelum menyetujui run. Runner sementara, izin baca dan ketiadaan secret membatasi dampak. Workflow memakai `pull_request`. Jangan menjalankan kode PR dengan hak istimewa branch utama.
- **Jadwal** berjalan pada branch default. Ini berguna untuk advisori baru. Jam cron memakai UTC pada workflow ini.
- **Artifact** adalah berkas yang dipertahankan setelah runner hilang. JSON bisa dibuka seperti dictionary dan list Python. Pada repository publik anggap hasil bisa dibaca pihak lain. Hanya metadata terbatas disimpan selama tiga hari.
- **SARIF** adalah format standar hasil analisis yang bisa dikirim ke code scanning. GitHub dapat menampilkan alert pada tab Security bila fitur dan izin tersedia. Workflow ini menyediakan JSON melalui Actions. Tab Security kosong tidak menyatakan scan bersih.
- **Branch protection** atau ruleset menghubungkan check dengan izin merge. Maintainer perlu memilih check yang diwajibkan setelah namanya muncul dari run nyata. Tanpa aturan itu job merah masih dapat memberi peringatan tanpa mencegah merge.

## 7. Membaca implementasi baris demi baris

Nomor berikut mengikuti [security.yml](../../.github/workflows/security.yml) fase 14A. Baca dari kiri ke kanan sesuai indentasi. YAML memakai spasi untuk menyusun objek seperti dictionary Python. Tanda titik dua memisahkan kunci dan nilai. Tanda hubung di awal elemen membentuk list. Kurung siku menulis list sebaris. Baris kosong hanya memisahkan kelompok secara visual. Teks setelah `#` adalah komentar. GitHub menghitung ekspresi di antara `${{` dan `}}` sebelum mengirim langkah ke runner.

### Pemicu dan pengaturan bersama

| Baris | Cara membaca |
|---|---|
| 1 | `name` memberi nama workflow Security di Actions. |
| 3 | `on` membuka daftar peristiwa pemicu. |
| 4–5 | `pull_request` memakai `branches: [main]` untuk memilih **tujuan** PR. Cabang asal bebas. |
| 6–7 | `push` memakai filter branch yang sama untuk perubahan yang sudah masuk main. |
| 8 | `workflow_dispatch` tanpa input memungkinkan run manual melalui GitHub. |
| 9–10 | `schedule` memuat satu `cron`. Lima posisi menyatakan menit 17, jam 3 UTC, setiap tanggal, setiap bulan, hari Selasa (2). Artinya Selasa 10.17 WIB. |
| 12–13 | `permissions` memberi `contents: read`. Izin lain yang dapat diatur tidak diminta. |
| 15–16 | `concurrency.group` menggabungkan awalan tetap, jenis event `github.event_name` dan referensi Git `github.ref`. Revisi pada PR sama masuk grup sama. |
| 17 | `cancel-in-progress` bernilai benar untuk PR. Bila revisi baru datang, run PR lama boleh dihentikan. GitHub juga bisa mengganti run yang masih mengantre di grup sama. |

### Matriks dan checkout

| Baris | Cara membaca |
|---|---|
| 19–20 | `jobs` memetakan ID ke definisi pekerjaan. `scan` adalah ID yang diperbanyak oleh matriks. |
| 21 | `name` menyisipkan `matrix.target` agar hasil seperti `Security / backend` mudah dipilih. |
| 22 | `runs-on` meminta VM Ubuntu 24.04 GitHub. Label ini masih menerima pembaruan alat. |
| 23 | `timeout-minutes` membatasi durasi tiap job hingga 25 menit termasuk persiapan dan unggahan. |
| 24–25 | `strategy.fail-fast: false` mempertahankan job lain bila satu gagal. Status gagal tetap tercatat. |
| 26 | `max-parallel: 3` membatasi pemakaian runner secara bersamaan. |
| 27–28 | `matrix.target` berisi lima pilihan. Satu job mendapat tepat satu nilai. Urutan mulai tidak dijamin. |
| 29–30 | `env` tingkat job meneruskan pilihan tersebut sebagai variabel `TARGET` ke proses. |
| 31–32 | `steps` memulai daftar berurutan. `- name` pertama memberi label langkah checkout. |
| 33 | `uses` memanggil actions/checkout pada SHA lengkap yang cocok dengan v7.0.1. Ini mengambil berkas ke `GITHUB_WORKSPACE`, direktori kerja awal. |
| 34–35 | `with` berisi input action. `persist-credentials: false` mencegah penyimpanan kredensial Git untuk langkah berikutnya. |
| 36 | `fetch-depth` memilih string '0' untuk secrets agar seluruh riwayat tersedia. Selain itu '1' cukup untuk snapshot. Operator `&&` meneruskan pilihan saat kondisi benar dan `\|\|` memberi pilihan cadangan. String '0' tidak kosong sehingga dianggap benar. |

### Linux di runner, bukan perintah PowerShell lokal

| Baris | Perintah dan alasan |
|---|---|
| 38–39 | `name` menamai langkah pemasangan. `id: install` memungkinkan langkah berikut membaca hasilnya. |
| 40–41 | `shell: bash` menentukan penerjemah perintah Linux. `run: \|` mempertahankan pergantian baris dalam satu skrip. |
| 42 | `set -euo pipefail` mengaktifkan `-e` untuk berhenti saat perintah biasa gagal, `-u` untuk menolak variabel belum terisi, serta `-o pipefail` untuk mendeteksi kegagalan anggota rangkaian pipa. |
| 43 | `cd` berpindah ke `RUNNER_TEMP` agar arsip dan executable di luar source. Tanda kutip menjaga path berspasi tetap satu argumen. |
| 44 | `if [[ "$TARGET" == secrets ]]; then` membandingkan teks dengan secrets. Tanda titik koma di Bash memisahkan instruksi. |
| 45–47 | `tool` adalah nama executable gitleaks, `asset` jalur arsip Linux x64 8.30.1 dan `sha` checksum yang sudah ditinjau. Penugasan Bash tidak memakai spasi di sekitar sama dengan. |
| 48–52 | `else` mengisi tiga variabel tadi untuk Trivy 0.77.0 bila target selain secrets. `fi` menutup percabangan. |
| 53 | `curl` mengambil arsip GitHub. `--fail` menolak HTTP error, `--silent` mematikan indikator progres, `--show-error` mempertahankan pesan kegagalan, `--location` mengikuti redirect, `--retry 3` mengulang gangguan sementara hingga tiga kali, `--proto '=https'` membatasi protokol dan `-o scanner.tgz` menentukan berkas tujuan. |
| 54 | `echo` menulis checksum, dua spasi dan nama arsip. Pipa mengirim teks ke `sha256sum`. `--check` menghitung ulang dan membandingkan, argumen `-` membaca daftar dari input standar. Hash berbeda menghentikan langkah. |
| 55 | `mkdir bin` membuat tempat program di bawah direktori sementara. |
| 56 | `tar -xzf` berarti ekstrak (`x`), buka kompresi gzip (`z`), baca nama berkas berikut (`f`). `-C bin` memilih tujuan. `"$tool"` memilih satu anggota arsip. |
| 57 | `echo` dengan `>>` menambah path ke berkas khusus `GITHUB_PATH` tanpa menimpa isinya. Langkah berikut dapat menemukan scanner lewat PATH. |

### Keputusan dan pelaporan

| Baris | Cara membaca |
|---|---|
| 59–60 | Langkah pemindaian memiliki `id: gate` untuk mengecek apakah pemeriksaan dijalankan. |
| 61–63 | `env` khusus langkah menerima `BASE_SHA` dari commit tujuan dan `HEAD_SHA` dari commit ujung PR. Pada push biasa keduanya kosong. Input masuk sebagai data, lalu diperiksa sebelum diberikan ke Git. |
| 64 | `TRIVY_CACHE_DIR` memisahkan cache per target di folder sementara runner. Job baru tidak memakai cache PR sebelumnya. |
| 65 | Setiap step baru mulai lagi dari akar workspace. `node` menjalankan modul `scripts/security/scan.mjs` dengan satu argumen target. Tanda kutip menjaga argumen utuh. Node sudah tersedia di runner. |
| 67–68 | `if` memakai `failure()` dan `steps.gate.outcome == 'skipped'` untuk melaporkan kegagalan sebelum scan, misalnya checksum salah. |
| 69 | `echo` menambahkan pesan tetap dan `steps.install.outcome` ke berkas Markdown `GITHUB_STEP_SUMMARY` yang ditampilkan di halaman run. |
| 71–72 | Syarat `!cancelled()` berarti run tidak dibatalkan. `!= 'skipped'` berarti gate sempat dijalankan. Kondisi eksplisit ini juga mengizinkan unggah setelah BLOCK atau ERROR. Tanda kutip menjaga tanda seru dari interpretasi YAML. |
| 73–74 | `uses` memanggil actions/upload-artifact v7.0.2 dengan SHA tetap. `with` membawa inputnya. |
| 75 | `name` artifact berisi target dan `github.run_attempt` agar percobaan ulang memiliki nama tersendiri. |
| 76 | `path` hanya menunjuk JSON yang sudah disaring di `runner.temp`, setara dengan `RUNNER_TEMP` pada proses. |
| 77–78 | `retention-days: 3` membatasi penyimpanan. `if-no-files-found: error` menggagalkan upload bila laporan yang wajib ada hilang. |

### Apa yang terjadi di dalam scan.mjs?

Bagi pembaca Python, `spawnSync` mirip memanggil proses lain lalu menunggu sampai selesai. Program memberikan daftar argumen langsung tanpa menyusun perintah shell dari input. `JSON.parse` mengubah teks menjadi struktur data. Keluaran mentah tidak diteruskan ke terminal. Batas 64 MiB menjaga konsumsi memori.

1. **Git** — `git cat-file -e` memastikan objek tersedia. Akhiran `^{commit}` meminta objek commit. `git rev-parse --is-shallow-repository` memeriksa kelengkapan riwayat. SHA harus 40 karakter heksadesimal. Bentuk `base..head` memilih commit yang dapat dicapai dari head tetapi belum ada di base. Untuk event lain `--all` mencakup semua ref yang tersedia.
2. **Gitleaks** — `git` memakai patch dengan `--log-opts` berisi rentang tadi. Dalam Actions, `GITHUB_ACTIONS=true` menambahkan `dir` pada checkout bersih termasuk hasil merge. `.` berarti direktori sekarang. `--redact=100` menyamarkan seluruh nilai yang dikenali, `--ignore-gitleaks-allow` mencegah komentar menonaktifkan aturan. `--report-format=json` memilih struktur data dan `--report-path=-` menyalurkannya lewat stdout yang ditangkap Node. `--exit-code=10` memisahkan deteksi dari error. Jumlah kecocokan harus konsisten dengan kode itu.
3. **Trivy bersama** — `--format json` memilih format data. `--exit-code 0` membiarkan program membaca semua temuan sebelum menilai kebijakan. Error eksekusi tetap menghasilkan kode gagal. `--ignorefile=` menonaktifkan pemuatan daftar pengabaian, `--config=` mengosongkan jalur konfigurasi lokal dan `--timeout 8m` membatasi durasi scanner. `--skip-dirs` diulang pada fs dan config untuk melewati hasil build, cache dan keluaran tes yang tercantum dalam skrip.
4. **Filesystem** — `fs --scanners vuln --include-dev-deps` meminta pemeriksaan kerentanan termasuk paket pengembangan npm. **Konfigurasi** — `config` menjalankan aturan IaC dari root. Skrip menolak laporan kosong atau hilangnya satu target wajib. Pada Dockerfile, status FAIL dihitung sebagai temuan.
5. **Image** — `docker build --pull -t beamp2p-backend:security server` meminta base image terkini, memberi tag melalui `-t` dan menggunakan folder server sebagai konteks. Frontend mengganti nama tag dan memakai folder client. Docker mencari Dockerfile relatif terhadap konteks. `trivy image --image-src docker` hanya membaca Docker lokal. `--scanners vuln,misconfig` memilih pemeriksaan paket dan konfigurasi, `--image-config-scanners misconfig,secret` memeriksa konfigurasi image termasuk indikasi kredensial. Harus ada hasil paket OS untuk runtime Alpine saat ini.
6. **Basis data** — Sebelum scan, `trivy fs --download-db-only` memeriksa pembaruan tanpa memindai berkas. Opsi `--db-repository` diulang untuk memilih GHCR lalu mirror GCR jika pengambilan gagal. `--no-progress` menyembunyikan indikator unduhan. Bandingkan waktu unduh dengan tanggal penerbitan karena snapshot yang baru diunduh bisa sudah lama. `trivy version --format json` memberi waktu pembaruan dalam bentuk yang dapat dibaca Node. Program membandingkan NextUpdate dengan jam runner. Untuk target config saja tidak diperlukan DB kerentanan.
7. **Keputusan** — adanya secret, konfigurasi HIGH/CRITICAL atau kerentanan HIGH/CRITICAL dengan versi perbaikan menghasilkan BLOCK (1). Tanpa pemblokir hasilnya PASS (0). Kegagalan menjalankan alat atau memproses laporan menghasilkan ERROR (2). Nilai ini berlaku untuk pembungkus Node. Tahap instalasi atau unggahan memiliki status sendiri. Keberhasilan upload tidak menghapus kegagalan gate.

## 8. Praktikum PowerShell

Semua blok berikut dijalankan di **Windows PowerShell dari root BeamP2P** dalam sesi yang sama. Gunakan salinan yang kamu percayai, khususnya sebelum build Docker yang menjalankan instruksi dari repository. Tidak ada latihan yang memerlukan push, deploy, token sungguhan atau target jaringan eksternal. Mengunduh alat, DB dan dependensi memerlukan internet. **Seluruh contoh keluaran di bagian ini adalah ilustrasi**, bukan bukti run GitHub.

### Lab 1 — Kenali lingkungan

```powershell
git rev-parse --show-toplevel
node --version
docker version --format '{{.Server.Version}}'
```

1. `git rev-parse` membaca informasi Git. `--show-toplevel` menampilkan root. Contoh `C:/kerja/BeamP2P`. Pastikan folder aktif punya subfolder server dan client. Jika muncul `not a git repository`, buka terminal dari clone yang benar.
2. `node --version` menampilkan versi interpreter, misalnya `v22.15.0`. Gunakan Node 22 atau lebih baru. Jika perintah tidak dikenal, instal Node dan buka kembali terminal agar PATH diperbarui.
3. `docker version` memeriksa akses client ke daemon. `--format` memilih template yang hanya menampilkan versi server, misalnya `28.0.0`. Error named pipe berarti mesin Docker belum dapat dihubungi. Buka Docker Desktop pada mode Linux, tunggu siap dan ulangi. Kamu masih bisa mengerjakan lab non-image.

### Lab 2 — Siapkan CLI Windows x64

Lewati blok pemasangan jika kedua versi sudah tersedia. Gunakan aset ZIP resmi [Gitleaks](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1) dan [Trivy](https://github.com/aquasecurity/trivy/releases/tag/v0.77.0). Hash Windows berbeda dari hash Linux. Blok ini membuat folder sementara unik dan mengubah PATH sesi saja.

```powershell
$tools = Join-Path $env:TEMP ([guid]::NewGuid().ToString())
New-Item -ItemType Directory -Path $tools
$assets = @{
  'gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_windows_x64.zip' = 'd29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e'
  'aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_windows-64bit.zip' = 'a9edb7f1fa8cc1617368dc9012a949448f37e0649f3995028bf15d0915115ceb'
}
foreach ($asset in $assets.Keys) {
  $zip = Join-Path $tools ($asset.Split('/')[-1])
  Invoke-WebRequest -UseBasicParsing -Uri "https://github.com/$asset" -OutFile $zip -ErrorAction Stop
  if ((Get-FileHash -Algorithm SHA256 -Path $zip).Hash -ne $assets[$asset]) { throw 'Checksum mismatch' }
  $folder = "$zip.bin"
  Expand-Archive -Path $zip -DestinationPath $folder -ErrorAction Stop
  $env:Path = "$folder;$env:Path"
}
gitleaks version
trivy --version
```

- `Join-Path` menggabungkan komponen path. `[guid]::NewGuid()` menghasilkan nama unik dan `ToString()` mengubahnya menjadi teks. `New-Item` dengan `-ItemType Directory` membuat direktori di `-Path`. Contoh keluaran berupa entri folder acak. Bila akses ditolak, pastikan TEMP bisa ditulis.
- `$assets` memetakan jalur rilis ke checksum. `foreach` mengulangi pekerjaan untuk setiap kunci. `Split('/')[-1]` mengambil nama berkas terakhir. `Invoke-WebRequest` mengambil URL `-Uri`, memakai parser sederhana `-UseBasicParsing` dan menyimpan ke `-OutFile`. `-ErrorAction Stop` menghentikan proses saat gagal. Jika koneksi gagal, periksa DNS, proxy dan akses GitHub.
- `Get-FileHash` menghitung digest dengan `-Algorithm SHA256` untuk berkas `-Path`. `-ne` berarti tidak sama. `throw` menghentikan sesi skrip bila berbeda. Hentikan penggunaan arsip itu dan verifikasi ulang rilis tepercaya. Jangan menghapus pemeriksaan hash.
- `Expand-Archive` membaca ZIP `-Path` dan mengekstrak ke `-DestinationPath` yang berbeda untuk setiap alat. Sukses biasanya tanpa teks. Bila gagal, periksa ruang disk dan kecocokan arsip. PATH dipisahkan tanda titik koma pada Windows.
- `gitleaks version` memakai subperintah version, sedangkan `trivy --version` memakai flag versi. Contoh `8.30.1` dan `Version: 0.77.0`. Jika berbeda, periksa urutan PATH. Trivy dapat menambahkan informasi DB setelah scan pertama.

### Lab 3 — Riwayat dan berkas saat ini

```powershell
node scripts/security/scan.mjs secrets
$LASTEXITCODE
```

Jalankan dari root. `node` membaca modul pada path relatif. Argumen posisi `secrets` memilih Gitleaks tanpa flag tambahan. `$LASTEXITCODE` membaca kode terakhir program eksternal. Contoh `Gitleaks / secrets — PASS` lalu `0`. Jika ERROR menyebut shallow clone, gunakan clone dengan riwayat lengkap. Jika BLOCK, tangani secara privat sesuai bagian 3.

Sekarang periksa isi direktori termasuk perubahan yang belum dicatat. Gunakan checkout bersih agar hasil build besar tidak mengganggu. Jangan tampilkan objek mentah.

```powershell
$matchesSafe = gitleaks dir --redact=100 --ignore-gitleaks-allow --exit-code=10 --report-format=json --report-path=- . 2>$null | ConvertFrom-Json
$code = $LASTEXITCODE
$matchesSafe | Select-Object RuleID, StartLine
$code
```

`dir` membaca folder `.`. Redaksi penuh, larangan komentar pengecualian, kode temuan 10 dan keluaran JSON ke pipa sama dengan langkah Linux. `2>$null` membuang stderr agar pesan mentah tidak muncul. `ConvertFrom-Json` mengubah teks menjadi objek. `Select-Object` hanya menampilkan nama aturan dan nomor baris. Contoh tanpa temuan, hanya `0`. Contoh dengan temuan, `generic-api-key 12` dan `10`. Jangan cetak variabel mentah. Jika kode lain muncul, cek versi dan hak baca. Gunakan pembungkus Node untuk diagnosis aman riwayat Git. Jangan membuat token uji di dalam repo.

### Lab 4 — Dependensi dan konfigurasi

```powershell
node scripts/security/scan.mjs filesystem
$LASTEXITCODE
node scripts/security/scan.mjs config
$LASTEXITCODE
```

Dari root, ganti argumen posisi untuk memilih mode tanpa perlu memasang npm terlebih dahulu.

1. `filesystem` membaca manifest. Contoh `Trivy / filesystem — PASS`, `HIGH: 0`, kode `0`. Lihat tanggal DB. Jika unduhan gagal, periksa konektivitas registry dan coba ulang. Bila target hilang, pastikan checkout lengkap dan nama manifest sesuai.
2. `config` membaca Dockerfile. Contoh sebelum perbaikan PR #23 `Trivy / config — BLOCK`, `HIGH: 1`, `LOW: 2`, kode `1`. Ini contoh scanner berhasil dijalankan dan mendeteksi konfigurasi yang perlu diperbaiki. Jika ERROR, periksa versi Trivy dan kedua Dockerfile.
3. Baca kode setelah setiap perintah agar hasil kedua tidak menimpa informasi tentang perintah pertama.

```powershell
$reports = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$result = Get-Content -Raw (Join-Path $reports 'security-config.json') | ConvertFrom-Json
$result.findings | Format-Table location, id, severity, block
```

Dari root, pilih folder laporan sesuai logika skrip. `GetTempPath()` meminta folder sementara OS. `Get-Content -Raw` membaca seluruh berkas menjadi satu string, kemudian JSON diurai. `Format-Table` menampilkan empat kolom terpilih. Contoh `client/Dockerfile DS-0002 HIGH True`. Buka Dockerfile client dan lihat apakah tahap akhir menetapkan USER. Bandingkan dengan server. Jika berkas hilang, periksa kegagalan setup, lokasi TEMP dan apakah scan benar-benar selesai. Ulangi dengan `security-filesystem.json` untuk melihat kerentanan. Jika findings kosong, tabel juga kosong.

Untuk mencari rekomendasi paket secara lokal gunakan keluaran terbatas berikut.

```powershell
$fs = trivy fs --scanners vuln --include-dev-deps --skip-dirs client/node_modules --format json . 2>$null | ConvertFrom-Json
$LASTEXITCODE
$fs.Results.Vulnerabilities | Select-Object VulnerabilityID, PkgName, InstalledVersion, FixedVersion, Severity
```

`fs` memeriksa root `.`, `--scanners vuln` hanya meminta kerentanan, `--include-dev-deps` menyertakan devDependencies, `--skip-dirs` melewati dependency terpasang dan `--format json` memberi data terstruktur. Contoh rekaan `CVE-YYYY-NNNN paket-A 1.2 1.3 HIGH`. Cocokkan dengan ID JSON ringkas. Cari versi aman dalam advisori sebelum mengubah manifest. Perintah eksplorasi ini melewati lebih sedikit direktori daripada gate. Jika kode bukan 0 atau DB gagal, abaikan tabel dan periksa status pembungkus. Jangan mengunggah variabel mentah.

### Lab 5 — Bangun dan bandingkan image lokal

Pastikan daemon Linux aktif. Jalankan dari root. Masing-masing perintah membangun **dan** memindai sehingga tag lama tidak keliru dinilai sebagai build baru.

```powershell
node scripts/security/scan.mjs backend
$LASTEXITCODE
node scripts/security/scan.mjs frontend
$LASTEXITCODE
```

Argumen `backend` memilih server dan tag `beamp2p-backend:security`. Argumen `frontend` memilih client dan tag `beamp2p-frontend:security`. Opsi build dan scan internal diuraikan di bagian 7. Contoh rekaan `Trivy / backend — PASS` dengan kode 0 dan `Trivy / frontend — BLOCK` dengan kode 1. Jika muncul `Docker build: Infrastructure failure` dan kode 2, periksa Docker Desktop, jaringan dan ruang disk. Bila npm atau Go gagal saat build, periksa akses paket dan ketersediaan versi base image. Jangan memakai hasil lama.

```powershell
foreach ($service in 'backend','frontend') {
  $r = Get-Content -Raw (Join-Path $reports "security-$service.json") | ConvertFrom-Json
  $r | Select-Object target, status, blocking, manualReview
  $r.counts | Format-Table
}
```

Masih di root dan sesi lab 4, `foreach` memilih dua laporan terbaru. Tanda kutip ganda menyisipkan nama service. Nama kolom setelah `Select-Object` memilih target, keputusan, jumlah pemblokir dan daftar risiko tanpa patch. `Format-Table` tanpa pilihan kolom menampilkan semua hitungan. Contoh rekaan `backend PASS 0 {}` dan `frontend BLOCK 1 {}`. Jika status ERROR, jangan menyimpulkan perbandingan. Pertimbangkan perbedaan antara paket Alpine, binary Go dan Nginx. CVE yang sama di dua image memerlukan verifikasi ulang pada keduanya.

### Lab 6 — Investigasi run merah di GitHub

Latihan ini hanya membaca antarmuka GitHub ketika run tersedia. Jika belum tersedia, gunakan contoh rekaan di bawah.

1. Buka Actions → Security. Cocokkan event, branch, SHA dan waktu run. Tentukan apakah ini snapshot merge PR atau push.
2. Lihat semua job matriks. Jika `Security / config` merah tetapi empat lainnya hijau, buka **Scan and enforce policy**. Jika langkah itu dilewati, lihat checkout atau verifikasi unduhan.
3. Contoh `BLOCK, 3 findings, 1 blocking` berarti periksa artifact config. Cari `block: true`. Jika `DS-0002`, petakan ke user Nginx, izin direktori dan port. Rencanakan perbaikan non-root beserta pengujian Compose dan Chromium.
4. Contoh `ERROR, Database update failed` berarti tidak tersedia kesimpulan lengkap. Periksa izin dan jaringan. Ulangi setelah pulih. Jangan mengubah ambang severity untuk mengatasi error alat.
5. Jika langkah upload gagal, bedakan dari keputusan scanner sebelumnya. Periksa path, izin dan batas penyimpanan. Bila dibatalkan karena PR diperbarui, buka run revisi terbaru.
6. Tuliskan catatan review berisi target, ID, paparan, pemilik, tindakan dan tanggal pemeriksaan ulang. Untuk kredensial gunakan prosedur privat. Pastikan perbaikan menurunkan risiko serta semua tes fungsional tetap lulus.

**Cek pemahaman.** Apakah PASS dapat memuat CRITICAL? Ya, bila belum ada versi perbaikan yang diketahui. Apakah nol temuan saat ERROR bermakna aman? Tidak, pemeriksaan belum lengkap. Mengapa scan image saja tidak cukup? Sebagian dependensi frontend hanya ada saat build. Mengapa CI lama tetap diperlukan? Scanner tidak membuktikan bahwa signaling, transfer dan tampilan bekerja.
