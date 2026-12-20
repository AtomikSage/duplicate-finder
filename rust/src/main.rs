#![windows_subsystem = "windows"]
// Duplicate Finder (Rust) — дубли файлов по размеру и SHA-256 (своя реализация, std-only).
// Веб-интерфейс: http://localhost:5033
// Закрыли вкладку — процесс сам завершается через ~15 секунд (heartbeat).
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

const PORT: u16 = 5033;
static LAST_BEAT: AtomicU64 = AtomicU64::new(0);

#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x08000000;

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn touch() { LAST_BEAT.store(now_secs(), Ordering::SeqCst); }

// ---------- SHA-256 (стандартная реализация) ----------
const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

struct Sha256 { state: [u32; 8], buf: Vec<u8>, total: u64 }

impl Sha256 {
    fn new() -> Self {
        Sha256 {
            state: [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19],
            buf: Vec::new(), total: 0,
        }
    }
    fn update(&mut self, data: &[u8]) {
        self.total += data.len() as u64;
        self.buf.extend_from_slice(data);
        while self.buf.len() >= 64 {
            let block: Vec<u8> = self.buf.drain(..64).collect();
            self.compress(&block);
        }
    }
    fn compress(&mut self, block: &[u8]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([block[i*4], block[i*4+1], block[i*4+2], block[i*4+3]]);
        }
        for i in 16..64 {
            let s0 = w[i-15].rotate_right(7) ^ w[i-15].rotate_right(18) ^ (w[i-15] >> 3);
            let s1 = w[i-2].rotate_right(17) ^ w[i-2].rotate_right(19) ^ (w[i-2] >> 10);
            w[i] = w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
    fn finish(mut self) -> String {
        let bit_len = self.total * 8;
        self.update(&[0x80]);
        while self.buf.len() % 64 != 56 { self.buf.push(0); }
        self.buf.extend_from_slice(&bit_len.to_be_bytes());
        let block: Vec<u8> = self.buf.drain(..).collect();
        for chunk in block.chunks(64) { self.compress(chunk); }
        self.state.iter().map(|x| format!("{:08x}", x)).collect()
    }
}

fn file_hash(path: &str) -> Option<String> {
    let mut f = std::fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 1024 * 1024];
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(_) => return None,
        }
    }
    Some(hasher.finish())
}

// ---------- состояние ----------
#[derive(Clone)]
struct Group { hash: String, size: u64, files: Vec<String> }

#[derive(Default)]
struct Job {
    running: bool,
    progress: usize,
    scanned: usize,
    groups: Vec<Group>,
    log: Vec<String>,
    error: String,
}

fn jlog(job: &Arc<Mutex<Job>>, msg: String) {
    let mut j = job.lock().unwrap();
    j.log.push(msg);
    if j.log.len() > 300 { j.log.remove(0); }
}

fn run_scan(job: Arc<Mutex<Job>>, folder: String, min_size_kb: u64) {
    {
        let mut j = job.lock().unwrap();
        j.running = true; j.progress = 0; j.scanned = 0;
        j.groups.clear(); j.log.clear(); j.error.clear();
    }
    if !std::path::Path::new(&folder).is_dir() {
        let mut j = job.lock().unwrap();
        j.error = "Папка не найдена".into();
        j.running = false;
        return;
    }
    jlog(&job, format!("Сканирую {} ...", folder));

    // проход 1: по размеру
    let min_size = min_size_kb * 1024;
    let mut by_size: HashMap<u64, Vec<String>> = HashMap::new();
    let mut stack = vec![folder.clone()];
    while let Some(dir) = stack.pop() {
        let rd = match std::fs::read_dir(&dir) { Ok(r) => r, Err(_) => continue };
        for e in rd.flatten() {
            let path = e.path();
            if path.is_dir() {
                stack.push(path.to_string_lossy().to_string());
            } else if let Ok(meta) = path.metadata() {
                if meta.len() >= min_size {
                    by_size.entry(meta.len()).or_default()
                        .push(path.to_string_lossy().to_string());
                }
                let mut j = job.lock().unwrap();
                j.scanned += 1;
                if j.scanned % 500 == 0 {
                    let n = j.scanned;
                    drop(j);
                    jlog(&job, format!("...просмотрено файлов: {}", n));
                }
            }
        }
    }
    let candidates: Vec<(u64, Vec<String>)> = by_size.into_iter()
        .filter(|(_, v)| v.len() > 1).collect();
    let total_hash: usize = candidates.iter().map(|(_, v)| v.len()).sum();
    {
        let scanned = job.lock().unwrap().scanned;
        jlog(&job, format!("Файлов всего: {}. Кандидатов по размеру: {} — считаю хеши...",
                           scanned, total_hash));
    }

    // проход 2: хеши
    let mut by_hash: HashMap<String, Vec<String>> = HashMap::new();
    let mut done = 0usize;
    for (_size, paths) in &candidates {
        for p in paths {
            if let Some(h) = file_hash(p) {
                by_hash.entry(h).or_default().push(p.clone());
            }
            done += 1;
            if total_hash > 0 && done % 10 == 0 {
                job.lock().unwrap().progress = done * 100 / total_hash;
            }
        }
    }
    let mut groups: Vec<Group> = by_hash.into_iter()
        .filter(|(_, v)| v.len() > 1)
        .map(|(h, mut files)| {
            files.sort();
            let size = std::fs::metadata(&files[0]).map(|m| m.len()).unwrap_or(0);
            Group { hash: h[..12].to_string(), size, files }
        })
        .collect();
    groups.sort_by_key(|g| std::cmp::Reverse(g.size * (g.files.len() as u64 - 1)));
    let wasted: u64 = groups.iter().map(|g| g.size * (g.files.len() as u64 - 1)).sum();
    let n = groups.len();
    let mut j = job.lock().unwrap();
    j.groups = groups;
    j.log.push(format!("Готово: групп дублей — {}, зря занято — {}", n, fmt_size(wasted)));
    j.progress = 100;
    j.running = false;
}

fn fmt_size(n: u64) -> String {
    let mut v = n as f64;
    for unit in ["Б", "КБ", "МБ", "ГБ"] {
        if v < 1024.0 || unit == "ГБ" {
            return if unit == "Б" { format!("{} Б", n) } else { format!("{:.1} {}", v, unit) };
        }
        v /= 1024.0;
    }
    unreachable!()
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}

fn status_json(j: &Job) -> String {
    let groups: Vec<String> = j.groups.iter().map(|g| {
        let files: Vec<String> = g.files.iter().map(|f| format!("\"{}\"", esc(f))).collect();
        format!("{{\"hash\":\"{}\",\"size\":{},\"wasted\":{},\"files\":[{}]}}",
                g.hash, g.size, g.size * (g.files.len() as u64 - 1), files.join(","))
    }).collect();
    let logs: Vec<String> = j.log.iter().map(|l| format!("\"{}\"", esc(l))).collect();
    format!("{{\"running\":{},\"progress\":{},\"scanned\":{},\"groups\":[{}],\"log\":[{}],\"error\":\"{}\"}}",
            j.running, j.progress, j.scanned, groups.join(","), logs.join(","), esc(&j.error))
}

fn read_request(stream: &mut TcpStream) -> (String, String, Vec<u8>) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    let mut headers_end = None;
    loop {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if headers_end.is_none() {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") { headers_end = Some(pos); }
                }
                if let Some(pos) = headers_end {
                    let head = String::from_utf8_lossy(&buf[..pos]).to_string();
                    let clen: usize = head.lines()
                        .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:")
                            .and_then(|v| v.trim().parse().ok()))
                        .unwrap_or(0);
                    if buf.len() >= pos + 4 + clen {
                        let line = head.lines().next().unwrap_or("").to_string();
                        let mut p = line.split_whitespace();
                        return (p.next().unwrap_or("").into(), p.next().unwrap_or("/").into(),
                                buf[pos + 4..pos + 4 + clen].to_vec());
                    }
                }
            }
            Err(_) => break,
        }
    }
    (String::new(), String::new(), Vec::new())
}

fn send(stream: &mut TcpStream, ctype: &str, body: &[u8]) {
    let head = format!("HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\n\r\n",
                       ctype, body.len());
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
}

fn json_get(body: &[u8], key: &str) -> String {
    let s = String::from_utf8_lossy(body);
    let pat = format!("\"{}\":", key);
    if let Some(pos) = s.find(&pat) {
        let rest = s[pos + pat.len()..].trim_start();
        let rest = match rest.strip_prefix('"') {
            Some(r) => r,
            None => return String::new(),
        };
        let mut out = String::new();
        let mut chars = rest.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                if let Some(n) = chars.next() { out.push(if n == 'n' { '\n' } else { n }); }
            } else if c == '"' { break; } else { out.push(c); }
        }
        return out;
    }
    String::new()
}

fn json_usize(body: &[u8], key: &str) -> u64 {
    let s = String::from_utf8_lossy(body);
    let pat = format!("\"{}\":", key);
    s.find(&pat).and_then(|pos| {
        s[pos + pat.len()..].trim_start()
            .chars().take_while(|c| c.is_ascii_digit()).collect::<String>().parse().ok()
    }).unwrap_or(0)
}

// извлекает массив строк "files":[...]
fn json_files(body: &[u8]) -> Vec<String> {
    let s = String::from_utf8_lossy(body);
    let mut out = Vec::new();
    let mut rest = &s[..];
    while let Some(pos) = rest.find(':') {
        rest = &rest[pos + 1..];
        if rest.starts_with('[') { rest = &rest[1..]; }
        let mut cur = String::new();
        let mut in_str = false;
        for c in rest.chars() {
            match c {
                '"' => {
                    if in_str { out.push(cur.clone()); cur.clear(); }
                    in_str = !in_str;
                }
                ']' if !in_str => return out,
                c if in_str => cur.push(c),
                _ => {}
            }
        }
        break;
    }
    out
}

// Windows не даёт фоновому процессу вывести окно наперёд —
// находим окно диалога и делаем его поверх всех (TOPMOST + foreground).
fn force_dialog_topmost() {
    thread::spawn(|| {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        unsafe {
            extern "system" {
                fn FindWindowW(class: *const u16, title: *const u16) -> *mut core::ffi::c_void;
                fn SetWindowPos(hwnd: *mut core::ffi::c_void, after: isize,
                                x: i32, y: i32, cx: i32, cy: i32, flags: u32) -> i32;
                fn SetForegroundWindow(hwnd: *mut core::ffi::c_void) -> i32;
            }
            let titles: Vec<Vec<u16>> = ["Обзор папок", "Browse For Folder",
                                         "Выберите папку для сканирования",
                                         "Выберите папку с файлами"]
                .iter()
                .map(|s| OsStr::new(s).encode_wide().chain(Some(0)).collect())
                .collect();
            for _ in 0..600 {
                for t in &titles {
                    let hwnd = FindWindowW(std::ptr::null(), t.as_ptr());
                    if !hwnd.is_null() {
                        SetWindowPos(hwnd, -1isize, 0, 0, 0, 0, 0x3);
                        SetForegroundWindow(hwnd);
                        return;
                    }
                }
                thread::sleep(Duration::from_millis(50));
            }
        }
    });
}

fn browse_folder() -> String {
    force_dialog_topmost();
    let mut cmd = Command::new("powershell");
    cmd.args(["-NoProfile", "-STA", "-Command",
        "Add-Type -AssemblyName System.Windows.Forms; \
         $f = New-Object System.Windows.Forms.Form; \
         $f.TopMost = $true; $f.Opacity = 0; $f.ShowInTaskbar = $false; \
         $f.FormBorderStyle = 'None'; $f.Show(); $f.Activate(); \
         $d = New-Object System.Windows.Forms.FolderBrowserDialog; \
         $d.Description = 'Выберите папку для сканирования'; \
         if ($d.ShowDialog($f) -eq 'OK') { $d.SelectedPath }"]);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    match cmd.output() {
        Ok(o) => String::from_utf8_lossy(&o.stdout).trim().to_string(),
        Err(_) => String::new(),
    }
}

const HTML: &str = include_str!("index.html");

fn main() {
    touch();
    #[cfg(windows)]
    unsafe {
        extern "system" {
            fn GetConsoleWindow() -> *mut core::ffi::c_void;
            fn ShowWindow(hwnd: *mut core::ffi::c_void, cmd: i32) -> i32;
        }
        let w = GetConsoleWindow();
        if !w.is_null() { ShowWindow(w, 0); }
    }
    thread::spawn(|| {
        thread::sleep(Duration::from_millis(400));
        let _ = Command::new("rundll32")
            .args(["url.dll,FileProtocolHandler", &format!("http://localhost:{}", PORT)])
            .spawn();
    });
    thread::spawn(|| loop {
        thread::sleep(Duration::from_secs(3));
        if now_secs().saturating_sub(LAST_BEAT.load(Ordering::SeqCst)) > 15 {
            std::process::exit(0);
        }
    });

    let job = Arc::new(Mutex::new(Job::default()));
    let listener = TcpListener::bind(("127.0.0.1", PORT)).expect("bind");
    for stream in listener.incoming() {
        let mut stream = match stream { Ok(s) => s, Err(_) => continue };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
        let job = Arc::clone(&job);
        thread::spawn(move || {
            let (method, path, body) = read_request(&mut stream);
            let path = path.split('?').next().unwrap_or("/").to_string();
            match (method.as_str(), path.as_str()) {
                ("GET", "/") => { touch(); send(&mut stream, "text/html; charset=utf-8", HTML.as_bytes()); }
                ("GET", "/api/heartbeat") => { touch(); send(&mut stream, "application/json", b"{\"ok\":true}"); }
                ("GET", "/api/status") => {
                    let j = job.lock().unwrap();
                    send(&mut stream, "application/json; charset=utf-8", status_json(&j).as_bytes());
                }
                ("POST", "/api/scan") => {
                    if job.lock().unwrap().running {
                        send(&mut stream, "application/json; charset=utf-8",
                             "{\"error\":\"Сканирование уже идёт\"}".as_bytes());
                        return;
                    }
                    let folder = json_get(&body, "folder");
                    let min_kb = json_usize(&body, "min_size_kb");
                    let job2 = Arc::clone(&job);
                    thread::spawn(move || run_scan(job2, folder, min_kb));
                    send(&mut stream, "application/json", b"{\"ok\":true}");
                }
                ("POST", "/api/browse") => {
                    let folder = browse_folder();
                    send(&mut stream, "application/json; charset=utf-8",
                         format!("{{\"folder\":\"{}\"}}", esc(&folder)).as_bytes());
                }
                ("POST", "/api/delete") => {
                    let files = json_files(&body);
                    let mut deleted = 0usize;
                    let mut errors = 0usize;
                    for f in files.iter().take(500) {
                        match std::fs::remove_file(f) {
                            Ok(_) => deleted += 1,
                            Err(_) => errors += 1,
                        }
                    }
                    let msg = format!("Удалено: {}{}", deleted,
                                      if errors > 0 { format!(", ошибок: {}", errors) } else { String::new() });
                    send(&mut stream, "application/json; charset=utf-8",
                         format!("{{\"ok\":{},\"message\":\"{}\"}}", errors == 0, esc(&msg)).as_bytes());
                }
                _ => { let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"); }
            }
        });
    }
}
